package intel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// MaxFetchBytes bounds one fetched feed. It matches the STIX bundle limit: a
// source that needs more than this must be split into several sources.
const MaxFetchBytes = MaxStixBytes

// maxTaxiiPages stops a broken or hostile TAXII server from keeping a sync run
// alive forever with a "more: true" loop.
const maxTaxiiPages = 20

// FetchResult is the normalized body plus the format the caller should parse it
// with ("sigma", "yara", "suricata" or "stix").
type FetchResult struct {
	Body        []byte
	Format      string
	ContentType string
	// Empty is true when an incremental TAXII pull had no new objects. That is a
	// successful sync with zero imports, not a parse error.
	Empty bool
}

// FetchOptions carries per-run state. Since is the previous successful pull's
// start time; TAXII maps it to added_after, so a normal run fetches increments
// instead of the whole collection.
type FetchOptions struct {
	Since time.Time
	// AuthToken is the per-source credential. MISP sends it verbatim in the
	// Authorization header; TAXII 2.1 sends it as a Bearer token.
	AuthToken string
}

var fetchClient = &http.Client{
	Timeout: 30 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
			return fmt.Errorf("redirect to unsupported scheme %q", req.URL.Scheme)
		}
		return nil
	},
}

// Fetch pulls one source without trusting it: the body is bounded, the scheme
// is restricted to http(s), and redirects cannot downgrade to file:// or ftp://.
// TAXII responses are wrapped into a STIX bundle so the same object-level
// validator handles both paths.
func Fetch(ctx context.Context, sourceType, uri, formatHint string) (*FetchResult, error) {
	return FetchWithOptions(ctx, sourceType, uri, formatHint, FetchOptions{})
}

func FetchWithOptions(ctx context.Context, sourceType, uri, formatHint string, opts FetchOptions) (*FetchResult, error) {
	formatHint = strings.ToLower(strings.TrimSpace(formatHint))
	if formatHint == "" {
		formatHint = "auto"
	}
	var (
		body        []byte
		contentType string
		err         error
	)
	switch sourceType {
	case "file":
		body, err = readFileLimited(uri)
	case "http":
		body, contentType, err = fetchHTTP(ctx, uri, "", opts.AuthToken)
	case "taxii":
		body, err = fetchTaxii(ctx, uri, opts.Since, opts.AuthToken)
		if err == nil {
			formatHint = "stix"
			if len(body) == 0 {
				return &FetchResult{Format: "stix", Empty: true}, nil
			}
		}
	case "misp":
		body, err = fetchMisp(ctx, uri, opts.Since, opts.AuthToken)
		if err == nil {
			formatHint = "misp"
		}
	default:
		return nil, fmt.Errorf("source type %q cannot be pulled; upload documents instead", sourceType)
	}
	if err != nil {
		return nil, err
	}
	format := formatHint
	if format == "auto" {
		format = DetectFormat(body)
	}
	if format != "sigma" && format != "yara" && format != "suricata" && format != "stix" && format != "misp" {
		return nil, fmt.Errorf("unsupported feed format %q", format)
	}
	return &FetchResult{Body: body, Format: format, ContentType: contentType}, nil
}

func readFileLimited(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, MaxFetchBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxFetchBytes {
		return nil, fmt.Errorf("feed exceeds %d bytes", MaxFetchBytes)
	}
	return body, nil
}

func fetchHTTP(ctx context.Context, rawURL, accept, authToken string) ([]byte, string, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, "", fmt.Errorf("feed URL must be absolute http(s)")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", "ARTEX-Ultra/intel-fetch")
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if authToken != "" {
		req.Header.Set("Authorization", authToken)
	}
	resp, err := fetchClient.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, "", fmt.Errorf("feed returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxFetchBytes+1))
	if err != nil {
		return nil, "", err
	}
	if len(body) > MaxFetchBytes {
		return nil, "", fmt.Errorf("feed exceeds %d bytes", MaxFetchBytes)
	}
	return body, resp.Header.Get("Content-Type"), nil
}

type taxiiEnvelope struct {
	Objects []json.RawMessage `json:"objects"`
	More    bool              `json:"more"`
	Next    string            `json:"next"`
}

func fetchTaxii(ctx context.Context, rawURL string, since time.Time, authToken string) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("TAXII URL must be absolute http(s)")
	}
	objects := []json.RawMessage{}
	next := ""
	for page := 0; page < maxTaxiiPages; page++ {
		pageURL := *u
		q := pageURL.Query()
		if !since.IsZero() {
			q.Set("added_after", since.UTC().Format(time.RFC3339))
		}
		if next != "" {
			q.Set("next", next)
		}
		pageURL.RawQuery = q.Encode()
		auth := ""
		if authToken != "" {
			auth = "Bearer " + authToken
		}
		body, _, err := fetchHTTP(ctx, pageURL.String(), "application/taxii+json;version=2.1", auth)
		if err != nil {
			return nil, err
		}
		var env taxiiEnvelope
		if err := json.Unmarshal(body, &env); err != nil {
			return nil, fmt.Errorf("invalid TAXII response: %w", err)
		}
		objects = append(objects, env.Objects...)
		if len(objects) > MaxStixObjects {
			return nil, fmt.Errorf("TAXII response exceeds %d objects", MaxStixObjects)
		}
		if !env.More || env.Next == "" {
			break
		}
		next = env.Next
	}
	if len(objects) == 0 {
		return nil, nil
	}
	bundle, err := json.Marshal(map[string]any{"type": "bundle", "objects": objects})
	if err != nil {
		return nil, err
	}
	if len(bundle) > MaxFetchBytes {
		return nil, fmt.Errorf("TAXII bundle exceeds %d bytes", MaxFetchBytes)
	}
	return bundle, nil
}

// maxMispPages bounds pagination of a MISP restSearch export. MISP pages by
// `page` and returns an empty page when there is nothing left.
const maxMispPages = 20

// fetchMisp calls MISP's restSearch export and concatenates the pages into one
// document. The API key is passed verbatim in the Authorization header, which is
// MISP's documented scheme. `timestamp` is MISP's incremental filter (unix
// seconds); using the previous run's start time means routine pulls only see
// attributes added or modified since then.
func fetchMisp(ctx context.Context, rawURL string, since time.Time, apiKey string) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("MISP URL must be absolute http(s)")
	}
	// Accept either the instance root or a restSearch endpoint; the root form is
	// what operators usually paste.
	if !strings.Contains(u.Path, "restSearch") {
		u.Path = strings.TrimSuffix(u.Path, "/") + "/attributes/restSearch"
	}
	attrs := []json.RawMessage{}
	for page := 1; page <= maxMispPages; page++ {
		pageURL := *u
		q := pageURL.Query()
		q.Set("returnFormat", "json")
		q.Set("page", fmt.Sprint(page))
		q.Set("limit", "5000")
		if !since.IsZero() {
			q.Set("timestamp", fmt.Sprint(since.Unix()))
		}
		pageURL.RawQuery = q.Encode()
		body, _, err := fetchHTTP(ctx, pageURL.String(), "application/json", apiKey)
		if err != nil {
			return nil, err
		}
		pageAttrs, err := mispPageAttributes(body)
		if err != nil {
			return nil, err
		}
		if len(pageAttrs) == 0 {
			break
		}
		attrs = append(attrs, pageAttrs...)
		if len(attrs) > MaxMispAttributes {
			return nil, fmt.Errorf("MISP export exceeds %d attributes", MaxMispAttributes)
		}
		if len(pageAttrs) < 5000 {
			break
		}
	}
	if len(attrs) == 0 {
		return nil, nil
	}
	doc, err := json.Marshal(map[string]any{"Attribute": attrs})
	if err != nil {
		return nil, err
	}
	if len(doc) > MaxFetchBytes {
		return nil, fmt.Errorf("MISP export exceeds %d bytes", MaxFetchBytes)
	}
	return doc, nil
}

// mispPageAttributes accepts the shapes MISP returns across versions: a bare
// Attribute array, a response envelope with nested events, and the paged
// {"response": [...]} form.
func mispPageAttributes(body []byte) ([]json.RawMessage, error) {
	var probe struct {
		Attribute []json.RawMessage `json:"Attribute"`
		Response  json.RawMessage   `json:"response"`
	}
	if err := json.Unmarshal(body, &probe); err != nil {
		return nil, fmt.Errorf("invalid MISP response: %w", err)
	}
	if len(probe.Attribute) > 0 {
		return probe.Attribute, nil
	}
	if len(probe.Response) == 0 || string(probe.Response) == "null" {
		return nil, nil
	}
	var events []struct {
		Event struct {
			Attribute []json.RawMessage `json:"Attribute"`
		} `json:"Event"`
	}
	if err := json.Unmarshal(probe.Response, &events); err == nil {
		out := []json.RawMessage{}
		for _, event := range events {
			out = append(out, event.Event.Attribute...)
		}
		return out, nil
	}
	var flat struct {
		Attribute []json.RawMessage `json:"Attribute"`
	}
	if err := json.Unmarshal(probe.Response, &flat); err != nil {
		return nil, fmt.Errorf("unrecognized MISP response shape: %w", err)
	}
	return flat.Attribute, nil
}

// DetectFormat classifies an untrusted feed body. The parser that consumes the
// body still validates it; this only picks which boundary parser to call.
// TaxiiCollection is one collection advertised by a TAXII 2.1 discovery
// document. Operators pick one and use its `objects` URL as a source URI.
type TaxiiCollection struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Description string `json:"description"`
	CanRead     bool   `json:"can_read"`
	ObjectsURL  string `json:"objects_url"`
	RootURL     string `json:"root_url"`
}

// DiscoverTaxiiCollections walks a TAXII 2.1 discovery document
// (`<base>/taxii2/`) through its api_roots to each root's collections. The
// result only lists what the server advertises; nothing is fetched from the
// collections themselves, so discovery cannot pull an unbounded feed.
func DiscoverTaxiiCollections(ctx context.Context, baseURL, authToken string) ([]TaxiiCollection, error) {
	base, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return nil, fmt.Errorf("TAXII base URL must be absolute http(s)")
	}
	auth := ""
	if authToken != "" {
		auth = "Bearer " + authToken
	}
	discovery := *base
	if !strings.HasSuffix(discovery.Path, "/taxii2/") {
		discovery.Path = strings.TrimSuffix(discovery.Path, "/") + "/taxii2/"
	}
	body, _, err := fetchHTTP(ctx, discovery.String(), "application/taxii+json;version=2.1", auth)
	if err != nil {
		return nil, err
	}
	var doc struct {
		APIRoots json.RawMessage `json:"api_roots"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("invalid TAXII discovery document: %w", err)
	}
	var roots []string
	if len(doc.APIRoots) > 0 {
		if err := json.Unmarshal(doc.APIRoots, &roots); err != nil {
			return nil, fmt.Errorf("invalid api_roots in TAXII discovery document: %w", err)
		}
	}
	if roots == nil {
		// Some servers serve a collections document directly at the discovery
		// URL. Accept that only when the body actually has a collections array;
		// otherwise this is not a TAXII endpoint and must be reported as such.
		if !json.Valid(body) || !strings.Contains(string(body), `"collections"`) {
			return nil, errors.New("response is not a TAXII 2.1 discovery or collections document")
		}
		roots = []string{discovery.String()}
	}
	out := []TaxiiCollection{}
	for _, root := range roots {
		rootURL, err := url.Parse(strings.TrimSpace(root))
		if err != nil || (rootURL.Scheme != "http" && rootURL.Scheme != "https") {
			continue
		}
		collections := *rootURL
		collections.Path = strings.TrimSuffix(collections.Path, "/") + "/collections/"
		body, _, err := fetchHTTP(ctx, collections.String(), "application/taxii+json;version=2.1", auth)
		if err != nil {
			return nil, err
		}
		var page struct {
			Collections []struct {
				ID          string `json:"id"`
				Title       string `json:"title"`
				Description string `json:"description"`
				CanRead     bool   `json:"can_read"`
			} `json:"collections"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, fmt.Errorf("invalid TAXII collections document: %w", err)
		}
		for _, c := range page.Collections {
			objects := *rootURL
			objects.Path = strings.TrimSuffix(objects.Path, "/") + "/collections/" + url.PathEscape(c.ID) + "/objects/"
			out = append(out, TaxiiCollection{
				ID: c.ID, Title: c.Title, Description: c.Description,
				CanRead: c.CanRead, ObjectsURL: objects.String(), RootURL: rootURL.String(),
			})
		}
	}
	return out, nil
}

func DetectFormat(body []byte) string {
	trimmed := strings.TrimSpace(strings.TrimPrefix(string(body), "\ufeff"))
	if trimmed == "" {
		return "sigma"
	}
	if strings.HasPrefix(trimmed, "{") {
		var probe struct {
			Type    string            `json:"type"`
			Objects []json.RawMessage `json:"objects"`
		}
		if json.Unmarshal([]byte(trimmed), &probe) == nil {
			if strings.EqualFold(probe.Type, "bundle") || probe.Objects != nil {
				return "stix"
			}
		}
	}
	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "rule ") && strings.Contains(lower, "condition:") && strings.Contains(trimmed, "{") {
		return "yara"
	}
	for _, line := range strings.Split(trimmed, "\n") {
		line = strings.ToLower(strings.TrimSpace(line))
		if line == "" {
			continue
		}
		if (strings.HasPrefix(line, "alert ") || strings.HasPrefix(line, "drop ") ||
			strings.HasPrefix(line, "pass ") || strings.HasPrefix(line, "reject ")) &&
			strings.Contains(line, "sid:") {
			return "suricata"
		}
		break
	}
	return "sigma"
}
