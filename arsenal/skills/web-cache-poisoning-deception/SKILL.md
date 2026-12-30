---
name: web-cache-poisoning-deception
description: Invoke this skill to test for web cache poisoning and web cache deception on authorized targets — unkeyed input/header discovery, cache-key analysis, fat GET, cache parameter cloaking, and path-confusion deception against CDNs and reverse-proxy caches — with techniques to confirm safely while limiting blast radius to other users.
---

# Web cache poisoning and deception

Authorized engagements and in-scope bug-bounty targets only. A poisoned cache entry is served to **real visitors**, so this is inherently **STATE-CHANGING** and higher-risk than most web testing: require explicit authorization, keep the blast radius minimal, use unique self-identifying cache keys, and purge/expire what you poison. Log every poisoning attempt with the exact cache key and TTL.

## Scope and boundaries

- Separate **cache poisoning** (attacker-controlled response cached and served to others) from **cache deception** (victim's authenticated response cached under a URL the attacker can read).
- Prefer proofs that key on a **unique value you control** (a unique query param or Host-unkeyed header combined with a cache buster) so only your own crafted key is affected, not the site's live entries.
- Never poison a high-traffic, shared, long-TTL resource (home page, global JS) as a demo — pick an obscure path and a short TTL.

## Workflow

1. **Identify the cache.** Look for `Age`, `X-Cache`, `CF-Cache-Status`, `Via`, `X-Served-By`; determine CDN/proxy (Cloudflare, Akamai, Fastly, Varnish) and default cache rules.
2. **Find the cache key.** Vary query strings, Host, and headers to learn what is keyed vs unkeyed. A parameter/header that changes the response but is **not** in the cache key is the poisoning primitive.
3. **Hunt unkeyed inputs.** Use **Burp Param Miner** (guess headers/params) for `X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Host`, `X-Forwarded-For`, fat GET bodies, and parameter cloaking (duplicate/encoded params the cache and origin parse differently).
4. **Confirm poisoning safely.** Inject a benign marker (e.g. a unique comment or a harmless reflected string) via the unkeyed input plus a cache buster; re-request without the input and confirm the marker is served from cache. Keep the key unique to you.
5. **Test cache deception.** Append path suffixes/confusion (`/account.css`, `/account/foo.js`, `;.css`, `%2f`, trailing static-looking paths) to authenticated endpoints; check whether the authenticated response is cached and readable unauthenticated. Use **your own** test account's data only.
6. **Assess impact.** Reflected XSS via cached header, redirect hijack, serving attacker JS, or exposure of another user's authenticated data (deception). Demonstrate minimally.
7. **Clean up.** Purge or wait out the TTL; confirm live entries are intact.

## Tooling

- **Burp Suite** + **Param Miner** (header/param guessing, cache-buster automation).
- `curl`/httpie for precise header control and cache-status inspection.
- CDN-specific knowledge (Fastly/Varnish VCL behaviour, Cloudflare cache rules, Akamai).
- Out-of-band collaborator for blind confirmation.

## Evidence and reporting

- Record the unkeyed input, the exact cache key, the CDN/proxy, the TTL, and a reproducible two-step (poison, then clean request served from cache).
- State clearly the potential reach (who would be served the poisoned entry) and that the PoC was scoped to a unique key.
- Remediation: include the dangerous input in the cache key or strip it at the edge, disable caching of authenticated content, normalise paths before caching, and set conservative `Vary`/`Cache-Control`.

## Safety / OPSEC

- Always pair a poisoning probe with a cache buster so you do not clobber a live shared entry.
- Choose short TTLs and low-traffic paths; purge when the CDN allows.
- Tell the engagement contact before testing production caches; coordinate a purge afterwards.
