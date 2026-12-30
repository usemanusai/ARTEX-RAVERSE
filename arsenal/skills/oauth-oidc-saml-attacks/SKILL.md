---
name: oauth-oidc-saml-attacks
description: Invoke this skill when testing federated authentication and SSO — OAuth2/OIDC (redirect_uri abuse, state/PKCE flaws, implicit-flow token leakage, authorization-code injection, consent phishing), SAML (signature-wrapping XSW, unsigned/forged assertions, XXE, comment-injection) and JWT (alg confusion, kid injection, jwks spoofing). Covers account-takeover paths, token theft and remediation.
---

# OAuth / OIDC / SAML attacks

Authorized engagements and bug-bounty scope only. Account takeover via SSO is **STATE-CHANGING and high-impact** — only target accounts you own or are explicitly authorized to test, never a real user's session, and get sign-off before any flow that would hijack or impersonate an identity. Keep an audit trail of every token, assertion and redirect you manipulate, and avoid collateral impact on the identity provider.

## Scope and boundaries

- In scope: mapping the trust relationships (IdP, SP, clients, redirect URIs), testing flow integrity, and proving impersonation against your own test identities.
- Out of scope without explicit sign-off: taking over real users, modifying IdP configuration, or load against production SSO that could lock accounts.
- Use dedicated test accounts on both sides of the flow; never harvest or replay a real victim's tokens.

## Workflow

1. **Map the flow.** Capture the full authorize → token → userinfo exchange. Identify grant type (auth code, code+PKCE, implicit, client credentials, device), the IdP, registered `client_id`, scopes, and every `redirect_uri`.
2. **redirect_uri abuse.** Test weak matching: open redirect, path/subdomain append, `redirect_uri=` swap, `%2f`/`@`/`#` tricks, `localhost` allowance. A permissive redirect leaks the `code` or token to an attacker-controlled host → ATO.
3. **state / CSRF / PKCE.** Missing or unverified `state` → login CSRF / code injection. Missing PKCE on public clients, or `code_challenge` not enforced, enables authorization-code interception. Try omitting PKCE params and replaying codes.
4. **Code/token handling.** Test code reuse (should be single-use), code substitution across clients, token leakage via Referer or browser history (implicit flow), and `access_token`/`id_token` acceptance where the other is expected.
5. **id_token (OIDC) validation.** Check `iss`/`aud`/`azp`/`nonce`/`exp` validation and signature verification by the SP. Combine with JWT attacks below.
6. **JWT attacks.** `alg:none`, RS256→HS256 **alg confusion** (sign with the public key as HMAC secret), `kid` path traversal / SQLi, `jku`/`x5u` pointing to attacker JWKS, and weak HMAC secret cracking. Use `jwt_tool`.
7. **SAML attacks.** Decode the `SAMLResponse`; test **XML signature wrapping (XSW1–8)**, unsigned assertion acceptance, signature stripping, certificate swap, `KeyInfo` injection, XML comment truncation of `NameID` (`admin<!---->@corp` → `admin`), and **XXE** in the assertion parser.
8. **Consent / phishing surfaces.** Note over-broad scopes, auto-approval, and client impersonation that enable OAuth consent phishing (document, do not weaponize against real users).

## Tooling

`jwt_tool` (alg confusion, kid, jwks), Burp Suite with the SAML Raider and JWT Editor extensions, `saml-radar`/SAML Raider for XSW, `oauthlib`/custom scripts for flow replay, `interactsh` for redirect/jku callbacks, and `hashcat` for weak HMAC secrets.

## Evidence and reporting

Document the exact flaw (e.g. "redirect_uri prefix match allows `//evil.tld` → code exfil → ATO of test account X"), the request/response proving impersonation with your test identity, and the trust assumption broken. Remediation: exact redirect_uri matching, enforce PKCE + state, verify signature/`aud`/`iss`/`exp`, pin algorithms, reject unsigned SAML assertions and disable DTD/XXE. Mask real tokens, assertions and secrets.

## Safety / OPSEC

Test against your own identities only; never replay a real user's code/token/assertion. Rate-limit against IdPs to avoid lockouts or alerting. Revoke any tokens you minted and note the telemetry your actions produced for the blue team.
