---
name: http-request-smuggling
description: Invoke this skill to find and safely confirm HTTP request smuggling / desync on authorized targets — HTTP/1.1 CL.TE, TE.CL and TE.TE, HTTP/2 downgrade (H2.CL, H2.TE), client-side desync and browser-powered desync — including timing-based detection, safe confirmation that does not poison other users, and impact chaining (cache poisoning, request capture, control bypass).
---

# HTTP request smuggling (desync)

Authorized engagements and in-scope bug-bounty targets only. Desync attacks can affect **other users** sharing the front-end/back-end connection, so every confirmation and exploitation step must be designed to minimise collateral impact, stay inside written scope, and be logged. Treat any payload that could poison a shared queue, capture another user's request, or persistently corrupt a response as **STATE-CHANGING** — get explicit authorization before running it, and prefer self-contained proofs.

## Scope and boundaries

- Confirm the chain is in scope: the front-end (CDN/LB/reverse proxy) **and** the origin, since desync is a property of the pair.
- Distinguish a safe **self-poison** (your own subsequent request on your own connection) from a **shared-queue poison** (hits arbitrary users). Default to self-contained proofs; only run shared-impact tests with explicit written sign-off and a tight time window.
- Never leave a poisoned socket or a persistent redirect/cache entry behind. Clean up and verify.

## Workflow

1. **Map the hop chain.** Identify front-end and back-end software/versions (Via, Server, timing, error fingerprints). HTTP/2 front-ends that downgrade to HTTP/1.1 upstream are prime candidates.
2. **Detect by timing (safe first).** Use a delayed-response probe: send a request whose length interpretation differs between front and back end so a mis-parse causes a measurable delay (e.g. the classic `TE.CL`/`CL.TE` timeout probes). A consistent time delta is a strong signal without poisoning anyone.
3. **Classify the variant.**
   - HTTP/1.1: `CL.TE`, `TE.CL`, `TE.TE` (obfuscated Transfer-Encoding).
   - HTTP/2: `H2.CL`, `H2.TE`, and request-line/header injection via H2→H1 downgrade (CRLF in header values, `:path` injection).
   - Client-side desync and browser-powered desync where the victim's own browser issues the smuggled bytes.
4. **Confirm safely.** Prove the desync against **your own** follow-up request (observe your prefix reflected into your next response) rather than harvesting a third party's request. Capture the exact bytes and the differential parse.
5. **Assess impact only with authorization.** Potential chains: bypass front-end access controls, capture other users' requests, cache poisoning, response queue poisoning, credential/session theft. Describe the chain; demonstrate the minimum needed.
6. **Clean up.** Close poisoned connections, confirm the queue is healthy, and re-test normal traffic.

## Tooling

- **Burp Suite** with the **HTTP Request Smuggler** extension (James Kettle) for detection and variant probing.
- **turbo-intruder** for precise, scripted, connection-controlled sends and the single-connection timing probes.
- **h2csmuggler** for HTTP/2 cleartext (h2c) upgrade smuggling.
- `curl --http2-prior-knowledge`, raw socket scripts, and `nc`/openssl for byte-exact manual tests.
- Out-of-band collaborator (Burp Collaborator / interactsh) to observe smuggled request effects.

## Evidence and reporting

- Record the full request bytes (with explicit CL/TE headers), the hop chain, the variant, and the observed differential behaviour (timing delta or reflected prefix).
- Show a reproducible, self-contained PoC first; describe higher-impact chains in prose with the risk to other users clearly stated.
- Remediation: normalise/reject ambiguous length framing, prefer HTTP/2 end-to-end, disable upstream `Transfer-Encoding` where unused, reject requests with both `CL` and `TE`, and keep front/back-end parsers in agreement.

## Safety / OPSEC

- Run shared-impact tests in the smallest possible window, ideally on a low-traffic path, and tell the engagement contact before and after.
- Never persist a poisoned entry; a desync left open can degrade the target for all users.
- Rate-limit probes; a tight smuggling loop can look like, or cause, a denial of service.
