---
name: web-race-conditions
description: Invoke this skill to test for web race conditions on authorized targets — limit-overrun and TOCTOU flaws, the HTTP/2 single-packet attack, connection warming, and multi-endpoint / multi-session races (coupons, withdrawals, MFA, invitations) — with care to avoid duplicate real transactions and to clean up state.
---

# Web race conditions

Authorized engagements and in-scope bug-bounty targets only. Race exploits can create **duplicate real transactions** (double spends, extra credits, repeated withdrawals, over-redeemed coupons), so treat any concurrent request against a state-changing endpoint as **STATE-CHANGING** — get explicit authorization, prefer test accounts and reversible values, and arrange cleanup/rollback with the contact. Log every burst with timestamps and the resulting state.

## Scope and boundaries

- Favour **your own test accounts** and the smallest value that proves the flaw (minimum currency unit, a throwaway coupon).
- Agree a rollback path up front for anything financial or account-affecting.
- Avoid high-volume bursts that could degrade the service; a race needs tight concurrency, not high throughput.

## Workflow

1. **Spot candidate endpoints.** Anything enforcing a single-use or limited quota: coupon/gift-card redemption, balance withdrawal/transfer, MFA/OTP verification attempts, invite/referral claims, "apply once" actions, file upload quotas, vote/like limits.
2. **Pick the race class.**
   - **Limit-overrun:** fire N identical requests so several pass a check that should allow one (classic TOCTOU between check and commit).
   - **Multi-endpoint:** two different endpoints that must not both succeed on the same object.
   - **Single-session vs multi-session:** some races need one session, others need parallel sessions/tokens.
3. **Minimise the window.** Use the **HTTP/2 single-packet attack** to deliver many requests in one TCP packet, eliminating network jitter; or last-byte synchronisation on HTTP/1.1. **Warm the connection** first so TLS/connection setup is not inside the measured window.
4. **Execute a tight burst.** Send 10–50 parallel requests (not thousands) and observe whether more than the allowed number succeed.
5. **Confirm and measure.** Compare resulting state (balance, redemptions, verified status) to the intended single-success outcome. Repeat to establish reliability.
6. **Clean up.** Reverse created state (refund, delete, reset), confirm with the contact, and document residuals.

## Tooling

- **Burp Suite** + **turbo-intruder** (the `race-single-packet-attack.py` template) for HTTP/2 single-packet and gate-and-release patterns.
- Burp **Repeater** "send group in parallel" for quick manual single-packet tests.
- Custom async clients (Python `httpx`/`asyncio`, Go goroutines) for multi-session orchestration.

## Evidence and reporting

- Record the endpoint, the race class, the concurrency method (single-packet vs last-byte sync), the number sent vs number that succeeded, and the before/after state.
- Quantify impact (e.g. "redeemed a single-use $X coupon N times on a test account").
- Remediation: atomic DB operations / `SELECT ... FOR UPDATE`, unique constraints, idempotency keys, optimistic/pessimistic locking, and server-side single-use enforcement at commit, not at check.

## Safety / OPSEC

- Keep bursts small and targeted; a race PoC is about timing, not volume.
- Never run financial races on production accounts without written sign-off and a refund plan.
- Confirm state is restored before closing the test; leftover duplicated state is a real-world impact.
