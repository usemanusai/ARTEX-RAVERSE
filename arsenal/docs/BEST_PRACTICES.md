# Configuration and operational best practices

This guide covers secure, reliable ARTEX configuration for authorized engagements.

## 1. Secrets and authentication

- Set strong `POSTGRES_PASSWORD` and a random `ARTEX_RUNNER_TOKEN` (for example `openssl rand -hex 32`). Never reuse them across environments.
- Keep `keys/jwt.key` and `keys/secret.key` persistent and owner-only (`0700` directory, `0600` files). Back them up separately from database dumps; losing `secret.key` loses stored secrets.
- Use `ARTEX_SECRET_KEY` when `./keys` is not persistent. Rotate secrets with `scripts/rotate-secrets.sh` and plan a maintenance window (rotation invalidates sessions/stored values).
- Bind the web UI to `127.0.0.1` by default. Behind a reverse proxy, set `ARTEX_TRUSTED_PROXIES` to explicit CIDRs and terminate TLS at the proxy. Do not expose `:8787` or `:8788` publicly.
- Change the setup password immediately, use a unique operator account, and review sessions/users periodically.

## 2. Isolation and guardrails

- Keep `ARTEX_SANDBOX=required` (per-task worker containers) and `ARTEX_LANDLOCK=enforce` (or `required` when the kernel supports it). Never set `ARTEX_ALLOW_UNISOLATED=1` outside emergency development.
- Keep `ARTEX_UNTRUSTED_BOUNDARY=1` so tool output is framed as data, not instructions.
- Keep the target gate, intercept approvals and always-allow denylist enabled. Review `hardening/` rules and the kit's `[arsenal]` rules.
- Set worker resource limits (`ARTEX_WORKER_MEMORY_MIB`), avoid `ARTEX_WORKER_KVM` unless needed, and use `ARTEX_WORKER_EXTRA_BIND_ROOTS` only for secret-free paths.
- Leave `ARTEX_SANDBOX_INTERACTIVE_SHELL` off unless a task needs an interactive PTY and the trade-off is accepted.

## 3. Egress, DNS and proxies

- Keep the egress proxy in the task network; do not add the panel to the egress network.
- Set `ARTEX_TASK_DNS` to trusted resolvers for task containers and `ARTEX_DNS_RESOLVERS` for enrichment; use `off` to disable DNS enrichment when required.
- Configure the proxy pool with authenticated HTTP/SOCKS5 proxies and verify them with `/api/proxy-pool/{id}/check`.
- Keep task scope and constraints tight; never add broad CIDRs or wildcard domains "just in case".
- Review `/api/tasks/{id}/egress` and `data/egress-audit/` after engagements.

## 4. Fingerprint and noise control

- Use `--profile stealth` or `balanced`: realistic `ARTEX_TARGET_USER_AGENT`, `ARTEX_NOISE_PROFILE=balanced`, `ARTEX_UPDATE_CHECK=0`.
- Do not configure `task_user_agents`/assessment labels unless the program requires them.
- Use the kit's custom tools and explicit tool User-Agent flags; avoid default scanner signatures.
- See [STEALTH.md](STEALTH.md) for the full checklist and limitations.
- Run `strip-fingerprints` to remove ARTEX assessment labels and apply the `opsec` profile.
- Run `decoy_detect` before executing/importing/deserializing target-provided artifacts and follow [OPSEC-DECOYS.md](OPSEC-DECOYS.md); see the `decoy-honeypot-detection` skill.
- For C2 operations, follow `c2-operations` and `c2/README.md`: authorized scope, audit ledger, no secrets in config files, cleanup of sessions/listeners/implants.
- For redirector/tunnel operations, follow `redirector-operations` and [REDIRECTOR.md](REDIRECTOR.md): scope lists, command allowlist, TLS/token, audit log and output filtering for token savings.

## 5. LLM and model routing

- Configure multiple LLM profiles and a pool with failover; keep retry policy conservative to avoid burning quota.
- Use `ARTEX_LLM_PRIVATE_ENDPOINTS` only for exact host:port exceptions (e.g. local Ollama) and keep `ARTEX_LLM_PROXY` explicit.
- Tune `ARTEX_LLM_RESPONSE_HEADER_TIMEOUT` and `ARTEX_LLM_STREAM_IDLE_TIMEOUT` for slow gateways; store API keys via the UI so they are encrypted at rest.
- Set task/intent budgets (`ARTEX_TASK_BUDGET_TOKENS/TURNS`, `ARTEX_INTENT_BUDGET_TOKENS/TURNS`) to bound runaway loops; below ~50k tokens a task gets no worker.
- Keep anti-poll/fail-loop settings (`ARTEX_ANTIPOLL_REPEAT`, `ARTEX_FAILLOOP_REPEAT`) at 3 unless you have a reason to change them.

## 6. Backups, archives and updates

- Run `scripts/backup.sh` on a schedule (database dump; `--with-data` to include the data directory) and test restores.
- Back up `keys/` separately and protect both backups with encryption/access controls.
- For long-term task archives, configure S3-compatible storage (`ARTEX_ARCHIVE_STORAGE=s3`, bucket/endpoint/prefix) and restrict credentials to the bucket.
- Pin image tags in production (`ARTEX_IMAGE_TAG=vX.Y.Z`), read release notes/CHANGELOG, and keep the runner, worker and egress-proxy images in sync after upgrades.
- Recreate the panel container after `.env` changes (`docker compose up -d --force-recreate artex`); `restart` keeps old env values.

## 7. Observability

- Enable OpenTelemetry GenAI spans only when a collector is available (`OTEL_EXPORTER_OTLP_ENDPOINT`, port 4318 HTTP/protobuf). Avoid capturing prompt/reply content unless policy allows it (`OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT=NO_CONTENT` by default).
- Monitor `/api/health`, `/api/ready`, logs (`/api/logs`, `/api/logs/stream`) and egress audit.
- Use notification channels (Telegram, Slack, Teams, Webhook, Email, DingTalk, Feishu, WeCom) with filtered severities and rate limits; keep secrets masked.

## 8. Engagement hygiene

- Define scope, constraints, goals, budgets and credentials per task; use task templates for recurring workflows.
- Keep findings evidence-backed: bind captured traffic, quote verbatim output, avoid speculative findings.
- Mask secrets in reports, do not exfiltrate real user data and keep a cleanup ledger for state-changing actions.
- After the engagement, archive tasks, rotate credentials used during testing and review the egress audit.
