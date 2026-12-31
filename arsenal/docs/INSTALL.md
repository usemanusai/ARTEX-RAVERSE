# Installation guide (Windows, macOS, Linux)

> **Combined ARTEX-RAVERSE checkout:** the ARTEX platform is the repository root and the kit lives under `arsenal/`. Run the installer from `arsenal/` with `--artex-dir ..` (or let it auto-discover the parent checkout).

## 1. Prerequisites

- An ARTEX checkout (directory containing `go.mod`, `cmd/artex/main.go` and `skills/`). Docker is optional; the kit only needs filesystem access plus the ARTEX HTTP API for API sync.
- Python 3.9 or newer (stdlib only). On Windows, install Python from python.org or use `py -3`.
- Optional: an ARTEX operator JWT (`ARTEX_TOKEN`) for custom tools, MCP presets, intercept rules and skill visibility.

## 2. Get the kit

In the combined ARTEX-RAVERSE repository the kit is already under `arsenal/`; skip the clone and run the commands below from `arsenal/` with `--artex-dir ..` (or let auto-discovery find the parent checkout). For a standalone kit checkout:

```bash
git clone https://github.com/JoasASantos/artex-arsenal-kit.git
cd artex-arsenal-kit
```

## 3. Validate the kit

```bash
python3 scripts/artex_kit.py validate
```

Expected output: `kit valid: 53 skills, 33 custom tools, 11 MCP presets, 6 rules, 5 env profiles`.

## 4. Install

### macOS / Linux

```bash
./install.sh --artex-dir /opt/ARTEX --profile balanced
```

### Windows PowerShell

```powershell
.\install.ps1 --artex-dir C:\ARTEX --profile balanced
```

### Full install with API sync

Start ARTEX first, then obtain an operator JWT from `POST /api/auth/login` (or from the browser session) and run:

```bash
export ARTEX_URL=http://127.0.0.1:8787
export ARTEX_TOKEN='<operator-jwt>'
python3 scripts/artex_kit.py install --artex-dir /opt/ARTEX --profile stealth
```

Windows:

```powershell
$env:ARTEX_URL = "http://127.0.0.1:8787"
$env:ARTEX_TOKEN = "<operator-jwt>"
python scripts\artex_kit.py install --artex-dir C:\ARTEX --profile stealth
```

What happens:

1. The kit validates itself.
2. The env profile (`balanced`, `stealth`, `lab` or `opsec`) is merged into `<artex>/.env` (existing values are preserved; a backup `.env.arsenal.bak-<timestamp>` is created when changed).
3. Kit skills are copied to `<artex>/skills/`. Existing kit skills are updated; conflicting non-kit skills are skipped unless `--force` (then backed up under `<artex>/.arsenal-backups/`).
4. With a token, custom tools are created/updated via `/api/tools/custom`, MCP presets via `/api/mcp`, rules via `/api/intercept/rules`, and visibility via `/api/agents/{key}/visibility`.
5. State is saved in `<artex>/.artex-arsenal-kit.json`.

## 5. Restart / apply

- **Native install:** restart the ARTEX process (`./start.sh` or systemd) so skills and `.env` reload.
- **Docker Compose:** `docker compose up -d --force-recreate artex` (restart keeps old container env; recreate is required for `.env` changes). Rebuild only if you changed the image.
- **Skills in Docker Desktop overlay:** if your compose overlay uses a named `skills` volume instead of a bind mount, copy the new skills into the volume or mount the host `./skills` directory:
  ```bash
  docker compose -f docker-compose.yml -f docker-compose.desktop.yml run --rm --no-deps \
    -v "$PWD/skills:/src:ro" --entrypoint sh artex -c 'cp -a /src/. /app/skills/'
  ```

## 6. Verify

```bash
python3 scripts/artex_kit.py doctor --artex-dir /opt/ARTEX
python3 scripts/artex_kit.py status --artex-dir /opt/ARTEX
python3 scripts/artex_kit.py audit  --artex-dir /opt/ARTEX
```

In the ARTEX UI: **System → Skills** should list the 20 kit skills; **System → Tools** should show the custom tools when API sync ran; **System → Agents → Visibility** shows the enabled skill bindings.

## 7. Troubleshooting

- `ARTEX checkout not found`: pass `--artex-dir` or set `ARTEX_DIR`.
- `API token required`: set `ARTEX_TOKEN`/`--token-file` or run offline (skills + env only).
- `HTTP 409` on tool sync: handled automatically by updating the existing custom tool (`PUT /api/tools/custom/{key}`).
- Docker env not updated: use `up -d --force-recreate`, not `restart`.
- Permission denied writing skills: run the installer with a user that can write `<artex>/skills` (or run inside the container for a volume install).

## 8. Uninstall

```bash
./uninstall.sh --artex-dir /opt/ARTEX
```

Optional API cleanup:

```bash
python3 scripts/artex_kit.py uninstall --artex-dir /opt/ARTEX --tools --rules --token "$ARTEX_TOKEN"
```
