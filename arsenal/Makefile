# ARTEX Arsenal Kit — sandbox convenience targets.
# Authorized security testing only. See README "Docker sandbox".

COMPOSE ?= docker compose

.PHONY: help
help: ## Show this help
	@grep -hE '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) \
		| awk 'BEGIN{FS=":.*?## "}{printf "  \033[1m%-16s\033[0m %s\n", $$1, $$2}'

# --- local (no Docker) -------------------------------------------------------
.PHONY: validate test
validate: ## Validate the kit locally (skills/tools/presets/rules)
	python3 scripts/artex_kit.py validate

test: ## Run the full test suite locally (stdlib unittest)
	python3 -m unittest discover -s tests -v

# --- docker: slim (fast dev/test) -------------------------------------------
.PHONY: build sandbox shell
build: ## Build the slim sandbox image
	$(COMPOSE) build kit

sandbox: ## Validate + run the test suite inside the slim container
	$(COMPOSE) run --rm kit

shell: ## Interactive shell in the slim container
	$(COMPOSE) run --rm shell

# --- docker: full (all free CLI tools) --------------------------------------
.PHONY: build-full tools shell-full
build-full: ## Build the full image (nmap, nuclei, zap-adjacent tools, ...)
	$(COMPOSE) build kit-full

tools: ## Verify the full toolchain is present
	$(COMPOSE) run --rm kit-full

shell-full: ## Interactive shell with the full toolchain on PATH
	$(COMPOSE) run --rm shell-full

# --- UAT attack simulation ---------------------------------------------------
.PHONY: uat zap
uat: ## Run the UAT attack simulation. Requires TARGET= and UAT_CONFIRM=
	@test -n "$(TARGET)" || { echo "set TARGET=https://uat.example.com"; exit 2; }
	TARGET="$(TARGET)" UAT_CONFIRM="$(UAT_CONFIRM)" UAT_ACTIVE="$(UAT_ACTIVE)" \
		$(COMPOSE) --profile uat run --rm uat

zap: ## Run an OWASP ZAP baseline scan. Requires TARGET=
	@test -n "$(TARGET)" || { echo "set TARGET=https://uat.example.com"; exit 2; }
	TARGET="$(TARGET)" $(COMPOSE) --profile uat run --rm zap \
		zap-baseline.py -t "$(TARGET)" -r zap-report.html

# --- redirector / relay servers ---------------------------------------------
.PHONY: servers servers-down
servers: ## Start redirector+relay (localhost only; needs docker/.env)
	@test -f docker/.env || { echo "cp docker/.env.example docker/.env and set tokens"; exit 2; }
	$(COMPOSE) --profile servers up -d relay redirector

servers-down: ## Stop redirector+relay
	$(COMPOSE) --profile servers down

# --- integration with the ARTEX platform (parent checkout) ------------------
ARTEX_DIR ?= ..
PROFILE   ?= balanced

.PHONY: kit-doctor integrate kit-sync platform-build platform-up platform-down
kit-doctor: ## Validate the kit and auto-discover the in-tree ARTEX platform
	python3 scripts/artex_kit.py doctor

integrate: ## Install the kit into the parent ARTEX checkout (skills + env; API sync if ARTEX_TOKEN set)
	PROFILE="$(PROFILE)" ARTEX_DIR="$(ARTEX_DIR)" bash scripts/integrate.sh

kit-sync: ## Sync tools/MCP/rules/visibility to a running ARTEX (needs ARTEX_TOKEN)
	@test -n "$(ARTEX_TOKEN)" || { echo "set ARTEX_TOKEN=<operator jwt> (platform must be running)"; exit 2; }
	ARTEX_TOKEN="$(ARTEX_TOKEN)" python3 scripts/artex_kit.py install \
		--artex-dir $(ARTEX_DIR) --no-skills --no-env

platform-build: ## Build the ARTEX platform images
	cd $(ARTEX_DIR) && docker compose build

platform-up: ## Start the ARTEX platform (needs $(ARTEX_DIR)/.env)
	@test -f $(ARTEX_DIR)/.env || { echo "create $(ARTEX_DIR)/.env (see $(ARTEX_DIR)/INSTALL.md; set ARTEX_RUNNER_TOKEN)"; exit 2; }
	cd $(ARTEX_DIR) && docker compose up -d

platform-down: ## Stop the ARTEX platform
	cd $(ARTEX_DIR) && docker compose down

# --- housekeeping ------------------------------------------------------------
.PHONY: clean
clean: ## Remove sandbox containers, networks and built images
	-$(COMPOSE) --profile servers --profile uat down --remove-orphans
	-docker image rm artex-arsenal-kit:slim artex-arsenal-kit:full 2>/dev/null || true
