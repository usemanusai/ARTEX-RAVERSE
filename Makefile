# ARTEX Arsenal Kit convenience targets. The kit lives under arsenal/ and the
# platform is the repository root.
.PHONY: help arsenal-validate arsenal-test arsenal-doctor arsenal-integrate arsenal-sync

help: ## Show this help
	@grep -hE '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  \033[1m%-20s\033[0m %s\n", $$1, $$2}'

arsenal-validate: ## Validate the arsenal kit (skills/tools/presets/rules)
	python3 arsenal/scripts/artex_kit.py validate

arsenal-test: ## Run the arsenal kit test suite
	python3 -m unittest discover -s arsenal/tests -v

arsenal-doctor: ## Validate the kit and the ARTEX checkout at the repository root
	python3 arsenal/scripts/artex_kit.py doctor --artex-dir .

arsenal-integrate: ## Install the kit into the repository root (skills + env; API sync if ARTEX_TOKEN set)
	ARTEX_DIR=.. bash arsenal/scripts/integrate.sh

arsenal-sync: ## Sync tools/MCP/rules/visibility to a running ARTEX (needs ARTEX_TOKEN)
	@test -n "$(ARTEX_TOKEN)" || { echo "set ARTEX_TOKEN=<operator jwt>"; exit 2; }
	ARTEX_TOKEN="$(ARTEX_TOKEN)" python3 arsenal/scripts/artex_kit.py install --artex-dir . --no-skills --no-env
