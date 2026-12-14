.PHONY: size-gate manifest build test test-sol test-noir test-sdk test-xochi-sdk test-all mutate fmt fmt-check lint slither snapshot benchmark fixtures check-toolchain parity-check test-scripts deploy-dry-run verify-deployment check-verified test-verify-deployment clean help

FOUNDRY_BIN := $(HOME)/.config/.foundry/bin
FORGE := $(FOUNDRY_BIN)/forge
NARGO := nargo
CIRCUITS := compliance risk_score pattern attestation membership non_membership

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'

# ── Build ────────────────────────────────────────────────────

build: build-sol build-noir ## Build everything

build-sol: ## Compile Solidity contracts
	$(FORGE) build

build-noir: ## Compile all Noir circuits
	cd circuits && $(NARGO) compile --workspace

# ── Test ─────────────────────────────────────────────────────

test: test-sol ## Run Solidity tests (default)

test-sol: ## Run Solidity tests (forge test)
	$(FORGE) test

test-sol-v: ## Run Solidity tests verbose
	$(FORGE) test -vvv

test-noir: ## Run all Noir circuit tests
	cd circuits && $(NARGO) test --workspace

test-sdk: ## Run TS consumer SDK tests (noir_js + bb.js + anvil)
	npm run test:sdk

test-xochi-sdk: ## Run @xochi/sdk cross-repo tests (requires ../xochi-sdk, built: packages/sdk/dist)
	npx vitest run --config vitest.cross-repo.config.ts

test-all: test-sol test-noir test-sdk test-scripts ## Run all tests

mutate: ## Fail if removing any Oracle validator check leaves the Solidity suite green
	FORGE=$(FORGE) python3 scripts/mutate-validators.py .

coverage: ## Run forge coverage (summary report; excludes generated/test/script)
	@# Skip ratchet + MAX_BATCH_SIZE gas tests: under --ir-minimum gas inflates
	@# and warp ordering shifts, so these become non-deterministic.
	$(FORGE) coverage \
		--ir-minimum \
		--no-match-test "test_ratchet_acceptsForwardProgression|test_ratchet_rejectsOlderProof|test_ratchet_rejectsBackwardEvenWithinMaxAge|test_ratchet_separateJurisdictions_independent|test_ratchet_separateUsers_independent|test_gas_batch_atMaxSize_fitsBlockGasTarget" \
		--report summary

coverage-lcov: ## Run forge coverage and emit lcov.info
	$(FORGE) coverage \
		--ir-minimum \
		--no-match-test "test_ratchet_acceptsForwardProgression|test_ratchet_rejectsOlderProof|test_ratchet_rejectsBackwardEvenWithinMaxAge|test_ratchet_separateJurisdictions_independent|test_ratchet_separateUsers_independent|test_gas_batch_atMaxSize_fitsBlockGasTarget" \
		--report lcov

# ── Formatting & Lint ────────────────────────────────────────

fmt: ## Format Solidity sources
	$(FORGE) fmt

fmt-check: ## Check Solidity formatting (CI)
	$(FORGE) fmt --check

lint: fmt-check ## Lint (currently fmt-check only)

slither: ## Run Slither static analysis (requires slither-analyzer)
	@mv src/generated /tmp/erc8262-generated-backup 2>/dev/null || true
	@slither . || (mv /tmp/erc8262-generated-backup src/generated 2>/dev/null; exit 1)
	@mv /tmp/erc8262-generated-backup src/generated 2>/dev/null || true

# ── Fixtures & Gas ───────────────────────────────────────────

check-toolchain: ## Verify pinned nargo + bb versions match .tool-versions
	./scripts/check-toolchain.sh

parity-check: ## Verify circuit <-> Solidity public-input arity parity (audit F-8) and provider-set binding
	python3 scripts/parity-check.py .
	python3 scripts/provider-set-binding-check.py .

test-scripts: ## Test the publish script and its helpers with stub cast/forge/curl (no chain needed)
	./scripts/test-cast-uint.sh
	./scripts/test-publish-credential-root.sh
	./scripts/test-sanctions-root.sh

fixtures: check-toolchain ## Generate proof fixtures for all circuits, then run the size gate
	./scripts/generate-fixtures.sh
	$(FORGE) fmt
	$(MAKE) size-gate

manifest: ## Write docs/audit/build-manifest.json (per-contract compiler settings, runtime keccak, VK_HASH, toolchain)
	$(FORGE) build
	python3 scripts/build-manifest.py .

size-gate: ## Fail if any deployed contract is over EIP-170 or a verifier lacks the pairing patch
	$(FORGE) build
	python3 scripts/size-gate.py .

snapshot: ## Capture gas snapshot (deterministic tests only; fuzz/invariant excluded)
	FOUNDRY_PROFILE=default $(FORGE) snapshot --no-match-contract InvariantTest --no-match-test "testFuzz_"

benchmark: ## Run gas benchmarks with report
	$(FORGE) test --match-contract GasBenchmark -vvv --gas-report

# ── Deployment ───────────────────────────────────────────

# Public fallbacks; export your own RPC URLs for reliability.
BASE_SEPOLIA_RPC_URL ?= https://sepolia.base.org
SEPOLIA_RPC_URL ?= https://sepolia.gateway.tenderly.co

deploy-dry-run: ## Simulate Deploy -> Bootstrap -> credential root on Base Sepolia + Sepolia forks (no broadcast)
	$(FORGE) script script/DryRun.s.sol --fork-url $(BASE_SEPOLIA_RPC_URL)
	$(FORGE) script script/DryRun.s.sol --fork-url $(SEPOLIA_RPC_URL)

# Set only on the command line (DEPLOY_ROOT=<dir>); an environment variable is ignored.
VERIFY_ROOT := $(if $(filter command line,$(origin DEPLOY_ROOT)),$(DEPLOY_ROOT),.)

verify-deployment: ## Source-verify deployments/$(CHAIN).json; DEPLOY_ROOT = checkout of its gitCommit (default .)
	@test -n "$(CHAIN)" || (printf 'usage: make verify-deployment CHAIN=<id> [DEPLOY_ROOT=<dir>]\n' >&2; exit 2)
	FORGE=$(FORGE) python3 scripts/verify-deployment.py $(CHAIN) --root $(VERIFY_ROOT)

check-verified: ## Fail unless every address file's contracts are verified as themselves
	@for f in deployments/[0-9]*.json; do \
		id=$$(basename "$$f" .json); \
		python3 scripts/verify-deployment.py "$$id" --check-only || exit 1; \
	done

test-verify-deployment: ## Check that verify-deployment rejects tampered copies of a real address file (needs network)
	./scripts/test-verify-deployment.sh

# ── Clean ────────────────────────────────────────────────────

clean: ## Remove build artifacts
	$(FORGE) clean
	rm -rf node_modules
	@for c in $(CIRCUITS); do \
		rm -rf circuits/$$c/target; \
	done
