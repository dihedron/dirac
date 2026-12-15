#
# compile is the default target: it builds diraq, the scanner plugins and their
# checksum manifest
#
.DEFAULT_GOAL := compile

# GOLANGCI_LINT_VERSION is the golangci-lint the lint target expects: the one
# the CI workflow runs
GOLANGCI_LINT_VERSION := 2.14

MODULE := github.com/dihedron/diraq
BIN_DIR := bin
PLUGIN_DIR := $(BIN_DIR)/plugins
SCANNERS := terraform-hcl terraform-plan terraform-state ansible go-sources go-modules

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.0.0)
LDFLAGS = -s -w \
	-X $(MODULE)/pkg/metadata.Version=$(VERSION:v%=%) \
	-X $(MODULE)/pkg/metadata.GitCommit=$(shell git rev-parse HEAD 2>/dev/null) \
	-X $(MODULE)/pkg/metadata.BuildTime=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)

.PHONY: lint
lint: ## check that the code is clean (gofmt, go vet, golangci-lint)
	@echo "Checking the code..."
	@unformatted="$$(gofmt -l cmd internal pkg)"; \
		if [ -n "$$unformatted" ]; then echo "not formatted with gofmt (run gofmt -w):" >&2; echo "$$unformatted" >&2; exit 1; fi
	@go vet ./...
	@command -v golangci-lint >/dev/null 2>&1 || { echo "golangci-lint is not installed: go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v$(GOLANGCI_LINT_VERSION).0" >&2; exit 1; }
	@golangci-lint version 2>/dev/null | grep -q "version $(GOLANGCI_LINT_VERSION)\." || echo "warning: golangci-lint is not v$(GOLANGCI_LINT_VERSION), which CI runs: its findings may differ" >&2
	@golangci-lint run ./...

.PHONY: compile
compile: lint build plugins checksums ## lint and build diraq, the plugins and checksums into bin/

.PHONY: build
build: ## build the diraq host CLI into bin/
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/diraq ./cmd/diraq

.PHONY: plugins
plugins: ## build the scanner plugins into bin/plugins/
	@mkdir -p $(PLUGIN_DIR)
	@chmod 755 $(PLUGIN_DIR)
	@for s in $(SCANNERS); do \
		echo "Building diraq-scanner-$$s..."; \
		CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(PLUGIN_DIR)/diraq-scanner-$$s ./cmd/diraq-scanner-$$s || exit 1; \
		chmod 755 $(PLUGIN_DIR)/diraq-scanner-$$s; \
	done

.PHONY: checksums
checksums: plugins ## write the SHA-256 manifest of the built plugins
	@cd $(PLUGIN_DIR) && sha256sum diraq-scanner-* > checksums.sha256

.PHONY: proto
proto: ## generate the Go Protobuf and gRPC stubs from proto/
	protoc \
		--proto_path=proto \
		--go_out=pkg/pluginapi \
		--go_opt=module=$(MODULE)/pkg/pluginapi \
		--go-grpc_out=pkg/pluginapi \
		--go-grpc_opt=module=$(MODULE)/pkg/pluginapi \
		proto/diraq/scanner/v1/scanner.proto

.PHONY: test
test: ## run the tests with the race detector
	@go test -race -count=1 ./...

.PHONY: check
check: lint test ## lint and test: run before every commit

.PHONY: cover
cover: ## run the tests, write coverage.txt and print the per-function summary
	@go test -race -count=1 -coverprofile=coverage.txt ./...
	@go tool cover -func=coverage.txt

# FUZZTIME is how long make fuzz runs each fuzz target
FUZZTIME ?= 30s

.PHONY: fuzz
fuzz: ## run every fuzz target for FUZZTIME each (default 30s); go test runs their seeds anyway
	@for pkg in $$(go list ./...); do \
		for target in $$(go test -list '^Fuzz' "$$pkg" | grep '^Fuzz'); do \
			echo "$$pkg $$target"; \
			go test "$$pkg" -run '^$$' -fuzz "^$$target$$" -fuzztime $(FUZZTIME) || exit 1; \
		done; \
	done

.PHONY: bench
bench: ## run the benchmarks
	@go test -run '^$$' -bench=. -benchmem ./...

.PHONY: manual
manual: build/pdf/diraq-manual.pdf ## set the single release Manual into build/pdf/diraq-manual.pdf with aldvs (sources: docs/manual.adoc; the release workflow builds it with the aldvs GitHub Action first)

# the theme of the Manual: the default one with the logo on the cover and in the running head;
# a pack is a zip with theme.yaml at its root (the release workflow makes the same one)
build/themes/diraq-1.0.0.zip: docs/themes/diraq/theme.yaml docs/themes/diraq/images/logo.png
	@mkdir -p build/themes
	@rm -f build/themes/diraq-1.0.0.zip
	@cd docs/themes/diraq && zip -qr ../../../build/themes/diraq-1.0.0.zip .

build/pdf/diraq-manual.pdf: docs/manual.adoc build/themes/diraq-1.0.0.zip
	@mkdir -p build/pdf
	aldvs document compile -f pdf --theme diraq --theme-dir build/themes -o build/pdf/diraq-manual.pdf docs/manual.adoc

.PHONY: clean
clean: ## remove build output and coverage files
	@rm -rf $(BIN_DIR) dist build coverage.txt coverage.html

# CONTAINER runs the secret scanners; podman works as well
CONTAINER ?= docker

# the scanners run at their latest release; CI pins its versions
# (.github/workflows/ci.yml), and "make scanners" shows when they fall behind:
# versions that differ disagree on findings
GITLEAKS_IMAGE := zricethezav/gitleaks:latest
TRUFFLEHOG_IMAGE := ghcr.io/trufflesecurity/trufflehog:latest

.PHONY: scanners
scanners: ## pull the latest secret scanners and compare their versions with CI's pins (run before every commit)
	@$(CONTAINER) pull -q $(GITLEAKS_IMAGE) >/dev/null
	@$(CONTAINER) pull -q $(TRUFFLEHOG_IMAGE) >/dev/null
	@echo "gitleaks:   latest $$($(CONTAINER) run --rm $(GITLEAKS_IMAGE) version | tr -d v), CI $$(sed -n 's/.*GITLEAKS_VERSION: *//p' .github/workflows/ci.yml)"
	@echo "TruffleHog: latest $$($(CONTAINER) run --rm $(TRUFFLEHOG_IMAGE) --version 2>&1 | awk '{print $$2}'), CI $$(sed -n 's/.*trufflehog@.*# *v//p' .github/workflows/ci.yml)"

.PHONY: secrets
secrets: scanners ## scan the history and the working tree for secrets with gitleaks and TruffleHog, as CI does (run before every commit)
	@echo "gitleaks: history..."
	@$(CONTAINER) run --rm -v "$(CURDIR)":/repo:ro $(GITLEAKS_IMAGE) git /repo --config /repo/.gitleaks.toml --no-banner --redact
	@echo "gitleaks: working tree..."
	@$(CONTAINER) run --rm -v "$(CURDIR)":/repo:ro $(GITLEAKS_IMAGE) dir /repo --config /repo/.gitleaks.toml --no-banner --redact
	@echo "TruffleHog: history..."
	@$(CONTAINER) run --rm -v "$(CURDIR)":/repo:ro $(TRUFFLEHOG_IMAGE) git file:///repo --results=verified,unknown --fail --no-update
	@echo "TruffleHog: working tree..."
	@$(CONTAINER) run --rm -v "$(CURDIR)":/repo:ro $(TRUFFLEHOG_IMAGE) filesystem /repo --exclude-paths=/repo/.trufflehog-exclude --results=verified,unknown --fail --no-update

# ACCEPTED_VULNS are the module-level findings that do not fail "make vuln":
# each is explained under "Known Vulnerabilities" in the README
ACCEPTED_VULNS :=

# govulncheck runs through "go run" so that it is always built with the
# current toolchain (a binary built with an older Go cannot read newer sources);
# "-scan module" flags every vulnerable module in go.mod, called or not, as
# CI's dependency review does. The symbol scan accepts nothing: a finding there
# means the code reaches the vulnerability.
.PHONY: vuln
vuln: ## check go.mod and the code for known vulnerabilities with govulncheck; only ACCEPTED_VULNS may be reported (run before every commit)
	@# both always run: a finding in one must not hide the other
	@set -o pipefail; rc=0; \
	found="$$(go run golang.org/x/vuln/cmd/govulncheck@latest -scan module -format json | jq -r 'select(.finding) | .finding.osv' | sort -u)" || { echo "the module scan failed" >&2; rc=1; }; \
	for id in $$found; do \
		case " $(ACCEPTED_VULNS) " in \
			*" $$id "*) echo "accepted: $$id" ;; \
			*) echo "NOT accepted: $$id (https://pkg.go.dev/vuln/$$id)" >&2; rc=1 ;; \
		esac; \
	done; \
	for id in $(ACCEPTED_VULNS); do \
		case " "$$(echo $$found)" " in \
			*" $$id "*) ;; \
			*) echo "$$id is no longer reported: remove it from ACCEPTED_VULNS and the README" >&2 ;; \
		esac; \
	done; \
	go run golang.org/x/vuln/cmd/govulncheck@latest ./... || rc=1; \
	exit $$rc

.PHONY: snapshot
snapshot: signing-check lint go-snapshot ## build the archives and the rpm, deb and apk packages for Linux, Windows and macOS into dist/ (signed if GPG_FINGERPRINT and GPG_KEY_FILE are set)

.PHONY: release
release: signing-check check ## build a release version (requires a valid tag and the packaging key) and publish it
	@test -n "$(GPG_FINGERPRINT)" || { echo "a release must be signed: set GPG_FINGERPRINT and GPG_KEY_FILE" >&2; exit 1; }
	@$(MAKE) --no-print-directory go-release

# signing-check: the packaging key signs the checksums file through gpg
# (GPG_FINGERPRINT) and the packages through nfpm (GPG_KEY_FILE, its armored
# private key): both or neither, so that no build is half signed
.PHONY: signing-check
signing-check:
	@if [ -n "$(GPG_FINGERPRINT)" ] && [ ! -r "$(GPG_KEY_FILE)" ]; then echo "GPG_FINGERPRINT is set but GPG_KEY_FILE is not a readable key file" >&2; exit 1; fi
	@if [ -z "$(GPG_FINGERPRINT)" ] && [ -n "$(GPG_KEY_FILE)" ]; then echo "GPG_KEY_FILE is set but GPG_FINGERPRINT is not" >&2; exit 1; fi
