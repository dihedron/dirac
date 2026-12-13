MODULE := github.com/dihedron/dirac
BIN_DIR := bin
PLUGIN_DIR := $(BIN_DIR)/plugins

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.0.0)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS := -s -w \
	-X $(MODULE)/internal/buildinfo.Version=$(VERSION) \
	-X $(MODULE)/internal/buildinfo.Commit=$(COMMIT) \
	-X $(MODULE)/internal/buildinfo.Date=$(DATE)

SCANNERS := \
	terraform-hcl \
	terraform-plan \
	terraform-state \
	ansible \
	go

.PHONY: all build plugins checksums proto test test-race cover fuzz bench security manual clean help

## all: Build dirac binary, scanner plugins, and checksums
all: build plugins checksums

## build: Build the dirac host CLI binary (CGO_ENABLED=0)
build:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/dirac ./cmd/dirac

## plugins: Build all scanner plugin binaries (CGO_ENABLED=0)
plugins:
	@mkdir -p $(PLUGIN_DIR)
	@chmod 755 $(PLUGIN_DIR)
	@for s in $(SCANNERS); do \
		if [ -d "./cmd/dirac-scanner-$$s" ]; then \
			echo "Building dirac-scanner-$$s..."; \
			CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(PLUGIN_DIR)/dirac-scanner-$$s ./cmd/dirac-scanner-$$s || exit 1; \
			chmod 755 $(PLUGIN_DIR)/dirac-scanner-$$s; \
		fi; \
	done

## checksums: Generate SHA-256 manifest for built plugin binaries
checksums:
	@if ls $(PLUGIN_DIR)/dirac-scanner-* >/dev/null 2>&1; then \
		(cd $(PLUGIN_DIR) && sha256sum dirac-scanner-* > checksums.sha256); \
	fi

## proto: Generate Go Protobuf and gRPC stubs from proto/
proto:
	protoc \
		--proto_path=proto \
		--go_out=pkg/pluginapi \
		--go_opt=module=$(MODULE)/pkg/pluginapi \
		--go-grpc_out=pkg/pluginapi \
		--go-grpc_opt=module=$(MODULE)/pkg/pluginapi \
		proto/dirac/scanner/v1/scanner.proto

## test: Run unit and integration tests (CGO_ENABLED=0)
test:
	CGO_ENABLED=0 go test ./...

## test-race: Run tests with the Go race detector
test-race:
	go test -race ./...

## cover: Generate coverage profile and print per-function summary
cover:
	CGO_ENABLED=0 go test -coverprofile=coverage.txt -covermode=atomic ./...
	go tool cover -func=coverage.txt

## fuzz: Run short smoke fuzzing across all fuzz targets
fuzz:
	CGO_ENABLED=0 go test -fuzz=FuzzRedactionFilter -fuzztime=15s ./internal/redaction
	CGO_ENABLED=0 go test -fuzz=FuzzTerraformHCLScan -fuzztime=15s ./pkg/scanners/terraformhcl
	CGO_ENABLED=0 go test -fuzz=FuzzTerraformPlanScan -fuzztime=15s ./pkg/scanners/terraformplan
	CGO_ENABLED=0 go test -fuzz=FuzzTerraformStateScan -fuzztime=15s ./pkg/scanners/terraformstate

## bench: Run benchmarks
bench:
	CGO_ENABLED=0 go test -bench=. -benchmem ./...

## security: Run govulncheck and secret scanners
security:
	govulncheck ./...
	gitleaks detect --no-git
	trufflehog filesystem --no-update .

## manual: Build the single release Manual in PDF format via aldvs
manual:
	aldvs document render --format pdf --output $(BIN_DIR)/dirac-manual.pdf docs/manual.adoc

## clean: Remove build artifacts
clean:
	rm -rf $(BIN_DIR) coverage.txt coverage.html

## help: Show available make targets
help:
	@grep -E '^## ' Makefile | sed 's/^## //' | awk -F': ' '{printf "  %-14s %s\n", $$1, $$2}'
