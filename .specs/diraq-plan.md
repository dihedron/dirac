# Diraq v0.1.0 — Implementation Plan

- **Specification:** `.specs/diraq-spec.md` (Approved)
- **Module:** `github.com/dihedron/diraq`
- **Status:** Proposed (ready to execute)
- **Verified Local Toolchain:** `go 1.27.5` (`linux/amd64`), `make`, `protoc`, `protoc-gen-go`, `protoc-gen-go-grpc`, `govulncheck`, `gitleaks`, `trufflehog`. Manual PDF generation in M4 uses `aldvs`.

---

## Execution Rules

1. **Test-Driven Implementation (TDD):** For every package below, write unit/integration tests matching the acceptance criteria in `.specs/diraq-spec.md` *before* writing implementation code.
2. **Coverage Target:** Every package added or modified must reach **>= 80% statement coverage** (`go test -cover ./...`).
3. **Pure Go Only:** Every build and test runs with `CGO_ENABLED=0`.
4. **Pre-Commit Gate:** Before every commit, run:
   - `CGO_ENABLED=0 go test -race ./...`
   - `go test -cover ./...`
   - `govulncheck ./...`
   - `gitleaks detect` / `trufflehog`
5. **Threat Model Traceability:** Threats **T1–T7** from `.specs/diraq-spec.md` §10 are paired directly with automated security tests in the phases below.

---

## Phase 0 — Repository Bootstrap & Project Hygiene

**Goal:** Initialize the Go module, build automation, embedded CycloneDX 1.7 schemas, and repository conventions.

- [x] **0.1 Go Module & Dependencies:** Run `go mod init github.com/dihedron/diraq` and add the approved pure-Go dependencies (`go-plugin`, `grpc`, `protobuf`, `go-flags`, `cyclonedx-go`, `hcl/v2`, `yaml.v3`, `x/crypto`, `jsonschema/v6`). Verify `CGO_ENABLED=0` compatibility.
- [x] **0.2 `Makefile`:** Mirror the `aldvs`/`veho`/`ligo` build targets:
  - `build` (`diraq` binary with ldflags version/commit/date stamping)
  - `plugins` (builds all 5 `diraq-scanner-*` binaries into `bin/plugins/` and generates `bin/plugins/checksums.sha256`)
  - `proto` (`protoc` codegen for `proto/diraq/scanner/v1/scanner.proto`)
  - `test`, `test-race`, `cover`, `fuzz`, `bench`
  - `security` (`govulncheck`, `gitleaks`, `trufflehog`)
  - `manual` (Markdown-to-PDF manual build)
  - `release-major`, `release-minor`, `release-patch`, `help`
- [x] **0.3 Repo Metadata:** Update `AGENTS.md` (replace inherited `aldvs` layout notes with `diraq` packages), create `.gitignore`, `NOTICE.md`, and `licenses/`.
- [x] **0.4 Embed CycloneDX 1.7 Schemas:** Add official `bom-1.7.schema.json`, `cryptography-defs.schema.json`, and dependent schema definitions under `internal/cbom/schemas/` (with license attribution in `NOTICE.md` / `licenses/`) for offline test validation.

**Exit Check:** `make help` works; `go test ./...` runs cleanly; `govulncheck` and secret scanners pass.

---

## Milestone 1 — Core Foundation, Plugin Protocol, CBOM 1.7 Engine & CLI

### 1.1 Protobuf Contract & Plugin SDK (`proto/`, `pkg/pluginapi`)

- [x] Author `proto/diraq/scanner/v1/scanner.proto` verbatim from `.specs/diraq-spec.md` §5.5 and generate stubs into `pkg/pluginapi/scannerv1` via `make proto`.
- [x] **Tests first (`pkg/pluginapi/*_test.go`):** Handshake config validation (`ProtocolVersion: 1`, `MagicCookieKey: "DIRAQ_PLUGIN"`, `MagicCookieValue: "diraq-scanner-v1"`), gRPC `ScannerService` round-trip over an in-memory/loopback `bufconn` server, 64 MiB message limit enforcement, `Scanner` Go interface adapter.
- [x] **Implement (`pkg/pluginapi`):** `Scanner` interface, `GRPCPlugin` implementation, `HandshakeConfig`, `Serve(Scanner, ...Option)` bootstrap helper, `hclog` setup.

### 1.2 Defense-in-Depth Redaction (`internal/redaction`) — *Threat T2*

- [x] **Tests first (`internal/redaction/*_test.go`):**
  - Strips/rejects PEM private key blocks (`BEGIN .*PRIVATE KEY`), OpenSSH private keys, PGP private keys, PKCS#12/base64 secret blobs (> 128 chars in context), and `password`/`secret`/`token` literal assignments.
  - Truncates `additionalContext` to 256 characters.
  - Preserves non-secret metadata (OIDs, fingerprints, algorithm names, X.509 subjects/issuers).
  - Add `FuzzRedactionFilter` verifying no synthetic secret sentinel survives redaction and zero panics occur.
- [x] **Implement (`internal/redaction`):** Linear-time RE2 scrubbing rules applied to every `CryptoAsset`, `Occurrence`, and `Diagnostic`.

### 1.3 CycloneDX 1.7 CBOM Builder & Crypto Registry (`internal/cbom`)

- [x] **Tests first (`internal/cbom/*_test.go`, `internal/cbom/registry/*_test.go`):**
  - Registry normalization: curve aliases (`P-256`/`prime256v1` -> `secp256r1`), OIDs, `classicalSecurityLevel`, `nistQuantumSecurityLevel` (0 for RSA/ECDSA/Ed25519; 1–5 for ML-KEM/ML-DSA/AES/SHA).
  - Mapping of all 4 `assetType` variants (`algorithm` using CycloneDX 1.7 `ellipticCurve`, `certificate`, `protocol`, `related-crypto-material`), `evidence.occurrences`, `diraq:*` properties, and `dependencies[]` graph.
  - Deduplication of identical canonical assets across files and lexicographical sorting.
  - `--deterministic` mode producing byte-identical JSON across consecutive runs.
  - Schema validation test asserting every emitted CBOM passes `bom-1.7.schema.json` + `cryptography-defs.schema.json` with zero errors.
- [x] **Implement (`internal/cbom`, `internal/cbom/registry`):** Registry table, canonical `bom-ref` generator, deduplicator, `cyclonedx-go` (`SpecVersion1_7`) serializer, and test schema validator.

### 1.4 Plugin Host (`internal/pluginhost`) — *Threats T1, T4, T5*

- [x] **Tests first (`internal/pluginhost/*_test.go`):**
  - Build a tiny synthetic mock `diraq-scanner-mock` binary inside `TestMain` for fast, real `go-plugin` tests.
  - Discovery precedence (`--plugin-dir` -> `DIRAQ_PLUGIN_DIR` -> exe dir -> XDG) and duplicate-ID error within the same directory.
  - **T1:** Valid SHA-256 manifest succeeds via `SecureConfig`; tampered binary fails with security error (exit code 3) and is never executed; missing manifest fails in release mode unless `--allow-unverified-plugins`; world-writable binary or directory rejected on Unix.
  - **T4:** Host sets dummy `AWS_SECRET_ACCESS_KEY`, `VAULT_TOKEN`, `TF_VAR_db_pass`; test asserts mock plugin sees none of them in `os.Environ()`.
  - **T5:** Verify `AutoMTLS: true` enabled and `hclog` -> `log/slog` forwarding attaches `plugin_id`.
  - Resilience: mock plugin crashes on trigger file -> host records diagnostic, restarts plugin once (`maxRestarts = 1`), and marks dead on second crash; `Close()` leaves zero lingering child PIDs.
- [x] **Implement (`internal/pluginhost`):** Discovery, checksum manifest parser, Unix permission checks, env sanitizer, `go-plugin` client manager, `slog` adapter.

### 1.5 Scan Engine & Safe File Walker (`internal/engine`) — *Threats T3, T6*

- [x] **Tests first (`internal/engine/*_test.go`):**
  - Deterministic lexicographical walk; skips `.git/`, `.gitignore` matches (unless `--no-gitignore`), `--exclude` globs, binary files (NUL/invalid UTF-8), files > `--max-file-size`.
  - **T3:** Symlink loop and symlink pointing outside target root are rejected even with `--follow-symlinks`; `--file-timeout` and `--timeout` cancel slow scans cleanly.
  - Two-stage routing: direct dispatch on unambiguous extensions vs `Match()` header-sample disambiguation for `.json`/`.yml`/`.yaml`/`.py`; multi-plugin fan-out on a single file.
  - Sibling context attachment for Go packages (2 MiB cap) and Terraform module vars/locals (1 MiB cap).
  - **T6:** Plugin returning `../../etc/passwd` or mismatched `Occurrence.location` is rejected and recorded as a diagnostic.
- [x] **Implement (`internal/engine`):** Walker, gitignore matcher, router, bounded worker pool, context assembler, path validator, redaction + CBOM pipeline wiring.

### 1.6 CLI & Test Harness (`cmd/diraq`, `internal/command/*`, `internal/cli/clitest`)

- [x] **Tests first (`internal/cli/clitest`, `internal/command/*/*_test.go`):**
  - `diraq version` (compact one-liner and `-v`/`--verbose` fields).
  - `diraq plugin list`, `diraq plugin info <id>`, `diraq plugin verify [<id>]` (text and `--json`, exit code 3 on bad checksum/perms).
  - `diraq scan` flags, atomic output write (`-o`) and stdout (`-`), `--fail-on-error`, exit codes `0`, `1`, `2`, `3`.
- [x] **Implement:** `cmd/diraq/main.go`, `cmd/diraq/command/`, `internal/command/{version,plugin,scan}/`, `internal/cli/clitest/`.

**M1 Checkpoint:** `diraq` CLI runs end-to-end against mock plugin binary, produces schema-valid CycloneDX 1.7 JSON, passes T1–T6 tests, >= 80% coverage across all M1 packages.

---

## Milestone 2 — Terraform / OpenTofu Scanner Family

### 2.1 Shared Resource Mapping Package (`pkg/scanners/terraformcommon`)

- [x] **Tests first (`pkg/scanners/terraformcommon/*_test.go`):**
  - Resource mappers for `tls_*`, AWS (`aws_kms_key`, `aws_acm_certificate`, `aws_lb_listener` TLS policy table, `aws_cloudfront_distribution`, `aws_api_gateway_domain_name`, `aws_opensearch_domain`, `aws_s3_bucket_server_side_encryption_configuration`, `aws_ebs_volume`, `aws_rds_cluster`, `aws_dynamodb_table`, `aws_key_pair`), Azure (`azurerm_key_vault_key`, `azurerm_key_vault_certificate`, `azurerm_application_gateway`, `azurerm_storage_account`), GCP (`google_kms_crypto_key`, `google_compute_ssl_policy`, `google_certificate_manager_certificate`), Vault (`vault_transit_secret_backend_key`, `vault_pki_secret_backend_*`).
  - X.509 PEM certificate parser (using programmatically generated synthetic certs in tests) and SSH public key parser (`golang.org/x/crypto/ssh`).
  - Sensitive attribute blocklist (`*private_key*`, `*secret*`, `*password*`, `*passphrase*`, `*token*`, `*pkcs12*`, `key_material`).
- [x] **Implement (`pkg/scanners/terraformcommon`):** Pure-Go mappers, cloud TLS policy tables, cert/SSH metadata extractors, sensitive-field filter.

### 2.2 Terraform HCL Scanner (`pkg/scanners/terraformhcl`, `cmd/diraq-scanner-terraform-hcl`)

- [x] **Tests first (`pkg/scanners/terraformhcl/*_test.go`, `testdata/terraform-hcl/`):**
  - Golden tests for `.tf`, `.tf.json`, `.tfvars` covering all providers in §2.1.
  - Static resolution of `var.<name>` defaults and `local.<name>` from sibling context files; unresolved expressions produce `confidence: LOW` with `additionalContext`.
  - Inline PEM certificate metadata extraction and inline private-key flagging with zero leaked key bytes.
  - `FuzzTerraformHCLScan` ensuring zero panics on malformed HCL.
- [x] **Implement:** `hashicorp/hcl/v2` AST walker + thin `cmd/diraq-scanner-terraform-hcl/main.go`.

### 2.3 Terraform / OpenTofu Plan JSON Scanner (`pkg/scanners/terraformplan`, `cmd/diraq-scanner-terraform-plan`)

- [x] **Tests first (`pkg/scanners/terraformplan/*_test.go`, `testdata/terraform-plan/`):**
  - `Match()` accepts Terraform and OpenTofu plan JSON; rejects state JSON and unrelated JSON.
  - Extracts resolved crypto assets from `planned_values.root_module` and nested `child_modules[]`.
  - Correlates `resource_changes[]` to attach `diraq:tf.action` (`create`/`update`/`delete`/`replace`/`no-op`) and handles `after_unknown`.
  - Respects `after_sensitive`: records non-secret crypto metadata without ever copying sensitive values.
  - Rejects overly deep JSON nesting cleanly (T3); `FuzzTerraformPlanScan`.
- [x] **Implement:** Streaming/bounded `encoding/json` plan scanner + `cmd/diraq-scanner-terraform-plan/main.go`.

### 2.4 Terraform / OpenTofu State JSON Scanner (`pkg/scanners/terraformstate`, `cmd/diraq-scanner-terraform-state`)

- [x] **Tests first (`pkg/scanners/terraformstate/*_test.go`, `testdata/terraform-state/`):**
  - `Match()` accepts State v4 (`version: 4`, `lineage`, `resources`) and `show -json` state (`format_version`, `values.root_module`, no `resource_changes`); rejects plan JSON and unrelated JSON.
  - Parses provisioned X.509 certs (`subjectName`, `issuerName`, `notValidBefore`, `notValidAfter`, `sha256_fingerprint`, signature alg, public key) and SSH public keys.
  - **T2 strict test:** Generate a real synthetic RSA/ECDSA keypair in memory inside the test, embed its PEM private key into a synthetic `.tfstate` fixture, scan it, and assert: `private-key` metadata (algorithm, bit size, format) IS present while **zero substrings** of the PEM body appear in `ScanResponse`, CBOM, or logs.
  - `FuzzTerraformStateScan`.
- [x] **Implement:** State v4 + `show -json` scanner + `cmd/diraq-scanner-terraform-state/main.go`.

**M2 Checkpoint:** All 3 Terraform/OpenTofu plugins build with `CGO_ENABLED=0`, pass golden/security/fuzz tests and >= 80% coverage, and emit schema-valid CycloneDX 1.7 CBOMs via `diraq scan`.

---

## Milestone 3 — Ansible & Go Scanners

### 3.1 Ansible Playbooks & Modules Scanner (`pkg/scanners/ansible`, `cmd/diraq-scanner-ansible`)

- [x] **Tests first (`pkg/scanners/ansible/*_test.go`, `testdata/ansible/`):**
  - `Match()` correctly identifies Ansible playbooks, role tasks/handlers, `group_vars`/`host_vars`, Ansible Vault files, `ansible.cfg`, and custom Python modules (`library/`, `plugins/modules/`, `AnsibleModule`/`DOCUMENTATION`), while rejecting Kubernetes manifests, GitHub Actions workflows, and non-Ansible `.py` files.
  - Golden tests for:
    - `community.crypto.*` (`openssl_privatekey`, `openssl_publickey`, `openssl_csr`, `x509_certificate`, `x509_crl`, `openssl_pkcs12`, `openssh_keypair`, `luks_device`, `acme_certificate`, `get_certificate`).
    - `ansible.builtin.*` / `ansible.posix.*` (`user` SSH keys & Jinja `password_hash`, `uri`/`get_url` TLS flags, `authorized_key`).
    - Ansible Vault 1.1/1.2 file headers and inline `!vault` YAML tags (`AES-256-CTR`, `HMAC-SHA256`, `PBKDF2-HMAC-SHA256`, zero ciphertext leakage).
    - `ansible.cfg` (vault identity, SSH cipher args) and cloud Ansible modules (`amazon.aws.*`, `azure.azcollection.*`, `google.cloud.*`).
    - Custom Python modules: `DOCUMENTATION` YAML crypto options + pure-Go lexical scan of `cryptography.hazmat.*`, `hashlib`, `hmac`, `ssl`, `Crypto`/`Cryptodome`, `OpenSSL`, `paramiko`.
  - **T3:** YAML alias/anchor expansion cap prevents billion-laughs DoS.
  - `FuzzAnsibleScan`.
- [x] **Implement:** `gopkg.in/yaml.v3` node walker, INI parser, pure-Go Python lexical/structural scanner + `cmd/diraq-scanner-ansible/main.go`.

### 3.2 Go Source Scanner (`pkg/scanners/golang`, `cmd/diraq-scanner-go-sources`)

- [x] **Tests first (`pkg/scanners/golang/*_test.go`, `testdata/golang/`):**
  - Golden tests for stdlib `crypto/*`: `aes`, `cipher` (`NewGCM`, `NewCBC*`, `NewCTR`, `NewCFB*`, `NewOFB`), `des` (DES/3DES), `rc4`, `rsa`, `ecdsa`, `ed25519`, `ecdh`, `elliptic`, `dsa`, `md5`, `sha1`, `sha256`, `sha512`, `sha3`, `hmac`, `hkdf`, `pbkdf2`, `mlkem` (`ML-KEM-768`, `ML-KEM-1024`), `tls.Config` (`MinVersion`/`MaxVersion`/`CipherSuites`/`CurvePreferences`), `x509`.
  - Golden tests for `golang.org/x/crypto/*` (`chacha20poly1305`, `argon2`, `bcrypt`, `scrypt`, `blake2b`/`2s`, `nacl`, `ssh`, etc.) and third-party packages (`circl`, `golang-jwt/jwt`, `filippo.io/age`).
  - Import aliases, dot imports, package-level constant folding across sibling `.go` context files, dynamic parameter fallback (`confidence: MEDIUM`).
  - `*_test.go` skipped by default; included with `diraq:scope=test` when `include_tests=true`.
  - Exact `line`, `offset`, and enclosing `symbol` verification.
  - `FuzzGoScan`.
- [x] **Implement:** `go/token`, `go/parser`, `go/ast`, `go/constant` analyzer + `cmd/diraq-scanner-go-sources/main.go`.

**M3 Checkpoint:** All 5 scanner plugins built, verified, >= 80% coverage, fuzz-tested, emitting schema-valid CycloneDX 1.7 CBOMs.

---

## Milestone 4 — E2E Verification, Performance, Chaos Lab, Docs & v0.1.0 Release

- [x] **4.1 Full End-to-End Integration Suite (`internal/integration/`):**
  - Build `diraq` and all 5 `diraq-scanner-*` binaries (`CGO_ENABLED=0`) into a temp workspace with `checksums.sha256`.
  - Run `diraq plugin verify`, `diraq plugin list`, `diraq plugin info`, and `diraq scan` across a mixed repository containing Terraform HCL, Plan JSON, State JSON, Ansible playbooks/modules, and Go sources.
  - Validate output CBOM against CycloneDX 1.7 JSON Schema (`bom-1.7.schema.json` + `cryptography-defs.schema.json`).
  - Verify `--deterministic` byte-for-byte reproducibility and all T1–T6 security tests end-to-end.
- [x] **4.2 Fuzzing & Benchmarks:**
  - Execute all 6 `Fuzz*` targets (`-fuzztime=30s`) with zero panics or failures.
  - Add `testing.B` benchmarks: direct scanner throughput vs `go-plugin` gRPC throughput, and CBOM builder latency at 1k / 10k / 50k findings.
- [x] **4.3 Overnight Lab & Chaos Plan (`.specs/diraq-lab-plan.md`):**
  - Write the unattended overnight test plan (~4–6 hours): large multi-repo OSS corpus (~100k+ files), random plugin `SIGKILL` chaos injection, malformed/oversized file stress tests, memory/goroutine/PID leak checks. Propose to user for overnight execution before release (never run during working day).
- [x] **4.4 Single Manual (Markdown -> PDF):**
  - Author single Markdown manual in `docs/` covering setup, CLI operation, plugin authoring (`scanner.proto`, handshake, checksums), architecture & threat model, and `pkg/pluginapi` Go SDK.
  - Configure PDF generation in `Makefile` using `aldvs` with landscape orientation for wide architecture diagrams and scanner rule tables.
- [x] **4.5 Spec Compliance Audit & Release Prep:**
  - Audit implementation item-by-item against `.specs/diraq-spec.md`.
  - Verify `CGO_ENABLED=0 go test -race ./...`, >= 80% statement coverage per package, `govulncheck ./...`, `gitleaks detect`, `trufflehog`, `NOTICE.md`, and `licenses/`.
  - Tag and release `v0.1.0` with `diraq`, all 5 `diraq-scanner-*` binaries, `checksums.sha256`, and the PDF Manual attached.

---

## Dependency Order Summary

```text
Phase 0 (Bootstrap)
  └── M1 (proto/pluginapi -> redaction & cbom -> pluginhost -> engine -> CLI)
        ├── M2 (terraformcommon -> terraform-hcl, terraform-plan, terraform-state)
        └── M3 (ansible, go)
              └── M4 (E2E integration, fuzz/bench, overnight lab plan, PDF manual, v0.1.0)
```

M2 and M3 can proceed in parallel once M1 is green.
