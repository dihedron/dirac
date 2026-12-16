# Diraq — Cryptographic Asset Scanner and CBOM Generator Specification

- **Status:** Approved
- **Target Version:** v0.1.0
- **Module / Binary:** `github.com/dihedron/diraq` (`diraq`)
- **CBOM Standard:** CycloneDX 1.7 JSON (`http://cyclonedx.org/schema/bom-1.7.schema.json`)
- **Plugin Transport:** HashiCorp `go-plugin` over gRPC / Protobuf (`AutoMTLS`)
- **Language / Build Constraint:** Go (standard library first, `CGO_ENABLED=0`, no cgo)

---

## 1. Overview & Goals

Diraq is a static analysis CLI application and Go library that scans text-based source code and infrastructure artifacts for cryptographic assets and emits a standards-compliant **CycloneDX 1.7 JSON** Cryptography Bill of Materials (CBOM).

### 1.1 Goals

1. **Extensible Plugin Architecture:** Discover, verify, and execute scanner plugins out-of-process using HashiCorp `go-plugin` over gRPC/Protobuf so new scanners can be added independently—including future scanners written in non-Go runtimes.
2. **Initial Five Scanners:** Ship five external plugin binaries in v0.1.0 covering:
   - Terraform / OpenTofu configuration files (HCL and `.tf.json`)
   - Terraform / OpenTofu plan JSON (`terraform show -json` / `tofu show -json`)
   - Terraform / OpenTofu state JSON (`.tfstate` v4 and `show -json` state format)
   - Ansible playbooks, roles, vars, vault headers, `ansible.cfg`, and custom Python modules
   - Go source code (`.go`)
3. **Accurate CycloneDX 1.7 CBOM Output:** Emit valid, deterministic CycloneDX 1.7 JSON with `cryptographic-asset` components, rich `cryptoProperties`, `evidence.occurrences`, and `dependencies` links.
4. **Zero Secret Leakage:** Never copy raw private keys, passphrases, or secret material from scanned artifacts (especially Terraform state/plan files and Ansible vars) into the CBOM or logs.
5. **Repository Conventions:** Follow the exact layout, CLI design (`github.com/jessevdk/go-flags`), testing (`internal/cli/clitest`), error wrapping, `log/slog`, and SDD workflow shared across `aldvs`, `veho`, and `ligo`.

### 1.2 Non-Goals (v0.1.0)

- Live network probing (TLS handshakes, SSH banner grabs, live KMS API queries).
- Binary executable or container image layer disassembly.
- Dynamic runtime instrumentation or eBPF tracing.
- CBOM post-processing utilities (`cbom validate`, `cbom merge`, `cbom diff`) — deferred to a later specification.
- Built-in in-process scanners — all scanners execute through `go-plugin` to validate the plugin contract end to end.
- Java, JavaScript, TypeScript, and Python application scanners — evaluated in Section 9 for Phase 2+.

---

## 2. Project Structure

Diraq follows the same repository layout as `aldvs`, `veho`, and `ligo`:

```text
diraq/
├── .specs/                             # Approved design specifications & backlog
│   └── diraq-spec.md
├── cmd/
│   ├── diraq/                          # Host CLI entry point
│   │   ├── main.go
│   │   └── command/                    # Root go-flags command wiring
│   ├── diraq-scanner-terraform-hcl/    # External go-plugin binary: Terraform HCL
│   ├── diraq-scanner-terraform-plan/   # External go-plugin binary: Terraform Plan JSON
│   ├── diraq-scanner-terraform-state/  # External go-plugin binary: Terraform State JSON
│   ├── diraq-scanner-ansible/          # External go-plugin binary: Ansible playbooks & modules
│   └── diraq-scanner-go-sources/               # External go-plugin binary: Go source code
├── proto/
│   └── diraq/scanner/v1/
│       └── scanner.proto               # Versioned gRPC/Protobuf plugin contract
├── pkg/
│   ├── pluginapi/                      # Public Go SDK: generated pb, go-plugin handshake, Serve() helper
│   └── scanners/                       # Pure-Go scanner engines (imported by cmd/diraq-scanner-*)
│       ├── terraformhcl/
│       ├── terraformplan/
│       ├── terraformstate/
│       ├── ansible/
│       └── golang/
├── internal/
│   ├── cli/clitest/                    # CLI test harness
│   ├── command/                        # Subcommands by object
│   │   ├── scan/
│   │   ├── plugin/
│   │   └── version/
│   ├── engine/                         # Directory walk, routing, worker pool, orchestration
│   ├── pluginhost/                     # Discovery, SHA-256 verification, lifecycle, slog bridge
│   ├── cbom/                           # CycloneDX 1.7 builder, registry, deduplicator; test-only schema validator (cbomtest/)
│   └── redaction/                      # Defense-in-depth secret & private-key scrubber
├── docs/                               # Markdown sources for the single PDF release Manual
├── testdata/                           # Synthetic fixtures (no real secrets/keys)
├── licenses/                           # Third-party licences
├── Makefile
├── NOTICE.md
├── AGENTS.md
├── go.mod
└── go.sum
```

> **Note on `pkg/scanners/*` vs `cmd/diraq-scanner-*`:** Putting scanner logic in `pkg/scanners/<name>` and keeping `cmd/diraq-scanner-<name>/main.go` as a thin `pluginapi.Serve(...)` wrapper allows fast unit testing, fuzzing, and benchmarking directly on the scanner packages while end-to-end integration tests execute the compiled plugin binaries through `go-plugin`.

---

## 3. High-Level Architecture

```mermaid
flowchart LR
    CLI["diraq CLI (go-flags)"] --> Engine["Scan Engine (internal/engine)"]
    Engine --> Walker["Safe File Walker & Sniffer"]
    Engine --> Host["Plugin Host (internal/pluginhost)"]
    Host --> Verify["SHA-256 & Perm Verification"]
    Host <-->|gRPC + AutoMTLS| P1["diraq-scanner-terraform-hcl"]
    Host <-->|gRPC + AutoMTLS| P2["diraq-scanner-terraform-plan"]
    Host <-->|gRPC + AutoMTLS| P3["diraq-scanner-terraform-state"]
    Host <-->|gRPC + AutoMTLS| P4["diraq-scanner-ansible"]
    Host <-->|gRPC + AutoMTLS| P5["diraq-scanner-go-sources"]
    Engine --> Redact["Redaction Layer (internal/redaction)"]
    Redact --> Builder["CBOM 1.7 Builder & Registry (internal/cbom)"]
    Builder --> Out["CycloneDX 1.7 JSON"]
```

### Execution Flow

1. CLI parses arguments via `github.com/jessevdk/go-flags`, initializes `log/slog`, and builds a root `context.Context` with cancellation (`SIGINT`/`SIGTERM`) and optional global timeout.
2. `pluginhost` discovers plugin binaries matching `diraq-scanner-*` in configured plugin directories, validates filesystem permissions and SHA-256 checksums, starts each selected plugin once via `hashicorp/go-plugin` (`AutoMTLS`), and calls `Describe()`.
3. `engine` walks target paths safely (skipping binary files, `.git`, excluded globs, oversized files, and symlink escapes).
4. For each candidate file, `engine` routes by `Describe()` extensions/globs and—when extensions are ambiguous (`.json`, `.yml`, `.yaml`, `.py`)—calls `Match()` with the file path and the whole file for `.json` and Terraform state, otherwise an 8 KiB prefix.
5. Matched files are dispatched concurrently to the relevant plugin(s) via `Scan()`.
6. Returned findings pass through `internal/redaction` (defense-in-depth scrubbing), then into `internal/cbom` for normalization against the CycloneDX 1.7 cryptography registry, deduplication, deterministic sorting, and JSON serialization.
7. Output is written atomically to `--output` (or stdout if `-`). All plugin subprocesses are cleanly terminated on exit.

---

## 4. Command-Line Interface

CLI parsing uses `github.com/jessevdk/go-flags`. Commands live in `internal/command/<object>`, wired from `cmd/diraq/command`, and tested with `internal/cli/clitest`.

### 4.1 Global Flags

| Flag | Env Var | Default | Description |
| --- | --- | --- | --- |
| `--log-level` | `DIRAQ_LOG_LEVEL` | `warn` | `debug`, `info`, `warn`, `error` |
| `--log-format` | `DIRAQ_LOG_FORMAT` | `text` | `text` or `json` (written to stderr) |
| `-q, --quiet` | | `false` | Suppress non-error stderr output |

### 4.2 `diraq version`

```text
diraq version [-v|--verbose]
```

- **Compact mode (default):** Single line, e.g. `diraq 0.1.0` (or `diraq 0.0.0` for unstamped dev checkouts).
- **Verbose mode (`-v` / `--verbose`):** Multi-line structured output including application name, semantic version, git commit, build timestamp, Go toolchain version, target OS/arch, license, author, and packaging environment.

### 4.3 `diraq scan`

```text
diraq scan [flags] <target>...
```

`<target>...` accepts one or more file or directory paths.

| Flag | Env Var | Default | Description |
| --- | --- | --- | --- |
| `-o, --output` | `DIRAQ_OUTPUT` | `-` (stdout) | Output file path for CycloneDX 1.7 JSON |
| `--plugin-dir` | `DIRAQ_PLUGIN_DIR` | see §5.2 | Repeatable directory containing `diraq-scanner-*` binaries |
| `--plugin-checksums` | `DIRAQ_PLUGIN_CHECKSUMS` | *(auto-detect)* | Path to SHA-256 checksum manifest (`sha256sum` format) |
| `--allow-unverified-plugins` | | `false` | Permit running plugins without checksum verification (dev/explicit opt-in; logged as warning) |
| `--scanners` | `DIRAQ_SCANNERS` | *(all discovered)* | Comma-separated allowlist of scanner IDs (e.g. `terraform-hcl,go-sources`) |
| `--exclude` | | *(none)* | Repeatable glob patterns to skip (e.g. `**/testdata/**`, `vendor/**`) |
| `--no-gitignore` | | `false` | Do not honor `.gitignore` rules during directory walk |
| `--include-tests` | | `false` | Include language test files (e.g. `*_test.go`) in scan |
| `--follow-symlinks` | | `false` | Follow symlinks *within* target root (never escapes target root) |
| `--max-file-size` | | `16MiB` | Maximum file size in bytes per scanned file. At most `200MiB`, below the gRPC message ceiling; a larger value is a usage error (exit `2`) |
| `--concurrency` | | `NumCPU` | Maximum concurrent file scans |
| `--file-timeout` | | `30s` | Per-file RPC scan timeout |
| `--timeout` | | `10m` | Overall scan timeout |
| `--fail-on-error` | | `false` | Exit non-zero if any file fails to parse or scan |
| `--pretty` | | `true` | Pretty-print JSON output (`--pretty=false` for compact JSON) |
| `--deterministic` | | `false` | Omit volatile `timestamp` and use deterministic `serialNumber` derived from canonical BOM hash (for CI/golden tests) |

### 4.4 `diraq plugin <verb>`

Follows the `<object> <verb>` convention:

- `diraq plugin list [--plugin-dir <dir>] [--json]` — Lists discovered plugins with ID, version, binary path, supported extensions, and verification status (`verified`, `unverified`, `failed`).
- `diraq plugin info <id> [--plugin-dir <dir>] [--json]` — Launches the plugin briefly, calls `Describe()`, and displays full metadata, capabilities, supported file types, and binary SHA-256 digest.
- `diraq plugin verify [<id>] [--plugin-dir <dir>] [--plugin-checksums <file>]` — Verifies filesystem permissions, SHA-256 checksums, and performs a handshake + `Health()` probe against one or all discovered plugins. Exits `3` on any verification failure.

### 4.5 Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success (CBOM emitted; partial file warnings allowed unless `--fail-on-error`) |
| `1` | Runtime or scan error (I/O failure, parse error with `--fail-on-error`, plugin crash, or a scan cancelled or timed out, which writes no CBOM) |
| `2` | Invalid CLI usage, bad flags, or invalid configuration (including a `--scanners` ID that matches no discovered plugin) |
| `3` | Security / plugin verification failure (checksum mismatch, unreadable or corrupt manifest, unsafe permissions, handshake error) |

---

## 5. Plugin Architecture (`hashicorp/go-plugin` + gRPC)

### 5.1 Handshake & Transport

- **Library:** `github.com/hashicorp/go-plugin`
- **Transport:** gRPC (`GRPCPlugin`), `AutoMTLS: true` (ephemeral per-session mTLS over loopback TCP).
- **Protocol Versioning:** `VersionedPlugins` map starting at protocol version `1`.
- **Handshake Config:**
  - `ProtocolVersion`: `1`
  - `MagicCookieKey`: `"DIRAQ_PLUGIN"`
  - `MagicCookieValue`: `"diraq-scanner-v1"`
- **gRPC Message Limits:** Host and plugins configure `MaxRecvMsgSize` and `MaxSendMsgSize` to `256 MiB` (supporting inputs up to 200 MiB, such as large Terraform plan/state JSONs) while honoring `--max-file-size`.
- **Logging:** Host supplies an `hclog.Logger` bridge that forwards structured plugin logs to the host's `log/slog` logger tagged with `plugin_id=<id>`. Plugins MUST NEVER write non-protocol data to stdout (stdout is reserved for `go-plugin` negotiation).

### 5.2 Plugin Discovery & Precedence

Plugin binaries MUST follow the naming convention `diraq-scanner-<id>` (or `diraq-scanner-<id>.exe` on Windows), where `<id>` matches `^[a-z0-9][a-z0-9-]{0,62}$`.

Search order (first match per `<id>` wins; duplicate IDs in the *same* directory fail fast with exit code `2`):
1. Directories passed via `--plugin-dir` (in CLI argument order).
2. Colon-separated paths in `DIRAQ_PLUGIN_DIR`.
3. Directory containing the `diraq` executable (`<exe_dir>/plugins` and `<exe_dir>`).
4. User data directory (`$XDG_DATA_HOME/diraq/plugins` or `~/.local/share/diraq/plugins`).

### 5.3 Plugin Verification

- By default, `pluginhost` looks for `checksums.sha256` alongside the plugin directory (or `--plugin-checksums`).
- When present, `pluginhost` passes `plugin.SecureConfig{Checksum: ..., Hash: sha256.New()}` directly to `go-plugin` so `go-plugin` verifies the binary digest immediately before `exec`.
- A manifest that exists but cannot be read or parsed is a verification failure (exit code `3`), even with `--allow-unverified-plugins`. Only an absent one counts as not available.
- If no checksum manifest is available:
  - In **release builds** (stamped version `!= 0.0.0`): refuse to execute unverified plugins unless `--allow-unverified-plugins` is explicitly set (exit code `3`).
  - In **dev builds** (`0.0.0`): require `--allow-unverified-plugins` or a manifest; never silently skip verification without logging a warning.
- On Unix systems, reject plugins that are world-writable (`mode & 0002 != 0`) or located in world-writable directories without the sticky bit.

### 5.4 Process Lifecycle & Resilience

- Each selected plugin is spawned **once** per `diraq scan` run and reused across all routed files via concurrent gRPC calls. Plugins are all verified first, then started in parallel; if one fails to start, the others are shut down and the scan does not run.
- Before spawning, the host strips sensitive environment variables (Section 10, Threat T4) and passes only an explicit minimal allowlist (`PATH`, `HOME`, `TMPDIR`, `LANG`, `TZ`, plus `DIRAQ_PLUGIN`).
- If a plugin crashes mid-scan:
  - In-flight RPCs on that plugin return an error recorded as a file diagnostic.
  - `pluginhost` restarts the crashed plugin at most **once** per scan (`maxRestarts = 1`). The restart has its own 10-second deadline, independent of the failed call, and callers that saw the same crash do not wait for it again.
  - A second crash marks the plugin dead for the remainder of the scan and records a scan-level error.
- On completion or `context` cancellation, every plugin client is shut down cleanly via `client.Kill()` with a 5-second grace period before `SIGKILL`.

### 5.5 Protobuf Contract (`proto/diraq/scanner/v1/scanner.proto`)

```protobuf
syntax = "proto3";

package diraq.scanner.v1;

option go_package = "github.com/dihedron/diraq/pkg/pluginapi/scannerv1;scannerv1";

service ScannerService {
  // Describe returns static metadata and file-matching hints for the scanner.
  rpc Describe(DescribeRequest) returns (DescribeResponse);

  // Match inspects a file path and header prefix to confirm whether this
  // scanner should process the file (used for ambiguous extensions like .json, .yml, .py).
  rpc Match(MatchRequest) returns (MatchResponse);

  // Scan analyzes one file (with optional read-only sibling context) and
  // returns normalized cryptographic findings and relations.
  rpc Scan(ScanRequest) returns (ScanResponse);

  // Health reports plugin liveness.
  rpc Health(HealthRequest) returns (HealthResponse);
}

message DescribeRequest {}

message DescribeResponse {
  string id = 1;                         // e.g. "terraform-hcl"
  string name = 2;                       // Human-readable name
  string version = 3;                    // SemVer of the plugin
  string description = 4;
  repeated string extensions = 5;        // Lowercase with dot, e.g. ".tf", ".json"
  repeated string filename_globs = 6;    // e.g. "ansible.cfg", "*.tfstate*"
  bool requires_content_match = 7;       // True if host must call Match() before Scan()
  uint64 max_file_size_bytes = 8;        // 0 = use host default
  repeated string capabilities = 9;      // e.g. "constant-folding", "x509-parse"
}

message MatchRequest {
  string relative_path = 1;              // Forward-slash relative path from scan root
  bytes header_sample = 2;               // Up to 8 KiB prefix; the whole file for JSON and Terraform state
  uint64 total_size_bytes = 3;
}

message MatchResponse {
  bool matched = 1;
  string reason = 2;                     // Diagnostic explanation for debug logs
}

message ScanRequest {
  string relative_path = 1;              // Relative path from scan root (never absolute)
  bytes content = 2;                     // UTF-8 text content of the target file
  map<string, string> options = 3;       // Scanner-specific options (e.g. include_tests=true)
  repeated ContextFile context_files = 4;// Optional sibling files (e.g. same-package .go, variables.tf)
}

message ContextFile {
  string relative_path = 1;
  bytes content = 2;
}

message ScanResponse {
  repeated CryptoAsset assets = 1;
  repeated AssetRelation relations = 2;
  repeated Diagnostic diagnostics = 3;
}

enum AssetType {
  ASSET_TYPE_UNSPECIFIED = 0;
  ASSET_TYPE_ALGORITHM = 1;
  ASSET_TYPE_CERTIFICATE = 2;
  ASSET_TYPE_PROTOCOL = 3;
  ASSET_TYPE_RELATED_CRYPTO_MATERIAL = 4;
}

enum Confidence {
  CONFIDENCE_UNSPECIFIED = 0;
  CONFIDENCE_HIGH = 1;
  CONFIDENCE_MEDIUM = 2;
  CONFIDENCE_LOW = 3;
}

message CryptoAsset {
  string local_id = 1;                   // Plugin-local ID for referencing in AssetRelation
  string name = 2;                       // Canonical or descriptive name, e.g. "AES-256-GCM"
  AssetType asset_type = 3;
  string oid = 4;                        // Optional ASN.1 OID

  oneof properties {
    AlgorithmProperties algorithm = 5;
    CertificateProperties certificate = 6;
    ProtocolProperties protocol = 7;
    RelatedCryptoMaterialProperties material = 8;
  }

  repeated Occurrence occurrences = 9;
  Confidence confidence = 10;
  map<string, string> attributes = 11;   // Mapped to diraq:* CycloneDX properties
}

message AlgorithmProperties {
  string primitive = 1;                  // ae, block-cipher, stream-cipher, hash, mac, signature, kdf, kem, pke, key-agree, drbg, xof, other
  string algorithm_family = 2;           // e.g. "AES", "SHA-2", "RSA", "ECDSA", "ML-KEM"
  string parameter_set_identifier = 3;   // e.g. "256", "2048", "768"
  string elliptic_curve = 4;             // CycloneDX 1.7 field, e.g. "secp256r1", "ed25519", "x25519"
  string execution_environment = 5;      // software-plain-ram, software-encrypted-ram, software-tee, hardware, other, unknown
  string implementation_platform = 6;    // generic, x86_64, arm64, etc.
  string mode = 7;                       // gcm, cbc, ctr, ccm, ecb, etc.
  string padding = 8;                    // pkcs1v15, oaep, pss, pkcs7, raw, etc.
  repeated string crypto_functions = 9;  // encrypt, decrypt, sign, verify, keygen, digest, tag, encapsulate, decapsulate, keyderive
  optional int32 classical_security_level = 10;
  optional int32 nist_quantum_security_level = 11;
}

message CertificateProperties {
  string subject_name = 1;
  string issuer_name = 2;
  string not_valid_before = 3;           // RFC 3339 timestamp
  string not_valid_after = 4;            // RFC 3339 timestamp
  string certificate_format = 5;         // e.g. "X.509"
  string certificate_extension = 6;      // e.g. "pem", "crt"
  string sha256_fingerprint = 7;         // Hex fingerprint (non-secret identifier)
  string signature_algorithm_local_id = 8;
  string subject_public_key_local_id = 9;
}

message ProtocolProperties {
  string type = 1;                       // tls, ssh, ipsec, ike, other
  string version = 2;                    // e.g. "1.2", "1.3"
  string tls_server_name = 3;
  repeated CipherSuite cipher_suites = 4;
  repeated string crypto_local_ids = 5;  // References to cert/key local_ids
}

message CipherSuite {
  string name = 1;                       // e.g. "TLS_AES_256_GCM_SHA384"
  repeated string algorithm_local_ids = 2;
  repeated string identifiers = 3;       // Hex identifiers, e.g. "0x13, 0x02"
}

message RelatedCryptoMaterialProperties {
  string type = 1;                       // private-key, public-key, secret-key, key, certificate-signing-request, password, token, seed
  string id = 2;                         // Non-secret identifier (key ARN, KMS key ID, fingerprint)
  string state = 3;                      // pre-activation, active, suspended, deactivated, compromised, destroyed
  optional int32 size = 4;               // Size in bits
  string format = 5;                     // PEM, DER, OpenSSH, JWK, PKCS12, etc.
  string algorithm_local_id = 6;         // Algorithm associated with this key/material
  string secured_by_mechanism = 7;       // e.g. "HSM", "KMS", "AES-256-GCM"
  string secured_by_algorithm_local_id = 8;
  // NOTE: Raw key bytes / PEM private key contents are NEVER part of this schema.
}

message Occurrence {
  string location = 1;                   // Relative file path
  uint32 line = 2;                       // 1-based line number (0 if unavailable)
  uint32 offset = 3;                     // 0-based byte offset within line or file
  string symbol = 4;                     // Function, HCL resource address, Ansible task name, JSON path
  string additional_context = 5;         // Concise non-secret context (max 256 chars)
}

enum RelationType {
  RELATION_TYPE_UNSPECIFIED = 0;
  RELATION_TYPE_USES = 1;
  RELATION_TYPE_SIGNED_BY = 2;
  RELATION_TYPE_SECURED_BY = 3;
  RELATION_TYPE_CONTAINS_KEY = 4;
}

message AssetRelation {
  string from_local_id = 1;
  string to_local_id = 2;
  RelationType type = 3;
}

enum Severity {
  SEVERITY_UNSPECIFIED = 0;
  SEVERITY_INFO = 1;
  SEVERITY_WARNING = 2;
  SEVERITY_ERROR = 3;
}

message Diagnostic {
  Severity severity = 1;
  string code = 2;
  string message = 3;
  string location = 4;
  uint32 line = 5;
}

message HealthRequest {}

message HealthResponse {
  bool healthy = 1;
  string status = 2;
}
```

---

## 6. CycloneDX 1.7 CBOM Data Model & Assembly

### 6.1 Document Envelope

Every output file MUST validate against `bom-1.7.schema.json` and `cryptography-defs.schema.json`. The tests enforce this with `internal/cbom/cbomtest`; `diraq` does not validate at run time, so the schemas and the validator stay out of the shipped binary:

```json
{
  "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
  "bomFormat": "CycloneDX",
  "specVersion": "1.7",
  "serialNumber": "urn:uuid:...",
  "version": 1,
  "metadata": {
    "timestamp": "2026-12-13T21:00:00Z",
    "tools": {
      "components": [
        {
          "type": "application",
          "name": "diraq",
          "version": "0.1.0"
        },
        {
          "type": "application",
          "name": "diraq-scanner-terraform-hcl",
          "version": "0.1.0"
        }
      ]
    },
    "component": {
      "type": "application",
      "bom-ref": "target-root",
      "name": "<scanned-target-basename>"
    },
    "properties": [
      { "name": "diraq:files-scanned", "value": "42" },
      { "name": "diraq:files-errored", "value": "0" },
      { "name": "diraq:redaction-policy", "value": "strict-no-secrets" }
    ]
  },
  "components": [],
  "dependencies": []
}
```

### 6.2 Mapping Plugin Findings to CycloneDX 1.7

- Each `CryptoAsset` maps to a CycloneDX `component` with `"type": "cryptographic-asset"`.
- `cryptoProperties.assetType` maps directly to `"algorithm"`, `"certificate"`, `"protocol"`, or `"related-crypto-material"`.
- In CycloneDX 1.7, `algorithmProperties.ellipticCurve` is emitted (never the deprecated `curve` field).
- Source locations map to `component.evidence.occurrences[]` with `location`, `line`, `offset`, `symbol`, and `additionalContext`.
- Scanner provenance and domain metadata map to `component.properties[]` under the `diraq:` namespace:
  - `diraq:scanner` (e.g. `terraform-plan`)
  - `diraq:confidence` (`high`, `medium`, `low`)
  - `diraq:resource` (e.g. `aws_kms_key.app`)
  - `diraq:tf.action` (e.g. `create`, `update`, `no-op` for plans)
  - `diraq:scope` (e.g. `production`, `test`)
- `AssetRelation` edges and cross-references (`signatureAlgorithmRef`, `subjectPublicKeyRef`, `cipherSuites[].algorithms`, `cryptoRefArray`, `relatedCryptoMaterialProperties.algorithmRef`) are rewritten from plugin-local IDs to canonical `bom-ref` values and mirrored in top-level `dependencies[]`.

### 6.3 Cryptography Registry (`internal/cbom/registry`)

An embedded, pure-Go registry aligns scanner outputs with CycloneDX 1.7 `cryptography-defs.schema.json`:
- Canonical names & aliases (e.g., `P-256`/`prime256v1`/`NIST P-256` -> `ellipticCurve: "secp256r1"`).
- Standard OIDs (e.g., `2.16.840.1.101.3.4.1.46` for `AES-256-GCM`, `1.2.840.113549.1.1.11` for `SHA256withRSA`).
- `classicalSecurityLevel` (in bits) and `nistQuantumSecurityLevel` (`0` for broken/quantum-vulnerable asymmetric primitives such as RSA/ECDSA/Ed25519; NIST categories `1`–`5` for post-quantum algorithms such as `ML-KEM-512/768/1024`, `ML-DSA-44/65/87`, `SLH-DSA`, and `AES-128/192/256`, `SHA-256/384/512`).
- Scanners only need to emit normalized primitives/parameters; the host registry enriches missing OIDs and security levels uniformly across all scanners.
- A `primitive` or `executionEnvironment` outside the CycloneDX 1.7 enum is written as `other`; a missing `primitive` as `unknown`.

### 6.4 Deduplication & Determinism

- **Canonical `bom-ref`:**
  - `algorithm`: deterministic key from `(primitive, family, parameterSetIdentifier, ellipticCurve, mode, padding, executionEnvironment)` -> `crypto:alg:<slug>-<short SHA-256 of the key>`. Family and curve aliases are normalized first; a curve, mode or padding the schema cannot name enters the key as written. The slug comes from family, curve or parameter set, and mode, not from the display name. When the family is unknown, the display name is part of the key and is the slug. Findings that share a `bom-ref` take the lexicographically smallest display name.
  - `protocol`: deterministic key from `(type, version, sorted cipher suite names)` -> `crypto:proto:<slug>`.
  - `certificate`: keyed by `sha256_fingerprint` when known, else by `(subject, issuer, location, symbol)` -> `crypto:cert:<id>`.
  - `related-crypto-material`: keyed by non-secret `id` (ARN/fingerprint) or `(type, algorithm, size, location, symbol)` -> `crypto:mat:<id>`.
- Identical canonical assets found in multiple locations merge into one `component` whose `evidence.occurrences` are deduplicated and sorted by `(location, line, offset, symbol)`.
- `components`, `dependencies`, `properties`, and `occurrences` are sorted lexicographically by key so identical inputs yield diff-stable CBOMs.

---

## 7. File Discovery & Context Routing

### 7.1 Safe Directory Walk

- Walk targets in deterministic lexicographical order.
- With more than one target, every location starts with the target directory's name (`-2`, `-3`... for repeats), so targets never share sibling context.
- Skip `.git/` unconditionally; honor the target's `.gitignore` (including `!` and leading `/`; not those of subdirectories) unless `--no-gitignore` is set; apply `--exclude` globs.
- Skip files exceeding `--max-file-size` (never OOM). A file named as a target is logged at `warn`, one found while walking a directory at `info`. Neither counts as an errored file.
- Skip binary files by inspecting the first 8 KiB for NUL (`0x00`) bytes or invalid UTF-8 sequences.
- Symlinks: ignored by default; when `--follow-symlinks` is enabled, resolve `filepath.EvalSymlinks` and reject any target outside the scan root or forming a cycle.

### 7.2 Two-Stage Routing

1. **Extension / Glob Pre-filter:** Match candidate files against each plugin's `DescribeResponse.extensions` and `filename_globs`, ignoring case.
2. **Content Disambiguation:** For any candidate plugin with `requires_content_match == true`, call `Match(relative_path, header_sample)` to distinguish overlapping formats:
   - `.json`: Terraform Plan vs Terraform State vs unrelated JSON (`*.tf.json` is routed by filename glob, without `Match`).
   - `.yml` / `.yaml`: Ansible playbook/tasks/vars/vault vs Kubernetes/GitHub Actions/generic YAML.
   - `.py`: Ansible custom module vs ordinary Python scripts.
3. **Optional Sibling Context:**
   - For `go-sources` scanner: attach sibling `.go` files in the same directory that contain `const` (up to a bounded budget of 2 MiB) so package-level `const` declarations resolve across files in a package.
   - For `terraform-hcl` scanner: attach `variables.tf` / `locals.tf` / `*.auto.tfvars` / `*.auto.tfvars.json` in the same module directory (bounded to 1 MiB) to resolve static variable defaults.

---

## 8. Initial Five Scanner Specifications

All five scanners are written in pure Go (`CGO_ENABLED=0`) and ship as separate `go-plugin` binaries.

### 8.1 Terraform / OpenTofu HCL (`diraq-scanner-terraform-hcl`)

- **Matches:** `*.tf`, `*.tf.json`, `*.tfvars`, `*.tfvars.json` (`extensions: [".tf", ".tfvars"]`, `filename_globs: ["*.tf", "*.tfvars", "*.tf.json", "*.tfvars.json"]`, `requires_content_match: false`).
- **Parser:** `github.com/hashicorp/hcl/v2` (`hclsyntax` and `hcl/json`) — pure Go, preserves exact source ranges (line/column/byte offset).
- **Cryptographic Asset Rules:**
  - **`tls` provider:**
    - `tls_private_key`: `algorithm` (`RSA`, `ECDSA`, `ED25519`), `rsa_bits`, `ecdsa_curve` -> `algorithm` + `related-crypto-material` (`private-key` + `public-key`).
    - `tls_self_signed_cert`, `tls_locally_signed_cert`, `tls_cert_request`: subject DN, validity hours, linked key -> `certificate` / `certificate-signing-request` + relations.
  - **AWS provider:**
    - `aws_kms_key`: `customer_master_key_spec` / `key_spec` (`SYMMETRIC_DEFAULT` -> AES-256-GCM, `RSA_2048/3072/4096`, `ECC_NIST_P256/P384/P521`, `ECC_SECG_P256K1`, `HMAC_256/384/512`, `ML_DSA_*`), `key_usage` (`ENCRYPT_DECRYPT`, `SIGN_VERIFY`, `GENERATE_VERIFY_MAC`).
    - `aws_acm_certificate`: `key_algorithm` (`RSA_2048`, `EC_prime256v1`, `EC_secp384r1`, etc.).
    - `aws_lb_listener`, `aws_cloudfront_distribution`, `aws_api_gateway_domain_name`, `aws_opensearch_domain`: TLS policy names (e.g. `ELBSecurityPolicy-TLS13-1-2-2021-06`, `TLSv1.2_2021`) mapped via an embedded AWS TLS policy table to `protocol` (`tls`, version, cipher suites).
    - `aws_s3_bucket_server_side_encryption_configuration`, `aws_ebs_volume`, `aws_rds_cluster`, `aws_dynamodb_table`: encryption-at-rest algorithms (`AES256`, `aws:kms`, `aws:kms:dsse`).
    - `aws_key_pair`: SSH public key parsing via `golang.org/x/crypto/ssh` when literal.
  - **Azure (`azurerm`) provider:**
    - `azurerm_key_vault_key` (`key_type`, `key_size`, `curve`, `key_opts`), `azurerm_key_vault_certificate` (`key_properties`, `x509_certificate_properties`), `azurerm_application_gateway` / `azurerm_storage_account` (`min_tls_version`, `ssl_policy`).
  - **Google Cloud (`google`) provider:**
    - `google_kms_crypto_key` (`version_template.algorithm`, e.g. `GOOGLE_SYMMETRIC_ENCRYPTION`, `RSA_SIGN_PSS_4096_SHA512`, `EC_SIGN_P384_SHA384`), `google_compute_ssl_policy` (`min_tls_version`, `profile`, `custom_features`), `google_certificate_manager_certificate`.
  - **HashiCorp Vault provider:**
    - `vault_transit_secret_backend_key` (`type`: `aes256-gcm96`, `chacha20-poly1305`, `ed25519`, `ecdsa-p256`, `rsa-4096`, etc.), `vault_pki_secret_backend_role` / `vault_pki_secret_backend_root_cert`.
  - **Inline PEM / SSH keys:** Detect literal `-----BEGIN CERTIFICATE-----` (parse X.509 metadata) and flag `-----BEGIN ... PRIVATE KEY-----` as `related-crypto-material` (`private-key`, `diraq:hardcoded-secret=true`) **without emitting key bytes**.
- **Variable Resolution:** Resolve static `var.<name>` defaults and `local.<name>` expressions within the same module directory; mark unresolved dynamic expressions with `confidence: LOW` and `additional_context` noting the unresolved reference.

### 8.2 Terraform / OpenTofu Plan JSON (`diraq-scanner-terraform-plan`)

- **Matches:** `*.json` with `requires_content_match: true`.
- **Content Match Heuristic:** Valid JSON root object containing `"format_version"` AND (`"planned_values"` OR `"resource_changes"`) AND (`"terraform_version"` OR `"opentofu_version"`).
- **Parser:** Go stdlib `encoding/json` with streaming/structured decoder and depth guard.
- **Extraction Strategy:**
  - Shares the cloud/TLS/Vault resource mapping tables with `terraformhcl` (in a shared internal helper package under `pkg/scanners/terraformcommon`).
  - Traverses `planned_values.root_module` recursively through `child_modules[]` to extract fully resolved attribute values (variables, `for_each`, `count`, and module outputs are already evaluated!).
  - Correlates with `resource_changes[]` to attach `diraq:tf.action` (`create`, `update`, `delete`, `replace`, `no-op`), resource `address` (as `occurrence.symbol`), and handle `after_unknown` attributes cleanly.
  - Inspects `after_sensitive` / `before_sensitive` flags: **never** extracts or logs raw values of sensitive attributes; records only asset type/metadata when determinable from non-sensitive siblings (e.g. `algorithm` + `rsa_bits` on `tls_private_key` while ignoring `private_key_pem`).

### 8.3 Terraform / OpenTofu State JSON (`diraq-scanner-terraform-state`)

- **Matches:** `*.tfstate`, `*.tfstate.backup`, `*.json` with `requires_content_match: true`.
- **Content Match Heuristic:** Either:
  1. Raw State v4 format: JSON object with integer `"version": 4`, `"lineage"`, and `"resources"` array.
  2. `terraform show -json` / `tofu show -json` state format: JSON object with `"format_version"` and `"values": { "root_module": ... }` (and without `"resource_changes"`).
- **Sensitivity:** values listed in `sensitive_attributes` (State v4) or marked in `sensitive_values` (`show -json`) are dropped before mapping. A path step that cannot be followed drops the whole value it points into.
- **Parser:** Go stdlib `encoding/json`.
- **Extraction Strategy:**
  - Reuses `pkg/scanners/terraformcommon` resource mappers against `resources[].instances[].attributes` (v4) or `values.root_module` (`show -json`).
  - **Provisioned X.509 Certificates:** Decodes non-secret certificate PEM fields (e.g. `cert_pem`, `certificate_body`, `certificate_chain`) using stdlib `encoding/pem` and `crypto/x509` to extract exact `subjectName`, `issuerName`, `notValidBefore`, `notValidAfter`, `sha256_fingerprint`, signature algorithm, and embedded public key algorithm/size/curve.
  - **Provisioned SSH Public Keys:** Parses `public_key_openssh` / `public_key` with `golang.org/x/crypto/ssh` to extract exact key type (`ssh-rsa`, `ssh-ed25519`, `ecdsa-sha2-nistp256`), bit length/curve, and SHA-256 fingerprint.
  - **Strict Private Material Exclusion:** Attributes named `*private_key*`, `*secret*`, `*password*`, `*passphrase*`, `*token*`, `*pkcs12*`, `*pfx*`, `key_material`, `vault_ciphertext`, or containing PEM private key headers are **never** copied into `CryptoAsset`, `Occurrence`, or `Diagnostic`. When a `tls_private_key` or similar resource is present in state, Diraq records the `related-crypto-material` (`type: "private-key"`, `state: "active"`, `format: "PEM"`, `size`, `algorithm_local_id`) using only non-secret attributes and key metadata.

### 8.4 Ansible Playbooks and Modules (`diraq-scanner-ansible`)

- **Matches:** `*.yml`, `*.yaml`, `*.py`, `ansible.cfg`, `vault*` (`requires_content_match: true` for `.yml`/`.yaml`/`.py`).
- **Content Match Heuristics:**
  - YAML: Ansible Vault header (`$ANSIBLE_VAULT;`), OR playbook structure (list of maps with `hosts` + `tasks`/`roles`/`pre_tasks`/`post_tasks`), OR task list containing known Ansible module keys (`community.crypto.*`, `ansible.builtin.*`, etc.), OR path inside `roles/*/tasks/`, `roles/*/handlers/`, `group_vars/`, `host_vars/`, `playbooks/`.
  - Python (`.py`): path inside `library/`, `plugins/modules/`, `roles/*/library/`, OR header containing `AnsibleModule` / `ansible.module_utils` / `DOCUMENTATION =`.
- **Parsers (100% pure Go, no cgo):**
  - `gopkg.in/yaml.v3` (`yaml.Node` tree for accurate line/column numbers and `!vault` tag detection).
  - Pure-Go INI parser for `ansible.cfg` (checking `vault_encrypt_identity`, SSH args, cipher settings).
  - Pure-Go lexical/structural scanner for Python Ansible modules (parses `DOCUMENTATION` YAML docstring + tokenizes Python `import`/`from ... import` and crypto API calls without cgo).
- **Detection Targets:**
  - **`community.crypto` collection:** `openssl_privatekey`, `openssl_publickey`, `openssl_csr`, `x509_certificate`, `x509_crl`, `openssl_pkcs12`, `openssh_keypair`, `luks_device`, `acme_certificate`, `get_certificate` (extracts `type`, `size`, `curve`, `cipher`, `digest`, `provider`, `passphrase` presence—never passphrase value!).
  - **`ansible.builtin` & `ansible.posix`:** `user` (`ssh_key_type`, `ssh_key_bits`, password hash scheme e.g. `sha512`/`md5` via Jinja `password_hash('...')`), `uri`/`get_url` (`validate_certs`, `client_cert`, `ca_path`), `authorized_key` (SSH public key type/size).
  - **Ansible Vault:** File-level `$ANSIBLE_VAULT;1.1;AES256` / `$ANSIBLE_VAULT;1.2;AES256` and inline `!vault` YAML tags -> `AES-256-CTR`, `HMAC-SHA256`, `PBKDF2-HMAC-SHA256` (per Ansible Vault 1.1/1.2 specification) + `related-crypto-material` (`diraq:ansible.vault_version`). Never emits ciphertext or vault passwords.
  - **Cloud Ansible modules:** `amazon.aws.kms_key`, `amazon.aws.acm_certificate`, `azure.azcollection.azure_rm_keyvaultkey`, `google.cloud.gcp_kms_crypto_key`.
  - **Custom Python modules (`.py`):** Crypto parameter definitions in `DOCUMENTATION` plus usage of `cryptography.hazmat.primitives.*`, `hashlib.*`, `hmac.*`, `ssl.*` (`TLSVersion`, `set_ciphers`), `Crypto.*` / `Cryptodome.*`, `OpenSSL.*`, `paramiko.*`.

### 8.5 Go Source Files (`diraq-scanner-go-sources`)

> **Go dependencies:** scanning the dependencies of Go code (a `go-modules` inventory scanner and host-side expansion of imported packages, `--scan-dependencies`, `--download-dependencies`) is specified in [diraq-go-dependencies.md](diraq-go-dependencies.md), with its own threat model (boundary B4, threats G1 to G9).

- **Matches:** `*.go` (`requires_content_match: false`). Skips `*_test.go` unless `options["include_tests"] == "true"` (when included, tagged `diraq:scope=test`).
- **Parser:** Go standard library `go/token`, `go/parser`, `go/ast`, `go/constant` (pure Go, fast, exact line/offset/symbol positions). Parses sibling package `.go` files passed in `ScanRequest.context_files` to build a package-local constant table.
- **Detection Targets:**
  - **Go Standard Library `crypto/*`:**
    - Symmetric / AEAD: `crypto/aes` (`NewCipher`), `crypto/cipher` (`NewGCM`, `NewGCMWithNonceSize`, `NewCBCEncrypter`/`Decrypter`, `NewCTR`, `NewCFBEncrypter`/`Decrypter`, `NewOFB`), `crypto/des` (`NewCipher` -> DES, `NewTripleDESCipher` -> 3DES), `crypto/rc4`.
    - Asymmetric / Signatures / KEM / Key Exchange: `crypto/rsa` (`GenerateKey`, `SignPKCS1v15`, `SignPSS`, `EncryptOAEP`, `EncryptPKCS1v15`, `Decrypt*`), `crypto/ecdsa` (`GenerateKey`, `SignASN1`, `VerifyASN1`), `crypto/ed25519`, `crypto/ecdh` (`P256`, `P384`, `P521`, `X25519`), `crypto/elliptic` (`P224`, `P256`, `P384`, `P521`), `crypto/dsa`, `crypto/mlkem` (`GenerateKey768`, `GenerateKey1024`, `NewEncapsulationKey768`, `NewEncapsulationKey1024`).
    - Hashes / MAC / KDF: `crypto/md5`, `crypto/sha1`, `crypto/sha256` (`Sum256`, `Sum224`, `New`, `New224`), `crypto/sha512` (`Sum512`, `Sum384`, `Sum512_224`, `Sum512_256`), `crypto/sha3`, `crypto/hmac`, `crypto/hkdf`, `crypto/pbkdf2`, `crypto.Hash` enum constants (`crypto.SHA256`, `crypto.MD5`, etc.).
    - Protocols & Certificates: `crypto/tls` (`&tls.Config{MinVersion, MaxVersion, CipherSuites, CurvePreferences}` resolving `tls.VersionTLS10..13` and `tls.TLS_*` constants), `crypto/x509` (`CreateCertificate`, `ParseCertificate`, `x509.SignatureAlgorithm` constants).
  - **`golang.org/x/crypto/*`:**
    - `chacha20poly1305` (`New`, `NewX`), `argon2` (`IDKey`, `Key`), `bcrypt`, `scrypt`, `pbkdf2`, `hkdf`, `blake2b`, `blake2s`, `sha3`, `md4`, `ripemd160`, `blowfish`, `twofish`, `cast5`, `xtea`, `salsa20`, `nacl/box`, `nacl/secretbox`, `ssh` (`Config.Ciphers`, `KeyExchanges`, `MACs`), `acme`, `ocsp`.
  - **Common Third-Party Go Crypto Libraries:**
    - `github.com/cloudflare/circl/*` (ML-KEM, ML-DSA, X448, Ed448, HPKE, etc.)
    - `github.com/golang-jwt/jwt/*` (`SigningMethodHS256/384/512`, `SigningMethodRS*`, `SigningMethodPS*`, `SigningMethodES*`, `SigningMethodEdDSA`)
    - `filippo.io/age` (X25519 / scrypt / ChaCha20-Poly1305)
  - **Import Alias & Constant Handling:** Tracks aliased imports (e.g. `import myaes "crypto/aes"`), dot imports, and resolves constant integer/string arguments (`rsa.GenerateKey(rand.Reader, keyBits)` -> `2048` or `4096`). Unresolved dynamic parameters emit the algorithm asset with `confidence: MEDIUM` and `additionalContext: "key size resolved dynamically"`.

---

## 9. Future Language Evaluation Roadmap (Phase 2+)

Because `diraq` isolates scanners behind `proto/diraq/scanner/v1/scanner.proto` over gRPC (`go-plugin`), future languages can be integrated via two architectural options without modifying the host:

| Target Language | Recommended Strategy | Rationale & Trade-offs |
| --- | --- | --- |
| **Java** | Native out-of-process gRPC plugin (JavaParser / Eclipse JDT) OR pure-Go parser | Java crypto APIs (`javax.crypto.Cipher.getInstance(...)`, BouncyCastle, JCA providers, `SSLContext`) rely heavily on string-literal arguments, class hierarchies, and multi-file constants. A native JVM plugin using JavaParser/Soot gives highest accuracy while speaking the exact `go-plugin` gRPC handshake. |
| **JavaScript / TypeScript** | Out-of-process gRPC plugin (TypeScript Compiler API / OXC / Babel) | Accurate analysis of Node `node:crypto`, WebCrypto `crypto.subtle`, `jose`, `jsonwebtoken`, `tls.createServer`, and TS type annotations benefits from native JS/TS AST tooling. |
| **Python** | Out-of-process gRPC plugin using Python stdlib `ast` module | Zero external parsing dependencies; exact Python 3.x grammar fidelity for `cryptography`, `hashlib`, `ssl`, `hmac`, `pycryptodome`, `pynacl`, `paramiko`, `jwt`. Can also supersede or augment the pure-Go Python heuristic inside `diraq-scanner-ansible`. |
| **Other (C/C++, Rust, C#, Configs)** | Evaluate per-language pure-Go vs native gRPC plugin (or WASM-sandboxed tree-sitter without cgo) | Config formats (OpenSSL `.cnf`, Nginx/Apache/HAProxy TLS configs, Kubernetes manifests, PEM/JKS bundles) fit pure-Go plugins directly. |

### Evaluation Criteria for Phase 2 Scanners
1. Detection precision/recall on realistic multi-file repositories (avoiding regex-only false positives).
2. Packaging & distribution footprint (self-contained binary vs runtime requirement).
3. Startup latency and per-file RPC throughput under `go-plugin` persistent process reuse.
4. Security isolation (same SHA-256 verification, sanitized env, `AutoMTLS`).

---

## 10. Threat Model

This threat model applies STRIDE to Diraq's trust boundaries:
- **Boundary B1 (Untrusted Input Files -> Host Engine):** Scanned repositories, Terraform plans/states, and Ansible files may be attacker-controlled, malformed, or contain live production secrets.
- **Boundary B2 (Host Engine <-> Scanner Plugins):** Plugins are external executables invoked by the host and communicate over loopback gRPC.
- **Boundary B3 (Host Engine -> CBOM Output & Logs):** CBOM files are frequently shared with compliance, security, and CI/CD pipelines that have lower privilege than Terraform state storage.

### Threats and Mitigations

| ID | Category | Threat Description | Severity | Concrete Mitigations |
| --- | --- | --- | --- | --- |
| **T1** | Tampering / Elevation of Privilege | **Malicious or tampered plugin binary:** Attacker drops or replaces a `diraq-scanner-*` binary in a plugin directory to gain arbitrary code execution when `diraq` runs. | Critical | 1. Verify SHA-256 checksums via `go-plugin` `SecureConfig` against a checksum manifest before `exec`.<br>2. Release builds refuse unverified plugins by default (`--allow-unverified-plugins` required explicitly).<br>3. Reject world-writable plugin binaries or directories on Unix.<br>4. Explicit `--scanners` allowlist and `diraq plugin verify` command. |
| **T2** | Information Disclosure | **Private key / secret leakage into CBOM or logs:** Terraform `.tfstate`, plans, Ansible vars, or source files contain raw private keys (`BEGIN PRIVATE KEY`), passwords, or API tokens that leak into `additionalContext`, `properties`, or stderr logs. | Critical | 1. Protobuf schema has no field for raw key material.<br>2. Scanners discard sensitive attributes (`after_sensitive`, `*private_key*`, `*password*`) in memory before building responses.<br>3. Host runs mandatory defense-in-depth `internal/redaction` filter on every `CryptoAsset`, `Occurrence`, and `Diagnostic` (blocks PEM private key headers, OpenSSH private keys, base64 blobs > 128 chars in context, sensitive key-value patterns).<br>4. `additionalContext` capped at 256 characters; file contents are never logged via `slog`. |
| **T3** | Denial of Service | **Adversarial / malformed input files:** Deeply nested JSON/YAML, billion-laughs YAML anchors, huge state files, catastrophic regex backtracking (ReDoS), or symlink loops exhaust CPU/RAM or hang scans. | High | 1. Enforce `--max-file-size` (default 16 MiB) before reading files.<br>2. Enforce parser nesting depth limits and alias expansion caps in YAML/JSON decoders.<br>3. Use Go `regexp` (RE2 linear-time engine) exclusively—no backtracking regex engines.<br>4. Enforce `--file-timeout` and `--timeout` via `context.Context`.<br>5. Detect symlink cycles and forbid escaping target root.<br>6. Isolate crashes per plugin process with `maxRestarts = 1`. |
| **T4** | Information Disclosure / Elevation of Privilege | **Credential theft by plugins via inherited environment:** A compromised or buggy plugin reads host cloud credentials (`AWS_*`, `GOOGLE_*`, `AZURE_*`, `VAULT_TOKEN`, `TF_VAR_*`, `SSH_AUTH_SOCK`). | High | Sanitize `exec.Cmd.Env` when launching plugins: pass only an explicit minimal allowlist (`PATH`, `HOME`, `TMPDIR`, `LANG`, `TZ`, `DIRAQ_PLUGIN`). Never inherit cloud, VCS, or Terraform secret env vars. |
| **T5** | Spoofing / Tampering | **Local IPC eavesdropping or hijacking:** Another local user connects to or intercepts the plugin gRPC port. | Medium | Enable `go-plugin` `AutoMTLS: true` (ephemeral per-session mutual TLS certificates) bound to loopback (`127.0.0.1`), plus magic cookie handshake verification. |
| **T6** | Tampering | **Path traversal from plugin output & unsafe output writes:** A buggy/malicious plugin returns `../../etc/passwd` in `Occurrence.location`, or output overwrites a symlinked target file. | Medium | 1. Host validates that every `Occurrence.location` is clean, relative, contains no `..` escape, and matches the scanned file or its attached context files.<br>2. CBOM output writes atomically to a temp file in the destination directory (`0600` or safe umask) and renames into place. |
| **T7** | Supply Chain | **Vulnerable third-party dependencies or committed secrets:** Vulnerabilities in Go dependencies or real test keys committed to `testdata/`. | Medium | 1. Standard library first, minimal vetted pure-Go dependencies (`CGO_ENABLED=0`).<br>2. Run `govulncheck ./...` and `gitleaks`/`trufflehog` before every commit.<br>3. Generate synthetic test certificates/keys programmatically in tests or mark non-production fixtures explicitly and verify with secret scanners. |

---

## 11. Proposed Dependencies

Following the standard-library-first and no-cgo rules, only the following external Go modules are proposed:

| Module | Purpose | Pure Go (No cgo) |
| --- | --- | --- |
| `github.com/hashicorp/go-plugin` | Out-of-process plugin host & server (`AutoMTLS`, `SecureConfig`) | Yes |
| `google.golang.org/grpc` | gRPC transport for `go-plugin` | Yes |
| `google.golang.org/protobuf` | Protobuf serialization for `scanner.proto` | Yes |
| `github.com/jessevdk/go-flags` | CLI flag & subcommand parsing (repo standard) | Yes |
| `github.com/CycloneDX/cyclonedx-go` | CycloneDX 1.7 BOM model and JSON encoding (`SpecVersion1_7`) | Yes |
| `github.com/hashicorp/hcl/v2` | Terraform HCL & `.tf.json` parsing | Yes |
| `gopkg.in/yaml.v3` | Ansible YAML parsing with line/column node metadata | Yes |
| `golang.org/x/crypto` | Parsing OpenSSH public keys (`ssh.ParseAuthorizedKey`) to extract algorithm/bit size | Yes |
| `github.com/santhosh-tekuri/jsonschema/v6` *(test-only)* | Validating generated CBOMs against official `bom-1.7.schema.json` in tests | Yes |

All third-party licences will be recorded in `NOTICE.md` and `licenses/`.

---

## 12. Testing, Fuzzing, Benchmarking & Quality Plan

### 12.1 Acceptance Criteria (TDD Targets)

Tests matching these criteria MUST be written before implementation code:

1. **CBOM Schema Compliance:** Every CBOM generated across all fixtures validates with zero errors against CycloneDX `bom-1.7.schema.json` and `cryptography-defs.schema.json`.
2. **Plugin Contract & Lifecycle:** End-to-end tests build all 5 plugin binaries into a temp dir, generate a SHA-256 checksum manifest, verify `plugin list`/`info`/`verify`, execute `diraq scan`, and verify graceful shutdown (zero leaked child processes).
3. **Security Invariants:**
   - Tampered plugin binary fails with exit code `3` and is never executed.
   - Unverified plugin in release mode fails with exit code `3` without `--allow-unverified-plugins`.
   - World-writable plugin fails with exit code `3`.
   - Terraform `.tfstate` containing synthetic `tls_private_key` emits `private-key` metadata (algorithm, bit size, format) and **zero** bytes of the PEM private key in CBOM or logs.
   - Plugin process environment contains zero `AWS_*` / `VAULT_TOKEN` / `TF_VAR_*` variables even when set in the host environment.
4. **Scanner Accuracy (Golden Tests):**
   - `terraform-hcl`: detects `tls_private_key`, `tls_self_signed_cert`, `aws_kms_key`, `aws_lb_listener` TLS policy, `azurerm_key_vault_key`, `google_kms_crypto_key`, `vault_transit_secret_backend_key`, plus variable default resolution.
   - `terraform-plan`: detects resolved values in `planned_values` and `resource_changes` (both Terraform and OpenTofu JSON plans), records `diraq:tf.action`, handles `after_unknown` and `after_sensitive`.
   - `terraform-state`: handles both State v4 and `show -json` formats; parses provisioned X.509 certs and SSH public keys; redacts private keys.
   - `ansible`: detects `community.crypto.*`, `ansible.builtin.user` SSH/password hashes, Ansible Vault 1.1/1.2 files and inline `!vault` tags, `ansible.cfg`, and custom Python modules (`DOCUMENTATION` + `cryptography`/`hashlib`/`ssl`).
   - `go-sources`: detects stdlib `crypto/*` (including `crypto/mlkem`, `crypto/tls`, `crypto/rsa`, `crypto/aes`, `crypto/cipher`, `crypto/sha256`), `golang.org/x/crypto/*`, import aliases, and package-level constant resolution.
5. **Determinism:** Two consecutive scans with `--deterministic` produce byte-identical JSON.
6. **Coverage:** Statement coverage >= 80% on every package added or modified.

### 12.2 Fuzzing & Benchmarking

- **Fuzz targets (`testing.F`):**
  - `FuzzTerraformHCLScan`, `FuzzTerraformPlanScan`, `FuzzTerraformStateScan`, `FuzzAnsibleScan`, `FuzzGoScan`, `FuzzRedactionFilter`.
  - Invariants: never panic on arbitrary bytes; `internal/redaction` never lets synthetic secret sentinels pass through.
- **Benchmarks (`testing.B`):**
  - Per-scanner throughput (`MB/s` and `files/s`) both direct (`pkg/scanners/*`) and over `go-plugin` gRPC to measure IPC overhead.
  - CBOM deduplication and assembly latency for 1k / 10k / 50k findings.

### 12.3 Lab & Chaos Testing (Overnight Proposal)

Prior to `v0.1.0` release, propose an unattended overnight lab campaign (~4–6 hours):
- Scan a corpus of large open-source Terraform modules, Ansible collections, and Go repositories (~100k+ files).
- Chaos monkey: randomly `SIGKILL` active plugin subprocesses, inject truncated/corrupted UTF-8 and 20 MiB files, and verify bounded memory, clean recovery, zero goroutine/process leaks, and valid CycloneDX 1.7 output.

---

## 13. Documentation & Release Deliverables

1. **Single Release Manual (PDF):** Authored in Markdown under `docs/` covering installation, CLI operation, plugin authoring (gRPC contract & checksum manifests), architecture/threat model, and the Go library (`pkg/pluginapi`). Built to PDF and attached to every release, using landscape orientation for wide architecture diagrams and scanner-rule matrices.
2. **Project Guidelines Update:** Update `AGENTS.md` to reflect `diraq` packages and build targets (replacing the inherited `aldvs` structure notes) once implementation begins.
3. **Pre-commit & Release Checks:** `go test -race ./...`, coverage >= 80%, `govulncheck ./...`, `gitleaks`/`trufflehog` leak scan, static `CGO_ENABLED=0` build of `diraq` and all 5 `diraq-scanner-*` binaries plus `checksums.sha256`.

---

## 14. Implementation Milestones

| Milestone | Scope | Key Deliverables |
| --- | --- | --- |
| **M1 — Foundation** | Core architecture & plumbing | `go.mod`, `Makefile`, `scanner.proto` + `pkg/pluginapi`, `internal/pluginhost` (with SHA-256 + `AutoMTLS`), `internal/redaction`, `internal/cbom` (CycloneDX 1.7 + registry + schema validator), `internal/engine`, `cmd/diraq` (`version`, `plugin`, `scan`), `internal/cli/clitest` |
| **M2 — Terraform Family** | IaC & state/plan scanners | `pkg/scanners/terraformcommon`, `diraq-scanner-terraform-hcl`, `diraq-scanner-terraform-plan`, `diraq-scanner-terraform-state`, golden + fuzz + secret-redaction tests |
| **M3 — Ansible & Go** | Config management & Go AST scanners | `diraq-scanner-ansible` (playbooks, roles, vault, `ansible.cfg`, Python modules), `diraq-scanner-go-sources` (`crypto/*`, `x/crypto/*`, constant folding), golden + fuzz tests |
| **M4 — Hardening & v0.1.0** | Verification, benchmarks & docs | E2E `go-plugin` integration suite, benchmarks, overnight chaos/soak plan, `docs/` Markdown-to-PDF manual, `NOTICE.md`, `govulncheck` + secret scan, `v0.1.0` release |
