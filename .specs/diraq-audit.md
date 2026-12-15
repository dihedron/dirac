# Diraq v0.1.0 — Codebase Quality Audit

- **Date:** 2026-12-14
- **Branch / Commit:** `repo-structure` (`92cbdbc`)
- **Scope:** Whole repository (`cmd/`, `internal/`, `pkg/`, `.github/`, `Makefile`, `custom.mk`, `.goreleaser.yaml`, `go.mod`, `README.md`)
- **Assumed Load:** Single developer or CI pipeline running one `diraq scan` at a time on repositories ranging from a few files to tens of thousands of files (including multi-megabyte Terraform state and plan JSON files).

---

## Review against `main` (2026-12-14, `dddd165`)

The audit was written on `92cbdbc`, before PR #4. Findings were checked against the current code.

| Finding | State |
|---|---|
| 1 | Fixed on branch `AUD-01`. The exemption is in the redaction of asset attributes only, and only for the value `true`; `IsSensitiveKey`, which the scanners also use, is unchanged. |
| 2, 3, 4, 5 | Fixed on branch `AUD-02-05`, each with a test. |
| 6 | Fixed on branch `AUD-06`, with tests. The same branch fixes a related bug: AWS ECC KMS keys had the `executionEnvironment` value `hardware-hsm`, which the schema rejects. |
| 7 | Fixed on branch `AUD-07`, with tests. It limits the request only; the plugin response can still exceed the gRPC ceiling (backlog B3). |
| 8 | Fixed on branch `AUD-08`: the validator and schemas are in `internal/cbom/cbomtest`, which only tests import. |
| 9 | Fixed on branch `AUD-09-10`: `terraform-hcl` no longer takes every `.json` file. The read bytes are not cached between matching and scanning: that doubled peak memory on large state sets. |
| 10 | Fixed on branch `AUD-09-10`, with tests. |
| 11 | Fixed on branch `AUD-11`, with tests. APIs the pattern never matched are backlog B4. |
| 12 | Fixed: `go.mod` earlier, the `README.md` introduction on branch `AUD-12`. |
| 13 | Fixed on branch `AUD-13`, with tests. `plugin verify` with the five plugins went from 0.23 s to 0.09 s. |
| 14 | Fixed on branch `AUD-14`, with tests. Other unchecked plugin values are backlog B1. |
| 15 | Fixed on branch `AUD-15`, with a test. A skipped file does not change the exit code. |

---

## Summary

Diraq is a Go command-line tool that scans source code and infrastructure files (Terraform HCL, Terraform/OpenTofu plan JSON, Terraform/OpenTofu state JSON, Ansible playbooks and modules, and Go source files) to find cryptographic assets such as algorithms, keys, certificates, and TLS settings. It runs each scanner as a separate out-of-process plugin over gRPC using HashiCorp `go-plugin`, scrubs secrets from plugin responses, and writes a CycloneDX 1.7 JSON Cryptography Bill of Materials (CBOM).

---

## Must Fix

### 1. Redaction deletes the hardcoded-private-key warning flag
- **Locations:** `internal/redaction/redaction.go:32-54`, `internal/redaction/redaction.go:136-141`, `pkg/scanners/terraformcommon/crypto.go:213-215`
- **What this is:** When Terraform HCL contains an inline private key, `DetectInlinePEM` marks the finding with attribute `"diraq:hardcoded-secret": "true"`. The host then runs `redaction.ScrubResponse` on every plugin response.
- **Problem:** `redaction.IsSensitiveKey` checks whether any attribute name contains `"secret"`. Because `"diraq:hardcoded-secret"` contains `"secret"`, `ScrubResponse` silently deletes the flag before the CBOM is built. Unit tests missed this because they called the scanner directly without running `ScrubResponse`.
- **Fix:** Rename the flag to `"diraq:hardcoded-private-key"` (or allowlist known `diraq:` boolean flags in `IsSensitiveKey`), and add an integration test asserting the flag survives `ScrubResponse`.
- **If we skip it:** Security teams reading the CBOM never see that a hardcoded private key was found in source code.

### 2. A corrupt `checksums.sha256` manifest is silently treated as missing
- **Location:** `internal/pluginhost/verify.go:132-138`
- **What this is:** Before launching a plugin, `Discover` looks for `checksums.sha256` in the plugin folder to verify the binary SHA-256 hash.
- **Problem:** `Discover` ignores any error returned by `ParseChecksumFile(candidate)` with `if loaded, err := ...; err == nil`. If a manifest exists on disk but is corrupted, truncated, or unreadable, plugins are marked `unverified` instead of `failed`, and `--allow-unverified-plugins` silently runs them.
- **Fix:** Only treat `errors.Is(err, os.ErrNotExist)` as "no manifest found". Return `ErrSecurityVerification` for any other error from `ParseChecksumFile`.
- **If we skip it:** A damaged or tampered checksum file goes unnoticed instead of halting the scan with exit code `3`.

### 3. Plugin crash recovery uses the expiring per-file timeout and stalls concurrent workers
- **Locations:** `internal/pluginhost/host.go:238-311`, `internal/engine/engine.go:306-314`
- **What this is:** When a scanner plugin process crashes mid-scan, `ManagedPlugin.handleFailure` waits briefly to confirm the process exited and restarts it once.
- **Problem:** First, `engine.executeJob` passes the per-file timeout context (`sctx`) into `p.Scan`, and `handleFailure` passes that same context into `p.launch(ctx)`. If a crash happens near the per-file timeout, `Describe(sctx)` fails and marks the plugin permanently dead for the rest of the scan. Second, if 8 workers fail on the same crash, worker 1 restarts the plugin while workers 2 through 8 still acquire the lock and sleep 250 ms each polling the new healthy client (a 1.75 s global stall).
- **Fix:** Pass the crashed `sc` into `handleFailure` and return immediately if `sc != p.scanner`. Use a fresh short timeout context (for example `context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)`) for the restart `launch`.
- **If we skip it:** One slow crashing file kills the scanner for the rest of a large repo, and concurrent crashes stall all workers.

### 4. Terraform State scanner ignores Terraform's own sensitivity markers
- **Locations:** `pkg/scanners/terraformstate/scanner.go:91-110`, `pkg/scanners/terraformstate/scanner.go:151-185`
- **What this is:** Terraform state files record which fields are secret via `sensitive_attributes` (State v4) and `sensitive_values` (`terraform show -json`).
- **Problem:** `terraformplan` strips values marked sensitive by Terraform, but `terraformstate` does not read `sensitive_attributes` or `sensitive_values`. Sensitive fields whose names do not match the 10 hardcoded substrings (such as `kubeconfig`, `client_key`, or `connection_string`) are passed straight into resource mappers.
- **Fix:** Parse `sensitive_values` on `showResource` (reusing `terraformplan`'s shape-based filter) and `sensitive_attributes` on `stateV4Instance`, dropping marked paths before calling `MapResource`.
- **If we skip it:** Custom sensitive fields in `.tfstate` rely solely on the host's regex scrubber instead of being dropped at the source.

### 5. Misspelled `--scanners` names are silently ignored
- **Locations:** `internal/pluginhost/verify.go:109-217`, `internal/command/scan/scan.go:49-80`
- **What this is:** `--scanners` lets a user limit a scan to specific plugins, such as `--scanners go,terraform-hcl`.
- **Problem:** If the user passes `--scanners go,terrafom-hcl`, `Discover` returns `go`, ignores the typo, and `diraq scan` exits `0` with a CBOM that silently omits every Terraform file.
- **Fix:** After `Discover`, check that every ID in `Allowlist` was found; if any is missing, return an error naming the unknown scanner IDs (exit code `2`).
- **If we skip it:** A one-letter typo in a CI config silently produces incomplete CBOMs with a green build.

### 6. CBOM deduplication drops `ExecutionEnvironment` and splits identical algorithms with different display names
- **Locations:** `internal/cbom/builder.go:304-332`, `internal/cbom/builder.go:652-668`
- **What this is:** `Builder` merges findings with the same `bom-ref` into one component so repeated algorithms appear once with multiple source locations.
- **Problem:** `canonicalRef` hashes `(primitive, family, param, curve, mode, padding)` without `executionEnvironment`, so an AWS KMS hardware key (`executionEnvironment: "hardware"`) and a Python software `AESGCM` call (`""`) merge into one component—whichever runs first overwrites or drops `hardware`. At the same time, `canonicalRef` includes `slug(asset.Name)`, so `"ECDSA-P256"` and `"ECDSA-P-256"` with identical crypto properties get two different IDs and fail to merge.
- **Fix:** Include `executionEnvironment` in the algorithm canonical key (so hardware HSM keys stay distinct from software keys), and derive the ID slug from normalized fields rather than the free-text `asset.Name`.
- **If we skip it:** Hardware KMS keys and plain software ciphers blur together in the CBOM, and the same algorithm from two scanners can appear twice.

### 7. `--max-file-size` overflows on huge inputs and fails mid-scan above 64 MiB
- **Locations:** `internal/command/runtime.go:103-111`, `pkg/pluginapi/plugin.go:21`
- **What this is:** `ParseByteSize` parses `--max-file-size` (default `16MiB`) before passing it to the file walker and gRPC calls.
- **Problem:** `n * entry.mult` has no integer overflow check: `--max-file-size 9000000000GiB` wraps to a negative `int64`, which `engine.New` silently resets to `16MiB`. Also, gRPC's `MaxMessageSize` is hardcoded to `64MiB`, so `--max-file-size 100MiB` lets the walker admit an 80 MiB state file that then fails with a gRPC `ResourceExhausted` error.
- **Fix:** Guard against overflow (`n > math.MaxInt64/entry.mult`) and reject `--max-file-size` values above `pluginapi.MaxMessageSize` (or 60 MiB to leave Protobuf framing headroom) at flag-parsing time with exit code `2`.
- **If we skip it:** Users scanning large Terraform states get confusing gRPC errors mid-scan instead of a clear upfront limit message.

---

## Should Fix

### 8. Test-only CycloneDX 1.7 schemas (408 KB) and `jsonschema/v6` are compiled into the shipped `diraq` binary
- **Location:** `internal/cbom/validator.go:1-69`
- **What this is:** `cbom.ValidateJSON` embeds 408 KB of JSON schema files and imports `github.com/santhosh-tekuri/jsonschema/v6` to validate CBOMs.
- **Problem:** `ValidateJSON` is called only inside `*_test.go` files, never in production commands. Because `cmd/diraq` imports `internal/cbom`, the schemas and validator library are linked into every shipped `diraq` binary.
- **Fix:** Move `validator.go` and `schemas/` into `internal/cbom/cbomtest` so only test builds import them.
- **If we skip it:** Every release binary carries ~408 KB of unused embedded JSON and an extra runtime dependency.

### 9. Routing reads every `.json` file in full on one thread and sends it to `terraform-hcl` over gRPC
- **Locations:** `internal/engine/engine.go:167-198`, `pkg/scanners/terraformhcl/scanner.go:40-43`
- **What this is:** During routing, `engine.Run` reads every `.json` file completely from disk and sends the bytes to every candidate plugin whose `RequiresContentMatch` is `true`.
- **Problem:** `terraform-hcl` lists `".json"` in `Extensions` and sets `RequiresContentMatch: true`, even though its `Match()` only inspects the filename (`*.tf.json`, `*.tfvars.json`) and ignores the bytes. In a repository with large `package-lock.json` or data JSON files, the single-threaded routing loop reads each file in full and pushes it over gRPC to `terraform-hcl` unnecessarily, then reads matched plan/state files a second time in `executeJob`.
- **Fix:** Remove `".json"` from `terraformhcl`'s `Extensions` (keep `FilenameGlobs: ["*.tf", "*.tfvars", "*.tf.json", "*.tfvars.json"]` and `RequiresContentMatch: false`). Cache the bytes read during `.json`/`.tfstate` routing on the `scanJob` so `executeJob` does not read the file twice.
- **If we skip it:** Scanning repositories with large JSON files wastes CPU, disk reads, and gRPC bandwidth before worker goroutines even start.

### 10. `.tf.json` skips the JSON depth guard, and `*.auto.tfvars.json` context files are silently ignored
- **Locations:** `pkg/scanners/terraformhcl/scanner.go:220-238`, `pkg/scanners/terraformhcl/scanner.go:311-322`
- **What this is:** `terraformhcl` parses `.tf.json` files and loads sibling variable files sent by the engine in `ContextFiles`.
- **Problem:** `scanTFJSON` calls `json.Unmarshal` directly without `terraformcommon.CheckJSONDepth(content, 64)`, leaving `.tf.json` unprotected against deeply nested JSON (Threat T3) even though `terraformplan` and `terraformstate` enforce it. Also, `engine.go:403` reads and sends `*.auto.tfvars.json` files, but `buildEvalContext` ignores anything not ending in `.tfvars` or `.tf`.
- **Fix:** Add `CheckJSONDepth(content, 64)` at the top of `scanTFJSON`, and either parse `.auto.tfvars.json` in `buildEvalContext` or stop attaching it in `engine.go:403`.
- **If we skip it:** Deeply nested `.tf.json` bypasses DoS protection, and `.auto.tfvars.json` files are sent over gRPC for nothing.

### 11. Python module scanner regex matches 6 cipher names that the `switch` silently drops
- **Locations:** `pkg/scanners/ansible/config_python.go:18`, `pkg/scanners/ansible/config_python.go:134-147`
- **What this is:** `scanPythonModule` searches custom Ansible Python modules for crypto library names using `rePyCipher`.
- **Problem:** `rePyCipher` matches `AESCCM`, `AES`, `Blowfish`, `PKCS1v15`, `OAEP`, and `PSS`, but the `switch` right below only handles `AESGCM`, `ChaCha20Poly1305`, `DES3`, `DES`, and `ARC4`. Those 6 ciphers are matched and silently thrown away with no test covering them.
- **Fix:** Add `case` branches for `AESCCM`, `Blowfish`, `PKCS1v15`, `OAEP`, and `PSS` (and drop bare `AES` or emit generic AES) plus a test covering them.
- **If we skip it:** Custom Python Ansible modules using Blowfish or AES-CCM are missed silently.

### 12. `go.mod` marks direct dependency `gopkg.in/yaml.v3` as indirect, and `README.md` is out of date
- **Locations:** `go.mod:36`, `README.md:3`
- **What this is:** `go.mod` tracks direct vs indirect Go dependencies; `README.md` introduces the tool to users.
- **Problem:** `pkg/scanners/ansible/scanner.go` imports `gopkg.in/yaml.v3` directly, yet `go.mod` lists it as `// indirect`. `README.md` still says Diraq only scans Terraform code, plans, and state, omitting Ansible and Go.
- **Fix:** Run `go mod tidy` and update the opening line of `README.md` to mention Ansible playbooks/modules and Go sources.
- **If we skip it:** The next `go mod tidy` creates an unrelated diff, and new users think Ansible and Go are not supported.

### 13. Plugins start one by one instead of in parallel
- **Location:** `internal/pluginhost/host.go:63-82`
- **What this is:** `pluginhost.Start` spawns each discovered scanner binary, negotiates ephemeral mTLS certificates, and calls `Describe()`.
- **Problem:** The loop starts all 5 plugins sequentially, adding ~400–600 ms of fixed startup latency to every `diraq scan` and `diraq plugin verify` run.
- **Fix:** Launch discovered plugins concurrently in goroutines (closing any already-started plugins on error).
- **If we skip it:** Every CLI run pays 5× serial process startup time.

---

## Nice to Have

### 14. Normalize `Primitive` and `ExecutionEnvironment` in `internal/cbom/builder.go`
- **Location:** `internal/cbom/builder.go:338-350`
- **What this is:** `buildAlgorithmProps` validates scanner strings against CycloneDX 1.7 enums before encoding JSON.
- **Problem:** `Mode`, `Padding`, `EllipticCurve`, and `AlgorithmFamily` are normalized to schema-valid values, but `Primitive` and `ExecutionEnvironment` are cast straight through. A future third-party plugin emitting a non-standard string (like `"hardware-hsm"`) would break CycloneDX 1.7 schema compliance.
- **Fix:** Add `normalizePrimitive` and `normalizeExecutionEnv` helpers mirroring `normalizeMode`.
- **If we skip it:** Built-in scanners are fine today, but third-party plugins can emit schema-invalid CBOMs.

### 15. Direct oversized single-file target is silently skipped without logging
- **Location:** `internal/engine/walker.go:63-73`
- **What this is:** `walkTargets` handles both directory targets and direct single-file targets (`diraq scan huge.tfstate`).
- **Problem:** Directory walks log an info message when skipping a file above `--max-file-size`, whereas a direct single-file target above `--max-file-size` is dropped silently with no log and an empty CBOM.
- **Fix:** Log the same `"skipping file exceeding max size"` message in the single-file branch (or return an error when an explicit file target exceeds `--max-file-size`).
- **If we skip it:** Users scanning one large state file directly get an empty CBOM with no hint to raise `--max-file-size`.

---

## Verdict & Scope

- **Verdict:** Mostly solid architecture and strong tests, but fix **1–7** before tagging `v0.1.0`—especially **1** (hardcoded-key flag silently deleted), **2** (corrupt checksum manifest ignored), **3** (crash recovery race/stall), and **4** (`.tfstate` sensitivity markers ignored).
- **Lean:** `-408 KB` embedded assets and `-1` production runtime dependency (`jsonschema/v6` moved to test-only package) possible.
- **Not checked:** Generated Protobuf code (`pkg/pluginapi/scannerv1/*.pb.go`), `go.mk`/`help.mk`/`release.mk`, `packaging/`, and Windows-specific execution paths (tested only on `linux/amd64`).
