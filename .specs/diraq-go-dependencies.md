# Diraq — Go Dependency Scanning Specification

Status: approved and implemented, with the test of a private key in a dependency (criterion 9), `BenchmarkResolve500Packages`, and the lab stage 5 of `diraq-lab-plan.md` (go-modules plugin, go-modules plugin, `internal/godeps`, `--scan-dependencies`, `--download-dependencies`, `--dependency-budget`). Extends sections 4.3, 7, 8.5 and 10 of [diraq-spec.md](diraq-spec.md).

## Context

`diraq-scanner-go-sources` parses the `.go` files it is given and nothing else. It does not read `go.mod`, does not follow imports and never looks at dependency source, so cryptography used inside a dependency is invisible unless its source sits in the scanned tree (for example `vendor/`). Choices made with the user: dependency source comes from the local module cache and may be downloaded on demand; findings come in two levels (an inventory from `go.mod`, and a source scan of the packages actually imported, transitively); the design is a new `go-modules` plugin plus host-side expansion, with no change to the plugin contract.

## 1. Goals and non-goals

Goals:
1. Report the crypto libraries in a Go module's dependency graph, with versions, without network access or the `go` tool (level 1).
2. On request, scan the source of every dependency package reachable by imports from the scanned code, transitively, and report what it uses (level 2).
3. Keep dependency findings visibly separate from application findings.
4. Never hide a gap: every module or package that could not be analysed is reported.

Non-goals: scanning modules not reachable by imports; scanning dependency test files; analysing non-Go dependencies (cgo C code, assembly); vulnerability analysis; private modules fetched through VCS; following `replace` directives to directories outside the scan root.

## 2. Design

### 2.1 Level 1: `go-modules` scanner plugin (`diraq-scanner-go-modules`)

- New plugin in `pkg/scanners/gomodules`, thin binary `cmd/diraq-scanner-go-modules`, registered like the other five (`custom.mk` `SCANNERS`, `.goreleaser.yaml` build, checksum manifest, manual, `AGENTS.md` structure list: six plugins).
- Matches the filename `go.mod` (`requires_content_match: false`). Parses it with `golang.org/x/mod/modfile` (BSD-3, pure Go; new direct dependency, to be vetted with `make vuln`).
- Looks up each `require` (direct and `// indirect`) in a built-in table of known crypto modules and emits one `ALGORITHM`/`PROTOCOL` asset per algorithm family the module provides, with `confidence: LOW` and `additionalContext: "module present in go.mod; use not confirmed"`. Initial table: `golang.org/x/crypto`, `github.com/cloudflare/circl`, `github.com/golang-jwt/jwt`, `filippo.io/age`, `github.com/go-jose/go-jose`, `github.com/ProtonMail/go-crypto`, `github.com/lestrrat-go/jwx`, extendable as data in `pkg/scanners/gomodules/table.go`.
- Attributes on every asset: `diraq:scope=dependency`, `diraq:module=<path>`, `diraq:module-version=<version>`, `diraq:direct=true|false`, `diraq:level=inventory`.
- A `go.mod` with `go` below 1.17 lists only direct requirements: the scanner adds an `INFO` diagnostic that the inventory is incomplete.

### 2.2 Level 2: host-side dependency expansion (`internal/godeps`, wired in `internal/engine`)

Off by default; enabled by `--scan-dependencies`. For each `go.mod` found in the targets:

1. Resolve the package graph by running, in the module directory, `go list -e -deps -test=false -buildvcs=false -json=ImportPath,Dir,GoFiles,Standard,Module,Error ./...` with a sanitized environment (section 4). `-e` keeps going past packages that cannot be loaded; each becomes a diagnostic.
2. Drop standard-library packages (`Standard: true`) and packages of the main module (the normal walk already scans them).
3. For each remaining package, read its `GoFiles` (no `_test.go`, no files over `--max-file-size`) and submit them to the existing `go` scanner. No new RPC and no change to the proto.
4. Give each file a virtual relative path `@deps/<module>@<version>/<package-path>/<file>.go`, add it to the allowed-location set (T6) and attach same-package `.go` files as `context_files` as for normal files.
5. Tag every finding with `diraq:scope=dependency`, `diraq:module`, `diraq:module-version`, `diraq:level=source`.

`--download-dependencies` (implies `--scan-dependencies`): before step 1, run `go mod download -json` (with `-mod=readonly`, so `go.mod` and `go.sum` are never rewritten) to fetch missing modules into the standard module cache. A module whose hash is missing from `go.sum` or fails verification is not scanned and is reported.

Without `--download-dependencies`, a module absent from the local module cache or `vendor/` is reported as a diagnostic and its packages are skipped (inventory findings from level 1 still cover it).

### 2.3 CLI (`diraq scan`)

| Flag | Env Var | Default | Description |
| --- | --- | --- | --- |
| `--scan-dependencies` | `DIRAQ_SCAN_DEPENDENCIES` | `false` | Scan the source of the Go packages imported, transitively, by the scanned modules, from `vendor/` or the local module cache |
| `--download-dependencies` | `DIRAQ_DOWNLOAD_DEPENDENCIES` | `false` | Also download missing modules (implies `--scan-dependencies`; needs network and the `go` tool) |
| `--dependency-budget` | | `256MiB` | Maximum total size of dependency source read per scan; scanning stops with a diagnostic when reached |

The level 1 inventory needs no flag: it is the `go-modules` scanner, selectable through `--scanners` like any other.

### 2.4 CBOM mapping

No schema change: dependency findings are the existing `cryptographic-asset` components. Their scope shows as a property, their `evidence.occurrences` point at the virtual path or at `go.mod`. A finding made in application code and in a dependency merges into one component with both occurrences (to verify in `internal/cbom/builder.go` `mergeComponent` that the per-occurrence scope is kept; fix there if not). A summary diagnostic per scan lists modules and packages scanned, skipped and why.

## 3. Threat model

New boundary **B4**: host engine to the `go` tool, the module proxy and the module cache. Inputs are untrusted: the `go.mod` being scanned, and every downloaded module.

| ID | Category | Threat | Severity | Mitigations |
| --- | --- | --- | --- | --- |
| **G1** | Elevation of Privilege | `go.mod` `toolchain`/`go` directive makes the `go` tool download and run a different toolchain. | Critical | Force `GOTOOLCHAIN=local`; a module that needs a newer toolchain is reported and skipped. |
| **G2** | Elevation of Privilege | The `go` tool or a fetch runs code from the scanned tree (VCS hooks, `go.work`, `GOFLAGS`, cgo). | Critical | `go list`/`go mod download` build nothing and run no module code; still: `CGO_ENABLED=0`, `GOWORK=off`, `GOFLAGS` replaced by a fixed value, `-buildvcs=false`, `GOVCS=*:off` (module proxy only, never VCS), `go` resolved once with `exec.LookPath` (relative `PATH` entries refused by Go). |
| **G3** | Spoofing / Tampering | A downloaded or cached module differs from what the author pinned (proxy compromise, cache poisoning). | High | `-mod=readonly`; `go.sum` must hold the module's hash and `GOSUMDB` stays at its default; a module that fails verification is never scanned. Diraq sets neither `GONOSUMDB` nor `GOINSECURE`. |
| **G4** | Information Disclosure | Credentials leak through the environment or `.netrc` to a host chosen by an attacker-controlled `go.mod`. | High | Sanitized environment (section 4); with `GOVCS=*:off` only the configured proxy is contacted, never hosts named by module paths. |
| **G5** | Information Disclosure | A `replace` directive points at a local directory outside the scan root (`../../home/x`) and its files enter the CBOM. | High | Package directories are accepted only inside the module cache, a `vendor/` directory of the target, or the scan root; others are skipped with a diagnostic. Virtual paths never contain the real location. |
| **G6** | Denial of Service | Huge or very many modules, zip bombs, slow proxy, deep import graphs. | High | `--dependency-budget`, per-file `--max-file-size`, a cap on packages per module graph, `--timeout`/`--file-timeout` through `context.Context` (the `go` process is killed with the context), bounded concurrency. |
| **G7** | Tampering | Dependency source with PEM private keys or secrets (test keys left in a library) reaches the CBOM. | Medium | The `internal/redaction` filter applies to every dependency finding as to any other; dependency test files are never read. |
| **G8** | Repudiation / misleading result | A clean report is read as "dependencies are clean" while some could not be read. | Medium | Every skipped module or package is a diagnostic; a per-scan summary gives counts; `--fail-on-error` treats them as errors. |
| **G9** | Tampering | A scan modifies the user's tree or toolchain state. | Medium | `-mod=readonly` (no `go.mod`/`go.sum` writes); the only write is the standard module cache, written by `go mod download` with the same verification as `go build`. |

## 4. Environment for the `go` tool

Not inherited: any variable outside the allowlist. Passed: `PATH`, `HOME`, `TMPDIR`, `LANG`, `TZ`, `GOMODCACHE`/`GOPATH`/`GOCACHE` as the user's `go env` reports them, `GOPROXY`, `GOSUMDB`, `GOPRIVATE`, `GONOPROXY` (so a corporate proxy keeps working), `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY`. Forced: `GOTOOLCHAIN=local`, `GOWORK=off`, `GOFLAGS=-mod=readonly`, `CGO_ENABLED=0`, `GOVCS=*:off`. `go` runs with `cmd.Dir` set to the module directory and a context deadline.

## 5. Files to create or change

- New: `pkg/scanners/gomodules/` (`scanner.go`, `table.go`, tests), `cmd/diraq-scanner-go-modules/main.go`, `internal/godeps/` (resolver, environment, budget, tests).
- Change: `internal/engine/engine.go` (dependency jobs, virtual paths into the allowed set around `sanitizeLocations`; reuse `buildContextFiles`), `internal/command/scan/scan.go` (flags), `custom.mk` (`SCANNERS`), `.goreleaser.yaml` (build entry; the manifest hook and archive globs already cover `diraq-scanner-*`), `go.mod` (`golang.org/x/mod`), `internal/cbom/builder.go` if the merge needs it.
- Docs (SDD rule 11): `docs/manual.adoc` (setup, flags, architecture, threat model G1 to G9), `README.md`, `.specs/diraq-spec.md` sections 4.3, 7, 8, 10, `AGENTS.md` structure ("five" to "six" plugins), `NOTICE.md` and `licenses/` for `x/mod`.
- Version: a feature, so `make release-minor` gives v0.2.0 once merged.

## 6. Test plan (tests first, per SDD rule 4)

Acceptance criteria:
1. `go.mod` with direct and indirect requires gives LOW-confidence assets only for known crypto modules, with `diraq:direct` right; a pre-1.17 `go` line adds the incompleteness diagnostic; an unknown module gives nothing.
2. With `--scan-dependencies`, a fixture app importing a fixture module that calls `md5.New` (module in a fixture `GOMODCACHE`) reports MD5 with `diraq:scope=dependency`, module and version; a transitive module two levels down is also found; an unimported package of the same module is not scanned.
3. A module missing from the cache is a diagnostic and does not fail the scan (fails with `--fail-on-error`).
4. With `--download-dependencies` and a `file://` fixture proxy (`GOSUMDB=off` in tests only), the module is fetched and scanned; a wrong `go.sum` hash is rejected and reported; `go.mod`/`go.sum` are byte-identical afterwards.
5. A `toolchain go9.99` directive does not trigger a download (`GOTOOLCHAIN=local`).
6. A `replace => ../outside` is skipped with a diagnostic; no real path appears in the CBOM.
7. `--dependency-budget` stops the scan with a diagnostic; the `go` process is killed on timeout.
8. The environment given to `go` contains no `AWS_*`, `VAULT_TOKEN`, `SSH_AUTH_SOCK` (assert on the built `exec.Cmd.Env`).
9. A dependency fixture with a PEM private key leaves no key in the CBOM.
10. Output stays deterministic and schema-valid (`cbomtest.ValidateJSON`).

Fuzzing and benchmarks (SDD rule 9): fuzz the `go.mod` wrapper and the `go list -json` stream decoder; benchmark graph resolution and dependency scanning on a fixture of 500 packages.

Lab (SDD rules 10 and 14, to propose, run overnight and unattended): scan a set of large public Go projects with `--download-dependencies` from a cold and a warm cache; chaos cases: network cut during download, truncated cache files, `go.sum` mismatch, slow proxy. Expected duration to be written in the lab plan; reported the next morning.

Coverage (rule 15): each new package at 80% or more.

## 7. Implementation order

1. Write the tests of section 6 and the fixtures (`testdata/gomod/...`).
2. `pkg/scanners/gomodules` and its binary; wire the build.
3. `internal/godeps` (environment, resolver, budget).
4. Engine integration and flags.
5. Documentation, `NOTICE.md`.
6. Pre-commit gates: `go test ./...`, `make secrets`, `make vuln`, lint; compliance audit against this spec.

## Verification

`go test -race ./...`; end to end with the built binary on a fixture project: `diraq scan --scan-dependencies --plugin-dir bin/plugins testdata/gomod/app` (offline, fixture cache) and with `--download-dependencies` against the fixture proxy; validate the CBOM with the embedded CycloneDX 1.7 schema; confirm `git status` shows the fixture `go.mod`/`go.sum` unchanged.
