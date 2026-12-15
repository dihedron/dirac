# AGENTS.md - Project Guidelines

## Build, Test, and Lint Commands
* **Run Tests:** `go test -v ./...`
* **Run Specific Test:** `go test -v ./internal/cbom -run TestBuilder`
* **Build Binary & Plugins:** `make`
* **Release:** `make release-[major|minor|patch]` depending on whether we are increasing the major, minor or revision level in semantic versioning (e.g. v1.2.3)
* **Other arguments:** run `make help` to get a list of available command line switches.

## Spec-Driven Development (SDD) Workflow
1. **Never code blind:** All new features or non-trivial bug fixes must have an approved specification file in the `.specs/` directory before writing implementation code.
2. **Plan first:** Always use `/plan` mode to review requirements against the codebase before editing files.
3. **Threat Model:** Whenever developing a complex solution, check that there is a Threat Model in the spec, ask for one otherwise, and take it into account when designing the solution itself and writing the code.
4. **Test-Driven Implementation:** Write unit or integration tests matching the acceptance criteria in the spec *before* writing the implementation code.
5. **Compliance Audit:** Before finishing a task, verify that the implementation matches the API contracts, data models, and edge cases defined in the active spec.
6. **No Secrets in Commits:** Before committing anything, check with all available local tools (e.g. gitleaks, trufflehog) that no secrets are in the sources being committed.
7. **No vulnerable dependencies in Commits:** Before committing, run govulncheck and check that there are no vulnerable dependencies in `go.mod`.
8. **No unneeded backward compatibility:** Backward compatibility is not necessary (and should be avoided if it complicates code, introduces warts or hinders comprehension of the design and the code) until a product's major version (e.g. v1.0.0) is released, and even then it may be worth evaluating costs and benefits of keeping the product backward-compatible versus bumping the product's major version. Always ask for the user's choice unless the decision is trivial.
9. **Fuzzy Testing and Benchmarking:** Propose fuzzy testing and benchmarking when reasonable.
10. **Lab Testing:** Whenever applicable, propose to set up a lab environment to cover complex integration scenarios; don't shy away from proposing more coverage scenarios, including lengthy stress tests and chaos monkey to check for correctness under random conditions (e.g. race conditions, malfunctions), whenever reasonable.
11. **Up-to-date Documentation:** Always keep documentation up to date and aligned with the code and the product behaviour.
12. **Publish Documentation:** Always produce and attach to the release a single Manual, in PDF format using `aldvs`, that covers setup, operation, architecture and design, and the library (one document, not one per audience); when diagrams and tables do not fit a page in portrait mode, use the landscape orientation for that page.
13. **Sane Commits:** run `go test ./...` before every commit and check that everything is still sane.
14. **Overnight Runs:** Any run that takes hours (soak and chaos runs, full lab rebuilds, release-run campaigns) is written up as a plan and run in an overnight, unattended session, never started in the middle of a working day: propose it, say how long it takes, and report the outcome in the morning.
15. **Coverage:** The target is 80% statement coverage. Reach it progressively: every piece of code a change touches or adds ends at 80% or more (Codecov enforces it on the patch); the rest is backlog, and the project figure only rises.

## Coding Style & Architecture Standards
* **Language/Framework:** Go (Golang), standard library first; propose additional libraries where applicable. No cgo (`CGO_ENABLED=0`).
* **Error Handling:** Never swallow errors. Wrap errors using `fmt.Errorf("context: %w", err)` and never panic on data the caller supplies: return an error. Log errors where they occur using `log/slog`; a library takes its logger from the caller and keeps no global.
* **Concurrency:** Use explicit context propagation (`context.Context`) across all RPC calls, file scans, and background worker goroutines.
* **Logging:** Use structured logging (with `log/slog`) with contextual keys (`plugin_id`, `path`, `scanner`). Never log raw secrets, tokens, private keys, or PII.

## Project Structure Overview
One module with the cryptographic asset scanner host CLI (`diraq`), the public plugin SDK (`pkg/pluginapi`), and six external `go-plugin` scanner binaries (`.specs/diraq-spec.md`).
* `.specs/` — Approved design specifications (`diraq-spec.md`) and implementation plans (`diraq-plan.md`).
* `proto/diraq/scanner/v1/` — Versioned gRPC/Protobuf plugin contract (`scanner.proto`).
* `pkg/pluginapi/` — Public Go SDK: generated Protobuf/gRPC stubs, `go-plugin` handshake, and `Serve()` helper.
* `pkg/scanners/` — Pure-Go scanner implementations (`terraformcommon`, `terraformhcl`, `terraformplan`, `terraformstate`, `ansible`, `golang`, `gomodules`).
* `cmd/diraq/` — Host CLI entry point (`main.go` and `cmd/diraq/command`).
* `cmd/diraq-scanner-*/` — Thin external `go-plugin` binaries wrapping `pkg/scanners/*`.
* `internal/command/` — CLI subcommands by object (`scan`, `plugin`, `completion`, `version`).
* `internal/cli/clitest/` — CLI test harness.
* `internal/engine/` — Safe directory walking, routing, context attachment, and concurrent orchestration.
* `internal/pluginhost/` — Plugin discovery, SHA-256 `SecureConfig` verification, `AutoMTLS`, env sanitization, and lifecycle management.
* `internal/cbom/` — CycloneDX 1.7 JSON builder, cryptography registry and deduplicator. `cbomtest/` holds the embedded schema validation, for tests only.
* `pkg/metadata/` — Build metadata injected at link time.
* `*.mk` — `help.mk`, `go.mk` and `release.mk` are shared with the sibling projects (keep them in sync); `Makefile` and `custom.mk` hold this project's settings and targets.
* `packaging/` — Packaging key and its creation script.
* `internal/redaction/` — Defense-in-depth scrubbing preventing private keys and secrets from entering CBOMs or logs.
* `docs/` — Single Manual sources rendered to PDF with `aldvs`.
* `testdata/` — Synthetic test fixtures (no real secrets or keys).
* `licenses/` & `NOTICE.md` — Third-party licence attributions; keep current whenever third-party code or schemas are added.

## Command line
This applies to any program under `cmd/` (`cmd/diraq` today). Commands live in `internal/command/<object>`, the root in `cmd/diraq/command`; tests use `internal/cli/clitest`.
Each application supports command line switches.
The command line arguments parsing is based on `github.com/jessevdk/go-flags`. Where applicable, the command line follows the simple convention:
```bash
$> diraq <object> <verb>
```
where the `<object>` is the type of resource to act upon and `<verb>` is the action (e.g. `diraq plugin list`, `diraq plugin info`, `diraq plugin verify`).
All applications provide a `version` command with a one-liner compact mode and a verbose mode (`-v`/`--verbose`) providing application name, version, git commit, build time, Go version, OS/arch, license, author, and packaging environment.
