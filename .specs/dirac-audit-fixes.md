# Plan: fix the audit findings

Status: **approved** 2026-12-14, with the three proposals below. Base: commit `92cbdbc`.

Goal: a scan never looks complete when it is not, never mixes projects, and never
writes a value marked secret.

## Rules for every step

- Write the failing test first, then the fix.
- One commit per step; `make check` passes at each commit.
- Before each push: `make vuln` and `make secrets`.
- Touched code ends at 80% coverage or more.
- Update `dirac-spec.md`, `docs/manual.adoc` and `README.md` in the commit that changes behaviour.
- No backward compatibility is needed (pre-1.0).

## Phase 1: incomplete results that look complete

| Step | Findings | Change | Test |
|------|----------|--------|------|
| 1.1 | 1, 8 | `engine.Run`: workers store each outcome at its job index, replacing the outcome channel. After `wg.Wait()`, return an error if `ctx.Err() != nil`; write no CBOM; exit 1. The fixed order also makes `--deterministic` stable. | A fake scanner that blocks, with a cancelled context, gives an error. Outcomes finishing in reverse order give identical bytes. |
| 1.2 | 2, 9 | Parse errors and limit hits become `SEVERITY_ERROR` diagnostics in the plugins. The engine counts a file as errored on a read, match or scan failure, or on such a diagnostic, and logs every diagnostic. `--fail-on-error` acts on the count. `files-scanned` counts distinct files sent to a plugin. | A broken `.tf` gives `files-errored=1` and a non-zero exit with `--fail-on-error`. One `.tf` and three `.txt` files give `files-scanned=1`. |
| 1.3 | 3 | For `.json` and `.tfstate` candidates, the match request carries the whole file (already limited by `--max-file-size`, below the 64 MiB gRPC limit) instead of 8 KiB. | A state file with more than 8 KiB of `outputs` before `resources` is found; the same for a plan with large `variables`. |
| 1.4 | 4 | `.gitignore`: keep `!` lines (last matching pattern wins) and anchor patterns that start with `/`. No new dependency. Nested `.gitignore` files stay out of scope, and the manual says so. | Table test for `*` with `!*.tf`, `!*/`, `/bin` and `bin/`. |

## Phase 2: wrong or leaked content

| Step | Findings | Change | Test |
|------|----------|--------|------|
| 2.1 | 5 | Group context files by real folder. With more than one target, prefix each location with the target's base name, adding `-2`, `-3` for duplicates. | Two targets: variables of one never resolve in the other; locations name the target. |
| 2.2 | 6, 15 | `sanitizeMap` also walks lists against `after_sensitive`. One list of secret names, in `internal/redaction`; `terraformcommon.IsSensitiveAttr` calls it. | A sensitive `subject[0].common_name` is absent from the output; `pfx` and `vault_ciphertext` are redacted by both paths. |

## Phase 3: remaining items

| Step | Findings | Change | Test |
|------|----------|--------|------|
| 3.1 | 10 | Make each plugin directory absolute in `Discover`. | `--plugin-dir .` verifies the plugins. |
| 3.2 | 7 | Python scanner: read the call up to its closing parenthesis (at most 10 lines). Without a literal size, report `RSA` with no size and medium confidence. | Multi-line call gives RSA-4096; variable size gives no size. |
| 3.3 | 14 | Go scanner: resolve calls from dot imports, only for names not declared in the file. | `import . "crypto/md5"` with `New()` is found; a local `New` is not. |
| 3.4 | 11 | Send as Go context only sibling files that contain `const`. Add a benchmark with 1000 files in one folder. If it stays quadratic in practice, cache parsed constants in the plugin in a later change. | The existing constant tests pass; the benchmark is recorded before and after. |
| 3.5 | 12, 13 | GoReleaser builds the manual and attaches the PDF (release, archives, packages), and `aldvs` is installed in the release workflow. `make release` depends on `test`. | `make snapshot` produces the PDF in every package. |
| 3.6 | 16, 17 | Delete `ManagedPluginAdapter`; keep one curve-size function. | Existing tests. |

## Threat model

| Threat | Step | Mitigation |
|--------|------|------------|
| A secret marked sensitive reaches the CBOM | 2.2 | Lists are filtered too; one shared name list. |
| A crafted file hides crypto from the inventory | 1.2, 1.3, 1.4 | Failures are counted and logged; matching sees the whole file. |
| Larger match requests exhaust memory | 1.3 | Routing handles one file at a time, within `--max-file-size`. |
| A crafted `.gitignore` pulls in unwanted files | 1.4 | It can only affect files under the target; symlink and size guards are unchanged. |

## Acceptance

- Every reproduction of the audit now gives the correct result.
- `make check`, `make vuln`, `make secrets`, `make snapshot` and all pull request checks pass.
- A fuzz target for the `.gitignore` matcher runs for 30 seconds without failure.

## Decisions to confirm

1. On timeout: write no CBOM (proposed), or write a partial one marked incomplete and exit non-zero.
2. Dot imports: implement (proposed), or remove the claim from the spec.
3. Delivery: a new branch after PR #1 is merged (proposed), or more commits on PR #1.
