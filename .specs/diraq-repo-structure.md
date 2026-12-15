# Repository structure, build metadata and release pipeline

Aligns `diraq` with the layout shared by `aldvs`, `veho`, `ligo` and `drun`.

## Contract

- `help.mk`, `go.mk`, `release.mk` are copies of the shared files (keep them in sync); `Makefile` holds the settings, `custom.mk` the targets. `make` lints and builds into `bin/`.
- `pkg/metadata` replaces `internal/buildinfo`; values are injected with `-ldflags`. `diraq version` prints one line, `-v` the full list (supersedes `diraq-spec.md` §4.2 output format).
- `diraq completion <bash|zsh|fish|powershell>` prints a static completion script.
- GoReleaser builds Linux, Windows and macOS on amd64 and arm64. Archives hold `diraq` and `plugins/` with a `checksums.sha256` per platform; deb, rpm and apk put the plugins in `/usr/lib/diraq/plugins`, which `diraq` searches as `<exe dir>/../lib/diraq/plugins`.
- Workflows: `ci.yml`, `codeql.yml`, `release.yml` (on `v*` tags, signed with the GPG packaging key).

## Threat model

| Threat | Mitigation |
|--------|------------|
| Tampered plugin in an archive or package | Per-platform SHA-256 manifest, verified before exec; `checksums.txt` GPG-signed; packages signed |
| Compromised third-party action | Actions pinned by commit SHA; Dependabot updates them |
| Packaging key leak | Key only in repository secrets, removed from the runner after use; public half in `packaging/signing-key.asc`, checked against the signing key |
| New plugin search directory is attacker-writable | It is relative to the executable, and the existing permission and checksum checks apply |

## Not included

The release Manual (`diraq-plan.md` M4) and its `docs.yml` workflow; Windows MSI installers; man pages.
