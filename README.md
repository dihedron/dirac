<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/common/artwork/logo-dark.svg">
    <img alt="diraq: a lowercase delta inside a capital Q" src="docs/common/artwork/logo.svg" width="220">
  </picture>
</p>

# diraq

A cryptographic asset scanner: it reads Terraform/OpenTofu HCL, plans, and state, Ansible playbooks and modules, and Go source files with out-of-process scanner plugins and writes a CycloneDX 1.7 Cryptography Bill of Materials (CBOM).

## Go dependencies

`diraq scan` lists the cryptographic modules a `go.mod` requires (the `go-modules` scanner). With `--scan-dependencies` it also scans the source of the Go packages the code imports, transitively, from `vendor/` or the module cache; `--download-dependencies` fetches the modules the cache lacks. Findings in dependencies carry `diraq:scope=dependency` and the module and version. See the Manual and `.specs/diraq-go-dependencies.md`.

## Build

```bash
make          # lint, then diraq and the plugins into bin/
make check    # lint and tests
make help     # every target
```

## Use

```bash
bin/diraq plugin list
bin/diraq scan PATH
bin/diraq version -v
source <(bin/diraq completion bash)
```

## Releasing

Once, create the packaging key and the repository secrets with `packaging/create-signing-key.sh`. Then `make release-patch` (or `-minor`, `-major`) tags the commit; the release workflow builds, signs and publishes it.

## License

[Apache License 2.0](LICENSE); third-party components are listed in [NOTICE.md](NOTICE.md).
