<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/common/artwork/logo-dark.svg">
    <img alt="diraq: a lowercase delta inside a capital Q" src="docs/common/artwork/logo.svg" width="220">
  </picture>
</p>

# diraq

A cryptographic asset scanner: it reads Terraform/OpenTofu HCL, plans, and state, Ansible playbooks and modules, and Go source files with out-of-process scanner plugins and writes a CycloneDX 1.7 Cryptography Bill of Materials (CBOM).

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
