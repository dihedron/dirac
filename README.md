# dirac

A cryptographic asset scanner: it reads Terraform/OpenTofu HCL, plans, and state, Ansible playbooks and modules, and Go source files with out-of-process scanner plugins and writes a CycloneDX 1.7 Cryptography Bill of Materials (CBOM).

## Build

```bash
make          # lint, then dirac and the plugins into bin/
make check    # lint and tests
make help     # every target
```

## Use

```bash
bin/dirac plugin list
bin/dirac scan PATH
bin/dirac version -v
source <(bin/dirac completion bash)
```

## Releasing

Once, create the packaging key and the repository secrets with `packaging/create-signing-key.sh`. Then `make release-patch` (or `-minor`, `-major`) tags the commit; the release workflow builds, signs and publishes it.

## License

[Apache License 2.0](LICENSE); third-party components are listed in [NOTICE.md](NOTICE.md).
