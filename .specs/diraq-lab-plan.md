# Diraq v0.1.0 — Overnight Soak, Stress, and Chaos Lab Plan

- **Specification:** `.specs/diraq-spec.md`
- **Status:** Proposed (scheduled for unattended overnight execution — **never run during working hours**)
- **Estimated Total Duration:** ~7 hours (unattended)
- **Target Host:** Dedicated Linux lab host/VM (`>= 8 vCPU`, `16 GiB RAM`, `40 GiB` free disk)

---

## 1. Objectives

Validate Diraq under realistic, large-scale, and adversarial conditions before tagging `v0.1.0`:
1. **Scale & Throughput:** Scan a ~100,000+ file multi-language corpus covering Terraform HCL, Terraform/OpenTofu plans and states, Ansible collections/playbooks, and Go repositories with bounded RSS memory and zero crashes.
2. **Chaos Resilience:** Inject random plugin `SIGKILL` crashes, transient hangs, corrupted UTF-8, oversized files (`> 16 MiB`), deep JSON (`> 64` levels), YAML alias bombs, and symlink loops; confirm deterministic recovery, clean diagnostics, and zero leaked child processes or goroutines.
3. **Zero Secret Leakage Under Load:** Seed synthetic RSA/ECDSA/OpenSSH private keys and Ansible Vault blobs across thousands of files and assert zero occurrences of any sentinel substring in output CBOMs or logs.
4. **Extended Fuzzing:** Run 30-minute fuzz campaigns per fuzz target (3 hours total across all 6 fuzzers).

---

## 2. Lab Corpus Setup (~20 minutes)

Clone pinned shallow snapshots into `/var/tmp/diraq-lab/corpus/`:
- **Terraform HCL:** AWS/Azure/GCP Terraform provider examples and public Terraform registry modules (`terraform-aws-vpc`, `terraform-aws-eks`, `terraform-aws-kms`, `terraform-google-kms`).
- **Terraform Plans & States:** Generate synthetic plans (`tofu show -json`) and state v4 files containing programmatically generated throwaway ECDSA/RSA certificates and private keys (with known sentinel strings recorded in `/var/tmp/diraq-lab/sentinels.txt`).
- **Ansible:** `community.crypto`, `ansible.posix`, `amazon.aws` collections plus synthetic Vault 1.1/1.2 files and custom Python modules.
- **Go:** Go standard library `src/crypto/`, `golang.org/x/crypto`, and Diraq's own repository.
- **Adversarial Suite:**
  - 100 MB sparse text file (exceeds `--max-file-size`)
  - 128-level nested JSON file (triggers `JSON_MAX_DEPTH`)
  - 500-alias YAML file (triggers `YAML_ALIAS_LIMIT`)
  - Circular directory symlinks and symlinks pointing to `/etc/passwd`
  - Binary ELF and random invalid UTF-8 files with `.tf`, `.json`, `.yml`, `.go` extensions

---

## 3. Campaign Stages

| Stage | Duration | Activity | Pass Criteria |
| --- | --- | --- | --- |
| **Stage 1 — Baseline Corpus Scan** | ~30 min | Run `diraq scan --plugin-dir bin/plugins --deterministic --concurrency 8` twice across the full corpus | Exit code `0`, both CBOMs byte-for-byte identical, valid against `bom-1.7.schema.json`, peak RSS `< 2 GiB`, zero sentinels in CBOM/logs |
| **Stage 2 — Chaos Monkey Soak** | ~90 min | Loop `diraq scan` while a sidecar chaos script randomly sends `SIGKILL` to one `diraq-scanner-*` PID every 20–45 s and verifies restart (`maxRestarts=1`) and graceful failure (`--fail-on-error` vs best-effort) | Zero host panics, zero zombie/orphan `diraq-scanner-*` processes after each run, valid CBOM emitted on best-effort runs |
| **Stage 3 — Extended Fuzzing** | ~180 min | Run `make fuzz FUZZTIME=30m` sequentially across all 6 fuzz targets (`FuzzRedactionFilter`, `FuzzTerraformHCLScan`, `FuzzTerraformPlanScan`, `FuzzTerraformStateScan`, `FuzzAnsibleScan`, `FuzzGoScan`) | Zero crashes, zero panics, zero leaked private-key headers in `FuzzRedactionFilter` |
| **Stage 5 — Go Dependencies (`--scan-dependencies`, `--download-dependencies`)** | ~120 min | Scan 10 pinned public Go projects (e.g. `kubernetes/kubernetes`, `hashicorp/terraform`, `caddyserver/caddy`, `prometheus/prometheus`, `golang/go/src/cmd`, Diraq itself) with `--scan-dependencies` from a warm and from a cold module cache, and with `--download-dependencies` from a cold cache against the public proxy; then repeat from a cold cache with chaos: network cut during the download (`iptables` drop for 60 s), truncated files in the module cache, a `go.sum` line edited to a wrong hash, a throttled proxy (`tc` 50 kbit/s), `--dependency-budget 64MiB` and `--timeout 60s` | Exit code `0` except for the injected faults, which give a diagnostic and never a crash; every dependency finding carries `diraq:scope=dependency`; warm and cold runs give identical CBOMs for the same modules; `go.mod`/`go.sum` of each project unchanged (`git status`); no `go`, `go-build` or `git` process left over (`pgrep`); no path of the module cache in any CBOM (sentinel grep); peak RSS bounded |
| **Stage 4 — Benchmark Regression** | ~15 min | Run `go test -run '^$' -bench=. -benchmem -count=5 ./...` | Compare against M4 baseline (`Builder50k < 150 ms`, gRPC IPC overhead `< 120 µs/file`; `BenchmarkResolve500Packages` about 50 ms) |

---

## 4. Morning Report Artifacts

At completion, the overnight runner collects a summary report in `/var/tmp/diraq-lab/report.md`:
- Corpus file count, total bytes scanned, elapsed wall time, peak RSS, and CBOM component/occurrence totals.
- `cbomtest.ValidateJSON` verification result for every produced CBOM.
- Sentinel grep verification (`0` hits required).
- Chaos injection count, restarts observed, and post-run `pgrep -a diraq-scanner` check (must be empty).
- Fuzz execution counts and any new interesting corpus entries.
- Benchmark comparison table (`benchstat`).
