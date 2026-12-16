# Backlog

Items to analyse. None has an approved fix yet. Open audit findings are tracked in [diraq-audit.md](diraq-audit.md).

## B1. Plugin values reach the CBOM without schema checks

- **Where:** `internal/cbom/builder.go`, `buildAlgorithmProps`, `buildProtocolProps`, `buildMaterialProps` and `mergeComponent`.
- **Problem:** some enum values are copied as the plugin sends them. A third-party plugin that sends a value outside the CycloneDX 1.7 enum produces an invalid CBOM, and the scan still exits 0. `primitive` and `executionEnvironment` are normalized (audit finding 14); `implementationPlatform`, `cryptoFunctions` and the protocol `type` are not.
- **Status:** all three reproduced with a validation failure. The key `state` of related material is copied too; not tested.
- **To decide:** map unknown values to `other` or `unknown`, drop them, or reject the finding.

## B2. Component name can depend on the order of findings

- **Where:** `internal/cbom/builder.go`, `newComponent` and `mergeComponent`.
- **Problem:** a finding without a name gives the component its `bom-ref` as name. A later named finding replaces it only if its name sorts before the `bom-ref`, so the result depends on which finding comes first.
- **Status:** found by reading the code, not reproduced. No bundled scanner is known to emit a nameless finding.
- **To decide:** whether a real name should always replace the placeholder.

## B3. A plugin response can exceed the gRPC message ceiling

- **Where:** `pkg/pluginapi/plugin.go`, `MaxMessageSize` (256 MiB).
- **Problem:** `--max-file-size` limits what the host sends, not what the plugin returns. A file within the limit can produce a larger response; the call fails with `ResourceExhausted`, the file is missing from the CBOM, and without `--fail-on-error` the scan exits 0.
- **Status:** reproduced with a synthetic 60 MiB state of 500,202 minimal KMS keys (272 MB response). Real states carry more attributes per resource, so their ratio should be lower; not measured.
- **To decide:** stream or split responses, cap the findings per file with a diagnostic, or only document the limit.

## B4. Python module scanner misses some cipher APIs

- **Where:** `pkg/scanners/ansible/config_python.go`, `rePyCipher`.
- **Problem:** `TripleDES`, `PKCS1_OAEP`, `PKCS1_v1_5` and `pss.new` are not detected. Such a module has no finding for them.
- **Status:** reproduced on sample lines.
- **To decide:** which `cryptography` and `Crypto` APIs the lexical scanner should cover.
