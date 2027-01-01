# Phoenix Component Payload Fingerprint Comparator

Compares three JSON reports produced by the Phoenix Component Payload Fingerprinter: A8 AudioOS donor, A9 target, and A13 iOS donor. It compares raw ZIP-reader byte fingerprints for matching component keys and reports the three pairwise relationships.

## Usage

```bash
python3 tools/phoenix-component-fingerprint-comparator/phoenix_component_fingerprint_comparator.py \
  --a8 reports/a8-fingerprints.json \
  --a9 reports/a9-fingerprints.json \
  --a13 reports/a13-fingerprints.json \
  --out reports/component-fingerprint-comparison.json
```

Each input must be a JSON report from Phoenix Component Payload Fingerprinter. Reports are labelled by role at the command line; verify each report belongs to the intended IPSW before comparison.

## Output

The report contains A8↔A9, A8↔A13, and A13↔A9 comparisons. Per component, it distinguishes identical raw member bytes, different raw member bytes, components present on only one side, and components that could not be compared because a fingerprint failed or was incomplete.

The A8 AudioOS and A13 iOS ProductVersion values are checked separately for exact equality, including patch version. ProductBuildVersion and BuildIdentity index remain independent metadata.

## Interpretation and limits

- Hash equality compares SHA-256 and uncompressed byte size in the same raw ZIP-reader byte domain used by the upstream fingerprinter.
- Different hashes mean the raw byte streams differ; they do not establish semantic incompatibility.
- Identical hashes mean raw byte identity only; they do not establish ABI compatibility, signature validity, loadability, or runtime suitability.
- BuildIdentity indices are not assumed to correspond across platforms.
- The tool does not reopen IPSWs, decode IMG4, decrypt, patch, sign, execute, restore, or issue a compatibility/bootability verdict.
- Encrypted or wrapped payloads may remain opaque.

Read-only report comparison. Use exact-build provenance and the underlying firmware evidence before drawing engineering conclusions.
