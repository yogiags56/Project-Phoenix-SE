# Phoenix XNU Source Interface Extractor

Creates a normalized Phoenix XNU Interface Inventory from explicitly supplied text exports.

## Supported inputs

- XNU `bsd/kern/syscalls.master`: conservatively extracts syscall number and function name from recognized C declarations. Unrecognized numbered records are retained in diagnostics.
- A plain-text global symbol listing: accepts one symbol per line or common `nm` output and records symbol names.

MIG routine IDs and kernel structure layouts are not inferred. Those arrays remain empty and the coverage fields say they were not extracted.

## Usage

```bash
python3 tools/phoenix-xnu-source-extractor/phoenix_xnu_source_extractor.py \
  --role a9_target \
  --artifact "locally verified A9 XNU source/export set" \
  --syscalls-master ./syscalls.master \
  --kpi-symbols ./kernel-global-symbols.txt \
  --output a9-xnu-inventory.json
```

Choose `a9_target`, `a8_kernel_donor`, or `a13_userspace_donor` as appropriate. The generated JSON uses the Phoenix XNU Interface Inventory schema accepted by the comparator.

## Provenance

SHA-256 is recorded for each supplied text file and combined into a deterministic source digest. The artifact label is supplied by the researcher and is not independently authenticated. XNU version, build, and kernel UUID remain null until independently verified.

## Limitations

This is text-only extraction. It does not download source, inspect IPSW/kernelcache binaries, resolve KPI providers, infer MIG IDs or structure layouts, or validate ABI/runtime compatibility. Empty collections do not prove that an interface is absent.
