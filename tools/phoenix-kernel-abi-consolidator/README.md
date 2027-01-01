# Phoenix Kernel ABI Evidence Consolidator

Creates one provenance index for selected Phoenix research JSON reports. It records each report's tool identity, declared status, schema version, path, and SHA-256 of the exact JSON bytes.

It deliberately does **not** combine evidence into a compatibility score or verdict.

## Usage

```bash
python3 tools/phoenix-kernel-abi-consolidator/phoenix_kernel_abi_consolidator.py \
  --kernel-abi ./kernel-abi.json \
  --kernel-donor ./kernel-donor.json \
  --xnu-interfaces ./xnu-comparison.json \
  --three-platform ./three-platform.json \
  --inventory a9_target=./a9-xnu-inventory.json \
  --inventory a8_kernel_donor=./a8-xnu-inventory.json \
  --inventory a13_userspace_donor=./a13-xnu-inventory.json \
  --out ./phoenix-kernel-abi-consolidated.json
```

All report categories are optional, but at least one report must be supplied. `--inventory ROLE=PATH` may be repeated for the three supported roles. `--extra LABEL=PATH` can index other Phoenix JSON reports; their tool field is retained without an expected-tool constraint.

## Output

- Exact input report SHA-256, tool name, declared status, schema version, and path.
- Counts for syscall, KPI symbol, MIG routine, and structure arrays in XNU inventory reports.
- Presence flags for selected evidence categories.
- Explicitly missing platform inventory roles.

## Interpretation and limits

The output status is always `provenance_index_only`. It is not an ABI verdict, compatibility score, bootability prediction, or recommendation to combine donor components. The tool hashes report files; it does not authenticate their underlying firmware/source provenance. Missing reports and empty collections are unknown/incomplete evidence, not proof of absence.
