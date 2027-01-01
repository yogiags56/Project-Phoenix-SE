# Phoenix XNU Interface Inventory Comparator

A conservative offline comparator for normalized XNU interface inventories from:
- A9 target (iPhone SE 2016)
- A8 kernel research donor (HomePod Gen 1)
- A13 userspace research donor (iPhone SE 2020)

## Purpose

Compare researcher-supplied syscall identities, KPI symbol names, MIG routine identities, and structure metadata across all three platforms. It is intentionally a comparison stage, not a firmware extractor.

## Input format

Each input is UTF-8 JSON with this shape:

```json
{
  "schema_version": 1,
  "tool": "Phoenix XNU Interface Inventory",
  "role": "a9_target",
  "source": {
    "artifact": "locally verified artifact identifier",
    "sha256": "64-character SHA-256 of the source artifact",
    "extractor": "name/version of the extractor",
    "coverage": "describe exactly what was inspected"
  },
  "xnu": {
    "version": null,
    "build": null,
    "kernel_uuid": null
  },
  "syscalls": [],
  "kpi_symbols": [],
  "mig_routines": [],
  "structures": []
}
```

Use role values `a9_target`, `a8_kernel_donor`, and `a13_userspace_donor` respectively. Each collection is an array:
- `syscalls`: objects with `number` and `name`.
- `kpi_symbols`: objects with `name`.
- `mig_routines`: objects with `subsystem`, `routine_id`, and `name`.
- `structures`: objects with `name`, optional `size`, and optional `fields` (field metadata as extracted by the researcher).

Do not fill unknown values with guesses. The source SHA-256 must identify the actual source artifact, and `coverage` should state extraction limits.

## Usage

```bash
python3 tools/phoenix-xnu-interface/phoenix_xnu_interface.py \
  --a9 a9-xnu-inventory.json \
  --a8 a8-xnu-inventory.json \
  --a13 a13-xnu-inventory.json \
  --output xnu-interface-comparison.json
```

## Interpretation

The output is always `inventory_comparison_only`. Shared names or identifiers are leads for deeper research, not compatibility verdicts. Structure differences are reported only from supplied size/field metadata. A missing record can mean incomplete extraction, not necessarily that the interface is absent.

## Limitations

This tool does not parse kernel binaries or XNU source, extract syscall tables, resolve KPI providers, decode MIG definitions, infer structure layouts, inspect relocations, or validate runtime behavior. It does not establish ABI compatibility, bootability, or a working port. It performs no firmware modification or signing/boot-chain bypass.
