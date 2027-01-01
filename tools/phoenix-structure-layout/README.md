# Phoenix Kernel Structure Layout Extractor

Extracts structure/class/union size, alignment, and field-offset evidence from a supplied Clang record-layout dump. Output uses the shared Phoenix XNU Interface Inventory schema and can be passed to the XNU Interface Inventory Comparator.

## Usage

Generate a layout dump with a suitable Clang build and exact target/compiler flags, then run:

```bash
python3 tools/phoenix-structure-layout/phoenix_structure_layout.py \
  --role a9_target \
  --artifact "verified A9 XNU source build and compiler configuration" \
  --layout-dump ./record-layouts.txt \
  --output a9-structure-inventory.json
```

Use `a8_kernel_donor` or `a13_userspace_donor` for donor reports. Keep compiler version, target triple, flags, source revision, and preprocessing configuration alongside the report.

## Evidence interpretation

The extractor records byte offsets, bitfield ranges when present, record size, and alignment exactly as represented in the dump. The comparator can then identify differences in supplied size/field metadata.

## Limitations

The tool does not compile source, generate layout dumps, verify firmware provenance, reconstruct nested type graphs, or infer missing structures. Layouts are compiler- and configuration-dependent. Matching layouts do not establish semantic or ABI compatibility; differences may also result from different compiler flags or preprocessing rather than platform differences.
