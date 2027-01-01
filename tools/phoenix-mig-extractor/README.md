# Phoenix MIG Definition Extractor

Extracts a narrow MIG interface inventory from one researcher-supplied `.defs` file and writes the shared Phoenix XNU Interface Inventory JSON format.

## Usage

```bash
python3 tools/phoenix-mig-extractor/phoenix_mig_extractor.py \
  --role a9_target \
  --artifact "verified A9 XNU source set" \
  --defs ./example.defs \
  --output a9-mig-inventory.json
```

Use `a9_target`, `a8_kernel_donor`, or `a13_userspace_donor` for the corresponding platform. One subsystem per file is supported.

## ID handling

The extractor reads a `subsystem NAME BASE;` declaration and recognizes `routine`, `simpleroutine`, `procedure`, `function`, and explicit `skip` slots. It calculates candidate IDs from declaration order. These are **not compiler-confirmed IDs**: conditional preprocessing, included definitions, macros, and grammar variants can change the effective interface. Confirm IDs against compiler-generated MIG headers or dispatch tables before using them as evidence.

## Limits

This is a text parser, not a MIG compiler. It does not evaluate preprocessor conditions, expand macros, resolve includes, inspect kernel binaries, or establish runtime compatibility. It supports one subsystem declaration per input file and records only the recognized routine declarations.
