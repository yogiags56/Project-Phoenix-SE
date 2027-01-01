# Phoenix BuildIdentity Selector

Filters BuildIdentity metadata from a JSON report produced by the enhanced Phoenix IPSW Evidence Inspector.

## Usage

```bash
python3 tools/phoenix-build-identity-selector/phoenix_build_identity_selector.py \
  --report ./inspector-report.json \
  --product-type iPhone8,4 \
  --board-config n69ap \
  --device-class n69 \
  --variant Customer \
  --require-component KernelCache \
  --out ./build-identity-selection.json
```

All filters are optional except `--report`. Repeat `--require-component` to require multiple manifest component names. Use values copied from the exact report; do not guess BoardConfig, DeviceClass, Variant, or component names.

## Status

- `single_candidate`: exactly one identity matched the supplied metadata filters.
- `ambiguous_multiple_candidates`: more than one identity matched.
- `no_candidate`: none matched, or an explicitly requested ProductType was not listed globally.

A single candidate is not a restore or compatibility verdict. ProductType is a global SupportedProductTypes assertion, while BoardConfig, DeviceClass, Variant, and RestoreBehavior are matched against each BuildIdentity's Info dictionary.

## Limits

This tool does not inspect devices, ECIDs, TSS tickets, signatures, personalization, payload validity, or restore behavior. It does not modify firmware. Candidate selection must be independently reviewed against the exact device and intended research scope.
