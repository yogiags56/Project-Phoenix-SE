# Phoenix BuildIdentity Cross-Platform Comparator

Compares BuildIdentity metadata and component-name inventories from three Phoenix IPSW Evidence Inspector reports: A9 target, A8 AudioOS donor, and A13 iOS donor.

## Usage

```bash
python3 tools/phoenix-buildidentity-cross-platform/phoenix_buildidentity_cross_platform.py \
  --target-a9 ./a9-inspector.json \
  --donor-audioos-a8 ./a8-audioos-inspector.json \
  --donor-ios-a13 ./a13-ios-inspector.json \
  --out ./phoenix-buildidentity-cross-platform.json
```

## Comparisons

All BuildIdentity pairs are compared for metadata equality (Variant, DeviceClass, BoardConfig, RestoreBehavior) and component-name overlap/differences. The tool compares A8↔A9, A8↔A13, and A13↔A9.

## Interpretation

This is a descriptive inventory comparison. It does not assert that two BuildIdentities are equivalent, and it does not identify a preferred identity. Component-name overlap does not establish payload equality, signature validity, dependency resolution, or runtime compatibility. ProductType remains a manifest-level SupportedProductTypes list because the current inspector does not associate it with each individual BuildIdentity.

## Limits

The comparator does not reopen IPSWs, compare component payload bytes, inspect signatures or tickets, or validate restore behavior. It does not establish that any donor component can run on A9. No firmware is modified.
