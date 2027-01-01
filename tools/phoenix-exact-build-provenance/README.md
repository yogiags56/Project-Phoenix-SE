# Phoenix Exact Build Provenance Validator

Validates the A8/A9/A13 release identity fields in three JSON reports produced by Phoenix IPSW Evidence Inspector.

## Usage

```bash
python3 tools/phoenix-exact-build-provenance/phoenix_exact_build_provenance.py \
  --target-a9 ./a9-inspector.json \
  --donor-audioos-a8 ./homepod-audioos-inspector.json \
  --donor-ios-a13 ./iphone-se-2020-ios-inspector.json \
  --out ./phoenix-exact-build-provenance.json
```

## Checks

- Requires the exact Phoenix IPSW Evidence Inspector report identity.
- Requires valid 64-character SHA-256 values for the IPSW and uncompressed kernelcache member.
- Requires BuildManifest ProductVersion and ProductBuildVersion.
- Enforces exact equality of A8 AudioOS and A13 iOS ProductVersion strings, including patch version.
- Checks that the A9 target report lists `iPhone8,4` in supported product types.
- Reports missing BuildManifest byte hashes as incomplete provenance; does not invent them.

## Important interpretation

A9 target version/build are independent and need not match donor versions. Donor build numbers, ProductTypes, board identities, and IPSW hashes are also independent.

A successful result validates consistency of the supplied inspector reports, not Apple signature authenticity, actual IPSW/report correspondence, or kernel/userspace compatibility. The inspector currently does not emit a BuildManifest byte hash, so this validator explicitly records that gap.
