# Phoenix Component Payload Fingerprinter

Computes SHA-256 fingerprints for raw ZIP members referenced by a selected BuildIdentity in an IPSW. It reads the exact BuildManifest from the IPSW, selects one identity by its zero-based index, and hashes component payload bytes streamed from the archive.

## Usage

```bash
python3 tools/phoenix-component-fingerprinter/phoenix_component_fingerprinter.py \
  ./firmware.ipsw \
  --identity-index 0 \
  --component KernelCache \
  --component RestoreRamDisk \
  --out ./component-fingerprints.json
```

Omit `--component` to fingerprint all component keys in the selected BuildIdentity. Use component names exactly as they appear in that identity's `Manifest` dictionary. Confirm the identity index against the matching Phoenix IPSW Inspector report before running.

## Hash semantics

`sha256_zip_reader_bytes` is calculated over the uncompressed ZIP member stream. It is not necessarily a hash of a decoded IMG4 payload, decrypted binary, or executable image. The report also records the manifest's Digest presence and byte length, but does not claim that this value uses the same digest domain.

## Safety and limits

Read-only: no firmware modification, IMG4 decoding, decryption, signing, execution, or restore. Unsafe paths, missing members, and out-of-bounds sizes are reported without extraction. A matching hash proves exact byte equality only for the bytes hashed; it does not prove semantic equivalence, signature validity, ABI compatibility, or loadability.
