# Phoenix ARM64 Kernel Feature Analyzer

Conservative scanner for textual AArch64 disassembly and explicit CPU feature profiles. Python 3.10+, standard library only.

## Purpose

The analyzer looks for selected instruction mnemonic families that may imply optional architectural extensions. It compares those observations against a researcher-supplied CPU profile whose feature states are `supported`, `unsupported`, or `unknown`.

It deliberately does not infer Apple A9 feature support from the device name. The included A9 profile is a template with all feature states set to `unknown`.

## Run

```sh
python3 tools/phoenix-arm64-feature/phoenix_arm64_feature.py \
  disassembly/kernel-candidate.txt \
  --cpu-profile profiles/iphone-se-a9-arm64-features.template.json \
  --label audioos-a8-kernel-candidate \
  --out reports/a8-kernel-feature-scan.json
```

Create a separate profile for each platform being assessed. Do not reuse an A9 profile as evidence for A8 or A13.

## Recognized instruction families

The initial conservative rules cover selected mnemonic families associated with SVE/SVE2, SME, BTI, Pointer Authentication, LSE atomics, CRC32, and cryptographic extensions. The list is intentionally incomplete.

## Interpretation

- `potential_hard_blocker`: the supplied profile says a recognized feature is unsupported. Confirm the instruction is reachable before treating it as a blocker.
- `requires_evidence`: the profile is unknown or has no entry for the feature.
- `no_flag_from_declared_profile`: the supplied profile says supported; this is not proof of system-level compatibility.
- Unclassified instructions remain visible and must not be treated as baseline-safe.

## Limitations

This is a mnemonic scanner, not a complete AArch64 decoder, binary disassembler, CPU feature probe, emulator, or control-flow analyzer. Alias spellings, directives, pseudo-instructions, and unfamiliar disassembler syntax may be missed. A full audit requires complete disassembly, validated feature documentation, and reachability analysis.

No firmware is modified, patched, signed, executed, or restored. Keep proprietary firmware and extracted binaries local.
