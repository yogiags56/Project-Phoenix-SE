# Phoenix Kernel Donor Analyzer

Read-only three-platform comparison of existing Phoenix JSON reports. Python 3.10+, standard library only.

## Inputs

The analyzer requires nine reports:

- A9 target: Mach-O, Kernel Collection, and kext reports.
- A8 HomePod kernel research donor: Mach-O, Kernel Collection, and kext reports.
- A13 iPhone SE (2020) userspace research donor: Mach-O, Kernel Collection, and kext reports.

The AudioOS/iOS donor version equality rule is enforced separately by [Phoenix Three-Platform Compatibility Inventory](../phoenix-three-platform/README.md). Run that check as part of the same research session.

## Run

```sh
python3 tools/phoenix-kernel-donor/phoenix_kernel_donor.py \
  --target-a9-macho reports/a9/macho.json \
  --target-a9-kc reports/a9/kc.json \
  --target-a9-kext reports/a9/kext.json \
  --donor-kernel-a8-macho reports/a8/macho.json \
  --donor-kernel-a8-kc reports/a8/kc.json \
  --donor-kernel-a8-kext reports/a8/kext.json \
  --donor-userspace-a13-macho reports/a13/macho.json \
  --donor-userspace-a13-kc reports/a13/kc.json \
  --donor-userspace-a13-kext reports/a13/kext.json \
  --out reports/phoenix-kernel-donor-analysis.json
```

## What is compared

- Mach-O CPU type/subtype tuples.
- Kernel Collection container and embedded-image CPU type/subtype tuples.
- Mach-O load-command name sets, UUID equality where available, and symbol-name overlap counts.
- Kext bundle identifier sets and declared dependency-edge overlap.

Three pairings are reported: A8-to-A9, A8-to-A13, and A13-to-A9. This helps separate kernel-donor evidence from userspace-donor evidence rather than collapsing them into one score.

## Interpretation

This tool intentionally emits a descriptive analysis, not a compatibility score or pass/fail result. Shared architecture, symbols, load commands, or bundle identifiers are leads for deeper investigation only. A missing comparison field is not automatically a mismatch.

## Limitations and safety

- It consumes report JSON only; it does not open or extract IPSWs.
- It does not prove ABI, kernel API, symbol binding, driver loadability, board support, or runtime behavior.
- It does not decode chained fixups, exports tries, signatures, entitlements, DeviceTree semantics, PMU, SEP, baseband, Cryptex, or restore dependencies.
- No firmware is modified, decrypted, patched, signed, executed, or restored.
- Keep proprietary firmware and extracted binaries local. Never commit private keys, ECIDs, serial numbers, or personalized tickets.
