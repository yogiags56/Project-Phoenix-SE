# A8/A13 Hybrid Donor Architecture (A9 Native Target)

**Status:** Proposed research architecture — not implemented or hardware-validated  
**Target:** iPhone SE (1st generation, iPhone8,4 / n69 / Apple A9)  
**Target baseline:** iOS 15.8.8  
**Proposed userspace donor:** iPhone SE (2nd generation, Apple A13), iOS 27.3  
**Proposed kernel research donor:** HomePod (1st generation, Apple A8), AudioOS 27.3  
**Donor release policy:** AudioOS and iOS donor versions must match exactly, including minor and patch versions (for example, AudioOS 27.3.1 paired with iOS 27.3.1).

> This document records a research hypothesis and a component-provenance plan. It does not establish that the named firmware builds exist, are obtainable, or are mutually compatible. Verify exact product identifiers, build numbers, manifests, architectures, and hashes from locally obtained firmware before treating any donor relationship as evidence.

## 1. Objective

Investigate whether selected components from the proposed AudioOS 27.3 and iOS 27.3 donor firmware can inform a native bring-up effort on the original iPhone SE. The target remains physical A9 hardware. The project does not define an emulator, virtual machine, or UI-only imitation as the intended result.

The proposed division of research responsibilities is:

- **HomePod Gen 1 / AudioOS 27.3:** a candidate source for studying XNU kernel implementation and low-level ARM64 platform code.
- **iPhone SE (2020) / iOS 27.3:** candidate source for studying newer iOS userspace, frameworks, services, and application environment.
- **iPhone SE (2016) / iOS 15.8.8:** target platform, firmware baseline, recovery reference, and source of device-specific hardware/boot evidence.

These are research roles, not a claim that donor binaries can be transplanted unchanged.

## 2. Architecture principle

The project should not assume a simple stack in which an A8 kernel can be dropped under an A13 iOS userspace. Treat the proposal as a set of compatibility investigations with explicit gates:

1. Establish exact firmware provenance and platform identities.
2. Determine whether the candidate kernel's architecture, XNU interfaces, configuration, and boot dependencies can be adapted to the A9 target.
3. Determine whether the newer userspace contains compatible ARM64 slices and can operate against the selected kernel and target hardware services.
4. Preserve or replace device-specific boot, DeviceTree, driver, firmware, SEP, baseband, and security dependencies only where evidence supports a valid approach.
5. Validate each subsystem on dedicated test hardware before claiming functionality.

## 2.1 Synchronized donor release policy

The two donor operating systems are a matched release pair:

- HomePod Gen 1 must use **AudioOS X.Y.Z**.
- iPhone SE (2020) must use **iOS X.Y.Z**.
- The complete public version string must match, including the patch component. For example, AudioOS 27.3.1 is paired with iOS 27.3.1, not iOS 27.3 or 27.4.

This is a project selection rule for donor acquisition and comparison. It does **not** mean the two products share a build number, build train, ProductType, manifest, kernel configuration, or binary set. Record each product's exact BuildVersion, BuildManifest identity, component hashes, and IPSW hash independently. If a matching release pair cannot be verified from actual firmware metadata, mark the pair unavailable/incomplete rather than silently substituting a different release.

## 3. Component ownership and provenance

| Area | Primary research source | Target-side requirement |
|---|---|---|
| XNU kernel code | AudioOS 27.3 candidate | A9-compatible kernel configuration, platform initialization, ABI and driver support must be demonstrated |
| Kernel extensions / DriverKit-related components | AudioOS 27.3 candidate, plus target firmware | Only components with matching hardware and verified dependencies are candidates |
| iOS frameworks and libraries | iOS 27.3 candidate | Verify ARM64 availability, ABI expectations, dependencies, and kernel interfaces |
| SpringBoard and system services | iOS 27.3 candidate | Verify launch, entitlement, service, and hardware-service dependencies |
| DeviceTree | iPhone SE 2016 firmware | Keep target-specific; compare structures and required nodes rather than transplanting donor trees |
| Boot chain and restore components | iPhone SE 2016 firmware | Must remain compatible with the A9 device's actual boot and restore chain |
| GPU, display, touch, audio, camera, wireless and sensors | iPhone SE 2016 firmware and verified A9-compatible sources | Require target-specific drivers, firmware, power sequencing, and service integration |
| SEP / Touch ID | Target device and firmware | Device-specific security processor compatibility must be assessed independently |
| Baseband and cellular stack | Target device and firmware | Preserve target modem pairing and firmware requirements; do not assume donor interchangeability |
| Power management | Target A9 platform evidence, with donor code as reference only | Validate PMU, thermal, battery, charging, and sleep/wake behavior |

## 4. Critical compatibility questions

### 4.1 A8 kernel candidate versus A9 target

The A8 and A9 are related 64-bit Apple SoCs, but that does not make their kernel binaries interchangeable. The following must be established from exact-build evidence:

- CPU subtype and kernel Mach-O architecture.
- XNU version, configuration, build flags, and supported kernel interfaces.
- Exception-level setup, memory map, MMU and page-table assumptions.
- Interrupt controller and interrupt routing.
- DeviceTree schema, required nodes, address ranges, and phandles.
- PMU, clock, reset, thermal, and power-management interfaces.
- Platform drivers and kernel-extension dependency closure.
- Boot arguments, trust/cache requirements, and kernel collection format.
- Any assumptions specific to HomePod hardware or audio platform initialization.

A HomePod kernel may contain useful source-level or binary-level research evidence while still being unusable as a target kernel. AudioOS is a distinct product platform; HomePod-specific drivers and initialization must not be treated as iPhone support.

### 4.2 A13 iOS userspace versus A9

The userspace donor is a newer iPhone build, but it targets a different SoC generation. Inspect:

- Whether each required executable and library has a usable ARM64 slice, not only ARM64e.
- Whether required frameworks assume newer CPU instructions or platform capabilities.
- dyld shared cache format, platform metadata, library validation, and dependency closure.
- launchd, XPC, launch services, trust caches, code-signing and entitlement requirements.
- Kernel syscall and KPI expectations.
- Cryptex and sealed-system-volume assumptions, where applicable to the exact release.
- Hardware service dependencies that have no matching A9 implementation.

Do not assume that copying SpringBoard or a framework is sufficient to make the system boot. Userspace startup depends on a coherent set of libraries, services, policy, entitlements, and kernel interfaces.

### 4.3 Security and boot chain

The A9 target's boot chain, secure boot policy, SEP, signing, restore behavior, and firmware personalization are independent compatibility gates. This architecture document does not propose bypassing security controls or modifying device security credentials. Any lawful research must preserve device-specific secrets and use a recoverable test setup.

## 5. Evidence workflow

Every donor or target artifact should be bound to an exact firmware identity.

Required metadata for each evidence set:

- Product type and hardware identifier.
- Marketing device name and board identifier, where known.
- OS version and build number.
- BuildManifest identity and relevant component identifiers.
- Artifact path, extraction method, byte size, and SHA-256.
- Mach-O / fileset architecture and file type, where applicable.
- Tool name, tool version, and analysis timestamp.
- Whether the result is observed, inferred, unknown, or hardware-validated.

Keep the three firmware roles separate in reports:

- `TARGET_A9`: iPhone SE 2016 / iOS 15.8.8.
- `DONOR_KERNEL_A8`: HomePod Gen 1 / AudioOS 27.
- `DONOR_USERSPACE_A13`: iPhone SE 2020 / iOS 27.3.

Do not merge reports from different builds or silently substitute a nearby firmware version. A changed build requires a new evidence set and fresh hashes.

## 6. Proposed bring-up gates

| Gate | Question | Exit evidence |
|---|---|---|
| G0 — Identity | Are all three firmware identities exact and reproducible? | BuildManifest records, component identifiers, hashes |
| G1 — Kernel feasibility | Is there a technically defensible A9 kernel path? | Architecture/configuration comparison, ABI and platform dependency report |
| G2 — Userspace feasibility | Can the selected userspace components execute on A9? | ARM64 slice inventory, dependency and ABI report |
| G3 — Platform services | Can essential target hardware services be supported? | Per-subsystem driver/firmware/service evidence |
| G4 — Boot integration | Is there a coherent and recoverable boot/restore plan? | Reviewed boot dependency map and recovery procedure |
| G5 — Hardware validation | Does the system actually boot and operate on the target? | Reproducible device logs and test records |

A gate must remain **Not assessed** until its exit evidence exists. Static inspection is not hardware validation.

## 7. Recommended next research tasks

1. Create a three-donor/target firmware identity manifest with exact product and build identifiers.
2. Run the existing Phoenix IPSW Evidence Inspector against locally available target and donor firmware.
3. Generate architecture and kernel collection inventories for the A9 target baseline and A8 candidate.
4. Compare kernel versions, fileset entries, kext inventories, and dependency graphs without assuming binary compatibility.
5. Inventory the iOS 27.3 userspace for ARM64 versus ARM64e slices and identify hard architecture blockers.
6. Extend the compatibility matrix with separate columns for target, kernel donor, and userspace donor evidence.
7. Publish a feasibility assessment before attempting any restore image or device modification.

## 8. Relationship to existing Phoenix research

This proposal extends the repository's existing research-first approach. Existing PMU, Kernel Collection, Mach-O, DeviceTree, A9 profile, and evidence-set tools should be reused where their input formats and assumptions apply. Existing iOS 16.1 reference work remains a separate reference implementation and must not be conflated with the proposed AudioOS 27 / iOS 27.3 donor model.

## 9. Non-claims and safety

- No iOS 27 port is currently claimed to boot or work on the iPhone SE 2016.
- No compatibility between AudioOS 27 kernel binaries and A9 hardware is established by this proposal.
- No compatibility between iOS 27.3 userspace and A9 is established by this proposal.
- No donor kernel, kernel extension, SEP, baseband, DeviceTree, or firmware component should be flashed merely because its architecture appears similar.
- Firmware experiments can erase data or make a device unusable. Use dedicated test hardware, preserve original evidence, and maintain a verified recovery path.

**Guiding principle:** treat the A8 kernel as a research candidate, the A13 iOS build as a userspace research candidate, and the A9 iPhone SE as the only authoritative target for hardware compatibility.
