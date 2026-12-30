---
name: iot-firmware-security
description: "Invoke this skill for authorized IoT and embedded-device firmware security testing: firmware acquisition (OTA, vendor images, flash dump via UART/JTAG/SWD/SPI), extraction and unpacking, static analysis for secrets and crypto flaws, emulation, and hardware-interface attacks. Use whenever the target is an embedded device, router, camera, or its firmware image."
---

# IoT firmware security

Authorized engagements and owned/lab devices only, inside the written scope. **Writing or reflashing firmware, and physically attaching to UART/JTAG/SPI, is STATE-CHANGING and can brick hardware** — get explicit authorization and confirm who owns the device and accepts the risk. Dumping flash and static analysis are low-impact; active fault injection and reflashing are not. Keep a chain-of-custody and audit trail for every device and image.

## Scope and boundaries

- Confirm: which devices/models, whether physical teardown and chip-level access are allowed, whether reflashing is in scope, and whether the device may be left non-functional.
- Prefer non-destructive acquisition (vendor downloads, OTA capture) before opening the case. Chip-off and glitching are last resorts and need sign-off.
- Keep a golden backup of original firmware before any write. Label devices; never mix customer units with lab units.

## Workflow

1. **Acquire firmware.**
   - Vendor image / OTA: download from the vendor, or intercept the OTA update channel (proxy, DNS) where authorized.
   - On-device dump: identify flash (SPI NOR/NAND, eMMC), dump via `flashrom` + SPI clip (CH341A, bus pirate), or over UART/JTAG/SWD (`openocd`).
2. **Identify and extract.** `binwalk -Me image.bin` to carve filesystems; handle squashfs/jffs2/ubifs/cramfs with `unsquashfs`, `jefferson`, `ubi_reader`; use `firmware-mod-kit` for repack. Note bootloader (U-Boot) and partition layout.
3. **Static analysis.** Enumerate the extracted rootfs for: hardcoded credentials, API keys and certificates (`trufflehog`, `semgrep`, grep for `password=`, private keys), weak/backdoor accounts in `/etc/passwd`/`shadow`, outdated busybox/openssl/kernel, startup scripts and exposed services, and crypto misuse (static keys, ECB, home-rolled auth).
4. **Binary review.** Pull setuid and network-facing binaries into `ghidra`/`rea` for command-injection, buffer overflows and auth-bypass; cross-reference the `cve-research-fingerprint` skill for known-CVE versions.
5. **Emulation.** Emulate with `qemu-user`/`qemu-system` for the right arch, or full-system with FirmAE/Firmadyne/FAT (Firmware Analysis Toolkit) to run the web UI and fuzz it dynamically. Record network services that come up.
6. **Hardware interfaces.** Find UART (logic analyzer + `pulseview`, then `screen`/`picocom` at the detected baud), interrupt the bootloader for a root shell, and map JTAG/SWD (`JTAGulator`, `openocd`). Note any debug ports left enabled.
7. **Dynamic & update-security.** Test the device's web/app/API surface (hand off to web/API skills), signed-update enforcement (can you flash unsigned/downgraded firmware?), and secure-boot posture.

## Tooling

binwalk, firmware-mod-kit, unsquashfs, jefferson, ubi_reader, sasquatch; flashrom, CH341A/bus pirate, openocd, JTAGulator, logic analyzer + sigrok/pulseview, picocom/screen; qemu, FirmAE/Firmadyne/FAT; ghidra, radare2/rea, strings, trufflehog, semgrep; checksec, cwe_checker.

## Evidence and reporting

- Record per device: model, firmware version/hash, acquisition method, and a copy of the original image stored as evidence.
- For each finding: the exact file/binary/offset, the weakness (hardcoded cred, CVE, injection), reproduction, and portability (does the extracted key/cert work against other units or the cloud backend?). Give remediation (signed updates, secure boot, disabled debug ports, rotated per-device secrets).

## Safety / OPSEC

- Always back up before writing; keep a known-good recovery path (serial/JTAG reflash). Use ESD precautions and correct voltages (3.3V vs 1.8V flash).
- Store extracted firmware and secrets encrypted. If the device talks to a live cloud backend, keep testing within scope and do not pivot to production infrastructure without separate authorization.
