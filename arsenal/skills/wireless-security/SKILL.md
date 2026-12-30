---
name: wireless-security
description: "Invoke this skill for authorized wireless security testing across Wi-Fi (WPA2/WPA3, PMKID, WPS, evil-twin/rogue-AP), Bluetooth Classic and BLE, RFID/NFC, and Zigbee/sub-GHz: discovery, capture, offline cracking, protocol abuse, and reporting. Use whenever the engagement scope includes radio interfaces, access points, wireless clients, contactless cards or IoT radios."
---

# Wireless security

Authorized engagements, labs and owned equipment only, inside the written scope. **Transmitting on RF is STATE-CHANGING and often regulated** — deauthentication, rogue/evil-twin APs, jamming, replay and active card writes need explicit authorization, a bounded channel/band, and awareness of local spectrum law (transmitting outside licensed/unlicensed allocations can be illegal). Prefer passive capture first. Keep a timestamped audit trail of every frame injected, AP stood up, and card written.

## Scope and boundaries

- Confirm in writing: SSIDs/BSSIDs in scope, physical area, bands/channels allowed, whether active injection (deauth, evil-twin) is permitted, and client-device handling (personal devices are usually out of scope).
- Passive reconnaissance and offline cracking of captured handshakes are low-impact. Active deauth, rogue APs, BLE writes, RFID cloning and sub-GHz replay are disruptive — gate each behind explicit sign-off.
- Never target networks or devices outside the scope, even if in range. Radio does not respect property lines; document your capture radius.

## Workflow

1. **Recon (passive).** Put the adapter in monitor mode (`airmon-ng start wlan0`), survey APs/clients and channels (`airodump-ng`), map BLE/Bluetooth devices (`bettercap`'s `ble.recon`, `hcitool`/`bluetoothctl`), and scan sub-GHz/Zigbee with SDR.
2. **Target selection.** Record BSSID, channel, encryption (WPA2-PSK, WPA2-Ent, WPA3-SAE), client MACs, signal strength and physical location.
3. **Wi-Fi credential capture.**
   - WPA2-PSK: capture the 4-way handshake (`airodump-ng -c <ch> --bssid <b> -w cap`), or grab a **PMKID** without a client (`hcxdumptool`, convert with `hcxpcapngtool`).
   - WPA3-SAE / transition mode: test for downgrade to WPA2, and SAE issues (Dragonblood-class) where in scope.
   - WPS: check for pin/pixie-dust weaknesses (`reaver`, `bully`).
4. **Offline cracking.** `hashcat -m 22000` (WPA-PBKDF2/PMKID) or `aircrack-ng` with scoped wordlists/rules. Do cracking off the air, on your own hardware.
5. **Rogue/evil-twin (if authorized).** Stand up a look-alike AP (`hostapd-wpe`, `bettercap`, `eaphammer` for WPA-Enterprise cred capture) to test client hygiene and captive-portal handling. Bound it to approved SSIDs/clients.
6. **Bluetooth/BLE.** Enumerate GATT services/characteristics, test for unauthenticated reads/writes, pairing/bonding weaknesses, and sniff with Ubertooth/`btlejack` where allowed.
7. **RFID/NFC.** Identify tag type (`Proxmark3`, `proxmark3` client; `libnfc`/`nfc-list`), read/dump where permitted, and test clone/emulation of low-security tags (EM410x, MIFARE Classic) only with sign-off.
8. **Zigbee/sub-GHz.** Capture with an SDR (HackRF, RTL-SDR, YARD Stick One) + `rtl_433`/`killerbee`/`universal radio hacker`; analyze for replay and weak keying.

## Tooling

aircrack-ng suite (airmon-ng, airodump-ng, aireplay-ng), hcxdumptool/hcxtools, hashcat, wifite, reaver/bully, bettercap, hostapd-wpe, eaphammer, kismet; bluetoothctl, gatttool, Ubertooth, btlejack, nRF tooling; Proxmark3, libnfc, mfoc/mfcuk; HackRF/RTL-SDR/YARD Stick One, GNU Radio, Universal Radio Hacker, rtl_433, KillerBee (Zigbee).

## Evidence and reporting

- Record per finding: band/channel, BSSID/device address, encryption, the exact capture/injection performed, timestamp and signal strength. Store captures (`.pcap`/`.22000`) as evidence, redacting full PSKs/keys in the report body.
- Mark portable artifacts (cracked PSK, cloned card UID, captured EAP creds) vs. realm-bound ones. Give remediation per finding (WPA3-only, 802.1X with validated certs, PMF/management-frame protection, MIFARE DESFire migration, disabling WPS).

## Safety / OPSEC

- Keep injection minimal and channel-bounded; deauth floods disrupt real users. Never jam. Watch TX power and duty cycle to stay within legal limits.
- Do captured-credential cracking offline and store captures encrypted. Power down rogue APs and remove cloned cards/emulations at the end of the test; confirm no residual infrastructure remains.
