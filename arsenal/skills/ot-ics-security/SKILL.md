---
name: ot-ics-security
description: "Invoke this skill for authorized OT/ICS/SCADA security assessment: passive-first discovery and protocol analysis (Modbus, DNP3, S7comm, EtherNet/IP, BACnet, OPC UA), Purdue-model segmentation review, PLC/HMI/historian testing, and safety-aware reporting. Use whenever the environment includes industrial control systems, PLCs, RTUs, or a plant/process network."
---

# OT / ICS security

Authorized engagements only, inside the written scope, and **SAFETY COMES FIRST**. OT controls physical processes — an unsafe scan or write can trip a process, damage equipment, or endanger people. **Never test production Safety Instrumented Systems (SIS), and never write to or actively scan live controllers without explicit, written sign-off from the process owner.** Default to **passive** monitoring. Active steps are STATE-CHANGING and require a change window, an operator on standby, and an abort plan. Keep a full audit trail.

## Scope and boundaries

- Require in writing: exact cells/zones/devices in scope, whether the environment is production, a lab, or a maintenance window; whether any active interaction is allowed; and a named process engineer who can halt testing.
- Treat all production SIS, safety PLCs and emergency-shutdown systems as **out of scope** unless a separate, explicit safety review authorizes otherwise.
- Even "read" requests on fragile legacy controllers can cause faults — validate each active action against the device's known fragility first. When in doubt, stay passive.

## Workflow

1. **Understand the process & model.** Map to the Purdue model (L0 field devices → L1 controllers → L2 supervisory/HMI → L3 site ops → L3.5 DMZ → L4 enterprise). Get P&IDs/network diagrams; learn what the process does and what "unsafe" means before touching anything.
2. **Passive discovery.** Span/TAP the OT network and analyze traffic (`wireshark` with ICS dissectors, `GRASSMARLIN`, `malcolm`). Identify protocols, asset inventory (vendors, firmware), masters/slaves and polling patterns — no packets injected.
3. **Segmentation review.** Verify isolation between L4/L3.5/L3 and the control zones, firewall rulesets, remote-access paths (jump hosts, VPNs, vendor dial-in), and whether OT protocols traverse the DMZ. This is often the highest-value, lowest-risk finding set.
4. **Targeted active enumeration (only if authorized, in a window).** Use ICS-aware, gentle tools: nmap ICS NSE scripts (e.g. `modbus-discover`, `s7-info`, `enip-info`, `bacnet-info`) rate-limited; protocol clients to read device identity/registers read-only. Never broad/aggressive scan a control LAN.
5. **Controller & HMI testing.** Review PLC program protection and upload/download controls, HMI/engineering-workstation hardening, default creds, and historian/OPC exposure. Check for unauthenticated protocol writes (most OT protocols have no auth by design) as a *documented design risk*, not by executing writes on live plant.
6. **Vulnerability mapping.** Fingerprint firmware against ICS advisories (ICS-CERT/vendor); do not auto-run exploit modules against production.

## Tooling

Wireshark + ICS dissectors, GRASSMARLIN, Malcolm/Zeek, tcpdump; nmap ICS NSE, PLCScan, modbus-cli/pymodbus, cpppo (EtherNet/IP), snap7 (S7), opcua clients; Nessus/Nmap in safe profiles; vendor engineering software in a lab. Reserve Metasploit ICS modules and fuzzers for lab/offline only.

## Evidence and reporting

- Record per finding: protocol/device, Purdue level, whether observed passively or actively, and the exact action taken. Store pcaps and asset inventory as evidence.
- Frame findings in terms of **safety and availability impact**, not just confidentiality. Give OT-appropriate remediation: segmentation and unidirectional gateways, protocol-aware firewalling, removing OT from the internet, hardened remote access, patch/compensating-control plans that respect maintenance windows.

## Safety / OPSEC

- Operator on standby for any active step; stop immediately on any process anomaly and invoke the abort plan. Log start/stop times against the change window.
- Prefer passive and offline/lab replication of anything risky. Do not leave scanning tools running unattended on a control network.
