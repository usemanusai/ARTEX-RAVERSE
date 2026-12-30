---
name: dfir-forensics
description: Invoke this skill for digital forensics and incident response — evidence acquisition (disk and memory), triage, timeline reconstruction, artifact and log analysis, and chain-of-custody. Covers host, memory and log forensics with integrity preservation front and center.
---

# DFIR and forensics

Authorized investigations only, on systems and data named in the written authorization. **Acquisition and any action that writes to the subject system are sensitive**: prefer read-only/write-blocked acquisition, work on copies, and never alter originals. Evidence integrity and chain-of-custody are the point of this skill — if integrity is in doubt, the evidence is worthless. Keep a contemporaneous audit log (who, what, when, hash) for every step.

## Scope and boundaries

- In scope: acquiring and analyzing the systems, images, memory and logs named in the authorization.
- Out of scope unless authorized: pivoting to other hosts, accessing personal data beyond the investigation's purpose, remediation/containment actions (those belong to the owner/IR lead).
- Order of volatility: capture the most volatile data first (memory, network state, running processes) before powering down or imaging disk.

## Workflow

1. **Record the scene and authorization.** Note system state (on/off), time source and skew, who had access, and the investigative question. Start the chain-of-custody record.
2. **Acquire, integrity first.** Memory before disk on a live host. Image to a separate medium; compute a hash (`sha256`) at acquisition and verify the copy matches. Use a write-blocker or read-only mount for disk; never mount the original read-write.
3. **Work on copies.** Verify the working copy's hash equals the acquisition hash before any analysis. All analysis happens on copies.
4. **Triage.** Identify likely-relevant artifacts fast: autoruns/persistence, recent executions, user activity, network connections, suspicious processes, anomalous accounts.
5. **Build a super-timeline.** Normalize filesystem, log, registry/journal and browser artifacts into one time-ordered view to reconstruct the sequence of events.
6. **Deep-dive the leads.** Correlate memory findings (injected code, network sockets, process tree) with disk artifacts and logs. Establish initial access, actions-on-objective and dwell time where the evidence supports it.
7. **Conclude to the evidence.** State what the artifacts show and your confidence; separate fact from inference.

## Tooling

- Acquisition: `dd`/`dcfldd`, `ewfacquire` (E01), FTK Imager, memory via `avml`/`LiME` (Linux) or WinPMEM (Windows); write-blockers for disk.
- Memory: `volatility3`, `memprocfs`.
- Disk/filesystem: `sleuthkit` (`fls`, `icat`), `autopsy`, `mmls`.
- Timeline: `plaso`/`log2timeline` + `psort`, `hayabusa` (Windows event logs), `chainsaw`.
- Artifacts: `regripper`, `RECmd`, browser/history parsers, `yara` for known-bad hunting.

## Evidence and reporting

- Maintain chain-of-custody: item, acquisition time, acquirer, hash at acquisition, every handoff, and storage location.
- Each finding cites the artifact and its source image/offset, with the acquisition hash referenced so the analysis is reproducible.
- Report a clear timeline, scope of compromise, and confidence level; keep raw evidence and the report access-controlled.

## Safety / OPSEC

- Never run unknown samples on the analyst host; use an isolated, snapshotted VM with no production network reachability.
- Keep acquired evidence encrypted at rest; mask personal/sensitive data not relevant to the question.
- Preserve originals untouched; if a live action is unavoidable, document exactly what was changed and why.
