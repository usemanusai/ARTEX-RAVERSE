---
name: network-protocol-fuzzing
description: "Invoke this skill for authorized fuzzing of network protocols and services: building generation and mutation harnesses, modeling the protocol and state machine, instrumenting the target for coverage and crash detection, triaging and minimizing crashes, and reporting. Use whenever a network-facing parser, server, or custom protocol is in scope for robustness/vulnerability testing."
---

# Network protocol fuzzing

Authorized engagements and owned/lab targets only, inside the written scope. **Fuzzing is STATE-CHANGING and disruptive by design** — it crashes services, corrupts state and generates heavy traffic. Never fuzz production systems or shared infrastructure without explicit authorization and an isolated environment; a fuzz run can cause an outage. Keep an audit trail of targets, corpora and crashes.

## Scope and boundaries

- Require in writing: which service/protocol/port, whether it may be taken down, and that the target runs in an isolated lab or dedicated test instance (not production).
- Prefer fuzzing a local/containerized copy of the service with the real binary over fuzzing a live remote endpoint. If a remote target is unavoidable, rate-limit and coordinate a maintenance window.
- Do not let a fuzzer pivot: bind it to the single authorized target host/port.

## Workflow

1. **Model the protocol.** Gather the spec/RFC and real traffic (pcap). Identify message framing, field types, length/checksum fields, and the **state machine** (handshake → auth → commands). Collect a seed corpus of valid messages.
2. **Choose a strategy.**
   - *Generation-based* (you describe the grammar): best for structured, stateful protocols — `boofuzz` (successor to Sulley), `Peach`-style blocks.
   - *Mutation-based* (mutate seeds): fast to start — `Mutiny` (replay+mutate from pcap), `radamsa` feeding a harness, or coverage-guided fuzzers.
   - *Coverage-guided*: `AFL++` with a network harness (`desock`/`preeny` to turn sockets into stdin, or `AFL_NET`/`AFLNet` for stateful network fuzzing), or `libFuzzer`/`honggfuzz` against a harnessed parser function (best signal).
3. **Build the harness.** Prefer in-process harnessing of the parsing function (fastest, best coverage). For black-box, script the connection, handshake and the mutated field; keep the target reset-able between iterations.
4. **Instrument the target.** Compile with sanitizers (`ASan`/`UBSan`/`MSan`) and coverage (`-fsanitize-coverage`) when source is available; otherwise use `QEMU`/frida-mode in AFL++ for binaries, plus a crash monitor (core dumps, gdb/`exploitable`).
5. **Run & monitor.** Track executions/sec, coverage growth, and unique crashes. Keep the corpus minimized (`afl-cmin`) and test cases reduced (`afl-tmin`). Watch for the fuzzer getting stuck at a handshake/checksum (fix the harness to satisfy it).
6. **Triage crashes.** De-duplicate by stack hash, minimize the reproducer, classify (read vs write AV, use-after-free, assertion, hang/DoS), and assess exploitability and reachability from an unauthenticated remote attacker.
7. **Reproduce cleanly.** Produce a standalone PoC packet/script that triggers each unique bug against a fresh instance.

## Tooling

boofuzz, AFLNet, AFL++ (qemu/frida modes, desock/preeny), libFuzzer, honggfuzz, Mutiny-Fuzzer, radamsa; sanitizers (ASan/UBSan/MSan), gdb + exploitable, Valgrind; Scapy/pyshark for modeling, Wireshark for corpus capture; afl-cmin/afl-tmin for corpus/testcase minimization.

## Evidence and reporting

- Record per bug: protocol/message, the minimized reproducer, crash type and sanitizer output, coverage/at which state it triggers, and whether it is reachable pre-auth. Store the corpus and crashing inputs as evidence.
- Give remediation: input validation and length checks, memory-safety fixes, fuzzing integrated into CI (`test:*`/OSS-Fuzz-style), and DoS hardening (timeouts, resource caps).

## Safety / OPSEC

- Isolate: run in a VM/container with no route to production; snapshot so you can restore after crashes. Cap bandwidth and connection rate even in the lab.
- Store crashing inputs carefully (they may contain sensitive seed data). Stop and report immediately if a fuzzed target unexpectedly shares state with anything outside the isolated environment.
