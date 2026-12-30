---
name: insecure-deserialization
description: Invoke this skill when an application deserializes attacker-influenced data — Java (ysoserial gadget chains), .NET (ViewState, BinaryFormatter, ysoserial.net), PHP (unserialize, phar, POP chains), Python pickle/PyYAML, Ruby Marshal/Oj or Node (node-serialize, funcster). Covers sink detection, gadget selection, safe RCE confirmation, blind/out-of-band detection and remediation.
---

# Insecure deserialization

Authorized engagements and bug-bounty scope only. Deserialization that reaches a gadget chain is **STATE-CHANGING** and frequently yields remote code execution — confirm authorization and impact budget before firing any payload, prefer the least invasive proof (DNS/HTTP callback, sleep, benign file write) over a shell, and never pivot or persist. Keep an audit trail of every payload sent, the exact endpoint/parameter, and the observed effect.

## Scope and boundaries

- In scope: identifying deserialization sinks, fingerprinting the serializer, selecting a gadget chain present in the target's classpath/dependencies, and proving code execution with a benign marker.
- Out of scope without explicit sign-off: dropping an interactive shell, lateral movement, destructive gadgets, or anything that affects other tenants on shared infrastructure.
- Treat every payload as potentially destabilizing: some gadget chains crash the worker/JVM. Test in a staging instance first where one exists.

## Workflow

1. **Find the sink.** Look for serialized blobs in cookies, hidden fields, `__VIEWSTATE`, Authorization/custom headers, message queues, caches and file uploads. Fingerprints: Java `rO0AB`/`aced 0005` (hex `ac ed 00 05`), .NET `AAEAAAD/////` base64 / ViewState, PHP `O:` `a:` `s:` patterns and `phar://`, Python pickle opcodes (`\x80\x04`, `(`, `.`), Ruby `\x04\x08`, Node `{"rce":_$$ND_FUNC$$_`.
2. **Identify the serializer and version.** Decode the blob (`base64 -d`, Java Serialization Dumper, `ysoserial` payload inspection). Enumerate dependencies for vulnerable libraries (Commons-Collections, Spring, Jackson polymorphic typing, `BinaryFormatter`, `LosFormatter`, Fastjson, SnakeYAML, PyYAML `load`).
3. **Pick a gadget chain that exists in the target.** Match chains to observed libraries rather than spraying: Java → `ysoserial` (CommonsCollections1-7, Spring1/2, Jdk7u21, URLDNS for blind detection); .NET → `ysoserial.net` (TypeConfuseDelegate, ActivitySurrogateSelector, ViewState with leaked machineKey); PHP → custom POP chain or `phar://` deserialization via file functions; Python → `pickle`/`__reduce__`; SnakeYAML/PyYAML → `!!javax.script`/`!!python/object/apply`.
4. **Blind-detect first.** Use non-impactful probes: Java `URLDNS` or `JRMPClient` to a Collaborator/interactsh host; a `sleep`-style timing gadget; an OOB DNS lookup. This confirms the sink without executing arbitrary commands.
5. **Confirm RCE safely.** Execute a benign marker: `nslookup <token>.oob`, write a timestamp to a scratch path, or echo a nonce into the HTTP response. Capture the proof, then stop — do not escalate beyond what the finding needs.
6. **ViewState specifics (.NET).** If `machineKey` (validation/decryption keys) leaks or MAC is disabled, forge `__VIEWSTATE` with `ysoserial.net` `-g TypeConfuseDelegate -p ViewState`. Note whether `enableViewStateMac` was bypassed.
7. **phar / PHP.** Chain a file-handling function (`file_exists`, `fopen`, `getimagesize`) with a crafted `phar://` archive carrying a POP chain in its metadata.

## Tooling

`ysoserial` (Java), `ysoserial.net`, `GadgetProbe` and `Java Deserialization Scanner` (Burp extensions), `marshalsec` (SnakeYAML/JNDI), `phpggc` (PHP gadget chains), `interactsh`/Collaborator for OOB, `python3 -c 'import pickletools'` for pickle analysis, and the kit's `jwt_tool`/`http_probe` wrappers for delivery.

## Evidence and reporting

Record the exact sink (endpoint, parameter, serializer + version), the gadget chain used, the benign proof of execution, and the dependency that made it possible. Report remediation: never deserialize untrusted input; use allow-list type filtering (`ObjectInputFilter`, Jackson default-typing off), signed/encrypted tokens with MAC verification, or data-only formats (JSON without polymorphic typing). Mask any secrets (machineKey, tokens) in the report.

## Safety / OPSEC

Gadget chains can crash services — throttle and test off-peak or in staging. Prefer OOB/timing proof over shells. Clean up any files written. Log every payload and its effect so the blue team can reconstruct exactly what was executed.
