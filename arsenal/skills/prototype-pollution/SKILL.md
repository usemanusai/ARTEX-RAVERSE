---
name: prototype-pollution
description: Invoke this skill when testing JavaScript prototype pollution — client-side (DOM gadgets to XSS via sinks like innerHTML/script-src) and server-side (Node.js merge/clone/query-parser pollution to RCE, auth bypass or DoS). Covers source discovery, `__proto__`/`constructor.prototype` injection, gadget hunting, sink chaining and remediation.
---

# Prototype pollution

Authorized engagements and bug-bounty scope only. Server-side prototype pollution can reach **STATE-CHANGING RCE or auth bypass** and some gadgets crash the Node process — get authorization and an impact budget first, prefer a benign proof (reflected marker, callback, property read) over destructive payloads, and keep an audit trail of every polluting request. Avoid collateral impact on shared processes.

## Scope and boundaries

- In scope: finding pollution sources, confirming `Object.prototype` is mutated, and chaining to a documented gadget (XSS, RCE, auth bypass, DoS) with a benign proof.
- Out of scope without sign-off: destructive gadgets, repeated pollution that destabilizes a shared Node process, or anything affecting other tenants.
- Pollution persists for the process/page lifetime — note that a polluted server property can affect other users until restart; test carefully and clean up where possible (not always possible server-side — flag this).

## Workflow

1. **Find sources.** Look for recursive merge/clone/extend, `Object.assign` misuse, query-string parsers (`qs`, `query-string`), JSON body merges, and config loaders. Injection keys: `__proto__`, `constructor.prototype`, and bracket forms `constructor[prototype][x]`.
2. **Client-side detection.** In the browser console or via Burp DOM Invader, inject `?__proto__[test]=polluted` / `#__proto__[test]=polluted` and check `Object.prototype.test`. Automate discovery with `ppmap` and the DOM Invader prototype-pollution mode.
3. **Server-side detection.** Send JSON `{"__proto__":{"polluted":"yes"}}` or `{"constructor":{"prototype":{"polluted":"yes"}}}` to merge endpoints. Confirm via a reflected property that appears on unrelated objects, a status/behavior change, or a timing/`__proto__` property that later surfaces.
4. **Gadget hunting.** Once `Object.prototype` is mutable, find a gadget — a property the app reads from an object without an own-property check. Client gadgets → XSS (e.g. polluting `src`, `innerHTML`, template options, `srcdoc`). Server gadgets → RCE via child_process options (`shell`, `NODE_OPTIONS`, `execArgv`), template-engine options (Pug/Handlebars/EJS), or auth bypass (polluting `isAdmin`/`role` defaults).
5. **Chain to impact.** Combine source + gadget: e.g. pollute `__proto__.shell` / `__proto__.NODE_OPTIONS=--require=/proc/self/...` to reach command execution in known chains; or pollute a template compiler option to inject code. Prove with a benign marker or OOB callback.
6. **DoS check.** Polluting prototype properties can crash the app (type errors on every object). Test gently and only with authorization.

## Tooling

Burp Suite **DOM Invader** (prototype-pollution + gadget scan), `ppmap`, `PPScan`, `proto-find` / `pp-finder`, Node-specific gadget lists (Server-Side Prototype Pollution gadgets research), `interactsh` for OOB, and the kit's `http_probe` for delivery.

## Evidence and reporting

Record the polluting source (endpoint, parameter, exact key), proof that `Object.prototype` was modified, the gadget chained, and the resulting impact (XSS/RCE/auth bypass/DoS) with a benign proof. Remediation: `Object.freeze(Object.prototype)`, reject `__proto__`/`constructor`/`prototype` keys, use `Map`/`Object.create(null)`, schema-validate input, and use safe merge libraries. Note whether server-side pollution persists until restart.

## Safety / OPSEC

Server-side pollution affects the whole process and can break other users — throttle, test off-peak or in staging, and flag that cleanup may require a restart. Prefer non-destructive gadgets and OOB proof. Log every polluting request and its effect for the blue team.
