---
name: password-hash-cracking
description: Invoke this skill to identify and crack password hashes obtained during an authorized engagement — hash identification, wordlist, rule, combinator, hybrid and mask attacks, GPU strategy with hashcat and john, and policy-aware prioritization. Only on hashes you are authorized to test; never store or report plaintext in the clear.
---

# Password and hash cracking

Authorized engagements only, on hashes obtained within the written scope. **Cracking client credential material is sensitive**: only process hashes the authorization covers, keep them on approved infrastructure, and treat recovered plaintext as client secret data. Mask recovered passwords in reports (show pattern/length/complexity, not the value, unless the client explicitly asks). Keep an audit trail of what was loaded, cracked and deleted.

## Scope and boundaries

- In scope: hashes extracted during the engagement (dumps, captures, credential stores) that the authorization names.
- Out of scope unless authorized: reusing recovered credentials to log in, cracking hashes from outside the engagement, uploading client hashes to third-party/online cracking services.
- Online/service password guessing against live systems is a different activity (password spraying) — do not conflate it with offline cracking here.

## Workflow

1. **Identify the hash.** Determine the algorithm and format before loading (`hashid`, `hashcat --identify`, `name-that-hash`). Know the hashcat mode (`-m`) / john format; wrong mode wastes GPU time.
2. **Normalize and dedupe.** Extract to the exact format each tool expects (e.g. `pwdump`, NetNTLMv2, `$krb5...`, bcrypt). Dedupe; separate fast (NTLM/MD5) from slow (bcrypt/argon2) hashes — strategy differs sharply.
3. **Fast wins first.** Run a quality wordlist (rockyou + curated/engagement-specific lists) with no rules, then with rule sets (`best64`, `OneRule`), and crack-stuffing the already-cracked plaintexts (`--loopback`).
4. **Targeted attacks.** Build masks from the known password policy (length, charset) for brute/mask attacks (`-a 3`), combinator (`-a 1`) and hybrid (`-a 6/7`) attacks. Feed org-specific words (company name, products, locations, seasons+year).
5. **Budget slow hashes.** For bcrypt/scrypt/argon2, you will not brute-force; focus narrowly on policy-shaped masks and top wordlists, and set realistic expectations.
6. **Analyze for findings.** Beyond the crack rate, report patterns: policy weaknesses, password reuse, predictable schemes, shared/default creds.

## Tooling

- Crackers: `hashcat` (GPU, primary), `john` (JtR; good for formats/rules and CPU).
- Identification: `hashid`, `name-that-hash`, `hashcat --identify`.
- Wordlists/rules: `rockyou`, SecLists, `best64.rule`, `OneRuleToRuleThemAll`; `maskprocessor`, `kwprocessor` for mask/keyboard-walk generation.
- Extraction helpers (upstream of this skill): `secretsdump`, `kerbrute`/Kerberoast extractors, `zip2john`/`office2john` etc. for file hashes.

## Evidence and reporting

- Report crack rate, time/hardware used, and credential-hygiene findings (reuse, policy gaps, predictable patterns).
- Mask plaintext by default: report length/complexity/pattern class, not the string, unless the client asks for the values through a secure channel.
- Record which hash sets were loaded and confirm secure deletion at engagement end.

## Safety / OPSEC

- Keep hashes and potfiles on approved, encrypted, access-controlled infrastructure; never on shared or cloud GPU services unless the authorization permits it.
- Never paste client hashes into public/online crackers.
- Purge hashes, potfiles and recovered plaintext at the end of the engagement and log the deletion.
