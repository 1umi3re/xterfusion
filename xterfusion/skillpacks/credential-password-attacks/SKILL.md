---
name: credential-password-attacks
description: >-
  Credential and password attack methodology: offline hash cracking, policy-aware password
  spraying, default credential checks, and credential validation with lockout safety.
license: Proprietary
compatibility: XterFusion >=0.1; tools hash_crack, john, hashcat, hydra, netexec, credential_vault_test
allowed-tools:
  - sandbox_cmd
  - hash_crack
  - john
  - hashcat
  - hydra
  - netexec
  - credential_vault_test
metadata:
  tags: [credentials, password, hash, brute-force, authentication]
  version: "1.0"
  category: credentials
---

# Credential and Password Attack Playbook

Credential work is authorization-sensitive: a single wrong attempt against a production account
can lock users out and trigger incident response. Establish the policy, cap the attempts, and
prefer offline cracking — it is free of lockout and account-abuse risk.

## Scope and stop conditions
- Obtain the account lockout policy and the approved target account list before any online
  attempt. No broad username enumeration that can lock or alert.
- Online guessing is capped: a small, reviewed candidate list per account, no retries on
  failure, and stop immediately on lockout-indicating responses.
- Cracked or found credentials are evidence: validate once with a read-only call, then store
  redacted. Reuse beyond the approved scope is prohibited.

## 1. Policy and target mapping
- AD: password policy, lockout threshold, lockout duration, and whether lockout counter resets.
- Web/API: rate limits, CAPTCHA/MFA, per-IP throttling, and the login response format.
- Build a table: account, auth surface, attempts allowed, detection risk, priority.
- Prefer accounts you control (test users) for login-behavior testing.

## 2. Hash and secret identification
```bash
sandbox_cmd: hashid '<hash>'                     # if available in the environment
john --list=formats | head
```
Identify by prefix/length/format: bcrypt, argon2, sha512crypt, NTLM, NetNTLMv2, MD5, SHA-1,
PBKDF2, Django/WordPress/Joomla formats, Kerberos TGS/AS-REP. For unknown formats, inspect the
source application's hashing code (source pack) or the authentication database schema.

## 3. Offline cracking (preferred)
```bash
hash_crack(hashes=".temp/hashes.txt", wordlist="wordlists/common.txt", rules="best64")
john --wordlist=wordlists/common.txt --rules hashes.txt
hashcat -m 0 -a 0 hashes.txt wordlists/common.txt -r rules/best64.rule
```
- Match mode to hash type; a wrong mode silently wastes time.
- Order: small targeted list with rules, then engagement wordlists, then masks only for known
  patterns (e.g. company name + year). Bound GPU/CPU time and record the runtime.
- NetNTLMv2/TGS hashes require the right hashcat mode and can be slow; report partial progress
  rather than claiming failure.
- Keep the original hash file hash (sha256) as evidence and redact hashes in the report body.

## 4. Password spraying (online, capped)
```bash
netexec smb <dc-ip> -u users.txt -p 'Spring2026!' -d CORP.LOCAL --continue-on-success
```
- One password across many accounts, not many passwords across one account.
- Choose low-complexity seasonal/default candidates matched to policy; compute total attempts
  versus lockout threshold, and spread over time if needed.
- Web/API login: use `hydra` only with a tiny user/pass file, target the approved endpoint, and
  a concurrency of 1-2:
  `hydra -L users.txt -p 'Spring2026!' -t 1 -W 5 -f https://target.example/login`
- Stop on CAPTCHA, MFA, or account-disabled responses; those are findings, not obstacles to
  brute through.

## 5. Default and leaked credentials
- Service default credentials: check product/version against vendor defaults, then test only the
  approved instance and only one attempt per account.
- Exposed secrets from source/config: validate with `credential_vault_test` once; if it is a
  privileged credential, capture location and permission level, not the value.
- Password reuse across exposed SSH keys, database DSNs, and app configs: test with
  `credential_reuse` where approved; do not spray everywhere.
- Kerberoast/AS-REP output belongs to the AD pack; handle hashes the same way.

## 6. Evidence and verification
- Successful login evidence: timestamp, target, account (redacted), and one authenticated
  read-only response demonstrating the identity (username endpoint), not a full data dump.
- For cracking: hash type, wordlist/rules, runtime, and that the recovered password validates.
- Report lockout risk, detection risk, and remediation (MFA, policy, rotation) per finding.
- Verifier replays exactly one login attempt with the recovered credential on an approved
  account and confirms identity; no further guessing.

## Pitfalls
- `--continue-on-success` still counts failures; lockout policy applies.
- Honeypot accounts exist; a successful login to an inactive account may be an alert trap.
- Shared accounts have no attribution; note the ambiguity in the report.
- MFA changes impact: a cracked password without a second factor is not account takeover.
- Rate limiting at a WAF may return 200 with an error page; parse the body, not just status.
