---
name: active-directory
description: >-
  Active Directory assessment: unauthenticated enumeration, domain-user discovery,
  Kerberos roasting, delegation/ACL review, and safe lateral-movement gating.
license: Proprietary
compatibility: XterFusion >=0.1; tools netexec, enum4linux_ng, ldapsearch, bloodhound_python, nmap
allowed-tools:
  - sandbox_cmd
  - netexec
  - enum4linux_ng
  - ldapsearch
  - bloodhound_python
  - nmap
  - impacket_secretsdump
metadata:
  tags: [ad, kerberos, ldap, windows, domain]
  version: "1.0"
  category: ad
---

# Active Directory Assessment Playbook

AD findings come from layered trust: unauthenticated exposure, weak credential paths, then
delegation/ACL abuse. Work breadth-first and keep an evidence matrix of principal, action,
and result. Lockout policy is known before any authentication attempt.

## Scope and stop conditions
- Get the password/lockout policy first; never spray without counting attempts per account.
- No domain-wide destructive changes, no Golden Ticket/ACL persistence, no DC hives unless
  the engagement explicitly authorizes full compromise.
- Secrets dumping and lateral movement are separate approval-gated actions
  (`lateral_hop_request`, `impacket_secretsdump`); this skill only prepares the path.

## 1. Unauthenticated discovery
```bash
nmap -Pn -p 53,88,135,139,389,445,464,636,3268,3269,5985,5986 -sV -oA .temp/ad_ports <dc-ip>
nbtscan <subnet>/24                                  # if available in the environment
enum4linux_ng -A <dc-ip>
ldapsearch -x -H ldap://<dc-ip> -s base namingContexts
```
Record domain FQDN, functional level, DC list, SMB signing, anonymous LDAP bind, and any
null-session share listing. Anonymous LDAP disclosure of users/groups is a finding by itself.

## 2. Authenticated domain enumeration
```bash
netexec smb <dc-ip> -u <user> -p '<pass>' -d CORP.LOCAL --users --groups --shares
netexec ldap <dc-ip> -u <user> -p '<pass>' -d CORP.LOCAL --trusted-for-delegation
bloodhound_python -u <user> -p '<pass>' -d CORP.LOCAL -ns <dc-ip> -c All
```
Track: privileged groups (Domain/Enterprise/Schema Admins, Backup Operators), kerberoastable
accounts, AS-REP-roastable accounts, unconstrained/constrained delegation, and SMB shares with
write access. Use `netexec smb ... --shares` then read only what is needed.

## 3. Kerberos abuse checks (offline where possible)
- Kerberoast: request service tickets for SPN accounts, save hashes, crack offline with
  `hash_crack` or john/hashcat; never brute-force online.
- AS-REP roast: accounts with `DONT_REQ_PREAUTH`; offline crack only.
- Password policy and spraying: compute attempts from policy; a spray uses the same small
  password list against many users with explicit rate control and no retries.
- Note: ticket extraction is request-only and must stay inside the authorized scope.

## 4. Delegation and ACL review
- Unconstrained delegation hosts: compromise path to a DC (`AllowedToDelegateTo` absent).
- Constrained delegation: SPN targets, protocol transition (`TrustedToAuthForDelegation`).
- Resource-based constrained delegation: `msDS-AllowedToActOnBehalfOfOtherIdentity` on
  machine accounts.
- ACL edges in BloodHound: GenericAll, WriteDACL, WriteOwner, ForceChangePassword, AddMember,
  AllExtendedRights on groups/OU/domain objects.
- ADCS: enumerate templates with `certipy find -u user -p pass -dc-ip <dc>` if available;
  ESC1/ESC8 paths are approval-gated and out of this skill's execution scope.

## 5. Lateral movement (approval gated)
- Credential reuse across hosts is tested with `credential_reuse`, not manual spraying.
- `lateral_hop_request` is required for any execution on a new host; include target, method,
  payload, and cleanup in the explanation.
- Prefer low-noise methods (SMB/WinRM) and record every host touched.

## 6. Evidence and verification
- Store redacted ticket/hash prefixes and BloodHound edge descriptions with source object.
- Report paths as "principal -> edge -> target" chains; verifiers can re-run enumeration
  queries but should not need to re-dump secrets.
- For lockout-sensitive tests, include attempt counts and policy values in the report.

## Pitfalls
- A single bad password against a service account can lock it; verify policy first.
- Cached BloodHound data goes stale; re-collect after changes or note the collection time.
- Kerberoast hashes for AES-only accounts are slow to crack; do not claim failure of the
  finding because a crack did not complete.
