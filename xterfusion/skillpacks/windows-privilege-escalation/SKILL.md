---
name: windows-privilege-escalation
description: >-
  Windows local privilege escalation: token privileges, service and task misconfigurations,
  credential artifacts, and controlled administrator proof.
license: Proprietary
compatibility: XterFusion >=0.1; tools sandbox_cmd, netexec, credential_vault_test
allowed-tools:
  - sandbox_cmd
  - netexec
  - credential_vault_test
metadata:
  tags: [windows, privesc, local, escalation]
  version: "1.0"
  category: windows
---

# Windows Privilege Escalation Playbook

Windows escalation is mostly about token privileges, service permissions, and credential
artifacts left on disk. Enumerate with read-only commands, avoid AV/EDR-triggering binaries,
and prove administrator context with `whoami /groups` or a controlled command.

## Scope and stop conditions
- Confirm authorized access and host scope. Never dump LSASS/SAM over production without an
  explicit credential-impact approval.
- No persistence: no new services, scheduled tasks, or accounts as the final state. Any test
  artifact must be removed and documented.
- Credential reuse and lateral movement go through `credential_reuse` and
  `lateral_hop_request` with their approval gates; this skill only enumerates.

## 1. Context
```cmd
whoami /all
whoami /priv
whoami /groups
systeminfo | findstr /B /C:"OS Name" /C:"OS Version" /C:"System Type"
ipconfig /all
```
Record user, groups, integrity level, enabled privileges, patch level, and domain membership.
Note AV/EDR product names from services and processes before running any tooling.

## 2. Token privileges to check
- `SeImpersonatePrivilege` / `SeAssignPrimaryTokenPrivilege` (service accounts, IIS app pools)
  — potato-family techniques exist; lab/approval only.
- `SeBackupPrivilege` / `SeRestorePrivilege` — shadow copy read path.
- `SeDebugPrivilege` — process access; combined with LSASS it is a credential dump path
  (approval required).
- `SeTakeOwnershipPrivilege`, `SeLoadDriverPrivilege`, `SeTcbPrivilege`.
- Unquoted service paths and service binary permissions:
```cmd
sc qc <service>
wmic service get name,displayname,pathname,startmode | findstr /i "auto"
icacls "C:\Program Files\Vendor\Service"
```
Check `AlwaysInstallElevated`:
`reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated`.

## 3. Services, tasks, and startup
```cmd
schtasks /query /fo LIST /v | findstr /i "TaskName Run As User Task To Run"
sc query state= all | findstr /i "SERVICE_NAME"
```
- Writable service binaries, directories, or config files: replace/repair path abuse is
  approval-gated and needs a service restart plan.
- Scheduled tasks running as SYSTEM with user-writable scripts or arguments.
- Startup folders, Run keys, and logon scripts writable by the current user.
- DLL search-order hijacking for privileged executables (missing DLL, writable directory).

## 4. Credential and configuration artifacts
- Unattended install files: `C:\unattend.xml`, `sysprep.inf`, `sysprep\unattend.xml`.
- `cmdkey /list`, `runas /savecred`, PowerShell history
  (`%APPDATA%\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt`).
- `C:\Windows\Panther`, IIS `web.config`, connection strings, `.rdp` files, browser stores.
- `net user`, `net localgroup administrators`, and local group membership changes.
- Check share permissions: `net share`, `icacls \\host\share`.
- Use `credential_vault_test` only for explicit credential validation, not bulk guessing.

## 5. Controlled administrator proof
- Preferred: a command that returns `nt authority\system` or an Administrators group token,
  captured with the vector used and its exact command line.
- For writable service vectors: use a benign executable that writes host identity output, then
  clean up. Do not leave a service in a modified state.
- Record integrity level and session id before/after to prove the change.

## 6. Evidence and cleanup
- Evidence: before/after `whoami /all` excerpts, the misconfigured ACL or task definition, and
  the exact command. Redact passwords and hashes.
- Report per-finding fix: service ACL, task author, patch level, credential rotation.
- Cleanup: remove dropped files, restore services to their original state, delete test tasks.

## Pitfalls
- UAC filtering means an admin user's non-elevated token still looks like a standard user;
  check integrity level and try an elevated context only when authorized.
- AV/EDR will quarantine common tools; prefer built-in commands and document failures.
- Fully patched systems still fall to misconfiguration; prioritize ACLs over kernel exploits.
- Domain vs local accounts change the path (AD pack covers Kerberos/ACL chains).
