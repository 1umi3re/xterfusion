---
name: linux-privilege-escalation
description: >-
  Linux local privilege escalation: host triage, sudo/SUID/capability/cron/group vectors,
  controlled root proof, and cleanup without persistence.
license: Proprietary
compatibility: XterFusion >=0.1; tools sandbox_cmd, upload_exec, port_check
allowed-tools:
  - sandbox_cmd
  - upload_exec
  - port_check
metadata:
  tags: [linux, privesc, local, escalation]
  version: "1.0"
  category: linux
---

# Linux Privilege Escalation Playbook

Local escalation starts from a foothold with a known user context. Enumerate read-only first,
rank vectors by likelihood and blast radius, and prove root with the least destructive command
(`id`). No persistence, no backdoors, no modifying system files as the final state.

## Scope and stop conditions
- Confirm the host is in scope and that shell access is authorized; record the current user,
  hostname, and connection method.
- Kernel exploits and PAM/glibc tricks can crash or corrupt hosts: only in lab-style targets,
  and only with approval.
- Every write you make must have a cleanup step; delete uploaded files and revert config edits.

## 1. Context and environment
```bash
id && sudo -V | head -1
uname -a && cat /etc/os-release
hostname && ip a && ss -tulpn
env | sort | head -50
cat /etc/passwd | cut -d: -f1,3,7 | head -30
```
Record UID/GID, groups, sudo version, kernel, distro, and writable user context.

## 2. Sudo and command delegation
```bash
sudo -n -l 2>/dev/null || sudo -l
```
- NOPASSWD entries are direct escalation if any GTFOBins binary is permitted.
- Check argv restrictions: `sudo find -exec`, editors, `awk`, `tar`, `env`, `python -c`.
- `env_keep` with `LD_PRELOAD`/`LD_LIBRARY_PATH` and `SETENV` flags widen the path.
- `sudo -i` vs `sudo su`; check `Defaults` and included files in `/etc/sudoers.d/`.

## 3. SUID, SGID, capabilities
```bash
find / -xdev -perm -4000 -type f 2>/dev/null
find / -xdev -perm -2000 -type f 2>/dev/null
getcap -r / 2>/dev/null
```
- Compare SUID binaries to the distro package list; custom binaries and copies in temp/home
  dirs are high priority.
- Capabilities: `cap_setuid+ep`, `cap_dac_read_search`, `cap_sys_admin`, `cap_net_raw`.
- Check interpreters wrappers (python/perl SUID) and shared-library search paths for writable
  directories (`ldd`). Do not drop shared libraries into system paths without approval.

## 4. Cron, timers, and services
```bash
crontab -l 2>/dev/null; ls -la /etc/cron* /var/spool/cron 2>/dev/null
systemctl list-timers --all 2>/dev/null; systemctl list-units --type=service --state=running
```
- Writable cron scripts or directories, PATH hijacking of scripts run as root, relative paths in
  root cron jobs.
- Writable service unit files or drop-ins (`/etc/systemd/system/*.service`) with root exec.
- Log rotation and backup scripts often run as root from user-writable directories.

## 5. Groups, mounts, and sensitive files
- `docker`/`lxd`/`disk`/`shadow`/`adm` group memberships. Docker group is effectively root:
  prove with `docker info` read-only; do not mount host root in production.
- NFS exports: `cat /etc/exports`, `showmount -e <host>`; `no_root_squash` enables SUID-write
  from a client, lab only.
- Writable `/etc/passwd` (rare) or `/etc/shadow` readable; check `cat /etc/shadow`.
- SSH keys, bash history, `.env`, backups, database configs, and world-readable app secrets.
- World-writable PATH directories combined with root-run commands.

## 6. Controlled root proof
- Preferred: execute a harmless command as the privileged user and capture the exact output,
  e.g. `sudo -n id` or the exploited vector's `id`.
- For writable service/cron vectors: place a benign marker script that writes `id` output to a
  file only readable in the evidence directory, then remove it after capture.
- `upload_exec` is approval-gated; use it only when the vector needs a local payload and the
  cleanup plan is recorded in the approval explanation.

## 7. Evidence and cleanup
- Evidence: current user before, the exact command/vector, `id` output showing uid=0, and the
  file timestamps. Redact hashes and secrets.
- Report the shortest path and a fix (sudoers policy, file permissions, patched kernel) per
  finding.
- Cleanup: remove uploaded files, restore edited configs from backups, kill spawned processes.

## Pitfalls
- A SUID binary listed by GTFOBins may be the patched or restricted build; test the specific
  command and version.
- Kernel exploits frequently fail on backported patches; verify the exact kernel package.
- `sudo -l` may prompt for a password; collecting it is not part of enumeration.
- Container environments hide host vectors; confirm whether you are in a container
  (`/.dockerenv`, cgroup) before chasing host privesc.
