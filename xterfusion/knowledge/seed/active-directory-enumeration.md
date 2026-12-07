# Active Directory Enumeration Guide

Active Directory assessment must be scoped to authorized identities and domains. Prefer read-only enumeration and never leave test objects or ACL changes behind.

## Baseline access

- [ ] Confirm the authorized domain, accounts, subnets and time window before any query.
- [ ] Record the current user context: `whoami /all` (Windows) or `id && realm list` (Linux).
- [ ] Note whether LDAP, LDAPS, Kerberos, SMB and WinRM are reachable.
- [ ] Check the domain functional level and naming context from DNS SRV records.

```bash
dig +short _ldap._tcp.dc._msdcs.corp.example SRV
nslookup -type=SRV _kerberos._udp.corp.example
```

## LDAP inventory (read-only)

- [ ] Enumerate naming contexts, then users, groups, computers and OUs with paged queries.
- [ ] Collect `userAccountControl` flags: password never expires, no pre-auth required, delegated.
- [ ] Collect SPNs from service accounts and modern `msDS-KeyCredentialLink` artifacts.
- [ ] Look for password policy and Fine-Grained Password Policies.
- [ ] Export only counts and identifiers needed for the report; keep raw data in evidence storage.

```bash
ldapsearch -x -H ldaps://dc.corp.example -D 'svc-reader@corp.example' -W \
  -b 'DC=corp,DC=example' '(objectClass=user)' sAMAccountName memberOf
```

## Kerberos-oriented checks

- [ ] Identify accounts with `Do not require Kerberos preauthentication` (AS-REP roasting candidate).
- [ ] Identify service accounts with SPNs (Kerberoasting candidates) and their password age.
- [ ] Check for unconstrained and constrained delegation attributes on computers and users.
- [ ] Look for `ms-DS-MachineAccountQuota` allowing unprivileged computer joins.
- [ ] Check for RBCD (`msDS-AllowedToActOnBehalfOfOtherIdentity`) misconfigurations.

## ACL and privilege paths

- [ ] Collect ACLs on high-value objects: Domain Admins, DCs, admin SDHolder and tier-0 groups.
- [ ] Flag non-default rights such as WriteDACL, WriteOwner, GenericAll, ForceChangePassword.
- [ ] Note nested groups and recursive group membership count.
- [ ] Check SYSVOL/GPO scripts and Group Policy preferences for legacy credentials.
- [ ] Verify findings with a second data source before reporting privilege escalation.

## Session and host context

- [ ] Enumerate domain-joined hosts from LDAP and DNS, not from scanning.
- [ ] Check whether SMB signing, LDAP signing and channel binding are enforced.
- [ ] Collect admin sessions only where the rules of engagement explicitly allow it.
- [ ] Look for misconfigured Certificate Services templates and `EDITF_ATTRIBUTESUBJECTALTNAME2`.

## Reporting

- [ ] Present the enumeration path, the misconfiguration and the shortest authorized proof.
- [ ] Do not include password hashes or cracked credentials in the report body.
- [ ] Recommend tiered administration, LAPS, delegation review and pre-auth enforcement.
- [ ] Remove any test computers, users or ACL edits created during the assessment.
