# Cloud IAM Assessment Checklist

Assess identity and access management in cloud accounts you own or are explicitly authorized to review. Read-only enumeration first; never modify production policies without approval.

## Account and identity inventory

- [ ] List accounts/subscriptions/projects in scope and the billing owner for each.
- [ ] Enumerate root/break-glass accounts and confirm MFA is enforced.
- [ ] List human users, groups, service accounts and workload identities.
- [ ] Record access keys and their age; flag keys older than the policy threshold.
- [ ] Check federation trust relationships and external identity providers.

```bash
aws sts get-caller-identity
aws iam list-users --query 'Users[].UserName' --output table
aws iam list-access-keys --query 'AccessKeyMetadata[].[UserName,AccessKeyId,CreateDate]' --output table
```

## Policy analysis

- [ ] Find policies granting `*` actions or `*` resources to broad principals.
- [ ] Flag `iam:PassRole` combined with compute creation permissions (privilege escalation path).
- [ ] Flag `sts:AssumeRole` trust policies with wildcard principals or missing `ExternalId`.
- [ ] Check for `NotAction`/`NotResource` allow policies that accidentally expose everything else.
- [ ] Review permission boundaries and organization SCPs for gaps.
- [ ] Simulate access for a candidate principal using the provider's policy simulator where available.

## Credential exposure paths

- [ ] Instance metadata reachability from workload processes (IMDSv2 required for AWS).
- [ ] Credentials in environment variables, user data, CI configs and container images.
- [ ] Long-lived keys in code repositories or build artifacts.
- [ ] Cross-account trust without source restrictions.

## Data and network boundaries

- [ ] Public bucket/container/blob ACLs and anonymous read/list access.
- [ ] Encryption at rest and key management ownership.
- [ ] Audit logging: CloudTrail/GuardDuty/Activity Log coverage and log retention.
- [ ] Exposed management planes: public Kubernetes API, RDP/SSH open to the internet, database endpoints.
- [ ] Egress restrictions and VPC endpoints for metadata and secrets services.

```bash
aws s3api list-buckets --query 'Buckets[].Name' --output text
aws s3api get-bucket-acl --bucket example-bucket
```

## Verification and evidence

- [ ] Prove impact with the minimum permission set and read-only actions.
- [ ] Capture the calling identity, the action and the exact resource in evidence.
- [ ] Avoid downloading customer data; use metadata or existence checks.
- [ ] Check whether the finding is an intended design (break-glass, scanner role) before reporting.

## Reporting

- [ ] Describe the principal, the granted permission and the escalation or exposure path.
- [ ] Recommend least privilege, permission boundaries, MFA and short-lived credentials.
- [ ] Include retest steps and note any compensating controls already in place.
