---
name: cloud-iam
description: >-
  Cloud and IAM assessment: identify provider/account, review identity policies for
  privilege paths, check public storage exposure, and run posture scanners safely.
license: Proprietary
compatibility: XterFusion >=0.1; tools prowler, scout_suite, trivy, checkov, sandbox_cmd
allowed-tools:
  - sandbox_cmd
  - prowler
  - scout_suite
  - trivy
  - checkov
metadata:
  tags: [cloud, iam, aws, azure, gcp]
  version: "1.0"
  category: cloud
---

# Cloud IAM Assessment Playbook

Cloud findings are usually identity and exposure problems: a role that is more powerful than
its workload, a bucket that is public, or a trust policy that lets the wrong principal assume
a role. Treat every credential as custody-sensitive: read what is required, never copy secrets
out of the tenant, and never use discovered credentials beyond the approved account.

## Scope and stop conditions
- Confirm the account/subscription/project id is in scope before any API call.
- Discovery is read-only. Any mutation (`iam:CreateAccessKey`, policy attach, role assumption
  chains) is out of this skill and needs explicit approval and a rollback plan.
- If credentials are found, record the location and permission level only; do not exfiltrate
  or dump them into the report.

## 1. Provider and account identification
- Server-side SSRF/IMDS exposure (see ssrf-cloud-metadata) can reveal provider and account.
- DNS/domain and IP ranges narrow the provider; SaaS sign-in URLs (`login.microsoftonline.com`,
  `accounts.google.com`) reveal the identity plane.
- Authorized API identities:
```bash
sandbox_cmd: aws sts get-caller-identity
sandbox_cmd: gcloud config list && gcloud auth list
sandbox_cmd: az account show
```
Record account id, principal ARN/email, and default region.

## 2. Credential exposure review (read-only)
- Look in authorized repositories, CI configs, `.env`, container images, IaC files, and
  metadata endpoints for `AWS_ACCESS_KEY_ID`, service-account JSON, and Azure client secrets.
- `gitleaks`/`trufflehog` belong to source hunting; here confirm whether the credential is
  live with a read-only identity call, then stop.
- Validate IMDSv1 vs IMDSv2 and whether workload metadata is reachable from the app.

## 3. IAM policy analysis
- Enumerate identities and policy attachments:
  `sandbox_cmd: aws iam list-users --max-items 50` and `list-attached-user-policies`,
  `aws iam get-policy-version`, `aws iam list-roles`, `aws iam get-role`.
- Look for privilege paths:
  - wildcard actions/resources in customer policies;
  - `iam:PassRole` combined with `lambda:CreateFunction`, `ec2:RunInstances`, or
    `glue:CreateJob` (role substitution);
  - `iam:CreateAccessKey`/`CreateLoginProfile`/`AttachUserPolicy` on self or others;
  - `sts:AssumeRole` trust policies with `Principal: "*"` or weak conditions;
  - role chains (A -> B -> C) that cross admin boundaries.
- Azure: role assignments at subscription/resource-group scope, `Owner`/`User Access Administrator`,
  managed identity federation. GCP: `roles/iam.serviceAccountUser`, `iam.roles.update`,
  `iam.serviceAccounts.getAccessToken`, project-level owner bindings.
- Use `prowler` and `scout_suite` for breadth:
```bash
prowler aws --compliance cis_2.0_aws --severity high critical -M json-ocsf
scout_suite aws --report-dir .temp/scout
```
Run scanners with read-only identities and filter severity before reading output.

## 4. Public storage and exposure checks
- S3: `sandbox_cmd: aws s3api get-bucket-acl --bucket <name>` and
  `get-bucket-policy-status`; unauthenticated GET of a test object is enough evidence.
- GCP/Azure: `gcloud storage buckets describe`, Azure blob anonymous access via HEAD request.
- Do not enumerate bucket contents beyond one benign object; never download customer data.
- Check for public snapshots, AMIs, ECR/GCR images with secrets, and exposed functions.

## 5. IaC and posture checks
- `checkov -d . --framework terraform --compact` and `trivy config .` on the authorized repo.
- `trivy image <authorized-image>` for vulnerable components and embedded secrets.
- Compare declared policy intent with live policy; drift is a finding.

## 6. Evidence and verification
- Evidence: principal, policy JSON fragment (redacted), and the read-only API response that
  proves the permission. For exposure: URL, status, and first bytes only.
- Report the shortest privilege path in one line: `role X -> action Y -> admin`.
- Verifier re-runs one read-only API call with the same identity and observes the result.

## Pitfalls
- Don't run `prowler` with a read-write credential or from an untrusted workstation.
- `sts:AssumeRole` success can be denied later by SCPs; test the actual target action.
- Public bucket 403 can mean "public listing disabled"; a known public object is the proof.
- Account IDs and role ARNs are sensitive; redact in reports but keep reproducibility notes.
