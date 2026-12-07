---
name: reporting-verification
description: >-
  Engagement reporting and verification standards: finding structure, reproducible evidence,
  severity calibration, data handling, and independent retest acceptance criteria.
license: Proprietary
compatibility: XterFusion >=0.1; applies to all engagement output and verifier handoff
allowed-tools:
  - repo_inspect
  - artifact_fetch
metadata:
  tags: [reporting, verification, evidence, standards]
  version: "1.0"
  category: methodology
---

# Reporting and Verification Standards

Every finding must let an independent verifier reproduce the observation without the original
operator. If a finding cannot be replayed from the report, it is not verified — it is a lead.
Reports are written for two audiences: the fixer (engineering detail) and the risk owner
(business impact).

## 1. Finding template
Use these fields in order; keep each one concrete:
- **Title**: asset + bug class + impact, e.g. "Unauthenticated IDOR in /api/v2/invoices leaks
  any customer invoice".
- **Severity**: CVSS 3.1 base vector plus environmental justification; no inflation.
- **Asset / scope**: host, path, parameter, role, environment (prod/staging/lab).
- **Summary**: 2-3 sentences a non-specialist can follow.
- **Preconditions**: account role, feature flag, feature access, timing window.
- **Reproduction**: numbered, exact requests/commands, expected vs actual observation.
- **Evidence**: request/response pair or command output, timestamps, hashes, redactions.
- **Impact**: who can do what, data sensitivity, blast radius, required access level.
- **Remediation**: concrete fix with file/line or config key; defense in depth if relevant.
- **Verification**: verifier status, retest date, and the exact acceptance command.

## 2. Evidence standards
- Prefer text request/response pairs over screenshots. Screenshots are supplementary only.
- Keep raw HTTP with method, path, headers, cookies (redacted), and body; state the tool and
  version used to capture it.
- Evidence must be attributable: unique marker per request, timestamp, and relevant response
  status/length/hash.
- Redact secrets, tokens, personal data, and internal hostnames as required by the engagement;
  keep the unredacted originals in the evidence store, not in the report body.
- Hash every artifact you reference (`sha256`) and include the hash in the evidence table.

## 3. Severity calibration
- Score base CVSS from the proven primitive, not from a hypothetical chain. Note required
  privileges, user interaction, and scope change.
- Raise severity for: pre-auth reachability, broad tenant impact, sensitive data volume, and
  default deployments. Lower for: requires admin, requires physical access, low-value data.
- Separate findings when the fix differs (e.g. missing authz vs missing CSRF); merge duplicates
  from multiple endpoints into one finding with an endpoint list.
- Confidence must be explicit: confirmed (reproduced), likely (strong evidence, one gap), lead
  (needs more testing). Only confirmed findings get severities.

## 4. Data handling and confidentiality
- Minimize: collect only what proves the finding; delete copies beyond retention policy.
- Credentials: never include plaintext passwords or private keys; report location, type, and
  permission scope, and recommend rotation.
- PII: redact names/emails/identifiers in report bodies; reference evidence-store locations.
- Mark report distribution and retention, and confirm the recipient list before delivery.

## 5. Verification loop
- The verifier is independent: they receive asset, preconditions, reproduction steps, and
  expected observation — not the operator's interpretation.
- Acceptance criteria per finding: a single command/request chain returns the same observable
  result, with the same status/body marker, within the stated window.
- Status vocabulary: `verified`, `partial` (some claims reproduced), `failed` (not reproducible),
  `blocked` (target changed/unavailable), `out-of-scope`.
- Retest after remediation: same command must now fail in the documented way (403, empty,
  validation error), and the fix must not break the legitimate use case.
- Log verifier attempts with timestamp, identity, and result so disputes are resolvable.

## 6. Report quality checklist
- Every finding has reproduction, evidence, impact, remediation, and verification status.
- No raw dumps, no unredacted secrets, no unsupported hype in titles.
- Scope statement matches what was actually tested; list untested areas and blockers.
- Include environment/tool versions, engagement dates, and the final test-asset table.
- Executive summary counts findings by severity and status, and states residual risk.

## Pitfalls
- "Verified" on a screenshot alone is not verification; require a command or raw exchange.
- Cached or CDN-served evidence can mislead retest; note cache-busting parameters.
- A fix that blocks the test request but not the underlying bug is incomplete; retest the
  general class, not just the payload.
- Environment drift between report and retest is a finding in itself; document it.
