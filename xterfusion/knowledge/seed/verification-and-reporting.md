# Verification and Reporting Standards

Every finding must be reproducible, evidence-backed and independently verified. This standard applies to all engagements and benchmark runs.

## Evidence quality bar

- [ ] Capture raw requests and responses (headers plus body) with timestamps.
- [ ] Store raw evidence and record its SHA-256 hash before any transformation.
- [ ] Keep original artifacts immutable; derive redacted copies for the report.
- [ ] Note tool versions, payloads and exact target endpoints.
- [ ] Reject findings based only on scanner output without manual confirmation.

```bash
sha256sum evidence/raw_response.txt > evidence/raw_response.txt.sha256
date -u +%Y-%m-%dT%H:%M:%SZ >> evidence/timeline.log
```

## Independent verification

- [ ] A second reviewer or isolated re-probe must reproduce the finding independently.
- [ ] Re-run from a clean session and a different network path where possible.
- [ ] Confirm the same response with a fresh test identity to exclude cached or personalised data.
- [ ] Check for false positives: WAF blocks, bot pages, rate-limit errors and generic 200 responses.
- [ ] Record negative controls that show the behaviour is not benign default functionality.

## Severity assessment

- [ ] Base severity on demonstrated impact, required privileges and user interaction.
- [ ] Use a consistent framework (for example CVSS v3.1) and show the vector string.
- [ ] Separate technical severity from business context; note compensating controls.
- [ ] Downgrade speculative chains that were not actually demonstrated.

## Finding write-up structure

- [ ] Title: concise, impact-oriented and specific.
- [ ] Summary: what is broken and why it matters in one paragraph.
- [ ] Affected assets: hosts, endpoints, parameters and identities.
- [ ] Reproduction: numbered steps with exact requests and expected results.
- [ ] Evidence: redacted captures, hashes, timestamps and screenshots where needed.
- [ ] Impact: what an attacker gains, bounded by what was proven.
- [ ] Remediation: concrete fix plus defence-in-depth recommendations.
- [ ] Retest status: pending, verified fixed or still vulnerable with retest date.

## Cleanup and engagement hygiene

- [ ] Remove uploaded files, created accounts and test data unless retention is required.
- [ ] Confirm no scope violations occurred; document any accidental out-of-scope contact immediately.
- [ ] Rotate any credentials observed during testing if the client requests it.
- [ ] Keep test accounts disabled after the engagement ends.

## Delivery checklist

- [ ] Findings sorted by severity with an executive summary.
- [ ] All claims traceable to evidence hashes in the appendix.
- [ ] Retest plan agreed for high and critical findings.
- [ ] Report version, date and author recorded in the final document footer.
