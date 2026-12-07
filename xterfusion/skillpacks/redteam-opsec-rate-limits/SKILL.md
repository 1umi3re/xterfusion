---
name: redteam-opsec-rate-limits
description: >-
  Red-team operational discipline: rules of engagement, deconfliction, egress hygiene, global
  rate-limit budgets, safe tool defaults, evidence logging, and clean teardown.
license: Proprietary
compatibility: XterFusion >=0.1; applies to all engagement tools and channels
allowed-tools:
  - http_probe
  - sandbox_cmd
  - job_start
  - job_status
metadata:
  tags: [red-team, opsec, rate-limit, rules-of-engagement]
  version: "1.0"
  category: opsec
---

# Red Team OPSEC and Rate-Limit Discipline

Authorization is continuous, not a one-time signature. This skill defines the operating
discipline that keeps every other playbook inside the rules of engagement: known targets, known
timing, bounded request rates, attributable egress, and no surprises for the client.

## 1. Rules of engagement check
- Keep a written target list (hosts, CIDRs, domains, exclusions) and a time window. Anything not
  listed is out of scope until the lead confirms in writing.
- Know the escalation contacts, stop conditions, and forbidden techniques. Default forbidden:
  destructive payloads, real data exfiltration, persistence, third-party targeting, DoS.
- Record the authorization reference (engagement id, approval time) with each new test phase.

## 2. Deconfliction
- Announce test windows and source IPs/ASNs to the client's blue team when the engagement allows;
  otherwise agree on a marker (e.g. a fixed User-Agent suffix or header) that identifies your
  traffic in their logs.
- Use unique canary values in payloads so client defenders can distinguish test activity.
- When an alert is raised, pause testing and confirm deconfliction before continuing.

## 3. Egress and attribution hygiene
- Use engagement-provisioned infrastructure; no personal accounts, no shared VPN exits, and no
  routing through third-party proxies owned by others.
- Separate browser profiles and cookie jars per target/role so sessions do not bleed.
- Log your egress IPs and timestamps per phase so traffic can be matched during review.
- Never include client secrets, tokens, or personal data in AI chat, ticketing, or notes outside
  the approved evidence store.

## 4. Global rate-limit budget
- Define one global request budget per asset and per engagement window; distribute it across
  tools rather than letting each tool self-limit.
- Suggested safe defaults (adjust to scope):
  - `nmap -T2 --max-rate 50 --max-retries 1`
  - `ffuf -rate 20 -t 5 -timeout 10`
  - `nuclei -rate-limit 15 -bulk-size 5 -concurrency 5`
  - `sqlmap --delay 1 --timeout 10 --retries 1 --threads 1`
  - `hydra -t 1 -W 5` with an explicit attempt cap.
- Backoff on 429/503: exponential with jitter, then stop the phase if limits persist. A 403 is a
  response, not permission to increase volume.
- Use `job_start`/`job_status` for long scans so concurrency is visible in one place; cap the
  number of concurrent jobs.

## 5. Safe tool defaults
- Read-only mode first; state-changing requests carry a written cleanup plan.
- No full-range port scans on production networks without explicit approval; use small,
  prioritized port sets.
- Fuzzing: exclude destructive methods (DELETE) by default, keep wordlists bounded, and filter
  by baseline to avoid soft-404 storms.
- Credential attacks: policy-aware caps from the credential pack; stop on lockout signals.
- Exploitation: benign proof (id, marker file) over shells; no persistence.

## 6. Evidence and logging discipline
- Keep a session ledger: phase, tool, target, start/end, requests sent, artifacts, approvals.
- Save raw tool output in the evidence store with timestamps; do not edit raw logs.
- Redact secrets at report time, not at capture time; keep originals under retention control.
- Screenshots are supplementary; prefer deterministic command output.

## 7. Teardown and close-out
- Kill background jobs (`job_status` then cancel), stop tunnels, remove uploaded files, restore
  any modified state, and revoke test credentials.
- Verify teardown with a final check: no active listeners, no test files, no open sessions.
- Deliver deconfliction notes (traffic windows, source IPs, canary values) with the report.

## Pitfalls
- Parallel tools multiply the effective rate; sum their rates against the budget.
- Retry settings silently multiply traffic; set `--retries 1` and no automatic re-runs.
- Client WAFs may block your source IP mid-engagement; coordinate instead of rotating to bypass.
- "Read-only" endpoints can still log, alert, or page on-call; timing discipline matters.
- Never reuse engagement infrastructure for unrelated testing; attribution must stay unambiguous.
