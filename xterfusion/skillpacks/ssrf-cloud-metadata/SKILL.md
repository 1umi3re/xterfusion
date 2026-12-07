---
name: ssrf-cloud-metadata
description: >-
  Server-side request forgery methodology: find fetch primitives, prove with a controlled
  callback, reach loopback and cloud metadata safely, and document impact.
license: Proprietary
compatibility: XterFusion >=0.1; tools http_probe, internal_service_probe, dns_enum
allowed-tools:
  - http_probe
  - internal_service_probe
  - dns_enum
  - sandbox_cmd
metadata:
  tags: [ssrf, cloud, metadata, network]
  version: "1.0"
  category: web
---

# SSRF and Cloud Metadata Playbook

SSRF turns a server-side fetch into your network position. The goal is a controlled,
provable side effect: your own listener receives a request, or a loopback/metadata response
is reflected. Never pivot into internal exploitation inside this skill; record the primitive
and hand impact assessment to the approval gate.

## Scope and stop conditions
- Only probe loopback/private ranges explicitly allowed by scope; internal services found
  via SSRF are findings, not targets for exploitation in this playbook.
- Cloud metadata access is read-only and limited to identity/instance identification; do
  not request IAM credentials unless the engagement explicitly authorizes credential impact
  testing, and never exfiltrate them.
- Stop after one controlled callback plus one restricted-target proof.

## 1. Find fetch primitives
Candidates: webhooks, avatar/image import, URL preview, PDF/screenshot generators, RSS
importers, office document rendering, SSO discovery, and "test connection" features.
```bash
http_probe(method="POST", path="/api/webhook/test", json={"url": "http://127.0.0.1:8080/xf"})
http_probe(method="POST", path="/api/import", form={"source": "https://callback.example/xf"})
```
Use a unique token per probe (`xf-7a3-<parameter>`) so callbacks are attributable.

## 2. Controlled callback baseline
- Start a listener inside your sandbox: `sandbox_cmd` running a one-shot HTTP server that
  logs method, path, headers, and timestamp, then returns 200.
- If outbound HTTP is impossible, use DNS: `dns_enum` or a collaborator domain and watch
  for resolution; DNS-only SSRF still proves fetch control.
- Confirm the callback happens server-side (your browser must not be the source).

## 3. Loopback and private-range bypass matrix
Test when the app allows only specific hosts or blocks obvious strings:
- `127.0.0.1`, `localhost`, `[::1]`, `0.0.0.0`, `127.1`, `2130706433` (decimal),
  `0177.0.0.1` (octal), `0x7f.0.0.1` (hex), `127.0.0.1.nip.io`.
- Redirect chains: an allowed URL that 302-redirects to loopback; test whether the fetcher
  follows redirects and re-validates the new host.
- DNS rebinding: short TTL record resolving first to a public IP, then to loopback.
- URL parsing differences: `http://allowed.example@127.0.0.1/`,
  `http://127.0.0.1#@allowed.example/`, unicode dots, mixed encodings.
```bash
internal_service_probe(target="127.0.0.1", port=8080)
```

## 4. Cloud metadata endpoints
Request identity documents only; capture status/body prefixes as evidence:
- AWS IMDS: `http://169.254.169.254/latest/meta-data/` and IMDSv2 requiring a PUT token
  header. IMDSv1 reachable is a real finding; IMDSv2-only limits it.
- GCP: `http://metadata.google.internal/computeMetadata/v1/` with `Metadata-Flavor: Google`.
- Azure: `http://169.254.169.254/metadata/instance?api-version=2021-02-01` with
  `Metadata: true`.
- Alibaba: `http://100.100.100.200/latest/meta-data/`.
Note hop-limit settings and whether the SSRF can set custom headers.

## 5. Other schemes (approval gated)
`file://` reads, `gopher://`/`dict://` for internal protocol interaction, and `ftp://` are
impactful. Only demonstrate `file://` read of a harmless file (e.g. `/etc/hostname`) when
authorized; no service exploitation via gopher inside this skill.

## 6. Blind SSRF and evidence
- Blind: rely on callback timing, DNS, and differential error text; repeat three times.
- Evidence: SSRF parameter, server-side callback log, blocked-target bypass pair, and the
  response indicator (status/body fragment) for metadata access.
- Report the network position gained (loopback, metadata, internal subnet) and the impact
  class; the verifier replays the request and observes the callback.

## Pitfalls
- The callback may come from an egress proxy or health checker; compare source IP/UA.
- Allowlist checks after DNS resolution use a different IP than the one later fetched —
  that is exactly the rebinding bug, but it needs a controlled authoritative DNS.
- A metadata 403 may mean IMDSv2 enforced, not "no SSRF"; record what was proven.
