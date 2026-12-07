---
name: waf-cdn-bypass
description: >-
  WAF/CDN fingerprinting and controlled bypass: origin discovery via DNS history and
  certificates, payload normalization variants, and verification of true origin reachability.
license: Proprietary
compatibility: XterFusion >=0.1; tools http_probe, wafw00f, dnsx, subfinder, nmap
allowed-tools:
  - http_probe
  - sandbox_cmd
  - wafw00f
  - dnsx
  - subfinder
  - nmap
metadata:
  tags: [waf, cdn, bypass, evasion, recon]
  version: "1.0"
  category: web
---

# WAF and CDN Bypass Playbook

A WAF bypass is only a finding when it changes the security outcome. The legitimate goal of
this playbook is to reach the origin so your normal testing is not blocked by edge rules —
never to break authorization, and never to stress-test the edge with payload floods.

## Scope and stop conditions
- Confirm the target's apex domain is in scope; subdomains discovered must be confirmed as
  in-scope before probing.
- No L7 denial testing, no huge payload lists against the edge; keep under the rate budget.
- Stop when origin access is demonstrated by a differential response. Do not attack the
  origin differently than the application allows.

## 1. Fingerprint the edge
```bash
wafw00f https://target.example
http_probe(method="GET", path="/")
```
Inspect response headers (`Server`, `Via`, `X-Cache`, `CF-Ray`, `X-Akamai-*`, `X-Sucuri-*`),
block page body/status (403/406/429/1020), TLS issuer, and DNS CNAME chain. Determine CDN
provider and whether the WAF sits in front of a load balancer or directly on the origin.

## 2. Origin discovery (in-scope only)
- Certificate transparency: query CT logs for `target.example` and correlate SANs with
  pre-CDN IPs from passive DNS history.
- Subdomains: `subfinder -d target.example -silent | dnsx -silent -a -resp`
- Historical DNS: `dnsx` against known hostnames; look for staging/dev hosts that predate
  the CDN and share the same app.
- Custom ports and non-standard hosts: `nmap -Pn -p 80,443,8080,8443,8000,9000 <candidate-ip>`
- Direct-IP request with `Host: target.example` over HTTP/HTTPS; a 200 app response with no
  CDN headers confirms origin reachability.
- Check internal-only hostnames that leak via headers, emails, JS config, and robots.txt.

## 3. Payload normalization variants
When edge rules block a legitimate test payload, try equivalent encodings rather than
bigger payloads:
- URL encode selectively, double-encode, HTML entities in HTML contexts.
- Case changes and SQL comment insertion between keywords (`UNION/**/SELECT`), whitespace
  alternatives (`%09`, `%0a`, `+`), and equivalent operators.
- HTTP parameter pollution and duplicate keys; array vs scalar binding differences.
- Content-Type switching: JSON body with form parser, multipart with URL-encoded body,
  `charset` variants, and missing/extra Content-Length handling.
- Header normalization: `X-Forwarded-For`, `X-Original-URL`, `X-Rewrite-URL` may route
  differently; only useful when a backend misconfiguration exists.
- Chunked transfer encoding and long paths for parser differentials.

## 4. Verify the bypass
- Re-run the same request through CDN vs direct origin and diff status/body/headers.
- Confirm the edge still blocks the canonical payload while the variant reaches the app —
  that is the evidence.
- Record the origin IP/host, the exact request, and the app response; a generic 200 page is
  not proof (could be a default vhost).

## 5. Notes on caching and geo rules
- CDN caches may serve an old blocked page; bust with a unique query string.
- Geo/IP-based WAF rules can be tested only from available egress; note the egress country
  in evidence.
- TLS SNI mismatch can reveal virtual host behavior; use only in-scope hostnames.

## Pitfalls
- A `200` from an unknown IP can be a parking page owned by the CDN; verify app-specific
  content (`/favicon.ico` hash, title, a known API response).
- Some CDNs proxy to the origin regardless; direct IP access may not be a bypass.
- Bypassing WAF does not imply vulnerability; it only restores the test baseline.
