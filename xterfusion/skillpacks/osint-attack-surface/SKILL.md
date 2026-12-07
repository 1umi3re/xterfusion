---
name: osint-attack-surface
description: >-
  Passive OSINT and attack-surface mapping: subdomain and DNS discovery, certificate and
  technology fingerprinting, content surface review, and scope-safe prioritization.
license: Proprietary
compatibility: XterFusion >=0.1; tools subfinder, amass, dnsx, httpx, whatweb, waybackurls, gau, katana
allowed-tools:
  - dns_enum
  - subfinder
  - amass
  - dnsx
  - httpx
  - whatweb
  - ffuf
  - feroxbuster
  - waybackurls
  - gau
  - katana
metadata:
  tags: [osint, recon, attack-surface, enumeration]
  version: "1.0"
  category: recon
---

# OSINT and Attack Surface Recon Playbook

Recon produces a validated, prioritized asset inventory — not a pile of URLs. Stay passive
and public-source first; every active probe must map to a host confirmed in scope. Record
collection time because OSINT staleness is a common source of false findings.

## Scope and stop conditions
- Passive collection is safe by default; active scanning (ffuf, feroxbuster, nmap) is only for
  confirmed in-scope hosts and honors the engagement rate budget.
- Do not contact third-party infrastructure (ISPs, unrelated cloud tenants) or attempt
  authentication against discovered services in this skill.
- Never store personal data beyond professional contact metadata needed for scope questions.

## 1. Domain and DNS surface
```bash
dns_enum(domain="target.example", record_types="A,AAAA,MX,NS,TXT,CAA")
subfinder -d target.example -silent | tee .temp/subs.txt
amass enum -passive -d target.example -o .temp/amass.txt
dnsx -silent -a -resp -l .temp/subs.txt
```
- Inspect SPF/DMARC/DKIM TXT records, CAA, MX providers, and NS delegation.
- Certificate transparency: correlate SANs across CT logs with the discovered host list.
- Reverse-WHOIS and ASN mapping to find related domains; verify ownership before probing.
- Zone-transfer attempt only if a name server is in scope: `dig AXFR @ns.target.example target.example`.

## 2. HTTP fingerprinting
```bash
httpx -l .temp/subs.txt -silent -title -tech-detect -status-code -web-server \
  -o .temp/live.txt
whatweb -a 3 https://target.example
```
- Classify: login portals, API gateways, admin panels, cloud storage, dev/staging, default pages.
- Note server/framework versions, TLS certificate CN/SAN, redirect chains, and CDN presence.
- Prefer httpx before any content discovery to avoid scanning dead hosts.

## 3. Historical URL and content surface
```bash
waybackurls target.example | tee .temp/wayback.txt
gau target.example --threads 5 | tee .temp/gau.txt
katana -u https://target.example -silent -d 2 -o .temp/katana.txt
```
- Extract parameters, JS file paths, API endpoints, old admin paths, and upload endpoints.
- Review JS bundles for endpoints, tokens, feature flags, and source maps.
- Look for `.git/`, `.env`, backup archives, directory listing, and debug endpoints before
  fuzzing blindly.

## 4. Content and file discovery (in-scope)
```bash
ffuf -u https://target.example/FUZZ -w wordlists/common.txt -mc 200,204,301,302,401,403 \
  -fc 404 -rate 20
feroxbuster -u https://target.example -w wordlists/common.txt --rate-limit 20
```
Filter by status and response size, dedupe soft-404 pages, and stop on a stable pattern.
Record discovery timestamps; a path that existed yesterday may return 404 today.

## 5. Leak and exposure sources
- Search public code hosting for the org/domain strings; verify leaked keys with read-only
  identity calls and report only location and scope.
- Cloud storage: common bucket naming patterns, but do not enumerate contents.
- Check public S3/GCS/Azure blobs referenced in JS; unauthenticated listing of one object is
  enough evidence.
- Job posts, docs, and status pages often reveal internal tooling and third-party providers.

## 6. Prioritization and evidence
- Rank assets by business role and exposure: internet-facing admin > API with auth > staging,
  and mark confidence (confirmed/derived/historical).
- Evidence: source URL or query, timestamp, raw output line, and dedupe key (host, path).
- Deliver a table compatible with scoping: host, port, tech, owner guess, priority.

## Pitfalls
- Wildcard DNS creates infinite subdomains; test a random label and filter responses.
- CDN fronting hides shared infrastructure; map to the real origin only if in scope.
- Historical URLs may be retired or owned by others now; confirm before probing.
- Tech detection false positives are common from headers alone; corroborate with a second
  signal (behavior, asset path, headers) before concluding a platform version.
