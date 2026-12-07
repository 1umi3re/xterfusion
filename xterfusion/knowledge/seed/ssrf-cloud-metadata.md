# SSRF and Cloud Metadata Testing

Server-side request forgery lets an attacker coerce a server into calling internal or privileged endpoints. Stay strictly inside the authorized scope and never pull real credentials into reports.

## Finding URL-fetching features

- [ ] Inventory features that accept URLs: webhooks, link previews, image fetch, PDF and screenshot rendering, import jobs, RSS and SAML/OIDC metadata.
- [ ] Note redirects, DNS-rebinding and proxy parameters; these often bypass naive host checks.
- [ ] Identify which HTTP client is used and whether it follows redirects automatically.

```bash
python3 -m http.server 9000 --bind 0.0.0.0
```

## Safe internal reachability probes

- [ ] Point the feature at your own listener to confirm outbound requests happen.
- [ ] Record the source IP, user agent and headers observed by the listener.
- [ ] Test localhost variants: `127.0.0.1`, `127.1`, `0177.0.0.1`, `0.0.0.0`, `[::1]`.
- [ ] Test alternate schemes: `file://`, `gopher://`, `dict://`, `ftp://` where the client supports them.
- [ ] Test decimal and hexadecimal IP encodings if allowlists parse text before resolution.

## Cloud metadata endpoints (authorized cloud accounts only)

- [ ] AWS IMDS: `http://169.254.169.254/latest/meta-data/`; check whether IMDSv2 tokens are enforced.
- [ ] GCP: `http://metadata.google.internal/computeMetadata/v1/` with `Metadata-Flavor: Google`.
- [ ] Azure: `http://169.254.169.254/metadata/instance?api-version=2021-02-01` with `Metadata: true`.
- [ ] Do not exfiltrate or retain credentials. Prove access with a header-only request and redact the value in evidence.
- [ ] Check ECS task and EKS pod identity endpoints for the same reachability pattern.

```bash
# Example probe against a controlled test instance behind the vulnerable feature.
curl -s -H 'Metadata-Flavor: Google' \
  'http://metadata.google.internal/computeMetadata/v1/project/project-id'
```

## Filter bypass review

- [ ] Review the parser used for allowlists: regex, `endswith`, string prefix or full URL parse.
- [ ] Test userinfo tricks: `https://allowed.example@169.254.169.254/`.
- [ ] Test path and query tricks: `https://allowed.example/redirect?u=http://169.254.169.254/`.
- [ ] Test DNS names that resolve to internal addresses, then rebind after validation.
- [ ] Test double encoding and case variation in schemes and hostnames.

## Impact statements to verify

- [ ] Internal service enumeration: which hosts and ports are reachable from the application server.
- [ ] Authentication bypass: internal admin panels or cloud control planes that trust the caller.
- [ ] Data exposure: file scheme reads or metadata responses visible in output.
- [ ] Record whether responses are returned fully, truncated or only reflected as errors/timing.

## Remediation recommendations

- [ ] Resolve the hostname once and validate the resolved IP against a deny rule for private ranges.
- [ ] Enforce an allowlist of schemes, hosts and ports per feature; disable redirects by default.
- [ ] Block link-local, loopback, private and metadata endpoints at the network egress layer.
- [ ] Isolate fetchers in a sandbox with no access to internal services.
