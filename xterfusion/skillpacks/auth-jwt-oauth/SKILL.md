---
name: auth-jwt-oauth
description: >-
  Authentication review for JWT, session, OAuth 2.0 and OIDC flows: token inspection,
  claim tampering, secret/key handling, redirect_uri and state validation.
license: Proprietary
compatibility: XterFusion >=0.1; tools http_probe, jwt_tool, nuclei, ffuf
allowed-tools:
  - http_probe
  - sandbox_cmd
  - jwt_tool
  - ffuf
  - nuclei
metadata:
  tags: [auth, jwt, oauth, oidc, session]
  version: "1.0"
  category: auth
---

# JWT, Session and OAuth Review Playbook

Authentication bugs are about trust boundaries: which token fields does the server
believe, who can mint them, and what happens when validation is skipped. Start with token
inspection, then test one boundary at a time while keeping sessions separate for each role.

## Scope and stop conditions
- Never attack identity providers or other tenants outside the approved scope; the local
  application's callback and login endpoints are usually the boundary.
- Use dedicated test accounts per role. Do not modify other users' accounts, even to prove
  account takeover; demonstrate the primitive and stop.
- Secret cracking is bounded: one rule-based wordlist pass, no GPU farm against prod.

## 1. Map the auth surface
- Login, refresh, logout, registration, password reset, email verification, MFA, SSO
  callback, token endpoint, JWKS endpoint, and any admin impersonation feature.
```bash
http_probe(method="GET", path="/.well-known/openid-configuration")
http_probe(method="GET", path="/.well-known/jwks.json")
http_probe(method="POST", path="/api/login", json={"username": "test", "password": "test"})
```
Record every cookie and header set on login, refresh, and logout. Compare `Set-Cookie`
attributes: `HttpOnly`, `Secure`, `SameSite`, `Path`, `Domain`, expiry.

## 2. JWT inspection and tampering
```bash
jwt_tool eyJ... -d                                   # decode header/payload
jwt_tool eyJ... -T                                   # guided tamper mode
jwt_tool eyJ... -C -d wordlists/jwt-secrets.txt      # offline secret crack
jwt_tool eyJ... -X a                                 # alg=none variants
```
High-value tests, one at a time:
- `alg: none` / empty signature acceptance.
- Algorithm confusion: HS256 verified with a server RSA public key (fetch JWKS first).
- `kid` path/command injection when the server reads keys by `kid`.
- `jku` / `x5u` pointing at a URL you control — validate it is fetched before using.
- Claim trust: flip `role`, `is_admin`, `sub`, `tenant`, `iss`, `aud`; watch server checks.
- Expiry checks: expired, `nbf` in future, missing `exp`, and refresh-token rotation reuse.

## 3. Session behavior
- Session fixation: does login rotate the session id?
- Logout invalidation: replay the old cookie after logout.
- Concurrent session and password-change invalidation behavior.
- Token storage: localStorage vs HttpOnly cookie changes XSS impact; note CSRF exposure.
- Predictable ids and weak entropy: collect samples, check UUID v1/time or counter patterns.

## 4. OAuth 2.0 / OIDC checks
- `redirect_uri` validation: exact match vs prefix, path traversal (`/cb/../evil`),
  subdomain confusion, open redirect chaining, and fragment-based token leakage.
- `state` missing or not bound allows login CSRF; test with two accounts.
- PKCE downgrade: strip `code_challenge`/`code_verifier` and observe server behavior.
- Response mode/flow: implicit `id_token` leakage via Referer or logs.
- Scope escalation: request broader scope than the client is allowed; check token audience.
- Account linking: same email from different providers — check for takeover logic.

## 5. Evidence and verification
- Save raw tokens and decoded payloads side by side; never include live secrets in the
  report — use redacted tokens and state the exact replay steps.
- Prove impact with a before/after pair: same request with original token (denied) and
  tampered token (accepted), both reproducible.
- For session bugs, show the stale session still works after logout/password change.

## Pitfalls
- A tampered token accepted by an API gateway may still fail at the service; test the
  layer that matters for impact.
- Clock skew and cached JWKS can explain one-off results; repeat and rotate keys.
- CORS misconfiguration around token endpoints may be a separate finding — do not merge
  it into the auth bug without evidence.
