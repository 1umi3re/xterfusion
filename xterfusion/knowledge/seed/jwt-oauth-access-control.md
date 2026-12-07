# JWT and OAuth Access Control Testing

Token-based authentication fails in predictable ways: weak verification, confused audiences and over-broad scopes. Test with tokens you are authorized to mint or modify.

## JWT structure and baseline

- [ ] Decode header and payload; note `alg`, `kid`, issuer, audience, expiry and custom claims.
- [ ] Capture a valid token and record its exact claims for the test account.
- [ ] Check whether the token is stored in a cookie (HttpOnly/Secure/SameSite) or in local storage.
- [ ] Identify refresh, rotation and logout behaviour.

```bash
python3 - <<'PY'
import base64, json, sys
token = sys.argv[1] if len(sys.argv) > 1 else ""
for part in token.split(".")[:2]:
    pad = "=" * (-len(part) % 4)
    print(json.loads(base64.urlsafe_b64decode(part + pad)))
PY
```

## Signature verification checks

- [ ] Flip one payload character and confirm the token is rejected (no silent acceptance).
- [ ] Try `alg: none` with an empty signature on a test endpoint.
- [ ] For HS256, check whether the server verifies with the public key as HMAC secret (algorithm confusion).
- [ ] Inspect `kid` handling for path traversal or injection into key lookup.
- [ ] Verify expired, not-yet-valid and future-issued tokens are rejected.

```bash
# Build an unsigned token in a lab only.
python3 - <<'PY'
import base64, json
enc = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
header = enc(json.dumps({"alg": "none", "typ": "JWT"}).encode())
payload = enc(json.dumps({"sub": "test", "role": "user"}).encode())
print(f"{header}.{payload}.")
PY
```

## Claim and scope abuse

- [ ] Change `role`, `is_admin`, `tenant`, `sub` or `scopes` one at a time and observe authorization.
- [ ] Check whether authorization trusts token claims instead of server-side role lookup.
- [ ] Test cross-tenant access with a valid token from another tenant.
- [ ] Check `aud`/`iss` validation; a token from a sibling service should not be accepted here.
- [ ] Test token replay after logout and after password change.

## OAuth flow checks

- [ ] Verify `state` is present, single-use and bound to the user session.
- [ ] Test redirect URI strictness: extra path, subdomain, double encoding, localhost variants, fragment tricks.
- [ ] Check PKCE enforcement for public clients and downgrade attempts.
- [ ] Confirm the authorization code is single-use and short-lived.
- [ ] Inspect scope handling: request broader scopes than granted and verify refusal.
- [ ] Test account linking flows for pre-authentication takeover and email-claim trust.

## Session and token hygiene

- [ ] Check token lifetime, refresh token rotation and reuse detection.
- [ ] Verify tokens are invalidated on privilege change and account disablement.
- [ ] Confirm secrets and signing keys are not exposed in client bundles or logs.
- [ ] Look for verbose errors that reveal token validation internals.

## Reporting

- [ ] Provide the modified claim and the differential response (authorized vs unauthorized resource).
- [ ] State whether the issue is token forgery, missing verification, scope escalation or CSRF-like flow abuse.
- [ ] Recommend pinned algorithms, explicit issuer/audience checks, server-side authorization and strict redirect matching.
- [ ] Mention responsible handling of any signing material observed (do not copy it into the report).
