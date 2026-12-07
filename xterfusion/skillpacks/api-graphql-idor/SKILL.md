---
name: api-graphql-idor
description: >-
  API authorization testing: map schemas, hunt broken object-level authorization and mass
  assignment, and probe GraphQL introspection, batching and field-level access.
license: Proprietary
compatibility: XterFusion >=0.1; tools http_probe, ffuf, graphql_cop, nuclei
allowed-tools:
  - http_probe
  - ffuf
  - graphql_cop
  - nuclei
metadata:
  tags: [api, graphql, idor, authorization, rest]
  version: "1.0"
  category: web
---

# API, GraphQL and IDOR Playbook

Most API findings are authorization failures, not parameter injection. Use two accounts of
different privilege (A = normal, B = normal, C = admin if available), keep their credentials
separate, and test every object reference with the "wrong" identity.

## Scope and stop conditions
- Use only test accounts you were given; never read another real user's data. Prove IDOR by
  returning a field you control (e.g. your own email) or by a 200 with distinct length.
- Mass assignment and state-changing requests need an approval plan; revert changes.
- Rate limits are part of the scope: batch requests carefully and honor 429s.

## 1. Discover the schema
```bash
http_probe(method="GET", path="/openapi.json")
http_probe(method="GET", path="/swagger.json")
http_probe(method="GET", path="/api-docs")
http_probe(method="OPTIONS", path="/api/v1/users")
http_probe(method="POST", path="/graphql", json={"query": "{__typename}"})
```
Enumerate version prefixes (`/v1`, `/v2`, `/internal`), undocumented endpoints from JS
bundles, and methods the UI never calls. `ffuf` the base with an API wordlist, filtering
baseline 404 size.

## 2. GraphQL introspection and schema abuse
```bash
graphql_cop -u https://target.example/graphql --introspect
http_probe(method="POST", path="/graphql",
           json={"query": "{__schema{types{name,fields{name}}}}"})
```
- If introspection is disabled, try field suggestions via a deliberately invalid field
  query; error messages often leak the schema.
- Test aliases to bypass per-field rate limits: one request asking the same mutation with
  many aliases exercises server-side cost limits.
- Check query depth/cost limits, batched operations in one document, and mutation
  authorization independent of query authorization.
- Look for `node(id:)`-style global identifiers and test them across accounts.

## 3. BOLA / IDOR workflow
- Collect object ids per role from list/detail endpoints: numeric, UUID, slug, composite.
- For each endpoint, replay with B's token using A's object id, then A's token with B's id.
- Try id transformations: +/-1, zero-padded, hex, URL-encoded, case changes, and
  `id[]=a&id[]=b` parameter pollution.
- Check nested references: `/users/{id}/invoices/{inv}` often validates the first id only.
- Compare response codes: 403 is protected; 404 may be intentional; 200 with data is a bug.
- Test headers that imply identity: `X-User-Id`, `X-Tenant-Id`, `X-Org` — if accepted,
  that is an auth bypass, record it separately.

## 4. Mass assignment and field-level access
- Add fields the UI never sends: `role`, `is_admin`, `verified`, `tenant_id`, `credits`.
- Check PATCH vs PUT semantics; partial updates often whitelist less strictly.
- For GraphQL, request fields the UI does not request (hidden fields, private fields) and
  try mutations that change ownership fields.

## 5. Evidence and verification
- Build a role x endpoint x object matrix in the report: expected vs observed.
- Keep raw request/response pairs for the failing pair only; redact tokens.
- Verifier replays with account B's token and the same object id and confirms 200 + the
  marker field; 403/404 is not evidence.

## Pitfalls
- Cached responses can make B see A's data without authorization bug; use a unique query
  parameter to bypass cache and re-test.
- A 200 with an empty list may be silently filtered; change the query to reveal data.
- Rate-limit 429 during enumeration can look like authorization denial; slow down first.
- Different API gateways may enforce different checks; test the backend path used by mobile
  or internal clients if in scope.
