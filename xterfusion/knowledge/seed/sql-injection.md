# SQL Injection Testing Guide

Use this checklist only against systems inside the authorized scope. Record the exact request, response and evidence hash for every confirmation step.

## Mapping the input surface

- [ ] Enumerate query-string, JSON body, form, cookie and header parameters that reach a database.
- [ ] Note numeric identifiers, sort/filter fields and pagination offsets; these are the highest-yield injection points.
- [ ] Identify the backend flavour from error text, banner headers or response timing.
- [ ] Capture a baseline response for every parameter before mutating anything.

```bash
curl -s -o baseline.html -w '%{http_code} %{size_download}\n' \
  "https://target.example/api/items?id=1"
```

## Detection probes

- [ ] Send quote/comment payloads: `'`, `"`, `'--`, `1) OR 1=1--`.
- [ ] Compare status, body length and error signatures against the baseline.
- [ ] Try boolean pairs that should differ: `AND 1=1` versus `AND 1=2`.
- [ ] Try time-based pairs where error output is suppressed: `SLEEP(3)` and a no-delay control.
- [ ] Prefer differential evidence over a single "successful" payload; repeat each probe three times.

```bash
for p in "'" "')" "1 OR 1=1" "1 AND 1=2"; do
  curl -s -o /dev/null -w "%{http_code} %{time_total} $p\n" \
    --data-urlencode "id=${p}" "https://target.example/api/items"
done
```

## Confirming impact safely

- [ ] Establish the number of returned columns with `ORDER BY n` or `UNION SELECT` cardinality probes.
- [ ] Extract only proof data needed for the report (version string, current user, one non-sensitive row).
- [ ] Never dump credentials, PII or full tables; stop at the minimum reproducible evidence.
- [ ] Check whether stacked queries are supported before attempting writes; do not mutate production data.
- [ ] Verify the same finding through an independent second parameter or endpoint.

## Blind and second-order cases

- [ ] Test blind boolean and time-based paths on insertion and update handlers.
- [ ] Plant a marker in a stored field, then read it back through a different feature (second-order injection).
- [ ] Check batch import, report export and admin search functions.
- [ ] Review ORM query builders for raw fragments, string interpolation and dynamic `ORDER BY`.

## Remediation guidance to cite

- [ ] Parameterized queries or prepared statements for every value; identifiers must be allowlisted.
- [ ] Least-privilege database accounts, no stacked-query support and disabled verbose errors.
- [ ] Negative input validation for type, length and range before the value reaches the query layer.
- [ ] Regression retest with the original payload plus two encoding variants.

## Reporting notes

- [ ] Include parameter name, payload, expected versus observed behaviour and timestamp.
- [ ] Attach redacted request/response evidence and a SHA-256 hash of the raw capture.
- [ ] State the highest demonstrated impact honestly; do not extrapolate beyond evidence.
