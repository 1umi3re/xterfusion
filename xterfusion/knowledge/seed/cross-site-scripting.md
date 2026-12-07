# Cross-Site Scripting Review

This checklist covers reflected, stored and DOM-based XSS. Only test targets you are authorized to assess, and avoid payloads that could alter data for real users.

## Context discovery

- [ ] Enumerate every reflection point: query parameters, hash fragments, error pages, search terms, profile fields and file names.
- [ ] Classify each reflection by HTML context: element text, attribute value, URL attribute, JavaScript string, CSS or JSON.
- [ ] Determine the encoding that is already applied before choosing a payload.
- [ ] Check response headers for `Content-Security-Policy`, `X-Content-Type-Options` and cookie flags.

```bash
curl -s -D headers.txt "https://target.example/search?q=probe123" \
  | grep -o 'probe123' | head -3
```

## Reflected XSS probes

- [ ] Use a harmless marker first: `probe123` and confirm exact reflection position.
- [ ] Try context-appropriate breakouts: `"><b>marker</b>`, `';alert(1)//`, `</script><b>marker</b>`.
- [ ] Test both raw and percent-encoded forms; some filters decode once and re-encode later.
- [ ] Verify whether the payload executes in a real browser session or only reflects unescaped bytes.
- [ ] Capture console output or DOM mutation as evidence rather than relying on visual inspection.

## Stored XSS probes

- [ ] Identify features that persist user content: comments, profiles, tickets, filenames, chat, audit logs.
- [ ] Submit a non-destructive marker payload and view the record from a second account.
- [ ] Test admin-only rendering paths, export-to-HTML features and email templates.
- [ ] Check truncation, rich-text sanitizers and Markdown renderers for bypasses.

## DOM-based cases

- [ ] Search JavaScript for `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval` and `setTimeout(string)`.
- [ ] Trace data flows from `location`, `document.referrer`, `postMessage` and `localStorage` into sinks.
- [ ] Test hash, fragment and URL-parameter round trips without sending requests to the server.
- [ ] Confirm whether a framework sanitizes sinks by default and whether bypasses are reachable.

## Filter and sanitizer bypass checks

- [ ] Test mixed case, duplicate tags, null bytes, HTML entities and unusual whitespace.
- [ ] Check sanitizer configuration against an allowlist rather than a denylist.
- [ ] Attempt event-handler injection into allowed attributes (`onerror`, `onfocus`, `onload`).
- [ ] Test `javascript:` and `data:` URLs in redirect, image and anchor sinks.

```bash
python3 - <<'PY'
from urllib.parse import quote
payload = '"><img src=x onerror=alert(1)>'
print(quote(payload, safe=""))
PY
```

## Evidence and reporting

- [ ] Record payload, sink, context, browser version and the JavaScript that executed.
- [ ] Provide a screenshot plus a text trace of the request and response.
- [ ] Explain whether the impact requires victim interaction, privileged viewing or an authenticated session.
- [ ] Recommend output encoding per context, trust boundaries, sanitizers and CSP as defence in depth.
