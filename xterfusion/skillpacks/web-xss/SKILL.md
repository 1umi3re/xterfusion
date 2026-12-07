---
name: web-xss
description: >-
  Cross-site scripting triage: locate reflection and DOM sinks, pick the right context,
  prove execution safely, and separate stored from reflected impact.
license: Proprietary
compatibility: XterFusion >=0.1; tools http_probe, dalfox, nuclei, ffuf
allowed-tools:
  - http_probe
  - sandbox_cmd
  - dalfox
  - ffuf
  - nuclei
metadata:
  tags: [web, xss, browser, client-side]
  version: "1.0"
  category: web
---

# Cross-Site Scripting Playbook

XSS is a context problem before it is a payload problem. Find where input lands, prove
HTML/JS execution with a benign marker, and document who can trigger it and who it
affects. Prefer a harmless `alert`/`console` marker over cookie theft.

## Scope and stop conditions
- Do not target other users, admins, or sessions unless the approved scope says so.
- A reflected string is not XSS until a browser actually executes it. Use a headless
  browser or the dalfox verification mode, not curl alone.
- Stop after one reproducible execution per sink class; chain impact only if in scope.

## 1. Reflection discovery
```bash
http_probe(method="GET", path="/search", query={"q": "xfprobe<test>"})
ffuf -u "https://target.example/search?q=FUZZ" -w wordlists/xss.txt \
  -mc 200 -mr "xfprobe<test>"
```
Tag each probe with a unique marker (`xf7a3`) so the response diff is unambiguous.
Check: HTML body, attribute values, JSON echoed into a script block, headers
(`Location`, `Referer`), and error pages.

## 2. Classify the context
- HTML text: try `<b>xf7a3</b>` then a safe script marker.
- Attribute: break out with `"` or `'`, then test event handlers.
- JavaScript string: use `';marker;//` only inside a test page you own.
- URL/href context: `javascript:` schemes may need encoding.
- DOM sinks: grep JavaScript for `innerHTML`, `document.write`, `eval`, `setTimeout`,
  `location`, `insertAdjacentHTML`, and postMessage handlers.

## 3. Safe execution proof
```bash
dalfox url "https://target.example/search?q=xf7a3" --skip-bav --no-spinner
dalfox file urls.txt --skip-bav --deep-domxss --output .temp/dalfox.txt
```
Use a payload that writes a visible marker only:
`<svg onload="document.title='xf7a3'">` or a benign alert. Never exfiltrate cookies,
tokens, or keystrokes in a client environment.

## 4. Stored / blind variants
- Submit the marker through every write path (profile, comment, filename, support form),
  then fetch the pages where it renders, including admin/listing views and emails if
  authorized.
- For blind XSS use an out-of-band callback you control and log only timestamp + UA.
- Check mutation XSS sinks: markdown renderers, sanitizers using `innerHTML`, and
  template engines that re-encode after filtering.

## 5. CSP, XSSI, and impact notes
- Inspect CSP with `http_probe`; missing `script-src` or `unsafe-inline` raises severity.
- `X-Content-Type-Options` and `Content-Type` accuracy affect whether browser sniffing
  turns uploads into script.
- Impact statement should name the victim privilege, required interaction, and whether
  HttpOnly/SameSite limits cookie reach. Do not overstate.

## 6. Evidence and verification
- Keep the exact URL/form submission and a DOM screenshot or console log showing the
  marker executed in a real browser profile.
- Report the sink, context, payload family, trigger role, and affected users.
- A verifier needs the URL plus the expected marker in the rendered DOM, not the raw
  response containing the encoded payload.

## Pitfalls
- HTML-encoded reflection is safe in text context but unsafe in attributes/JS.
- Double-encoding and UTF-7/UTF-16 tricks are rarely valid in modern browsers; test the
  actual rendering path before claiming impact.
- Sanitizer bypasses require browser proof; server-side filtering alone proves nothing.
