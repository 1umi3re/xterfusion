---
name: web-ssti
description: >-
  Server-side template injection testing: detect arithmetic evaluation, identify the
  engine, build a minimal sandbox-escape proof, and distinguish SSTI from XSS/SQLi.
license: Proprietary
compatibility: XterFusion >=0.1; tools http_probe, ffuf, nuclei, sandbox_cmd
allowed-tools:
  - http_probe
  - sandbox_cmd
  - ffuf
  - nuclei
metadata:
  tags: [web, ssti, template, rce]
  version: "1.0"
  category: web
---

# Server-Side Template Injection Playbook

SSTI appears where user input is rendered by a template engine (Jinja2, Twig, Freemarker,
Velocity, Mustache, Handlebars, EJS, Smarty, Pebble, Thymeleaf). Prove arithmetic
evaluation first, identify the engine, then demonstrate the smallest possible impact.
Do not run destructive commands just to prove RCE; `id` or a file read is enough.

## Scope and stop conditions
- Only render expressions you can explain; avoid infinite loops, huge allocations, or
  engine crashes that could take the service down.
- Stop after engine identification plus one controlled evaluation proof; escalate only
  when the verifier needs to see RCE impact explicitly.
- High-risk actions (file read, command execution) need approval and a cleanup plan.

## 1. Find render points
- User-controlled text that reappears in a greeting, email body, invoice, PDF, or
  markdown page is a candidate.
- Enumerate with unique markers then probe expression delimiters:
  `{{7*7}}`, `${7*7}`, `#{7*7}`, `%{7*7}`, `{{7*'7'}}`, `<%= 7*7 %>`.
```bash
http_probe(method="GET", path="/greet", query={"name": "{{7*7}}"})
http_probe(method="POST", path="/render", form={"template": "${7*7}"})
```
Expected: `49` embedded in the response rather than the literal payload.

## 2. Fingerprint the engine
- Jinja2/Twig: `{{7*'7'}}` returns `7777777` in Jinja2 and `49` in Twig.
- Freemarker: `${7*7}` evaluates; `${"freemarker.template.utility.Execute"?new()("id")}`
  is a known dangerous gadget — do not run it without approval.
- Velocity: `#set($x=7*7)$x`; Smarty: `{$smarty.version}`.
- Thymeleaf: `__${7*7}__::.x` style preprocessing; SpringEL payloads use `T(...)`.
- Mustache/Handlebars are logic-less: `{{7*7}}` stays literal unless helpers exist;
  check for `{{#with}}` helper abuse instead.

## 3. Controlled impact proof
- Read a harmless file or environment marker with explicit approval, e.g. render the
  engine version or a fixed string from a template global.
- For Jinja2 prefer `{{7*7}}` then a documented config read in a lab clone; never dump
  secrets into a production response.
- Capture a diagnostic error page only after confirming it is reachable within scope.

## 4. Template-specific notes
- Look for user-controlled template names (`?template=invoice.html`) — path traversal
  plus SSTI is a common design flaw; map allowed names first.
- PDF/report generators often run a headless browser or wkhtmltopdf; local file access
  may be the real impact, not RCE.
- Client-side template injection (Angular/Vue) evaluates in the victim browser; treat it
  as XSS with browser proof.

## 5. Evidence and verification
- Store the request, the rendered response line, and the math/identifier evidence.
- Report engine, context, evaluation proof, and impact class (info leak vs RCE).
- A verifier reproduces by re-sending the same request and observing the evaluated
  string; no screenshot needed if the response is unmistakable.

## Pitfalls
- `${7*7}` may evaluate in the browser or in a WAF expression language, not the server.
- Some apps reflect payloads decoded; confirm the value changed from input to 49.
- Blind SSTI in async workers shows up only in emails/exports — verify the rendered
  artifact before claiming it.
