# Server-Side Template Injection Testing

Template injection turns user input into template code. Test with arithmetic markers first, then escalate only as far as needed to prove impact.

## Locating template-rendered inputs

- [ ] Check fields that appear in generated pages, emails, PDFs, invoices or notifications.
- [ ] Look for features with custom templates: greeting text, report headers, notification bodies, signature blocks.
- [ ] Identify likely engines from syntax and error pages: Jinja2/Twig, Freemarker, Velocity, Smarty, Handlebars, EJS, ERB.
- [ ] Note whether the field is rendered server-side once or on every page load.

## Detection with harmless arithmetic

- [ ] Submit a polyglot probe: `${7*7}`, `{{7*7}}`, `<%= 7*7 %>`, `#{7*7}`, `${{7*7}}`.
- [ ] Look for `49` in the rendered output or in generated documents.
- [ ] Distinguish template evaluation from client-side rendering by inspecting the raw response.
- [ ] Repeat with a non-matching control such as `{{7*6}}`; only differential results count.

```bash
curl -s -X POST "https://target.example/api/profile" \
  -H 'Content-Type: application/json' \
  -d '{"display_name":"{{7*7}}"}'
```

## Engine fingerprinting

- [ ] Jinja2/Twig: try `{{7*'7'}}` (Jinja2 yields a repeated string, Twig returns `49` or errors).
- [ ] Freemarker: try `<#assign x=7*7>${x}`.
- [ ] Velocity: try `#set($x=7*7)$x`.
- [ ] Smarty: try `{math equation="x*y" x=7 y=7}`.
- [ ] ERB/EJS: try `<%= 7*7 %>` and `<%= 7*7 %>` inside quoted JSON values.
- [ ] Record exact error text; stack traces often reveal engine and version.

## Controlled impact proof

- [ ] Prove file or command execution only with a safe marker file in a writable temp location.
- [ ] For Jinja2, document that `config` or object traversal is reachable without dumping secrets.
- [ ] For Freemarker, document `Execute`/`ObjectConstructor` availability using an allowed command such as `id`.
- [ ] Never run destructive or network-callback payloads unless the rules of engagement explicitly allow them.

```bash
# Safe marker proof in an isolated lab target
echo 'template-probe-ok' > /tmp/tpl_probe.txt
```

## Sandbox and mitigation review

- [ ] Check whether the engine sandbox is enabled and whether `safe`/`raw` filters are misused.
- [ ] Review user-controlled template storage: can low-privileged users create templates that admins render?
- [ ] Check for template source exposure through error messages and preview features.
- [ ] Look for SSTI in template names, locale files and email subject rendering.

## Reporting

- [ ] Provide the minimal expression that evaluates, the observed output and the engine version.
- [ ] Describe realistic impact: data access, server-side execution or credential exposure.
- [ ] Recommend logic-less templates for user content, sandboxed engines and strict input validation.
- [ ] Note whether the finding is stored (persistent) or reflected, and who must view the page for exploitation.
