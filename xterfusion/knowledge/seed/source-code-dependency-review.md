# Source Code and Dependency Review

Static review finds the bugs scanners miss and prioritizes the ones that matter. Work from a scoped repository snapshot and keep analysis read-only.

## Repository triage

- [ ] Identify languages, frameworks and entry points from the manifest files.
- [ ] Locate authentication, authorization, session and crypto helpers first.
- [ ] Map routes/controllers to services and data access code.
- [ ] Search for debug flags, TODO/FIXME security notes and disabled checks.
- [ ] Record the exact commit hash under review for reproducibility.

```bash
git rev-parse HEAD > evidence.txt
git ls-files | sed 's/.*\.//' | sort | uniq -c | sort -rn | head -20
```

## High-value patterns to grep

- [ ] Raw query construction: string concatenation near `execute`, `query`, `raw`, `$where`.
- [ ] Command execution: `subprocess`, `os.system`, `exec`, `eval`, `Runtime.exec`, `child_process`.
- [ ] Unsafe deserialization: `pickle.loads`, `yaml.load`, `readObject`, `unserialize`, `Marshal.load`.
- [ ] Template rendering of user input and `safe`/`raw`/`Markup` filters.
- [ ] File paths built from request input; archive extraction without canonicalization.
- [ ] SSRF sinks: HTTP clients receiving user-controlled URLs, redirects enabled.
- [ ] Authorization checks that trust client-provided roles, ids or headers.

```bash
grep -rn --include='*.py' -E 'subprocess\.|os\.system|eval\(|pickle\.loads' . | head -40
grep -rn --include='*.java' -E 'readObject|Runtime\.getRuntime|ProcessBuilder' . | head -40
```

## Dependency review

- [ ] Generate an SBOM or lockfile diff and list direct plus transitive versions.
- [ ] Check known-vulnerability data for components in scope; verify exploitability in context.
- [ ] Identify abandoned packages, typosquat risk and packages pulled from untrusted registries.
- [ ] Review install scripts and postinstall hooks in JavaScript/Python packages.
- [ ] Check lockfile integrity: hashes present, commits pinned for git dependencies.

```bash
pip-audit -r requirements.txt 2>/dev/null || true
npm audit --omit=dev 2>/dev/null || true
```

## Secrets and configuration in code

- [ ] Search for API keys, private keys, connection strings and default credentials.
- [ ] Check `.env`, CI workflows, Dockerfiles and infrastructure-as-code for embedded secrets.
- [ ] Verify test fixtures do not contain production data or live tokens.
- [ ] Review logging for sensitive values and stack traces exposed to clients.

## Review output

- [ ] For each finding, cite file, line range, attacker-controlled input and sink.
- [ ] Classify confidence: confirmed by test, high-confidence static, or needs runtime validation.
- [ ] Provide a minimal remediation patch suggestion without editing the target repository.
- [ ] Deduplicate findings that share a single root cause.

## Verification handoff

- [ ] Convert static findings into runtime probes where a deployed instance exists.
- [ ] Note version-specific behaviour that could invalidate a static conclusion.
- [ ] Record false-positive checks performed (sanitizer present, sink unreachable, auth required).
