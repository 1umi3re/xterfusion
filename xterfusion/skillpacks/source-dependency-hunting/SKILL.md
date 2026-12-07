---
name: source-dependency-hunting
description: >-
  White-box source and dependency hunting: secret scanning, dangerous-code patterns,
  vulnerable/typosquatted dependencies, and CI pipeline trust issues with file:line evidence.
license: Proprietary
compatibility: XterFusion >=0.1; tools repo_inspect, semgrep, gitleaks, trufflehog, osv_scanner, trivy
allowed-tools:
  - repo_inspect
  - sandbox_cmd
  - semgrep
  - gitleaks
  - trufflehog
  - osv_scanner
  - trivy
  - checkov
metadata:
  tags: [source, sca, dependencies, secrets, supply-chain]
  version: "1.0"
  category: source
---

# Source Code and Dependency Hunting Playbook

White-box review should produce reproducible file:line evidence and a reachability argument,
not a raw scanner dump. Scan first for breadth, then read the code around every candidate to
decide whether it is reachable and exploitable.

## Scope and stop conditions
- Only review repositories explicitly authorized for this engagement; `repo_inspect` confines
  access to the mirrored workspace.
- Never run untrusted build scripts or install dependencies outside the sandbox channel.
- Found secrets are evidence: record location and validity, do not copy real values into the
  report or reuse them beyond the approved read-only check.

## 1. Establish a baseline
```bash
repo_inspect(path=".", action="tree")
sandbox_cmd: git -C repo log -1 --format='%H %ad' && git -C repo status --short
```
Record commit hash, branch, and lockfile hashes. Run scanners against the mirror, not a
developer workstation.

## 2. Secret scanning
```bash
gitleaks detect --source repo --report-format json --report-path .temp/gitleaks.json
trufflehog filesystem repo --json --no-update > .temp/trufflehog.jsonl
```
Also grep for high-signal patterns when scanners are unavailable: private-key headers,
`AKIA[0-9A-Z]{16}`, `ghp_`, `sk_live_`, `xox[baprs]-`, connection strings, and JWT secrets.
Classify each hit: live credential, rotated/dead, test fixture, or false positive. Verify only
with a read-only call and only when in scope.

## 3. Dangerous-code patterns (semgrep)
```bash
semgrep --config auto repo --json -o .temp/semgrep.json
semgrep --config "p/owasp-top-ten" repo
```
High-value manual greps and rule focus:
- Command execution: `eval`, `exec`, `subprocess.*shell=True`, `os.system`, `child_process.exec`,
  `Runtime.exec`.
- Deserialization: Python `pickle`/`yaml.load`, Java `ObjectInputStream`, .NET
  `BinaryFormatter`, PHP `unserialize`, JS `node-serialize`.
- SQL: f-string/format/concatenated queries and ORM `.raw`/`.extra`.
- Templates: user input passed to `render_template_string`, Twig `createTemplate`, Handlebars compile.
- File/path: `open(user_input)`, `os.path.join(root, user)`, `send_file`, zip extraction with
  entry names (`zip-slip`).
- Crypto: ECB mode, static IV, `md5`/`sha1` for passwords, `random` for tokens, hardcoded keys.
- AuthZ: missing ownership checks on object fetch, `request.args.get("role")` trust, JWT verify
  disabled (`verify_signature=False`, `algorithms=["none"]`).

## 4. Dependency analysis
```bash
osv_scanner scan source -r repo -o .temp/osv.json
trivy fs --scanners vuln,secret --format json repo > .temp/trivy-fs.json
```
- Map findings to the lockfile version and to a reachable import/call path; a vulnerable
  transitive package with no call path is lower severity.
- Review manifests for unpinned versions, Git URL dependencies, and install scripts
  (`postinstall`, `setup.py`, `build.rs`) that execute on install.
- Check typosquatting candidates and dependency-confusion exposure: internal package names
  published on public registries.
- For container/Dockerfile and IaC, use `trivy config` / `checkov -d` (see cloud pack).

## 5. CI/CD and supply chain
- Workflow files: pull-request-triggered jobs with secrets, `pull_request_target`,
  shell interpolation of PR titles, artifact consumption across trust boundaries.
- Unpinned third-party actions (`uses: owner/action@main`), self-hosted runners on public repos,
  OIDC trust policies allowing broad `sub` claims.
- Build reproducibility: unsigned artifacts, mutable image tags, missing SBOM/provenance.
- Review deploy scripts for secret echo/debug and world-readable artifact buckets.

## 6. Evidence and verification
- Format: `file:line`, code fragment (short), rule/reason, reachability note, suggested fix.
- Secrets: location, type, first/last 4 characters only, validity, rotation owner.
- Dependencies: package@version, advisory id, call path, fixed version.
- The verifier reads the same lines at the same commit hash and confirms the snippet exists.

## Pitfalls
- Auto scanners flood results; dedupe by rule + file and rank by reachability.
- Vendored/generated code inflates findings; check generator sources and exclude them.
- A secret-shaped test fixture may be intentionally invalid; verify before escalating.
- Version-only dependency findings can be wrong when the affected function is never called;
  state reachability explicitly.
