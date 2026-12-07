---
name: file-upload-lfi-rce
description: >-
  File upload, path traversal and local file inclusion to controlled execution: extension
  and content bypasses, include chains, log poisoning, and cleanup discipline.
license: Proprietary
compatibility: XterFusion >=0.1; tools http_probe, ffuf, upload_exec, nuclei
allowed-tools:
  - http_probe
  - sandbox_cmd
  - ffuf
  - upload_exec
  - nuclei
metadata:
  tags: [web, file-upload, lfi, rce, path-traversal]
  version: "1.0"
  category: web
---

# File Upload, LFI and RCE Playbook

Upload and inclusion bugs become serious when attacker-controlled bytes are parsed or
executed server-side. Prove write first, then prove code path reachability, then demonstrate
the smallest execution (e.g. a benign marker file) instead of a full webshell.

## Scope and stop conditions
- Execution proof with `upload_exec` is high risk: explain payload, destination, and
  cleanup before approval. A benign echo/marker file is preferred over a shell.
- Log poisoning and session-file inclusion alter shared state; only do it when the scope
  allows state changes and the approval plan includes cleanup.
- Stop after one read primitive (LFI) or one execution primitive (upload RCE).

## 1. Map upload and include surfaces
```bash
http_probe(method="GET", path="/profile")
http_probe(method="POST", path="/api/avatar", files={"avatar": "avatar.png"})
ffuf -u "https://target.example/FUZZ" -w wordlists/common.txt -mc 200 -fc 404
ffuf -u "https://target.example/index.php?page=FUZZ" -w wordlists/lfi.txt -mc 200
```
Record where the file is served from (`/uploads/<name>`), whether names are randomized,
and which roles can upload. Check import/preview features (CSV, SVG, PDF, DOCX, ZIP).

## 2. Upload bypass matrix (test serially, log each attempt)
- Extension: `shell.php`, `.php5`, `.phtml`, `.phar`, `.jsp`, `.aspx`; double
  `shell.php.jpg`; trailing dot/space; case variants; URL-encoded `%00` only on legacy stacks.
- MIME/content-type spoofing plus magic-byte prefixes (`GIF89a;` + payload).
- SVG/HTML for stored XSS; ZIP for zip-slip (`../../` entry names) during extraction.
- `.htaccess` / `.user.ini` / `web.config` upload to change parsing of a sibling file.
- Filename handling: path traversal in name, NTFS alternate data streams (`file.asp::$DATA`),
  Unicode normalization, and overlong names for truncation.
- Content validation: polyglot GIF/PHP, EXIF payloads processed by image libraries.

## 3. LFI confirmation
```bash
http_probe(method="GET", path="/download", query={"file": "../../../../etc/passwd"})
http_probe(method="GET", path="/download",
           query={"file": "php://filter/convert.base64-encode/resource=index.php"})
```
Traversal depth depends on the base include path; use a script to try 1..8 levels and diff
responses. Note whether null-byte truncation or wrappers are available.

## 4. Inclusion chains (approval gated)
- Access logs: poison User-Agent with a benign PHP marker, then include the log.
- Session files: write marker into a session value, then include the session path.
- `/proc/self/environ`, `/proc/self/fd/*`, upload-temp files, and `data://` wrappers.
- PHP filters can often read source without execution — prefer this when only disclosure
  is needed; it is lower risk and usually sufficient.

## 5. Execution proof and cleanup
- Preferred proof: upload a file that prints a fixed marker (no shell), then request it and
  capture the marker plus the response headers proving server-side execution.
- If `upload_exec` is required, bind to the approved scope, use a unique marker, and record
  the exact deletion path; delete the artifact immediately after evidence capture.
- Capture: upload request, stored path, execution response, and cleanup confirmation.

## 6. Evidence and verification
- For LFI: request line, traversal payload, and the target file's first line in the response.
- For RCE: exact upload URL/field/bytes, execution URL, marker output, and cleanup.
- The verifier repeats the request chain; include content-type and cookie requirements.

## Pitfalls
- Upload 200 does not mean execution; image libraries often re-encode or rename files.
- AV/CDR strips payloads from uploads; compare stored bytes hash with uploaded hash.
- LFI to `php://filter` returns base64 — decode in evidence, do not paste huge blobs.
- Filesystem permissions or open_basedir can block execution even when inclusion works.
