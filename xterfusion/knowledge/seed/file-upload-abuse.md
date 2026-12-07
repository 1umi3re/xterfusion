# File Upload Abuse Testing

Upload features are a classic route to stored XSS, path traversal, parser exploitation and web-shell execution. Use benign markers and clean up uploaded artifacts when the engagement allows it.

## Feature inventory

- [ ] List every upload surface: avatars, attachments, imports, evidence photos, CSV/PDF generators.
- [ ] Note accepted extensions, MIME expectations, size limits and where files are stored.
- [ ] Check whether files are served from the main origin or a separate download host.
- [ ] Identify processing that happens after upload: thumbnailing, OCR, AV scan, office conversion.

## Validation bypass checks

- [ ] Try a disallowed extension with an allowed MIME type and vice versa.
- [ ] Test multiple extensions (`shell.php.jpg`), trailing dots/spaces, case variants and double extensions.
- [ ] Test `Content-Type` spoofing and polyglot files (valid image header plus embedded markup).
- [ ] Check filename handling for `../`, absolute paths, null bytes and Unicode normalization.
- [ ] Verify whether validation uses the original filename, the stored filename or content sniffing.

```bash
# Build a harmless polyglot marker for a lab upload feature.
printf 'GIF89a;\n<!-- upload-probe-ok -->\n' > /tmp/probe.gif.html
```

## Serving and execution checks

- [ ] Confirm the response `Content-Type` and `Content-Disposition` of the stored file.
- [ ] Test whether uploaded HTML/SVG is rendered inline (stored XSS) or forced to download.
- [ ] Check whether filenames can overwrite existing files or write outside the upload directory.
- [ ] Verify whether the storage directory is web-served and whether interpreters are enabled there.
- [ ] Test SVG uploads for embedded scripts and XXE-style entity references.

## Parser and processing abuse

- [ ] Oversized images and decompression bombs against thumbnailers.
- [ ] Malformed archives against extractors (zip slip, symlink entries).
- [ ] Office documents with macros or external template references.
- [ ] CSV injection: cells starting with `=`, `+`, `-`, `@` that later open in spreadsheets.

## Access control on stored files

- [ ] Check whether uploaded files are guessable or enumerable by other tenants.
- [ ] Verify direct object access: swap file ids between two test accounts.
- [ ] Confirm deletion and replacement paths enforce ownership.
- [ ] Check whether upload tokens or presigned URLs leak in responses.

## Mitigation guidance

- [ ] Generate server-side filenames and store files outside the web root.
- [ ] Validate content (magic bytes and parser) against an allowlist, not just extension.
- [ ] Serve downloads with `Content-Disposition: attachment` and a restrictive `Content-Security-Policy`.
- [ ] Scan and normalize media and isolate conversion workers.

## Reporting

- [ ] Provide the upload request, stored filename, retrieval URL and observed response headers.
- [ ] State whether the impact is stored XSS, traversal write, code execution or data exposure.
- [ ] Include cleanup confirmation for uploaded test artifacts.
