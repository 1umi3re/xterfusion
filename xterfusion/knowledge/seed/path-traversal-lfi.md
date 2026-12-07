# Path Traversal and Local File Inclusion Testing

Traversal bugs expose files outside the intended directory or turn file includes into code execution. Keep reads minimal and avoid sensitive files unless needed to prove impact.

## Inputs that map to files

- [ ] Download endpoints (`file=`, `path=`, `document=`), export names, avatar paths and template includes.
- [ ] Archive extraction paths: zip, tar, 7z entry names with `../` or absolute paths.
- [ ] Log viewers, report generators and backup restore features.
- [ ] Language or locale file selection and theme/plugin loaders.

## Traversal probes

- [ ] Start with a relative marker: `../../../../etc/hostname` and `..%2f..%2f` variants.
- [ ] Try absolute paths: `/etc/hostname`, `C:\Windows\win.ini`.
- [ ] Try double encoding `%252e%252e%252f`, backslashes, and Unicode normalization forms.
- [ ] Try null-byte and truncation tricks only where old runtimes are suspected.
- [ ] Check whether path canonicalization happens before or after validation.

```bash
for p in "../../../../etc/hostname" "..%2f..%2f..%2fetc%2fhostname" "/etc/hostname"; do
  curl -s -o /dev/null -w "%{http_code} $p\n" \
    "https://target.example/download?file=${p}"
done
```

## LFI to code execution checks

- [ ] Identify whether included files are parsed as PHP/JSP/ASP or only read as text.
- [ ] Check for log injection plus include: write a marker into an access log, then include the log.
- [ ] Test `php://filter`, `php://input` and `data://` wrappers only in an authorized lab.
- [ ] Check session file inclusion and upload-plus-include chains.
- [ ] Verify whether images or archives can carry executable content into an include path.

```bash
# Safe marker test for log poisoning in a lab target.
printf '<?php echo "lfi-probe-ok"; ?>' > /tmp/lfi_probe.txt
```

## Filesystem boundaries to confirm

- [ ] Confirm the effective OS user of the service and which directories are readable.
- [ ] Check whether configuration files, environment files and database dumps are reachable.
- [ ] Verify whether writes are possible (path traversal in upload destination, rename, delete).
- [ ] Check whether the response is returned directly or only through error messages.

## Mitigation review

- [ ] Require an allowlist mapping of identifiers to filenames; never accept raw paths.
- [ ] Canonicalize and verify the resolved path stays under the intended base directory.
- [ ] Reject path separators, null bytes and absolute paths in user-controlled names.
- [ ] Serve user files from an isolated store without executable interpreters.

## Evidence and report

- [ ] Capture the request and a redacted response excerpt proving the file read.
- [ ] State clearly whether impact is information disclosure, authentication bypass or code execution.
- [ ] Avoid including credentials or secret material in evidence; use hashes and redaction.
- [ ] Recommend path allowlisting as the primary fix and least-privilege service accounts as defence in depth.
