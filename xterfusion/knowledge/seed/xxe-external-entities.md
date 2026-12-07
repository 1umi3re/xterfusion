# XML External Entity (XXE) Testing

XXE abuses XML parsers that resolve external entities. Only use out-of-band channels you control, and never read files whose exposure is not necessary to prove the issue.

## Endpoints that parse XML

- [ ] Enumerate SOAP, SAML, RSS, SVG upload, Office/XLSX import, sitemap and configuration import features.
- [ ] Check content-type handling: does `application/xml` reach the same parser as `text/plain`?
- [ ] Identify parsers from errors and language stack traces (libxml2, Java SAX, .NET XmlReader, Python lxml).
- [ ] Note whether the response echoes parsed values back to the client.

## Basic entity injection

- [ ] Submit a document that defines a local entity and references it in a text node.
- [ ] Use a harmless file such as `/etc/hostname` to prove file access.
- [ ] Verify whether the entity expansion appears in the response, an error or a generated file.
- [ ] Test parameter entities (`%name;`) when the parser is DTD-limited.

```xml
<?xml version="1.0"?>
<!DOCTYPE root [<!ENTITY probe SYSTEM "file:///etc/hostname">]>
<root><value>&probe;</value></root>
```

## Out-of-band confirmation

- [ ] Point an external entity at a listener you control to confirm DNS/HTTP egress.
- [ ] Use parameter entities in a DTD when general entities are blocked.
- [ ] Check whether error messages leak entity resolution attempts.
- [ ] Confirm the source IP of the callback to understand which network segment the parser runs in.

```bash
# Start a listener in the lab network before submitting the payload.
python3 -m http.server 8000 --bind 0.0.0.0
```

## Variant coverage

- [ ] XXE via SVG image upload and processing.
- [ ] XXE via DOCX/XLSX/PPTX containers (unzip and inspect `word/document.xml`).
- [ ] XXE via SAML assertions; be careful not to break authentication for other users.
- [ ] Blind XXE using error-based external DTD loading.
- [ ] XInclude (`<xi:include href="file:///etc/hostname"/>`) when DOCTYPE is stripped.

## Parser hardening review

- [ ] Confirm whether DTDs and external entities are disabled (`disallow-doctype-decl`, `FEATURE_SECURE_PROCESSING`).
- [ ] Check for explicit configuration rather than relying on parser defaults.
- [ ] Verify that entity expansion limits are set to prevent billion-laughs style denial of service.
- [ ] Review XML parsers used for third-party integrations where the XML source is untrusted.

## Evidence and report

- [ ] Preserve the raw XML request, the exact response excerpt and the callback log.
- [ ] Distinguish SSRF-only, file-read and denial-of-service outcomes.
- [ ] Recommend disabling DTD processing, external entities and XInclude for untrusted XML.
- [ ] Provide a retest payload that is safe to run in staging.
