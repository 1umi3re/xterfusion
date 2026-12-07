---
name: forensics-stego
description: >-
  Digital forensics and steganography: evidence preservation, artifact triage, memory and
  PCAP analysis, hidden-data extraction, and reproducible reporting.
license: Proprietary
compatibility: XterFusion >=0.1; tools forensics_inspect, volatility3, foremost, exiftool, steghide, zsteg
allowed-tools:
  - forensics_inspect
  - artifact_fetch
  - archive_extract
  - sqlite_query
  - volatility3
  - foremost
  - exiftool
  - steghide
  - zsteg
  - tshark
  - xxd
metadata:
  tags: [forensics, stego, incident-response, evidence]
  version: "1.0"
  category: forensics
---

# Forensics and Steganography Playbook

Forensics is about preserving and explaining evidence, not just extracting data. Hash every
artifact before touching it, work on copies, and keep commands reproducible so a verifier can
confirm the same output.

## Scope and stop conditions
- Preserve originals: copy to the workspace evidence directory, hash both, and record
  timestamps and tool versions. Never modify an original image or memory dump.
- Handle PII/credentials with minimization; report only what the case requires.
- Stego extraction is read-only. Do not run unknown binaries from extracted archives outside
  the sandbox channel.

## 1. Intake and triage
```bash
forensics_inspect(path="/evidence/artifact.img")
sha256sum artifact.img > artifact.sha256
exiftool artifact.img
xxd artifact.img | head -20
```
Identify the format from magic bytes (not extension), size, and structure. Note encryption,
compression, and any embedded archives. `archive_extract` on a copy, never the original.

## 2. File and metadata analysis
- `exiftool -a -G1 -s` for full metadata: creation time, camera/software, GPS, comment fields,
  XMP and thumbnails.
- `strings -n 6` and `xxd` around interesting offsets; compare with `binwalk` (if available)
  for embedded file signatures.
- Check trailing data after image/PDF EOF, ZIP central directory mismatches, and polyglot files.

## 3. Deleted-file and filesystem recovery
- `foremost -T -i copy.img -o .temp/foremost` for carving common file types.
- Use `photorec`/`sleuthkit` in sandbox if installed; prefer read-only mounts.
- Timeline: file MAC times are evidence but can be altered; cross-check with logs.
- SQLite artifacts (browser history, chats): `sqlite_query(db="copy.db", sql="SELECT ...")`.

## 4. Memory analysis
```bash
volatility3 -f memory.raw windows.pslist
volatility3 -f memory.raw windows.netscan
volatility3 -f memory.raw windows.cmdline
volatility3 -f memory.raw windows.malfind
volatility3 -f memory.raw windows.dumpfiles --virtaddr <addr>
```
Confirm the profile/OS before interpreting. Dump files into the evidence directory and hash
them. Correlate process, network, and command line timelines.

## 5. Network captures
```bash
tshark -r capture.pcap -q -z io,phs
tshark -r capture.pcap -Y http.request -T fields -e http.host -e http.request.uri
tshark -r capture.pcap -Y dns -T fields -e dns.qry.name
```
Extract objects only as evidence requires; look for credentials, beacons, and protocol
anomalies (DNS tunneling, unusual ports, TLS SNI mismatches). Note capture start/end times.

## 6. Steganography
```bash
steghide info cover.jpg
steghide extract -sf cover.jpg -p '<passphrase>' -xf .temp/out.bin
zsteg -a image.png
exiftool -b -ThumbnailImage image.jpg > .temp/thumb.jpg
```
- Images: LSB planes, appended archives, palette anomalies, EXIF thumbnails, alpha channels.
- Audio: spectrogram view in a spectrum analyzer; check trailing RIFF chunks.
- Documents: ZIP XML internals, embedded objects, and hidden worksheets/slides.
- Verify extracted payloads with hashes and magic bytes; a plausible-looking string can be a decoy.

## 7. Evidence and reporting
- Maintain a table: artifact, hash, method, output, confidence. Include the exact command and
  tool version for each step.
- Explain the finding in timeline order; separate observations from inference.
- A verifier reruns one command per artifact and compares the hash/output.

## Pitfalls
- Extracting from the original image changes timestamps and can destroy evidence.
- Password-protected archives and encrypted containers may be out of scope; do not brute-force
  without approval.
- Stego false positives are common on compressed formats; require a valid file or flag format.
- Memory images from a different OS version may need symbols; note when plugins fail.
