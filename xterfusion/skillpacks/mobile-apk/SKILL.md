---
name: mobile-apk
description: >-
  Android APK assessment: decode and decompile, review manifest/components and deep links,
  hunt hardcoded secrets, and verify transport security on authorized builds.
license: Proprietary
compatibility: XterFusion >=0.1; tools apktool, jadx, sandbox_cmd, archive_extract
allowed-tools:
  - apktool
  - jadx
  - sandbox_cmd
  - archive_extract
metadata:
  tags: [mobile, android, apk, reverse-engineering]
  version: "1.0"
  category: mobile
---

# Android APK Assessment Playbook

Mobile findings concentrate in exported components, deep-link trust, hardcoded secrets, and
transport/backup configuration. Work from a copy of the authorized APK, keep the original
hash, and prefer static review plus a test build for dynamic checks.

## Scope and stop conditions
- Only analyze APKs you are authorized to assess; do not repackage and distribute production
  apps, and do not test against real user accounts.
- Dynamic interception uses a test build or an emulator with your own test account. Patching
  certificate pinning is a verification step for a finding, not a production activity.
- Never upload the APK or extracted secrets to third-party services.

## 1. Acquire and fingerprint
- Record source, version, and `sha256sum app-release.apk`; keep the original immutable copy.
- Decompile:
```bash
apktool d -f -o .temp/apk app-release.apk
jadx -d .temp/apk-jadx --show-bad-code app-release.apk
```
- `archive_extract` is fine for unzipping resources; APK is a ZIP containing `classes*.dex`,
  `AndroidManifest.xml`, `res/`, `assets/`, and native `lib/` directories.

## 2. Manifest review
- Exported components: `activity`, `service`, `receiver`, `provider` with
  `android:exported="true"`; intents without permission checks.
- Permissions requested vs used; over-privileged or signature-level access.
- `android:debuggable`, `android:allowBackup`, `android:usesCleartextTraffic`,
  `networkSecurityConfig`, `taskAffinity`, `launchMode`.
- Backup rules: can `adb backup` pull private data? Record the config path and value.
- Deep links: scheme/host/pathPrefix intent filters and how inbound data reaches WebView,
  file providers, or auth callbacks.

## 3. Secret and endpoint hunting
```bash
grep -RInE "AIza[0-9A-Za-z_-]{20,}|sk_live|api[_-]?key|secret|Bearer " .temp/apk/assets
jadx --search "api_key" .temp/apk-jadx
strings -n 8 .temp/apk/lib/arm64-v8a/*.so | grep -iE "http|key|token"
```
Check `res/values/strings.xml`, `assets/`, Firebase config (`google-services.json`), and
native libraries. Distinguish public client identifiers from usable secrets; verify impact
before reporting a secret as critical.

## 4. Transport and storage review
- `network_security_config.xml`: cleartext domains, user-added CAs, pinning entries.
- Certificate pinning implementation: static pin in code/config -> finding if bypassable in
  the test build; do not claim a bypass you did not demonstrate.
- Local storage: `SharedPreferences`, SQLite, external storage, logs, clipboard. `sqlite_query`
  and `sandbox_cmd` can inspect files pulled from an authorized test device.
- WebView settings: `setJavaScriptEnabled`, `addJavascriptInterface`, file access,
  `loadUrl` with user-controlled input (deeplink -> WebView is a common XSS bridge).

## 5. Component and IPC testing
- Use `adb shell am start -n <pkg>/<component>` against a test device with a test account.
- Content provider injection: `adb shell content query --uri content://<pkg>/...` if exported.
- Broadcast receivers and services that act on unvalidated extras.
- Task hijacking / intent redirection if the app handles OAuth callbacks and the manifest is
  vulnerable; prove with explicit intent on a test device only.

## 6. Evidence and verification
- Evidence: APK sha256, decompiled code path with line reference, manifest fragment, and the
  adb/device output proving component reachability.
- For secrets, redact values and store the location plus the API call that proves they are
  live only if that call is in scope.
- Report SDK/version context; findings often apply to build variants differently.

## Pitfalls
- Code shrinking renames classes; use `jadx` deobfuscation and `mapping.txt` if available.
- Exported components may be protected by signature checks at runtime; verify execution.
- Firebase/Google API keys are often intentionally public; rate-limit misuse is separate.
- Native code hides logic; check `.so` strings and symbols before concluding absence.
