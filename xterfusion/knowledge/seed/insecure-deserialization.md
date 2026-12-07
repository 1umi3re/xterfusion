# Insecure Deserialization Review

Unsafe deserialization of attacker-controlled data can lead to remote code execution, object injection or authentication bypass. Prefer proof that stays read-only.

## Identify serialization formats

- [ ] Java: `rO0AB` base64 header, `application/x-java-serialized-object`, JSF view state.
- [ ] .NET: `AAEAAAD/////` base64 header, `__type`, `TypeNameHandling`.
- [ ] Python: `pickle` markers (`\x80\x04`), `yaml.load` usage, `dill`, `shelve`.
- [ ] PHP: `serialize()` strings, `phar://` wrappers, session files.
- [ ] Ruby: `Marshal.dump` data in cookies or job payloads.
- [ ] Node.js: `node-serialize`, `serialize-javascript`, `funcster`.

```bash
printf 'rO0AB' | base64 -d | xxd | head -1
```

## Locate sinks

- [ ] Cookies, hidden form fields, view state and cache keys that contain serialized blobs.
- [ ] Message queues, job runners and webhook payloads parsed as native objects.
- [ ] Session stores and remember-me tokens.
- [ ] Import/export features for projects, dashboards and workflow definitions.
- [ ] APIs accepting base64 or gzip-wrapped blobs with no schema validation.

## Safe confirmation steps

- [ ] Decode the blob and confirm it is a native serialization format rather than JSON/protobuf.
- [ ] Check whether signatures, HMACs or encryption protect the blob; verify the key is not client-controlled.
- [ ] Test whether the server rejects malformed blobs with parser errors that reveal the format.
- [ ] Use a benign gadget-free probe such as padding the serialized stream to see whether it is deserialized.
- [ ] Do not use public exploit gadgets against production; demonstrate capability in a lab replica.

## Gadget chain assessment

- [ ] Build the dependency list of the target application (libraries are gadget-chain candidates).
- [ ] Look for known-vulnerable library versions in the report's scope, not by attacking production.
- [ ] If testing is authorized in staging, use a harmless command such as `id` and capture output as evidence.
- [ ] Document whether the attacker can reach the sink unauthenticated or needs a low-privileged account.

## Mitigation review

- [ ] Replace native serialization with JSON/protobuf and explicit schemas.
- [ ] Require integrity protection (HMAC/signature) over any serialized client data.
- [ ] Restrict deserialization classes with allowlists and `ObjectInputFilter` where unavoidable.
- [ ] Keep dependencies patched and remove unused gadget-rich libraries.

## Reporting

- [ ] State the format, sink, authentication requirement and demonstrated impact.
- [ ] Include the decoded blob preview (redacted) and the server response.
- [ ] Recommend schema validation and signed payloads as the primary fix.
- [ ] Note any residual risk from third-party integrations that still accept native formats.
