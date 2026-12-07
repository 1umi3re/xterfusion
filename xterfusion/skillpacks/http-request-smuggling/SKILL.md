---
name: http-request-smuggling
description: >-
  HTTP desync testing: front-end/back-end parsing disagreements (CL.TE, TE.CL, TE.TE), safe
  timing probes, controlled proof, and impact demonstration without poisoning other users.
license: Proprietary
compatibility: XterFusion >=0.1; tools http_probe, sandbox_cmd, tcp_interactive
allowed-tools:
  - http_probe
  - sandbox_cmd
  - tcp_interactive
metadata:
  tags: [web, smuggling, http, desync, proxy]
  version: "1.0"
  category: web
---

# HTTP Request Smuggling Playbook

Desync bugs come from boundary mismatches between a front-end proxy and back-end server. They are
high impact and high risk: a sloppy probe can poison other users' requests. Every probe must be
timing-based or self-contained, and every confirmation must be visible only in your own session.

## Scope and stop conditions
- Get explicit approval for desync testing; it can affect shared back-ends and other users.
- Never send a cross-user smuggling payload to a production service. Prove with timing and with
  a request whose poisoned effect is observed by your own second request only.
- Keep concurrency at 1 and stop immediately if the target becomes unstable.

## 1. Preconditions and architecture
- Identify front-end (CDN, reverse proxy, load balancer) vs back-end server and their versions
  from headers, error pages, and behavior.
- HTTP/1.1 must be used end-to-end; check whether the edge normalizes or rejects ambiguous
  framing, and whether HTTP/2 is downgraded to HTTP/1.1 at the back-end.
- Note connection reuse behavior: keep-alive required for most desync effects.

## 2. Safe detection probes
Use `tcp_interactive` or raw `curl`/`nc`-style sends so exact bytes are controlled; app-level
`http_probe` cannot express duplicate Content-Length reliably.
- CL.TE: send `Content-Length` matching the whole body while the back-end reads `Transfer-Encoding:
  chunked`; the smuggled suffix causes a measurable delay on the *next* request.
- TE.CL: chunked body that ends early while `Content-Length` claims more; back-end waits for the
  remainder, front-end forwards the next request as body.
- TE.TE: obfuscate `Transfer-Encoding` (`xchunked`, extra headers, case) so one hop ignores it.
- Timing method: send a request designed to make the back-end wait for more bytes, then send a
  normal request on the same connection; compare latency with a control connection. Require a
  reproducible multi-second delta across 3+ runs, then a control non-smuggling request that does
  not reproduce it.

## 3. Controlled confirmation
- Once timing is confirmed, construct a self-contained proof: the smuggled prefix is a complete
  request to an endpoint you own/test, with a unique marker in the response.
- Verify the second response contains the marker and the control request does not.
- Do not target admin-only endpoints, other users' sessions, or cache poisoning endpoints unless
  explicitly authorized and isolated.

## 4. Impact classes
- Bypass of front-end access controls (path/header restrictions) — compare status for the same
  logical request when smuggled vs direct.
- Cache poisoning: only with explicit approval and bounded scope; a poisoned cache can affect
  real users.
- Request hijacking: capturing another user's request requires a shared back-end; this is a
  stop condition unless the client authorized a lab reproduction.
- Credential/header leakage and hop-by-hop header abuse (e.g. `Connection: keep-alive` tricks).

## 5. Evidence and verification
- Preserve the exact raw bytes (hex dump) for each request in the pair, the delay measurements,
  and the response marker.
- State clearly which side disagreed on framing, connection reuse conditions, and whether any
  other user could have been affected (honesty is part of the evidence).
- Verifier replays with the same raw bytes on a fresh connection and observes the timing/marker.

## Pitfalls
- Load balancer retries can make timing probes look positive; verify with a control path.
- HTTP/2-only edges often block plain desync; test h2c or downgrade only when in scope.
- Some mitigations normalize framing but leave TE.TE variants; test each variant once.
- A delay can come from rate limiting or slow endpoints; isolate with a control request to the
  same endpoint on a separate connection.
- Any proof that writes to a shared cache must include a cache-busting/cleanup plan.
