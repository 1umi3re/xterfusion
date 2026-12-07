"""Global Recording & Enforcing HTTP/HTTPS MITM Proxy (:8788 · Scheme B) with OpenSSL CA, DNS anti-rebinding, RPS limits, and plaintext audit."""

from __future__ import annotations

import base64
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import ipaddress
import json
import socket
import ssl
import threading
import time
from typing import Any
import urllib.error
from urllib.parse import urlparse
import urllib.request

from xterfusion.control.approval import ApprovalEngine
from xterfusion.control.scope import ScopeEnforcer
from xterfusion.execution.tls_ca import LocalTLSCAManager
from xterfusion.models import ActionProposal, ApprovalDecision, ScopePolicy, new_id, utc_now_iso
from xterfusion.storage.db import StateStore
from xterfusion.storage.evidence import EvidenceStore


ALWAYS_BLOCKED_NETWORKS = [
    ipaddress.ip_network("169.254.169.254/32"),  # Cloud metadata endpoint
    ipaddress.ip_network("169.254.0.0/16"),      # Link-local
]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


class _DaemonProxyServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _extract_xf_headers(headers: dict[str, str]) -> tuple[str, str]:
    task_id = ""
    action_id = ""
    for hk in list(headers.keys()):
        low = hk.lower()
        if low == "x-xterfusion-task-id":
            task_id = str(headers.pop(hk, "")).strip()
        elif low == "x-xterfusion-action-id":
            action_id = str(headers.pop(hk, "")).strip()
    return task_id, action_id


def _read_plaintext_http_request(tls_sock: ssl.SSLSocket, max_body: int = 2 * 1024 * 1024) -> tuple[str, str, dict[str, str], bytes] | None:
    """Read a single HTTP/1.x request from a decrypted server-side TLS socket."""
    tls_sock.settimeout(10.0)
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = tls_sock.recv(4096)
        if not chunk:
            return None
        buf += chunk
        if len(buf) > 131072:
            return None
    head_bytes, rest = buf.split(b"\r\n\r\n", 1)
    lines = head_bytes.decode("iso-8859-1", errors="replace").split("\r\n")
    if not lines or not lines[0].strip():
        return None
    parts = lines[0].strip().split(" ")
    if len(parts) < 2:
        return None
    method = parts[0].upper()
    path = parts[1]
    headers: dict[str, str] = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip()] = v.strip()

    content_len = 0
    for k, v in headers.items():
        if k.lower() == "content-length":
            try:
                content_len = min(max_body, max(0, int(v)))
            except ValueError:
                content_len = 0
            break

    body = rest
    while len(body) < content_len:
        chunk = tls_sock.recv(min(8192, content_len - len(body)))
        if not chunk:
            break
        body += chunk
    return method, path, headers, body[:content_len] if content_len > 0 else b""


class TrafficRecordingProxy:
    """
    Pure-stdlib global HTTP & HTTPS MITM (Scheme B) recording and policy-enforcing forward proxy (:8788).
    Ensures 100% plaintext recording and rule enforcement for all HTTP & HTTPS tool traffic:
      - OpenSSL Root CA + dynamic per-host/per-IP SAN leaf cert issuance (`LocalTLSCAManager`)
      - DNS anti-rebinding & cloud metadata IP guard (`169.254.169.254`)
      - Task ScopePolicy + ApprovalEngine plaintext rule enforcement (e.g., `exfil` blocking inside HTTPS)
      - Per-host sliding-window RPS limiter & max response size truncation
      - Full plaintext recording into SQLite `proxy_traffic` + SHA-256 `EvidenceStore`
    """

    def __init__(
        self,
        store: StateStore,
        evidence: EvidenceStore,
        approval: ApprovalEngine,
        host: str = "127.0.0.1",
        port: int = 8788,
        max_rps_per_host: float = 20.0,
        max_response_bytes: int = 2 * 1024 * 1024,
        enforce_scope: bool = True,
        ca_manager: LocalTLSCAManager | None = None,
        mitm_https: bool = True,
        auth_token: str = "",
    ) -> None:
        self.store = store
        self.evidence = evidence
        self.approval = approval
        self.host = host
        self.port = port
        self.max_rps_per_host = float(max_rps_per_host)
        self.max_response_bytes = int(max_response_bytes)
        self.enforce_scope = enforce_scope
        self.ca_manager = ca_manager
        self.mitm_https = mitm_https
        self.auth_token = str(auth_token or "").strip()

        self.recording_enabled = True
        self.egress_frozen = False
        self.https_decrypted_count = 0
        self._lock = threading.RLock()
        self._host_timestamps: dict[str, deque[float]] = {}
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._running = False

    @property
    def proxy_url(self) -> str:
        connect_host = "127.0.0.1" if self.host in ("0.0.0.0", "::", "") else self.host
        return f"http://{connect_host}:{self.port}"

    def is_running(self) -> bool:
        return self._running and self._server is not None

    def get_status(self) -> dict[str, Any]:
        counts = self.store.fetchone(
            """
            SELECT COUNT(*) AS total,
                   COALESCE(SUM(CASE WHEN blocked = 1 THEN 1 ELSE 0 END), 0) AS blocked_count,
                   COALESCE(SUM(request_bytes + response_bytes), 0) AS total_bytes
            FROM proxy_traffic
            """
        )
        ca_info = self.ca_manager.info() if self.ca_manager is not None else {"available": False, "ca_fingerprint_sha256": ""}
        return {
            "running": self.is_running(),
            "host": self.host,
            "auth_required": bool(self.auth_token),
            "port": self.port,
            "proxy_url": self.proxy_url,
            "recording_enabled": self.recording_enabled,
            "egress_frozen": self.egress_frozen,
            "enforce_scope": self.enforce_scope,
            "mitm_https": bool(self.mitm_https and ca_info.get("available")),
            "ca_available": bool(ca_info.get("available")),
            "ca_fingerprint_sha256": ca_info.get("ca_fingerprint_sha256", ""),
            "https_decrypted_count": self.https_decrypted_count,
            "max_rps_per_host": self.max_rps_per_host,
            "max_response_bytes": self.max_response_bytes,
            "total_recorded": int(counts["total"]) if counts else 0,
            "blocked_count": int(counts["blocked_count"]) if counts else 0,
            "total_bytes": int(counts["total_bytes"]) if counts else 0,
        }

    def configure(self, patch: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if "recording_enabled" in patch:
                self.recording_enabled = bool(patch["recording_enabled"])
            if "egress_frozen" in patch:
                self.egress_frozen = bool(patch["egress_frozen"])
            if "enforce_scope" in patch:
                self.enforce_scope = bool(patch["enforce_scope"])
            if "mitm_https" in patch:
                self.mitm_https = bool(patch["mitm_https"])
            if "max_rps_per_host" in patch:
                self.max_rps_per_host = max(1.0, float(patch["max_rps_per_host"]))
            if "max_response_bytes" in patch:
                self.max_response_bytes = max(4096, int(patch["max_response_bytes"]))
        return self.get_status()

    def _check_rate_limit(self, host_key: str) -> tuple[bool, float]:
        now = time.monotonic()
        with self._lock:
            dq = self._host_timestamps.setdefault(host_key, deque())
            cutoff = now - 1.0
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= self.max_rps_per_host:
                return False, float(len(dq))
            dq.append(now)
            return True, float(len(dq))

    def _check_dns_and_ip(self, hostname: str, scope: ScopePolicy | None) -> tuple[bool, str]:
        if not hostname:
            return False, "Empty target hostname."
        resolved_ips: list[str] = []
        try:
            ipaddress.ip_address(hostname)
            resolved_ips.append(hostname)
        except ValueError:
            try:
                infos = socket.getaddrinfo(hostname, None)
                for info in infos:
                    ip_str = str(info[4][0])
                    if ip_str not in resolved_ips:
                        resolved_ips.append(ip_str)
            except OSError:
                resolved_ips = []

        for ip_str in resolved_ips:
            try:
                ip_obj = ipaddress.ip_address(ip_str)
            except ValueError:
                continue
            for net in ALWAYS_BLOCKED_NETWORKS:
                if ip_obj in net:
                    return (
                        False,
                        f"Proxy DNS/IP guard blocked metadata/link-local address {hostname} -> {ip_str}.",
                    )
            if scope is not None:
                for forb in scope.forbidden_targets:
                    try:
                        if ip_obj in ipaddress.ip_network(forb, strict=False):
                            return (
                                False,
                                f"Proxy DNS anti-rebinding blocked {hostname} -> {ip_str} (matches forbidden {forb}).",
                            )
                    except ValueError:
                        pass
        return True, "DNS/IP check passed."

    def proxy_auth_ok(self, headers: dict[str, str]) -> bool:
        """Validate Proxy-Authorization when a token is configured (non-loopback binds).

        Containerized adapters connect via ``http://xf:<token>@host.docker.internal:8788``;
        requests without the token are rejected with 407 instead of being treated as an
        unscoped open proxy.
        """
        if not self.auth_token:
            return True
        raw = ""
        for key, value in (headers or {}).items():
            if str(key).lower() == "proxy-authorization":
                raw = str(value)
                break
        if not raw.lower().startswith("basic "):
            return False
        try:
            decoded = base64.b64decode(raw[6:].strip()).decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            return False
        supplied = decoded.split(":", 1)[1] if ":" in decoded else decoded
        return hmac.compare_digest(supplied, self.auth_token)

    def _load_task_scope(self, task_id: str) -> ScopePolicy | None:
        if not task_id:
            return None
        t_row = self.store.fetchone("SELECT scope_json FROM tasks WHERE task_id = ?", (task_id,))
        if t_row and t_row.get("scope_json"):
            try:
                return ScopePolicy.from_dict(json.loads(t_row["scope_json"]))
            except Exception:
                return None
        return None

    def evaluate_request(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body_text: str,
        task_id: str = "",
        action_id: str = "",
    ) -> tuple[bool, int, str, str]:
        """Evaluate outbound HTTP/decrypted-HTTPS request at proxy boundary."""
        if self.egress_frozen:
            return False, 503, "emergency_kill_switch", "全局紧急制动已激活，代理外发已冻结。"

        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        scope = self._load_task_scope(task_id)

        # 1. DNS anti-rebinding & cloud metadata check
        dns_ok, dns_reason = self._check_dns_and_ip(host, scope)
        if not dns_ok:
            return False, 403, "proxy_dns_guard", dns_reason

        # 2. ScopePolicy check (when task scope is known and enforce_scope=True)
        if self.enforce_scope and scope is not None:
            sc = ScopeEnforcer.check_target(scope, host, port)
            if not sc.allowed:
                return False, 403, "proxy_scope_guard", f"Proxy scope guard denied: {sc.reason}"

        # 3. ApprovalEngine rule check (DENY rules block immediately at proxy layer on plaintext!)
        synth_proposal = ActionProposal(
            task_id=task_id or "proxy_global",
            intent_id="proxy_intercept",
            worker_id="traffic_proxy",
            tool_name="http_probe",
            target=host,
            port=port,
            params={
                "method": method.upper(),
                "path": path,
                "url": url,
                "headers": headers,
                "body": body_text[:2000],
            },
            rationale="Proxy outbound inspection",
            estimated_impact="low",
            idempotency_key=f"proxy_{new_id('req')}",
        )
        ev = self.approval.evaluate(synth_proposal)
        if ev.decision == ApprovalDecision.DENY:
            return False, 403, ev.rule_id, f"Proxy intercept rule denied ({ev.rule_id}): {ev.reason}"

        # 4. Per-host RPS sliding-window limiter
        host_key = f"{host}:{port}"
        rate_ok, cur_rps = self._check_rate_limit(host_key)
        if not rate_ok:
            return (
                False,
                429,
                "proxy_rate_limit",
                f"Proxy rate limit exceeded for {host_key}: {cur_rps:.0f} >= {self.max_rps_per_host:.0f} RPS.",
            )

        return True, 200, "", "Allowed by proxy."

    def record_transaction(
        self,
        *,
        task_id: str,
        action_id: str,
        method: str,
        url: str,
        status_code: int,
        req_headers: dict[str, str],
        req_body: str,
        resp_headers: dict[str, str],
        resp_body: str,
        duration_ms: int,
        blocked: bool = False,
        block_reason: str = "",
        matched_rule_id: str = "",
        source: str = "proxy_8788",
    ) -> str:
        if not self.recording_enabled and not blocked:
            return ""
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        host_display = f"{host}:{port}" if parsed.port else host
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        ctype = "text/plain"
        for k, v in resp_headers.items():
            if k.lower() == "content-type":
                ctype = str(v).split(";")[0].strip()
                break

        req_bytes = len(req_body.encode("utf-8", errors="replace"))
        resp_bytes = len(resp_body.encode("utf-8", errors="replace"))
        ev_hash = ""
        try:
            ev_hash = self.evidence.put_json(
                task_id=task_id or "proxy_global",
                obj={
                    "source": source,
                    "method": method.upper(),
                    "url": url,
                    "status_code": status_code,
                    "blocked": blocked,
                    "block_reason": block_reason,
                    "matched_rule_id": matched_rule_id,
                    "request_headers": req_headers,
                    "request_body": req_body[:8000],
                    "response_headers": resp_headers,
                    "response_body": resp_body[:16000],
                },
                source=f"proxy:{host_display}",
                metadata={"action_id": action_id, "blocked": blocked},
            )
        except Exception:
            ev_hash = ""

        tid = new_id("trf")
        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO proxy_traffic
                (traffic_id, task_id, action_id, source, host, port, method, path, url,
                 status_code, content_type, request_bytes, response_bytes, duration_ms,
                 blocked, block_reason, matched_rule_id, request_headers_json,
                 request_body_preview, response_headers_json, response_body_preview,
                 evidence_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tid,
                    task_id,
                    action_id,
                    source,
                    host_display,
                    port,
                    method.upper(),
                    path,
                    url,
                    int(status_code),
                    ctype,
                    req_bytes,
                    resp_bytes,
                    int(duration_ms),
                    1 if blocked else 0,
                    block_reason,
                    matched_rule_id,
                    json.dumps(req_headers, ensure_ascii=False),
                    req_body[:4000],
                    json.dumps(resp_headers, ensure_ascii=False),
                    resp_body[:4000],
                    ev_hash,
                    now,
                ),
            )
        if blocked:
            self.store.record_audit(
                task_id=task_id or "proxy_global",
                actor="traffic_proxy",
                event_type="proxy_request_blocked",
                payload={
                    "traffic_id": tid,
                    "method": method.upper(),
                    "url": url,
                    "matched_rule_id": matched_rule_id,
                    "reason": block_reason,
                },
            )
        return tid

    def list_traffic(
        self,
        task_id: str | None = None,
        blocked_only: bool = False,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        sql = """
            SELECT p.*, t.name AS task_name
            FROM proxy_traffic p
            LEFT JOIN tasks t ON p.task_id = t.task_id
            WHERE 1=1
        """
        params: list[Any] = []
        if task_id:
            sql += " AND p.task_id = ?"
            params.append(task_id)
        if blocked_only:
            sql += " AND p.blocked = 1"
        sql += " ORDER BY p.created_at DESC, p.rowid DESC LIMIT ?"
        params.append(limit)
        rows = self.store.fetchall(sql, tuple(params))
        out: list[dict[str, Any]] = []
        for r in rows:
            out.append(
                {
                    "traffic_id": r["traffic_id"],
                    "action_id": r["action_id"] or r["traffic_id"],
                    "task_id": r["task_id"],
                    "task_name": r["task_name"] or (r["task_id"] or "Global Proxy"),
                    "source": r["source"],
                    "host": r["host"],
                    "port": r["port"],
                    "method": r["method"],
                    "path": r["path"],
                    "url": r["url"],
                    "status_code": int(r["status_code"]),
                    "content_type": r["content_type"],
                    "request_bytes": int(r["request_bytes"]),
                    "response_bytes": int(r["response_bytes"]),
                    "duration_ms": int(r["duration_ms"]),
                    "blocked": bool(r["blocked"]),
                    "block_reason": r["block_reason"],
                    "matched_rule_id": r["matched_rule_id"],
                    "request_headers": json.loads(r["request_headers_json"] or "{}"),
                    "request_body_preview": r["request_body_preview"],
                    "response_headers": json.loads(r["response_headers_json"] or "{}"),
                    "body_preview": r["response_body_preview"],
                    "evidence_hash": r["evidence_hash"],
                    "created_at": r["created_at"],
                }
            )
        return out

    def _forward_upstream(
        self,
        method: str,
        raw_url: str,
        req_headers: dict[str, str],
        req_body_bytes: bytes,
    ) -> tuple[int, dict[str, str], bytes]:
        fwd_headers = {
            k: v
            for k, v in req_headers.items()
            if k.lower() not in ("host", "proxy-connection", "connection", "content-length")
        }
        up_ctx = ssl.create_default_context()
        up_ctx.check_hostname = False
        up_ctx.verify_mode = ssl.CERT_NONE
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirectHandler(),
            urllib.request.HTTPSHandler(context=up_ctx),
        )
        req = urllib.request.Request(
            url=raw_url,
            data=req_body_bytes if req_body_bytes else None,
            headers=fwd_headers,
            method=method,
        )
        try:
            with opener.open(req, timeout=15.0) as resp:
                return int(resp.status), dict(resp.headers.items()), resp.read(self.max_response_bytes)
        except urllib.error.HTTPError as exc:
            try:
                return (
                    int(exc.code),
                    dict(exc.headers.items()) if exc.headers else {},
                    exc.read(self.max_response_bytes),
                )
            finally:
                exc.close()
        except Exception as exc:
            return 502, {"Content-Type": "text/plain; charset=utf-8"}, f"Upstream proxy error: {exc}".encode("utf-8")

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        proxy_ref = self

        class ProxyHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _handle_forward(self) -> None:
                t0 = time.monotonic()
                if not proxy_ref.proxy_auth_ok({k: v for k, v in self.headers.items()}):
                    self.send_response(407)
                    self.send_header("Proxy-Authenticate", 'Basic realm="XterFusion"')
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                method = self.command.upper()
                raw_url = self.path
                if not raw_url.startswith(("http://", "https://")):
                    host_hdr = self.headers.get("Host", "")
                    if not host_hdr:
                        self.send_response(400)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    raw_url = f"http://{host_hdr}{raw_url}"

                content_len = int(self.headers.get("Content-Length", "0") or 0)
                req_body_bytes = self.rfile.read(content_len) if content_len > 0 else b""
                req_body_text = req_body_bytes.decode("utf-8", errors="replace")

                req_headers = {k: v for k, v in self.headers.items()}
                task_id, action_id = _extract_xf_headers(req_headers)

                allowed, err_code, rule_id, reason = proxy_ref.evaluate_request(
                    method=method,
                    url=raw_url,
                    headers=req_headers,
                    body_text=req_body_text,
                    task_id=task_id,
                    action_id=action_id,
                )
                if not allowed:
                    err_payload = json.dumps(
                        {
                            "error": "Blocked by XterFusion Traffic Recording Proxy",
                            "rule_id": rule_id,
                            "reason": reason,
                        },
                        ensure_ascii=False,
                    ).encode("utf-8")
                    elapsed_ms = max(1, int((time.monotonic() - t0) * 1000))
                    proxy_ref.record_transaction(
                        task_id=task_id,
                        action_id=action_id,
                        method=method,
                        url=raw_url,
                        status_code=err_code,
                        req_headers=req_headers,
                        req_body=req_body_text,
                        resp_headers={"Content-Type": "application/json", "X-XterFusion-Blocked": "1"},
                        resp_body=err_payload.decode("utf-8"),
                        duration_ms=elapsed_ms,
                        blocked=True,
                        block_reason=reason,
                        matched_rule_id=rule_id,
                        source=f"proxy:{proxy_ref.port}",
                    )
                    self.send_response(err_code)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("X-XterFusion-Blocked", "1")
                    self.send_header("Content-Length", str(len(err_payload)))
                    self.end_headers()
                    self.wfile.write(err_payload)
                    return

                status_code, resp_headers, resp_bytes = proxy_ref._forward_upstream(
                    method, raw_url, req_headers, req_body_bytes
                )
                elapsed_ms = max(1, int((time.monotonic() - t0) * 1000))
                proxy_ref.record_transaction(
                    task_id=task_id,
                    action_id=action_id,
                    method=method,
                    url=raw_url,
                    status_code=status_code,
                    req_headers=req_headers,
                    req_body=req_body_text,
                    resp_headers=resp_headers,
                    resp_body=resp_bytes.decode("utf-8", errors="replace"),
                    duration_ms=elapsed_ms,
                    blocked=False,
                    source=f"proxy:{proxy_ref.port}",
                )

                self.send_response(status_code)
                for hk, hv in resp_headers.items():
                    if hk.lower() in ("transfer-encoding", "connection", "content-length"):
                        continue
                    self.send_header(hk, hv)
                self.send_header("Content-Length", str(len(resp_bytes)))
                self.end_headers()
                if method != "HEAD":
                    self.wfile.write(resp_bytes)

            def do_GET(self) -> None:  # noqa: N802
                self._handle_forward()

            def do_POST(self) -> None:  # noqa: N802
                self._handle_forward()

            def do_PUT(self) -> None:  # noqa: N802
                self._handle_forward()

            def do_DELETE(self) -> None:  # noqa: N802
                self._handle_forward()

            def do_PATCH(self) -> None:  # noqa: N802
                self._handle_forward()

            def do_HEAD(self) -> None:  # noqa: N802
                self._handle_forward()

            def do_OPTIONS(self) -> None:  # noqa: N802
                self._handle_forward()

            def do_CONNECT(self) -> None:  # noqa: N802
                """Scheme B: Full HTTPS MITM decryption, plaintext inspection, and SHA-256 recording."""
                t0 = time.monotonic()
                if not proxy_ref.proxy_auth_ok({k: v for k, v in self.headers.items()}):
                    self.send_response(407)
                    self.send_header("Proxy-Authenticate", 'Basic realm="XterFusion"')
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.close_connection = True
                target_raw = self.path.strip()
                if ":" in target_raw:
                    host, port_s = target_raw.rsplit(":", 1)
                    try:
                        port = int(port_s)
                    except ValueError:
                        port = 443
                else:
                    host, port = target_raw, 443
                host = host.strip("[]").lower()

                conn_headers = {k: v for k, v in self.headers.items()}
                conn_task_id, conn_action_id = _extract_xf_headers(conn_headers)

                # Pre-TLS guard: emergency freeze + DNS anti-rebinding + task scope check
                if proxy_ref.egress_frozen:
                    msg = b'{"error":"Emergency kill-switch frozen HTTPS CONNECT"}'
                    self.send_response(503)
                    self.send_header("Content-Length", str(len(msg)))
                    self.end_headers()
                    self.wfile.write(msg)
                    return

                scope = proxy_ref._load_task_scope(conn_task_id)
                dns_ok, dns_reason = proxy_ref._check_dns_and_ip(host, scope)
                if not dns_ok:
                    proxy_ref.record_transaction(
                        task_id=conn_task_id,
                        action_id=conn_action_id,
                        method="CONNECT",
                        url=f"https://{host}:{port}/",
                        status_code=403,
                        req_headers=conn_headers,
                        req_body="",
                        resp_headers={"X-XterFusion-Blocked": "1"},
                        resp_body=dns_reason,
                        duration_ms=max(1, int((time.monotonic() - t0) * 1000)),
                        blocked=True,
                        block_reason=dns_reason,
                        matched_rule_id="proxy_dns_guard",
                        source=f"proxy_mitm:{proxy_ref.port}",
                    )
                    msg = json.dumps({"error": dns_reason}, ensure_ascii=False).encode("utf-8")
                    self.send_response(403)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(msg)))
                    self.end_headers()
                    self.wfile.write(msg)
                    return

                if not (proxy_ref.mitm_https and proxy_ref.ca_manager and proxy_ref.ca_manager.available):
                    msg = b'{"error":"HTTPS MITM CA unavailable; refusing uninspected TLS tunnel"}'
                    self.send_response(403)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(msg)))
                    self.end_headers()
                    self.wfile.write(msg)
                    return

                # 1. Acknowledge CONNECT tunnel establishment to client
                self.connection.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")

                # 2. Wrap client connection with dynamically signed leaf cert for `host`
                try:
                    srv_ctx = proxy_ref.ca_manager.get_server_ssl_context(host)
                    tls_sock = srv_ctx.wrap_socket(self.connection, server_side=True)
                except Exception as exc:
                    proxy_ref.record_transaction(
                        task_id=conn_task_id,
                        action_id=conn_action_id,
                        method="CONNECT",
                        url=f"https://{host}:{port}/",
                        status_code=502,
                        req_headers=conn_headers,
                        req_body="",
                        resp_headers={},
                        resp_body=f"MITM TLS handshake failed: {exc}",
                        duration_ms=max(1, int((time.monotonic() - t0) * 1000)),
                        blocked=False,
                        source=f"proxy_mitm:{proxy_ref.port}",
                    )
                    return

                # 3. Read decrypted plaintext HTTP request inside TLS tunnel
                try:
                    parsed_req = _read_plaintext_http_request(tls_sock, proxy_ref.max_response_bytes)
                    if parsed_req is None:
                        return
                    method, req_path, req_headers, req_body_bytes = parsed_req
                    inner_task_id, inner_action_id = _extract_xf_headers(req_headers)
                    eff_task_id = inner_task_id or conn_task_id
                    eff_action_id = inner_action_id or conn_action_id
                    req_body_text = req_body_bytes.decode("utf-8", errors="replace")
                    if req_path.startswith(("http://", "https://")):
                        full_url = req_path
                    else:
                        port_part = "" if port == 443 else f":{port}"
                        full_url = f"https://{host}{port_part}{req_path}"

                    # 4. Enforce Scope, plaintext Intercept Rules (e.g. exfil), and RPS limits on decrypted HTTPS request!
                    allowed, err_code, rule_id, reason = proxy_ref.evaluate_request(
                        method=method,
                        url=full_url,
                        headers=req_headers,
                        body_text=req_body_text,
                        task_id=eff_task_id,
                        action_id=eff_action_id,
                    )
                    if not allowed:
                        err_payload = json.dumps(
                            {
                                "error": "Blocked by XterFusion HTTPS MITM Proxy",
                                "rule_id": rule_id,
                                "reason": reason,
                            },
                            ensure_ascii=False,
                        ).encode("utf-8")
                        proxy_ref.record_transaction(
                            task_id=eff_task_id,
                            action_id=eff_action_id,
                            method=method,
                            url=full_url,
                            status_code=err_code,
                            req_headers=req_headers,
                            req_body=req_body_text,
                            resp_headers={"Content-Type": "application/json", "X-XterFusion-Blocked": "1"},
                            resp_body=err_payload.decode("utf-8"),
                            duration_ms=max(1, int((time.monotonic() - t0) * 1000)),
                            blocked=True,
                            block_reason=reason,
                            matched_rule_id=rule_id,
                            source=f"proxy_mitm:{proxy_ref.port}",
                        )
                        raw_err_resp = (
                            f"HTTP/1.1 {err_code} Forbidden\r\n"
                            f"Content-Type: application/json; charset=utf-8\r\n"
                            f"X-XterFusion-Blocked: 1\r\n"
                            f"Content-Length: {len(err_payload)}\r\n"
                            f"Connection: close\r\n\r\n"
                        ).encode("iso-8859-1") + err_payload
                        tls_sock.sendall(raw_err_resp)
                        return

                    # 5. Forward decrypted request upstream over HTTPS & record complete plaintext response
                    status_code, resp_headers, resp_bytes = proxy_ref._forward_upstream(
                        method, full_url, req_headers, req_body_bytes
                    )
                    with proxy_ref._lock:
                        proxy_ref.https_decrypted_count += 1
                    proxy_ref.record_transaction(
                        task_id=eff_task_id,
                        action_id=eff_action_id,
                        method=method,
                        url=full_url,
                        status_code=status_code,
                        req_headers=req_headers,
                        req_body=req_body_text,
                        resp_headers=resp_headers,
                        resp_body=resp_bytes.decode("utf-8", errors="replace"),
                        duration_ms=max(1, int((time.monotonic() - t0) * 1000)),
                        blocked=False,
                        source=f"proxy_mitm:{proxy_ref.port}",
                    )
                    hdr_lines = [f"HTTP/1.1 {status_code} OK"]
                    for hk, hv in resp_headers.items():
                        if hk.lower() in ("transfer-encoding", "connection", "content-length"):
                            continue
                        hdr_lines.append(f"{hk}: {hv}")
                    hdr_lines.append(f"Content-Length: {len(resp_bytes)}")
                    hdr_lines.append("Connection: close")
                    raw_resp = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("iso-8859-1")
                    if method != "HEAD":
                        raw_resp += resp_bytes
                    tls_sock.sendall(raw_resp)
                finally:
                    try:
                        tls_sock.close()
                    except Exception:
                        pass

        return ProxyHandler

    def start(self) -> tuple[str, int]:
        if self._server is not None:
            return self.host, self.port
        try:
            self._server = _DaemonProxyServer((self.host, self.port), self._make_handler())
        except OSError:
            self._server = _DaemonProxyServer((self.host, 0), self._make_handler())
        self.port = int(self._server.server_address[1])
        self._running = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.host, self.port

    def stop(self) -> None:
        self._running = False
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
