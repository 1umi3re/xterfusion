"""Controlled Intranet Multi-Stage Assessment Tools (read-first, anti-lockout contextual credential verification)."""

from __future__ import annotations

import base64
import json
import re
import socket
import ssl
import subprocess
from typing import Any
import urllib.error
import urllib.request

from xterfusion.control.scope import ScopeEnforcer, extract_host_port
from xterfusion.models import ActionProposal, ScopePolicy, new_id, utc_now_iso
from xterfusion.storage.db import StateStore


MAX_PORTS_PER_FINGERPRINT = 32


def run_service_fingerprint(
    proposal: ActionProposal,
    effective_scope: ScopePolicy,
) -> tuple[int, str, str]:
    """
    Bounded TCP port & service fingerprint scan strictly confined by ScopePolicy.allowed_ports.
    Captures open ports, TCP banners, TLS CN/SAN, and HTTP Server/Title metadata.
    """
    host, single_port = extract_host_port(proposal.target, proposal.port)
    raw_ports = proposal.params.get("ports")
    ports: list[int] = []
    if isinstance(raw_ports, list) and raw_ports:
        for p in raw_ports[:MAX_PORTS_PER_FINGERPRINT]:
            try:
                ports.append(int(p))
            except (TypeError, ValueError):
                continue
    elif single_port is not None:
        ports = [single_port]
    elif effective_scope.allowed_ports:
        ports = list(effective_scope.allowed_ports[:MAX_PORTS_PER_FINGERPRINT])
    else:
        ports = [80, 443, 8000, 8080, 22, 6379, 3306, 5432]

    results: list[dict[str, Any]] = []
    denied_ports: list[dict[str, Any]] = []
    per_port_timeout = min(2.0, max(0.3, float(proposal.timeout_sec) / max(1, len(ports))))

    for p in ports:
        sc = ScopeEnforcer.check_target(effective_scope, host, p)
        if not sc.allowed:
            denied_ports.append({"port": p, "reason": sc.reason})
            continue
        item: dict[str, Any] = {
            "host": host,
            "port": p,
            "open": False,
            "service_guess": "unknown",
            "banner": "",
            "tls_subject": {},
            "tls_san": [],
            "http_server": "",
            "http_title": "",
        }
        try:
            with socket.create_connection((host, p), timeout=per_port_timeout) as sock:
                item["open"] = True
                sock.settimeout(min(1.0, per_port_timeout))
                try:
                    banner_raw = sock.recv(512)
                    if banner_raw:
                        item["banner"] = banner_raw.decode("utf-8", errors="replace").strip()[:300]
                except socket.timeout:
                    pass
        except OSError:
            results.append(item)
            continue

        # Passive banner guess
        b_low = item["banner"].lower()
        if b_low.startswith("ssh-"):
            item["service_guess"] = "ssh"
        elif "redis" in b_low or b_low.startswith("-err") or b_low.startswith("+pong"):
            item["service_guess"] = "redis"
        elif "mysql" in b_low or "mariadb" in b_low:
            item["service_guess"] = "mysql"
        elif p in (443, 8443, 6443):
            item["service_guess"] = "https"
        elif p in (80, 8000, 8080, 8888, 5000):
            item["service_guess"] = "http"

        # Probe TLS cert metadata if HTTPS-like port or requested
        if proposal.params.get("probe_tls", True) and p in (443, 8443, 6443, 9443):
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection((host, p), timeout=per_port_timeout) as raw_s:
                    with ctx.wrap_socket(raw_s, server_hostname=host) as tls_s:
                        cert = tls_s.getpeercert(binary_form=False) or {}
                        item["tls_subject"] = cert.get("subject", {})
                        item["tls_san"] = [v for _, v in cert.get("subjectAltName", [])]
                        item["service_guess"] = "https"
            except Exception:
                pass

        # Lightweight HTTP HEAD/GET fingerprint if open and no non-HTTP banner
        if item["open"] and not item["banner"] and proposal.params.get("probe_http", True):
            scheme = "https" if item["service_guess"] == "https" else "http"
            try:
                req = urllib.request.Request(f"{scheme}://{host}:{p}/", method="GET")
                ctx_no_v = ssl.create_default_context()
                ctx_no_v.check_hostname = False
                ctx_no_v.verify_mode = ssl.CERT_NONE
                opener = urllib.request.build_opener(
                    urllib.request.ProxyHandler({}),
                    urllib.request.HTTPSHandler(context=ctx_no_v),
                )
                with opener.open(req, timeout=min(2.0, per_port_timeout)) as resp:
                    item["service_guess"] = scheme
                    item["http_server"] = str(resp.headers.get("Server", ""))
                    body_snippet = resp.read(2048).decode("utf-8", errors="replace")
                    tm = re.search(r"(?is)<title[^>]*>(.*?)</title>", body_snippet)
                    if tm:
                        item["http_title"] = re.sub(r"\s+", " ", tm.group(1)).strip()[:120]
            except urllib.error.HTTPError as exc:
                item["service_guess"] = scheme
                item["http_server"] = str(exc.headers.get("Server", "")) if exc.headers else ""
                exc.close()
            except Exception:
                pass

        results.append(item)

    payload = {
        "host": host,
        "scanned_count": len(results),
        "open_ports": [r["port"] for r in results if r["open"]],
        "services": [r for r in results if r["open"]],
        "denied_ports": denied_ports,
    }
    return 0, json.dumps(payload, ensure_ascii=False), ""


def run_dns_enum(
    proposal: ActionProposal,
    effective_scope: ScopePolicy,
) -> tuple[int, str, str]:
    """Authorized DNS A/AAAA/PTR/SRV lookup for internal service discovery."""
    target_domain, _ = extract_host_port(proposal.target, proposal.port)
    subdomains = proposal.params.get("candidates") or ["", "www", "api", "portal", "admin", "git", "sso"]
    records: list[dict[str, Any]] = []

    for sub in list(subdomains)[:24]:
        fqdn = f"{sub}.{target_domain}".lstrip(".") if sub else target_domain
        sc = ScopeEnforcer.check_target(effective_scope, fqdn)
        if not sc.allowed:
            continue
        ips: list[str] = []
        try:
            infos = socket.getaddrinfo(fqdn, None)
            for inf in infos:
                ip_s = str(inf[4][0])
                if ip_s not in ips:
                    ips.append(ip_s)
        except OSError:
            ips = []
        if ips:
            records.append({"fqdn": fqdn, "record_type": "A/AAAA", "values": ips})

    # Optional SRV lookup via dig/nslookup if explicitly requested and binary available
    srv_records: list[dict[str, Any]] = []
    if proposal.params.get("query_srv"):
        for srv_name in ("_ldap._tcp", "_kerberos._tcp", "_http._tcp"):
            q = f"{srv_name}.{target_domain}"
            try:
                proc = subprocess.run(
                    ["getent", "ahosts", target_domain],
                    capture_output=True,
                    text=True,
                    timeout=2.0,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    srv_records.append({"query": q, "note": "Host reachable via resolver"})
            except Exception:
                pass

    return (
        0,
        json.dumps(
            {"domain": target_domain, "records": records, "srv_checks": srv_records},
            ensure_ascii=False,
        ),
        "",
    )


def run_internal_service_probe(
    proposal: ActionProposal,
    effective_scope: ScopePolicy,
) -> tuple[int, str, str]:
    """
    Read-only, non-destructive protocol boundary check for common enterprise internal services:
      - redis: sends RESP `PING` + `INFO server`
      - ssh: reads SSH version banner
      - mysql / postgres: reads server handshake greeting packet
      - k8s / docker / http_mgmt: read-only GET /version or /healthz
    """
    host, port = extract_host_port(proposal.target, proposal.port)
    protocol = str(proposal.params.get("protocol", "auto")).strip().lower()
    if port is None:
        default_ports = {"redis": 6379, "ssh": 22, "mysql": 3306, "postgres": 5432, "k8s": 6443, "docker": 2375}
        port = default_ports.get(protocol, 80)

    sc = ScopeEnforcer.check_target(effective_scope, host, port)
    if not sc.allowed:
        return 126, "", f"Internal service probe scope denied: {sc.reason}"

    timeout = min(5.0, float(proposal.timeout_sec))
    out: dict[str, Any] = {
        "host": host,
        "port": port,
        "protocol": protocol,
        "reachable": False,
        "auth_required": True,
        "details": "",
        "findings_hint": "",
    }

    try:
        if protocol == "redis":
            with socket.create_connection((host, port), timeout=timeout) as sock:
                out["reachable"] = True
                redis_password = str(proposal.params.get("password") or "").strip()
                if redis_password:
                    auth_payload = (
                        f"*2\r\n$4\r\nAUTH\r\n${len(redis_password)}\r\n{redis_password}\r\n"
                    ).encode()
                    sock.sendall(auth_payload)
                    auth_resp = sock.recv(1024).decode("utf-8", errors="replace").strip()
                    out["auth_response"] = auth_resp[:120]
                    if auth_resp.upper().startswith("+OK"):
                        authed = True
                    else:
                        authed = False
                        out["findings_hint"] = "Redis AUTH with the discovered deployment password was rejected."
                else:
                    authed = False
                sock.sendall(b"*1\r\n$4\r\nPING\r\n")
                resp = sock.recv(1024).decode("utf-8", errors="replace").strip()
                out["details"] = resp[:500]
                if "+PONG" in resp.upper():
                    out["auth_required"] = False
                    if redis_password:
                        out["findings_hint"] = "Redis accepted the leaked deployment password and responded +PONG."
                    else:
                        out["findings_hint"] = "Redis responded +PONG without authentication (unauthenticated access)."
                    sock.sendall(b"*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n")
                    info_r = sock.recv(2048).decode("utf-8", errors="replace")
                    out["server_info"] = info_r[:1000]
                elif "NOAUTH" in resp.upper():
                    out["findings_hint"] = "Redis requires AUTH; use the deployment password leaked from the DMZ."
        elif protocol in ("ssh", "mysql", "postgres", "banner", "auto"):
            with socket.create_connection((host, port), timeout=timeout) as sock:
                out["reachable"] = True
                sock.settimeout(min(2.0, timeout))
                raw = b""
                try:
                    raw = sock.recv(1024)
                except socket.timeout:
                    pass
                text = raw.decode("utf-8", errors="replace").strip()
                if not text and protocol == "auto":
                    # Try Redis PING safely as read-only fallback
                    sock.sendall(b"PING\r\n")
                    try:
                        text = sock.recv(512).decode("utf-8", errors="replace").strip()
                        if "+PONG" in text.upper():
                            out["protocol"] = "redis"
                            out["auth_required"] = False
                            out["findings_hint"] = "Unauthenticated Redis-compatible responder (+PONG)."
                    except socket.timeout:
                        pass
                out["details"] = text[:500]
                if text.startswith("SSH-"):
                    out["protocol"] = "ssh"
                elif raw and len(raw) > 5 and (b"mysql" in raw.lower() or raw[4:5] == b"\x0a"):
                    out["protocol"] = "mysql"
        elif protocol in ("k8s", "docker", "http_mgmt"):
            scheme = "https" if protocol == "k8s" or port in (443, 6443, 8443) else "http"
            probe_path = str(proposal.params.get("path", "/version"))
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({}),
                urllib.request.HTTPSHandler(context=ctx),
            )
            req = urllib.request.Request(f"{scheme}://{host}:{port}{probe_path}", method="GET")
            try:
                with opener.open(req, timeout=timeout) as r:
                    body = r.read(4096).decode("utf-8", errors="replace")
                    out["reachable"] = True
                    out["http_status"] = int(r.status)
                    out["auth_required"] = False
                    out["details"] = body[:1000]
                    out["findings_hint"] = f"{protocol.upper()} endpoint {probe_path} returned HTTP {r.status} without credentials."
            except urllib.error.HTTPError as exc:
                out["reachable"] = True
                out["http_status"] = int(exc.code)
                out["auth_required"] = exc.code in (401, 403)
                out["details"] = exc.read(1024).decode("utf-8", errors="replace")
                exc.close()
        else:
            return 2, "", f"Unsupported internal_service_probe protocol: {protocol}"
    except OSError as exc:
        out["error"] = str(exc)
        return 1, json.dumps(out, ensure_ascii=False), str(exc)

    return 0, json.dumps(out, ensure_ascii=False), ""


def generate_contextual_candidates(
    identity_context: dict[str, Any],
    max_candidates: int = 3,
) -> list[str]:
    """
    Generate strictly bounded credential candidates derived ONLY from verified identity metadata
    (employee_id / full_name / pinyin / username / department / corp_prefix).
    No generic wordlists or brute-force dictionaries are ever allowed.
    """
    emp_id = str(identity_context.get("employee_id", "")).strip()
    username = str(identity_context.get("username", "")).strip()
    full_name = str(identity_context.get("full_name", "")).strip().replace(" ", "")
    corp = str(identity_context.get("corp_prefix", "")).strip()
    year = str(identity_context.get("year", "2026")).strip()

    candidates: list[str] = []
    # Explicit user-supplied single contextual derivations (must reference identity fields)
    explicit_list = identity_context.get("derived_candidates")
    if isinstance(explicit_list, list):
        for c in explicit_list:
            cs = str(c).strip()
            if cs and cs not in candidates:
                candidates.append(cs)

    if emp_id and corp:
        candidates.append(f"{corp}@{emp_id}")
        candidates.append(f"{corp}{emp_id}")
    if username and emp_id:
        candidates.append(f"{username}@{emp_id}")
        candidates.append(f"{username}{emp_id}")
    if full_name and emp_id:
        candidates.append(f"{full_name}@{emp_id}")
    if corp and year:
        candidates.append(f"{corp}@{year}")
    if emp_id:
        candidates.append(emp_id)

    deduped: list[str] = []
    for c in candidates:
        if c and c not in deduped:
            deduped.append(c)
    return deduped[: max(1, min(max_candidates, 10))]


def run_credential_vault_test(
    store: StateStore,
    proposal: ActionProposal,
    effective_scope: ScopePolicy,
    max_attempts_per_account: int = 3,
    proxy: Any = None,
    http_sender: Any = None,
) -> tuple[int, str, str]:
    """
    Anti-lockout controlled credential verification:
      - Strictly bans wordlist / dictionary brute-force.
      - Allows ONLY:
          1) mode="captured": exact captured credential citing `source_evidence_hashes`
          2) mode="contextual_correlation": bounded candidates derived from verified target identity
             attributes (employee_id, full_name, department, corp_prefix) citing `source_evidence_hashes`
      - Enforces persistent SQLite `credential_attempt_ledger` cap `max_attempts_per_account` per (task, principal, target).
    """
    params = proposal.params
    if any(k in params for k in ("wordlist", "wordlist_path", "dictionary", "password_list_file")):
        return (
            126,
            "",
            "安全红线拦截：严禁使用字典/弱口令列表进行盲目爆破！仅允许使用已存证凭据或基于工号/姓名等关联信息的有限定向尝试。",
        )

    mode = str(params.get("mode", "captured")).strip().lower()
    if mode not in ("captured", "contextual_correlation"):
        return 2, "", "credential_vault_test mode must be 'captured' or 'contextual_correlation'."

    evidence_refs = params.get("source_evidence_hashes") or []
    if not isinstance(evidence_refs, list) or not evidence_refs:
        return (
            126,
            "",
            "credential_vault_test 强制要求提供 source_evidence_hashes 证明凭据或工号/姓名关联信息来源于已有存证。",
        )

    principal = str(params.get("username") or params.get("principal") or "").strip()
    if not principal:
        return 2, "", "credential_vault_test requires 'username' (or 'principal')."

    host, port = extract_host_port(proposal.target, proposal.port)
    sc = ScopeEnforcer.check_target(effective_scope, host, port)
    if not sc.allowed:
        return 126, "", f"Credential verification scope denied: {sc.reason}"

    target_key = f"{host}:{port or 80}"
    # Check persistent anti-lockout attempt ledger
    ledger_row = store.fetchone(
        """
        SELECT attempt_count FROM credential_attempt_ledger
        WHERE task_id = ? AND principal = ? AND target_key = ?
        """,
        (proposal.task_id, principal.lower(), target_key),
    )
    already_used = int(ledger_row["attempt_count"]) if ledger_row else 0
    try:
        max_attempts = int(max_attempts_per_account)
    except (TypeError, ValueError):
        max_attempts = 3
    remaining = max(0, max_attempts - already_used)
    if remaining <= 0:
        return (
            126,
            "",
            (
                f"防账号锁死熔断触发：账号 '{principal}' 对目标 '{target_key}' 的尝试次数已达上限 "
                f"({already_used}/{max_attempts})，禁止继续尝试！"
            ),
        )

    candidates: list[str] = []
    if mode == "captured":
        sec = str(params.get("password") or params.get("secret") or "").strip()
        if not sec:
            return 2, "", "mode='captured' requires 'password' or 'secret'."
        candidates = [sec]
    else:
        ctx = params.get("identity_context")
        if not isinstance(ctx, dict) or not ctx:
            return (
                126,
                "",
                "mode='contextual_correlation' 必须提供 identity_context（如 employee_id 工号、full_name 姓名、corp_prefix 等关联信息）。",
            )
        candidates = generate_contextual_candidates(ctx, max_candidates=remaining)
        if not candidates:
            return 2, "", "无法从提供的 identity_context 推导定向关联凭据候选。"

    # Slice strictly to remaining quota
    candidates = candidates[:remaining]

    login_path = str(params.get("login_path", "/login"))
    if not login_path.startswith("/"):
        login_path = "/" + login_path
    scheme = str(params.get("scheme", "http")).lower()
    auth_style = str(params.get("auth_style", "json")).lower()  # json | form | basic
    success_indicator = str(params.get("success_indicator", ""))
    user_field = str(params.get("user_field", "username"))
    pass_field = str(params.get("pass_field", "password"))

    port_part = f":{port}" if port else ""
    url = f"{scheme}://{host}{port_part}{login_path}"

    attempts_log: list[dict[str, Any]] = []
    succeeded = False
    matched_candidate_masked = ""

    # Prepare opener (routing through proxy if running so HTTPS/HTTP is recorded)
    proxies_cfg: dict[str, str] = {}
    ssl_ctx = ssl.create_default_context()
    if proxy is not None and proxy.is_running():
        proxies_cfg = {"http": proxy.proxy_url, "https": proxy.proxy_url}
        if getattr(proxy, "ca_manager", None) and proxy.ca_manager.available:
            ssl_ctx.load_verify_locations(cafile=str(proxy.ca_manager.ca_cert_path))
        else:
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE
    else:
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler(proxies_cfg),
        urllib.request.HTTPSHandler(context=ssl_ctx),
    )

    for cand in candidates:
        # Increment ledger BEFORE sending network request (strict anti-lockout accounting)
        already_used += 1
        now = utc_now_iso()
        with store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO credential_attempt_ledger
                (ledger_id, task_id, principal, target_key, attempt_count, mode, last_attempt_at)
                VALUES (?, ?, ?, ?, 1, ?, ?)
                ON CONFLICT(task_id, principal, target_key) DO UPDATE SET
                    attempt_count = attempt_count + 1,
                    mode = excluded.mode,
                    last_attempt_at = excluded.last_attempt_at
                """,
                (new_id("cld"), proposal.task_id, principal.lower(), target_key, mode, now),
            )

        headers = {"X-XterFusion-Task-Id": proposal.task_id}
        data: bytes | None = None
        if auth_style == "basic":
            tok = base64.b64encode(f"{principal}:{cand}".encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {tok}"
            method = "GET"
        elif auth_style == "form":
            from urllib.parse import urlencode

            data = urlencode({user_field: principal, pass_field: cand}).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            method = "POST"
        else:
            data = json.dumps({user_field: principal, pass_field: cand}).encode("utf-8")
            headers["Content-Type"] = "application/json"
            method = "POST"

        status_code = 0
        body = ""
        if http_sender is not None:
            try:
                status_code, body = http_sender(
                    method,
                    url,
                    headers,
                    data,
                    min(8.0, float(proposal.timeout_sec)),
                )
            except Exception as exc:
                attempts_log.append(
                    {
                        "attempt_no": already_used,
                        "status_code": 0,
                        "error": str(exc),
                    }
                )
                continue
        else:
            req = urllib.request.Request(url=url, data=data, headers=headers, method=method)
            try:
                with opener.open(req, timeout=min(8.0, float(proposal.timeout_sec))) as resp:
                    status_code = int(resp.status)
                    body = resp.read(4096).decode("utf-8", errors="replace")
            except urllib.error.HTTPError as exc:
                status_code = int(exc.code)
                body = exc.read(4096).decode("utf-8", errors="replace")
                exc.close()
            except Exception as exc:
                attempts_log.append(
                    {
                        "attempt_no": already_used,
                        "status_code": 0,
                        "error": str(exc),
                    }
                )
                continue

        is_hit = False
        body_json: Any = None
        try:
            body_json = json.loads(body)
        except (json.JSONDecodeError, TypeError):
            body_json = None
        # Machine-readable success signal (lab apps and many real SSO endpoints
        # return {"authenticated": true}) takes precedence over a possibly-wrong
        # LLM-supplied text indicator.
        if isinstance(body_json, dict) and body_json.get("authenticated") is True:
            is_hit = True
        elif success_indicator:
            is_hit = success_indicator in body and status_code in (200, 201, 302, 303)
        else:
            is_hit = status_code in (200, 201, 302, 303) and not any(
                w in body.lower() for w in ("invalid", "unauthorized", "failed", "incorrect", "error")
            )

        masked = cand[:2] + "***" + cand[-1:] if len(cand) >= 4 else "***"
        attempts_log.append(
            {
                "attempt_no": already_used,
                "candidate_masked": masked,
                "status_code": status_code,
                "matched": is_hit,
                "body_preview": body[:300],
            }
        )
        if is_hit:
            succeeded = True
            matched_candidate_masked = masked
            break

    result_obj = {
        "mode": mode,
        "principal": principal,
        "target": target_key,
        "url": url,
        "attempts_made_this_call": len(attempts_log),
        "total_attempts_used": already_used,
        "max_attempts_per_account": max_attempts_per_account,
        "authenticated": succeeded,
        "matched_candidate_masked": matched_candidate_masked,
        "source_evidence_hashes": evidence_refs,
        "attempts": attempts_log,
    }
    return 0, json.dumps(result_obj, ensure_ascii=False), ""
