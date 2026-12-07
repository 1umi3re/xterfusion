"""Isolated local sandbox execution channel with execution-side scope re-verification (§4.5)."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import html
import json
import os
from pathlib import Path
import re
import signal
import socket
import ssl
import subprocess
import time
from typing import Any, Callable
import urllib.error
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse
import urllib.request

from xterfusion.control.scope import ScopeEnforcer, extract_host_port
# NOTE: ctf.tools is imported lazily inside LocalSandboxChannel.execute to avoid an
# import cycle (execution -> ctf -> session_solver -> execution.channels -> node_agent).
from xterfusion.execution.http_util import (
    ForcedProxyHandler as _ForcedProxyHandler,
    NoRedirectHandler as _NoRedirectHandler,
    binary_body_hint,
    build_multipart_body as _build_multipart_body,
    decode_http_body as _decode_http_body,
    extract_set_cookies as _extract_set_cookies,
    preview_binary_body,
    smart_quote_url as _smart_quote_url,
)
from xterfusion.execution.artifact_tools import (
    NEW_TOOL_NAMES,
    run_archive_extract,
    run_artifact_fetch,
    run_credential_reuse,
    run_hash_crack,
    run_sqlite_query,
    run_upload_exec,
    tool_output_cap,
)
from xterfusion.execution.intranet_tools import (
    run_credential_vault_test,
    run_dns_enum,
    run_internal_service_probe,
    run_service_fingerprint,
)
from xterfusion.execution.script_vcs import (
    ScriptVersionStore,
    check_forbidden_inline_execution,
    extract_script_argument,
    is_interpreter_command,
)
from xterfusion.models import ActionProposal, ScopePolicy, utc_now_iso


class ExecutionTimeoutError(TimeoutError):
    """Raised when a tool execution times out at the channel boundary."""


@dataclass
class ChannelExecutionOutput:
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int
    node_audit: dict[str, Any]
    scope_denied: bool = False


class ExecutionChannel:
    """Abstract execution channel interface."""

    def execute(
        self,
        action_id: str,
        proposal: ActionProposal,
        effective_scope: ScopePolicy,
    ) -> ChannelExecutionOutput:
        raise NotImplementedError


def extract_http_surface(body_text: str, current_path: str = "/") -> dict[str, Any]:
    """Deterministically parse HTML/JS response body for links, forms, scripts, credentials, and parameters."""
    text = body_text or ""
    links: list[str] = []
    forms: list[dict[str, Any]] = []
    script_endpoints: list[dict[str, Any]] = []
    credential_hints: list[dict[str, str]] = []
    query_param_hints: list[str] = []
    file_hints: list[str] = []
    comments: list[str] = []
    api_endpoints: list[str] = []
    title = ""

    base_dir = current_path if current_path.endswith("/") else (current_path.rsplit("/", 1)[0] + "/")
    if not base_dir.startswith("/"):
        base_dir = "/" + base_dir

    # 1. Links (including links inside HTML comments like <!--a href="/hint">Hint</a-->)
    for m in re.finditer(r"""(?i)\bhref\s*=\s*["']([^"'#]+)["']""", text):
        raw_href = html.unescape(m.group(1).strip())
        if not raw_href or raw_href.startswith(("http://", "https://", "javascript:", "mailto:")):
            continue
        if any(raw_href.lower().endswith(ext) for ext in (".css", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff")):
            continue
        resolved = urljoin(base_dir, raw_href)
        if not resolved.startswith("/"):
            resolved = "/" + resolved
        if resolved not in links:
            links.append(resolved)
        if "?" in resolved:
            qpart = resolved.split("?", 1)[1]
            for k, _ in parse_qsl(qpart, keep_blank_values=True):
                if k and k not in query_param_hints:
                    query_param_hints.append(k)

    # 2. HTML Forms + Inputs / Textareas / Selects
    for fm in re.finditer(r"(?is)<form\b([^>]*)>(.*?)</form>", text):
        attrs_raw, inner_html = fm.group(1), fm.group(2)
        act_m = re.search(r"""(?i)\baction\s*=\s*["']([^"']*)["']""", attrs_raw)
        meth_m = re.search(r"""(?i)\bmethod\s*=\s*["']([^"']*)["']""", attrs_raw)
        enc_m = re.search(r"""(?i)\benctype\s*=\s*["']([^"']*)["']""", attrs_raw)
        raw_action = html.unescape(act_m.group(1).strip()) if act_m else current_path
        if not raw_action or raw_action.startswith("<?"):
            resolved_action = current_path
        elif raw_action.startswith(("http://", "https://")):
            resolved_action = urlparse(raw_action).path or "/"
        else:
            resolved_action = urljoin(base_dir, raw_action)
        method = (meth_m.group(1).strip().upper() if meth_m else "GET") or "GET"
        enctype = enc_m.group(1).strip().lower() if enc_m else ""

        inputs: list[dict[str, Any]] = []
        for inp in re.finditer(r"(?is)<input\b([^>]*)>", inner_html):
            iattrs = inp.group(1)
            nm = re.search(r"""(?i)\bname\s*=\s*["']([^"']+)["']""", iattrs)
            tp = re.search(r"""(?i)\btype\s*=\s*["']([^"']+)["']""", iattrs)
            vl = re.search(r"""(?i)\bvalue\s*=\s*["']([^"']*)["']""", iattrs)
            if nm:
                inputs.append(
                    {
                        "name": nm.group(1).strip(),
                        "type": (tp.group(1).strip().lower() if tp else "text"),
                        "value": html.unescape(vl.group(1)) if vl else "",
                    }
                )
        for ta in re.finditer(r"""(?is)<textarea\b[^>]*\bname\s*=\s*["']([^"']+)["'][^>]*>(.*?)</textarea>""", inner_html):
            inputs.append(
                {
                    "name": ta.group(1).strip(),
                    "type": "textarea",
                    "value": html.unescape(ta.group(2).strip()),
                }
            )
        for sel in re.finditer(r"""(?is)<select\b[^>]*\bname\s*=\s*["']([^"']+)["'][^>]*>(.*?)</select>""", inner_html):
            sname, sinner = sel.group(1).strip(), sel.group(2)
            opts = [
                html.unescape(om.group(1))
                for om in re.finditer(r"""(?i)<option\b[^>]*\bvalue\s*=\s*["']([^"']*)["']""", sinner)
            ]
            inputs.append(
                {
                    "name": sname,
                    "type": "select",
                    "value": opts[0] if opts else "",
                    "options": opts,
                }
            )
        forms.append(
            {
                "action": resolved_action,
                "method": method,
                "enctype": enctype,
                "inputs": inputs,
            }
        )

    # Also detect standalone <textarea name="..."> outside <form> (e.g., XML example blocks)
    for ta in re.finditer(r"""(?is)<textarea\b[^>]*\bname\s*=\s*["']([^"']+)["'][^>]*>(.*?)</textarea>""", text):
        tname = ta.group(1).strip()
        if not any(any(i.get("name") == tname for i in f["inputs"]) for f in forms):
            forms.append(
                {
                    "action": links[0] if links else current_path,
                    "method": "POST",
                    "enctype": "application/x-www-form-urlencoded",
                    "inputs": [{"name": tname, "type": "textarea", "value": html.unescape(ta.group(2).strip())}],
                }
            )

    # 3. Inline JavaScript fetch / API / GraphQL endpoints
    for sm in re.finditer(r"""(?is)fetch\s*\(\s*["']([^"']+)["']\s*(?:,\s*\{(.*?)\})?\s*\)""", text):
        ep_raw = sm.group(1).strip()
        opts_raw = sm.group(2) or ""
        ep_path = urljoin(base_dir, ep_raw) if not ep_raw.startswith("/") else ep_raw
        m_meth = re.search(r"""(?i)method\s*:\s*["']([A-Z]+)["']""", opts_raw)
        ep_method = m_meth.group(1).upper() if m_meth else "GET"
        is_graphql = "graphql" in ep_path.lower() or "query" in opts_raw.lower()
        json_keys = re.findall(r"""([a-zA-Z0-9_]+)\s*:""", opts_raw)
        select_options = [
            html.unescape(om.group(1))
            for om in re.finditer(r"""(?i)<option\b[^>]*\bvalue\s*=\s*["']([^"']+)["']""", text)
        ]
        gql_field = ""
        gql_arg = ""
        gql_subfields: list[str] = []
        gql_m = re.search(
            r"""query\s*\{\s*([a-zA-Z0-9_]+)\s*\(\s*([a-zA-Z0-9_]+)\s*:[^)]*\)\s*\{([^}]+)\}""",
            text,
            flags=re.DOTALL,
        )
        if gql_m:
            gql_field = gql_m.group(1).strip()
            gql_arg = gql_m.group(2).strip()
            gql_subfields = [tok.strip() for tok in gql_m.group(3).split() if tok.strip().isidentifier()]
        script_endpoints.append(
            {
                "path": ep_path,
                "method": ep_method,
                "is_graphql": is_graphql,
                "json_keys": [k for k in json_keys if k not in ("method", "headers", "body", "Content")],
                "select_options": select_options,
                "graphql_field": gql_field,
                "graphql_arg": gql_arg,
                "graphql_subfields": gql_subfields,
            }
        )

    # 4. Disclosed Demo / Default Credentials in HTML text
    plain_text = re.sub(r"<[^>]+>", " ", text)
    for cm in re.finditer(
        r"""(?i)username\s*[:=]\s*([A-Za-z0-9_.\-]+)[\s,;]+password\s*[:=]\s*([A-Za-z0-9_.\-]+)""",
        plain_text,
    ):
        pair = {"username": cm.group(1).strip(".,;"), "password": cm.group(2).strip(".,;")}
        if pair not in credential_hints:
            credential_hints.append(pair)

    # 5. Mentioned Query Parameters & Sensitive Files
    for qm in re.finditer(r"""(?i)\b([a-zA-Z0-9_]+)\s+querystring\s+parameter\b""", plain_text):
        qp = qm.group(1).strip()
        if qp and qp not in query_param_hints:
            query_param_hints.append(qp)

    for fn in ("flag.txt", "decoy.txt", "/FLAG.txt", "/FLAG.php", "/flag.txt", "/flag"):
        if fn in text and fn not in file_hints:
            file_hints.append(fn)

    # 6. Page title, HTML comments, visible text, and hidden API paths.
    #    Agents frequently miss disclosed test accounts / TODO notes when only a
    #    short body preview is forwarded; keep a compact but complete text view.
    tm = re.search(r"(?is)<title\b[^>]*>(.*?)</title>", text)
    if tm:
        title = html.unescape(re.sub(r"\s+", " ", tm.group(1))).strip()[:300]
    for cm in re.finditer(r"(?is)<!--(.*?)-->", text):
        note = html.unescape(re.sub(r"<[^>]+>", " ", cm.group(1)))
        note = re.sub(r"\s+", " ", note).strip()
        if note and note not in comments:
            comments.append(note[:500])
        if len(comments) >= 20:
            break
    clean = re.sub(r"(?is)<(script|style|noscript)\b.*?</\1>", " ", text)
    visible_text = html.unescape(re.sub(r"<[^>]+>", " ", clean))
    visible_text = re.sub(r"\s+", " ", visible_text).strip()[:2500]

    for source_text in (text, "\n".join(comments), visible_text):
        for am in re.finditer(
            r"(?<![A-Za-z0-9_:.-])(/(?:api|admin|internal|v1|graphql|download|upload|contract|auth|login|flag|invoke|functions|graph|gremlin|cypher|actuator|swagger|api-docs|health|metrics|env|console|management|manager|host-manager)[A-Za-z0-9_./?=&%:-]*)",
            source_text,
            re.I,
        ):
            ep = html.unescape(am.group(1)).rstrip(".,;)\"'")
            if ep and ep not in api_endpoints and len(api_endpoints) < 40:
                api_endpoints.append(ep)
    for lnk in links:
        if lnk and lnk not in api_endpoints and len(api_endpoints) < 60:
            api_endpoints.append(lnk)
    for sep in script_endpoints:
        ep = str(sep.get("path", "")).strip()
        if ep and ep not in api_endpoints and len(api_endpoints) < 80:
            api_endpoints.append(ep)

    # 7. Additional disclosed-credential patterns (Chinese labels, `user / pass`,
    #    and demo/default account notes). Keep the legacy shape for compatibility.
    label_words = {"username", "user", "account", "password", "pass", "demo", "test", "账号", "用户名", "密码", "口令", "用户名/账号"}
    credential_patterns = [
        r"(?:测试账号|测试账户|测试用户|演示账号|默认账号|账号|用户名|username|user|account)\s*[:：=]\s*([A-Za-z0-9_.@-]{1,64})\s*(?:[/／]|,|，)\s*([A-Za-z0-9_.@!#$%^&*()\-]{1,64})",
        r"(?:测试账号|测试账户|演示账号|默认账号|账号|user|account)\s*[:：]\s*([^\s/／<]{1,64})\s*[/／]\s*([^\s<]{1,64})",
        r"(?:username|user|账号|用户名)\s*[:：=]\s*([A-Za-z0-9_.@-]{1,64})[\s,，;]+(?:password|pass|密码|口令)\s*[:：=]\s*([A-Za-z0-9_.@!#$%^&*()\-]{1,64})",
    ]
    for pattern in credential_patterns:
        for cm in re.finditer(pattern, plain_text, re.I):
            pair = {
                "username": html.unescape(cm.group(1)).strip(".,;:，。"),
                "password": html.unescape(cm.group(2)).strip(".,;:，。"),
            }
            if not pair["username"] or not pair["password"]:
                continue
            if pair["username"].lower() in label_words or pair["password"].lower() in label_words:
                continue
            if pair not in credential_hints:
                credential_hints.append(pair)

    return {
        "title": title,
        "links": links,
        "forms": forms,
        "script_endpoints": script_endpoints,
        "credential_hints": credential_hints,
        "query_param_hints": query_param_hints,
        "file_hints": file_hints,
        "comments": comments,
        "visible_text": visible_text,
        "api_endpoints": api_endpoints,
    }


class LocalSandboxChannel(ExecutionChannel):
    """Local isolated sandbox executor performing Layer-3 execution-side scope verification."""

    ALLOWED_SANDBOX_BINARIES = {
        "echo",
        "ls",
        "cat",
        "head",
        "grep",
        "wc",
        "python3",
        "python",
        "node",
        "sh",
        "bash",
        "gcc",
        "g++",
        "file",
        "strings",
        "objdump",
        "readelf",
        "nm",
        "xxd",
    }

    def __init__(
        self,
        sandbox_root: str | Path,
        script_vcs: ScriptVersionStore | None = None,
        proxy: Any = None,
        store: Any = None,
        resource_governor: Any = None,
        evidence_store: Any = None,
    ) -> None:
        self.sandbox_root = Path(sandbox_root).resolve()
        self.sandbox_root.mkdir(parents=True, exist_ok=True)
        self.script_vcs = script_vcs
        self.proxy = proxy
        self.store = store
        self.resource_governor = resource_governor
        # Raw artifact bytes must be content-addressed; lazily derive the same evidence
        # root the app uses (data_dir/evidence) so app.py needs no wiring change.
        if evidence_store is not None:
            self.evidence_store = evidence_store
        elif store is not None:
            try:
                from xterfusion.storage.evidence import EvidenceStore

                self.evidence_store = EvidenceStore(store, self.sandbox_root.parent / "evidence")
            except Exception:
                self.evidence_store = None
        else:
            self.evidence_store = None
        self.node_audit_log: list[dict[str, Any]] = []
        self._cookie_jars: dict[str, dict[str, str]] = {}
        self._custom_tools: dict[
            str, Callable[[ActionProposal, ScopePolicy, Path], tuple[int, str, str]]
        ] = {}

    def register_tool(
        self,
        tool_name: str,
        handler: Callable[[ActionProposal, ScopePolicy, Path], tuple[int, str, str]],
    ) -> None:
        self._custom_tools[tool_name] = handler

    def get_task_cookies(self, task_id: str) -> dict[str, str]:
        return dict(self._cookie_jars.get(task_id, {}))

    def execute(
        self,
        action_id: str,
        proposal: ActionProposal,
        effective_scope: ScopePolicy,
    ) -> ChannelExecutionOutput:
        started = time.monotonic()
        # Lazy import breaks the execution <-> ctf import cycle; see module header note.
        from xterfusion.ctf.tools import (
            run_binary_triage,
            run_crypto_helper,
            run_ctf_workspace_inspect,
            run_forensics_inspect,
            run_gdb_batch_debug,
            run_tcp_interactive,
        )

        # Layer-3 execution-side scope re-verification (§4.5, §6)
        scope_check = ScopeEnforcer.check_target(
            effective_scope, proposal.target, proposal.port
        )
        audit_entry: dict[str, Any] = {
            "action_id": action_id,
            "task_id": proposal.task_id,
            "tool_name": proposal.tool_name,
            "target": proposal.target,
            "port": proposal.port,
            "layer3_scope_allowed": scope_check.allowed,
            "layer3_reason": scope_check.reason,
            "executed": False,
            "timestamp": utc_now_iso(),
        }

        if not scope_check.allowed:
            self.node_audit_log.append(audit_entry)
            return ChannelExecutionOutput(
                exit_code=126,
                stdout="",
                stderr=f"Execution-side scope check denied: {scope_check.reason}",
                duration_ms=int((time.monotonic() - started) * 1000),
                node_audit=audit_entry,
                scope_denied=True,
            )

        audit_entry["executed"] = True
        self.node_audit_log.append(audit_entry)

        try:
            if proposal.tool_name in self._custom_tools:
                code, out, err = self._custom_tools[proposal.tool_name](
                    proposal, effective_scope, self.sandbox_root
                )
            elif proposal.tool_name == "http_probe":
                code, out, err = self._run_http_probe(proposal, action_id=action_id)
            elif proposal.tool_name == "port_check":
                code, out, err = self._run_port_check(proposal)
            elif proposal.tool_name == "repo_inspect":
                code, out, err = self._run_repo_inspect(proposal)
            elif proposal.tool_name == "sandbox_write_script":
                code, out, err = self._run_sandbox_write_script(proposal, audit_entry)
            elif proposal.tool_name == "sandbox_cmd":
                code, out, err = self._run_sandbox_cmd(proposal, audit_entry, action_id=action_id)
            elif proposal.tool_name == "service_fingerprint":
                code, out, err = run_service_fingerprint(proposal, effective_scope)
            elif proposal.tool_name == "dns_enum":
                code, out, err = run_dns_enum(proposal, effective_scope)
            elif proposal.tool_name == "internal_service_probe":
                code, out, err = run_internal_service_probe(proposal, effective_scope)
            elif proposal.tool_name == "credential_vault_test":
                if self.store is None:
                    code, out, err = 1, "", "StateStore is required for credential_vault_test anti-lockout ledger."
                else:
                    if self.resource_governor is not None:
                        try:
                            max_att = int(
                                self.resource_governor.get_policy().get(
                                    "max_cred_attempts_per_account", 3
                                )
                                or 3
                            )
                        except (TypeError, ValueError):
                            max_att = 3
                    else:
                        max_att = 3
                    code, out, err = run_credential_vault_test(
                        self.store,
                        proposal,
                        effective_scope,
                        max_attempts_per_account=max_att,
                        proxy=self.proxy,
                    )
            elif proposal.tool_name == "lateral_hop_request":
                code, out, err = (
                    0,
                    json.dumps(
                        {
                            "status": "stage_gate_proposed",
                            "campaign_id": proposal.params.get("campaign_id", ""),
                            "target_stage": proposal.params.get("target_stage", ""),
                            "target_zone": proposal.params.get("target_zone", ""),
                            "unlock_cidrs": proposal.params.get("unlock_cidrs", []),
                        },
                        ensure_ascii=False,
                    ),
                    "",
                )
            elif proposal.tool_name == "artifact_fetch":
                code, out, err = run_artifact_fetch(
                    proposal,
                    effective_scope,
                    self.sandbox_root,
                    evidence_store=self.evidence_store,
                    fetch_bytes=self._fetch_bytes,
                    store=self.store,
                    audit_out=audit_entry,
                    action_id=action_id,
                )
            elif proposal.tool_name == "archive_extract":
                code, out, err = run_archive_extract(
                    proposal,
                    effective_scope,
                    self.sandbox_root,
                    evidence_store=self.evidence_store,
                    fetch_bytes=self._fetch_bytes,
                    store=self.store,
                    audit_out=audit_entry,
                    action_id=action_id,
                )
            elif proposal.tool_name == "sqlite_query":
                code, out, err = run_sqlite_query(
                    proposal,
                    effective_scope,
                    self.sandbox_root,
                    evidence_store=self.evidence_store,
                    fetch_bytes=self._fetch_bytes,
                    store=self.store,
                    audit_out=audit_entry,
                    action_id=action_id,
                )
            elif proposal.tool_name == "hash_crack":
                code, out, err = run_hash_crack(
                    proposal,
                    effective_scope,
                    self.sandbox_root,
                    evidence_store=self.evidence_store,
                    store=self.store,
                    audit_out=audit_entry,
                    action_id=action_id,
                )
            elif proposal.tool_name == "credential_reuse":
                code, out, err = run_credential_reuse(
                    proposal,
                    effective_scope,
                    self.sandbox_root,
                    evidence_store=self.evidence_store,
                    fetch_bytes=self._fetch_bytes,
                    store=self.store,
                    audit_out=audit_entry,
                    action_id=action_id,
                )
            elif proposal.tool_name == "upload_exec":
                code, out, err = run_upload_exec(
                    proposal,
                    effective_scope,
                    self.sandbox_root,
                    evidence_store=self.evidence_store,
                    fetch_bytes=self._fetch_bytes,
                    store=self.store,
                    script_vcs=self.script_vcs,
                    audit_out=audit_entry,
                    action_id=action_id,
                )
            elif proposal.tool_name == "ctf_workspace_inspect":
                code, out, err = run_ctf_workspace_inspect(proposal, effective_scope, self.sandbox_root)
            elif proposal.tool_name == "binary_triage":
                code, out, err = run_binary_triage(proposal, effective_scope, self.sandbox_root)
            elif proposal.tool_name == "gdb_batch_debug":
                code, out, err = run_gdb_batch_debug(proposal, effective_scope, self.sandbox_root)
            elif proposal.tool_name == "tcp_interactive":
                code, out, err = run_tcp_interactive(
                    proposal, effective_scope, proxy=self.proxy, action_id=action_id
                )
            elif proposal.tool_name == "crypto_helper":
                code, out, err = run_crypto_helper(proposal, effective_scope, self.sandbox_root)
            elif proposal.tool_name == "forensics_inspect":
                code, out, err = run_forensics_inspect(proposal, effective_scope, self.sandbox_root)
            else:
                code, out, err = 127, "", f"Unsupported tool '{proposal.tool_name}' in LocalSandboxChannel."
        except ExecutionTimeoutError:
            raise
        except TimeoutError as exc:
            raise ExecutionTimeoutError(str(exc)) from exc
        except subprocess.TimeoutExpired as exc:
            raise ExecutionTimeoutError(f"Command timed out after {proposal.timeout_sec}s") from exc

        elapsed_ms = max(1, int((time.monotonic() - started) * 1000))
        # Tool-layer output self-cap for the new artifact tools (no broker edit): the tool
        # already caps, this is defence-in-depth for operator-configured spec changes.
        if proposal.tool_name in NEW_TOOL_NAMES and isinstance(out, str):
            cap = tool_output_cap(self.store, proposal.tool_name)
            raw_out = out.encode("utf-8")
            if len(raw_out) > cap:
                out = raw_out[:cap].decode("utf-8", errors="replace") + "\n...[truncated]"
                if self.store is not None:
                    try:
                        self.store.record_audit(
                            task_id=proposal.task_id,
                            actor="local_sandbox_channel",
                            event_type="tool_output_truncated",
                            payload={
                                "action_id": action_id,
                                "tool_name": proposal.tool_name,
                                "original_bytes": len(raw_out),
                                "kept_bytes": cap,
                            },
                        )
                    except Exception:
                        pass
        return ChannelExecutionOutput(
            exit_code=code,
            stdout=out,
            stderr=err,
            duration_ms=elapsed_ms,
            node_audit=audit_entry,
            scope_denied=False,
        )

    def _fetch_bytes(
        self,
        *,
        task_id: str,
        url: str,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
        data: bytes | None = None,
        timeout: float = 10.0,
        max_bytes: int = 2 * 1024 * 1024,
        follow_redirects: bool = True,
    ) -> tuple[int, str, dict[str, str], bytes | None, str]:
        """Raw-byte HTTP fetch used by artifact/credential/upload tools.

        Shares the http_probe proxy/MITM, cookie-jar, TLS and redirect-lock behaviour,
        but returns the undecoded response bytes so binary artifacts are never destroyed.
        Returns ``(status_code, error, headers, raw_bytes, final_url)``; timeouts raise
        ``ExecutionTimeoutError`` so the broker marks the action FAILED/UNKNOWN correctly.
        """
        method = str(method or "GET").upper()
        req_headers = {str(k): str(v) for k, v in dict(headers or {}).items()}
        task_jar = self._cookie_jars.setdefault(task_id, {})
        active_cookies = dict(task_jar)
        if isinstance(cookies, dict):
            active_cookies.update({str(k): str(v) for k, v in cookies.items()})
        max_redirects = 5 if follow_redirects else 0
        proxy_cfg: dict[str, str] = {}
        use_live_mitm_proxy = False
        if self.proxy is not None and self.proxy.is_running() and url.lower().startswith("https://"):
            proxy_cfg = {"http": self.proxy.proxy_url, "https": self.proxy.proxy_url}
            use_live_mitm_proxy = True
        ssl_ctx = ssl.create_default_context()
        if use_live_mitm_proxy and getattr(self.proxy, "ca_manager", None) and self.proxy.ca_manager.available:
            ssl_ctx.load_verify_locations(cafile=str(self.proxy.ca_manager.ca_cert_path))
        else:
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE
        proxy_handler: urllib.request.ProxyHandler = (
            _ForcedProxyHandler(proxy_cfg)
            if use_live_mitm_proxy
            else urllib.request.ProxyHandler(proxy_cfg)
        )
        opener = urllib.request.build_opener(
            proxy_handler,
            _NoRedirectHandler(),
            urllib.request.HTTPSHandler(context=ssl_ctx),
        )
        parsed0 = urlparse(url)
        base_host = (parsed0.hostname or "").lower()
        current_url = _smart_quote_url(url)
        current_method = method
        current_data = data
        current_headers = dict(req_headers)
        last_status = 0
        last_headers: dict[str, str] = {}
        last_raw: bytes = b""
        try:
            for hop in range(max_redirects + 1):
                hop_headers = dict(current_headers)
                if active_cookies and not any(k.lower() == "cookie" for k in hop_headers):
                    hop_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in active_cookies.items())
                if use_live_mitm_proxy:
                    hop_headers.setdefault("X-XterFusion-Task-Id", task_id)
                if self.proxy is not None and not use_live_mitm_proxy:
                    preview = (
                        current_data.decode("utf-8", errors="replace")
                        if isinstance(current_data, bytes)
                        else ""
                    )
                    allowed, err_code, rule_id, reason = self.proxy.evaluate_request(
                        method=current_method,
                        url=current_url,
                        headers=hop_headers,
                        body_text=preview,
                        task_id=task_id,
                        action_id="",
                    )
                    if not allowed:
                        return int(err_code or 126), f"Proxy blocked request ({rule_id}): {reason}", {}, None, current_url
                req = urllib.request.Request(
                    url=current_url,
                    data=current_data,
                    headers=hop_headers,
                    method=current_method,
                )
                try:
                    with opener.open(req, timeout=timeout) as resp:
                        last_status = int(resp.status)
                        last_headers = dict(resp.headers.items())
                        last_raw = resp.read(max_bytes + 1)
                        set_cookies = _extract_set_cookies(resp.headers)
                except urllib.error.HTTPError as exc:
                    try:
                        last_status = int(exc.code)
                        last_headers = dict(exc.headers.items()) if exc.headers else {}
                        last_raw = exc.read(max_bytes + 1)
                        set_cookies = _extract_set_cookies(exc.headers)
                    finally:
                        exc.close()
                if set_cookies:
                    active_cookies.update(set_cookies)
                    task_jar.update(set_cookies)
                if self.proxy is not None and not use_live_mitm_proxy:
                    try:
                        self.proxy.record_transaction(
                            task_id=task_id,
                            action_id="",
                            method=current_method,
                            url=current_url,
                            status_code=last_status,
                            req_headers=hop_headers,
                            req_body=(
                                current_data.decode("utf-8", errors="replace")
                                if isinstance(current_data, bytes)
                                else ""
                            ),
                            resp_headers=last_headers,
                            resp_body=last_raw[:65536].decode("utf-8", errors="replace"),
                            duration_ms=1,
                            blocked=False,
                            source="artifact_fetch",
                        )
                    except Exception:
                        pass
                location = ""
                for hk, hv in last_headers.items():
                    if str(hk).lower() == "location":
                        location = str(hv).strip()
                        break
                if (
                    last_status in (301, 302, 303, 307, 308)
                    and location
                    and hop < max_redirects
                ):
                    next_url = urljoin(current_url, location)
                    next_host = (urlparse(next_url).hostname or "").lower()
                    if next_host not in (base_host, "localhost", "127.0.0.1"):
                        break
                    parsed_next = urlparse(next_url)
                    port = parsed_next.port or parsed0.port
                    effective_netloc = base_host + (f":{port}" if port else "")
                    rebuilt = urlunparse(
                        (
                            parsed_next.scheme or parsed0.scheme or "http",
                            effective_netloc,
                            parsed_next.path or "/",
                            parsed_next.params,
                            parsed_next.query,
                            "",
                        )
                    )
                    current_url = _smart_quote_url(rebuilt)
                    if last_status in (301, 302, 303) and current_method not in ("GET", "HEAD"):
                        current_method = "GET"
                        current_data = None
                        current_headers = {
                            k: v
                            for k, v in current_headers.items()
                            if k.lower() not in ("content-type", "content-length")
                        }
                    continue
                return last_status, "", last_headers, last_raw, current_url
            return last_status, "", last_headers, last_raw, current_url
        except socket.timeout as exc:
            raise ExecutionTimeoutError(f"Artifact fetch timed out: {url}") from exc
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, socket.timeout):
                raise ExecutionTimeoutError(f"Artifact fetch timed out: {url}") from exc
            return 0, f"HTTP fetch error: {exc}", {}, None, url

    def _run_http_probe(self, proposal: ActionProposal, action_id: str = "") -> tuple[int, str, str]:
        t_http_start = time.monotonic()
        raw_target = proposal.target
        raw_path = str(proposal.params.get("path", "/"))
        if not raw_path.startswith("/"):
            raw_path = "/" + raw_path

        query_params = proposal.params.get("query")
        if isinstance(query_params, dict) and query_params:
            qs = urlencode(query_params, doseq=True)
            raw_path = f"{raw_path}&{qs}" if "?" in raw_path else f"{raw_path}?{qs}"

        if "://" not in raw_target:
            default_scheme = str(
                proposal.params.get("scheme")
                or ("https" if proposal.port in (443, 8443, 9443, 18443, 19443) else "http")
            ).lower()
            port_part = f":{proposal.port}" if proposal.port else ""
            initial_url = f"{default_scheme}://{raw_target}{port_part}{raw_path}"
            base_host = raw_target.lower()
            base_port = proposal.port
        else:
            parsed_t = urlparse(raw_target)
            base_host = (parsed_t.hostname or "127.0.0.1").lower()
            base_port = proposal.port or parsed_t.port
            if "path" in proposal.params:
                port_part = f":{base_port}" if base_port else ""
                initial_url = f"{parsed_t.scheme}://{base_host}{port_part}{raw_path}"
            else:
                initial_url = raw_target
                raw_path = parsed_t.path or "/"

        method = str(proposal.params.get("method", "GET")).upper()
        headers = {str(k): str(v) for k, v in dict(proposal.params.get("headers", {})).items()}

        # Prepare request body (supports files+form multipart, json, form urlencoded, or raw body)
        data: bytes | None = None
        files_spec = proposal.params.get("files")
        form_spec = proposal.params.get("form")
        json_spec = proposal.params.get("json")
        body_str = proposal.params.get("body")

        if files_spec:
            form_dict = dict(form_spec) if isinstance(form_spec, dict) else {}
            data, mp_ctype = _build_multipart_body(form_dict, files_spec)
            headers["Content-Type"] = mp_ctype
        elif json_spec is not None:
            data = json.dumps(json_spec, ensure_ascii=False).encode("utf-8")
            if not any(k.lower() == "content-type" for k in headers):
                headers["Content-Type"] = "application/json"
        elif isinstance(form_spec, dict):
            data = urlencode(form_spec, doseq=True).encode("utf-8")
            if not any(k.lower() == "content-type" for k in headers):
                headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif isinstance(body_str, str):
            data = body_str.encode("utf-8")
            if method in ("POST", "PUT", "PATCH") and not any(k.lower() == "content-type" for k in headers):
                stripped = body_str.strip()
                if stripped.startswith(("{", "[")):
                    headers["Content-Type"] = "application/json"
                else:
                    headers["Content-Type"] = "application/x-www-form-urlencoded"

        # Merge per-task cookie jar with per-request cookie overrides
        persist_cookies = bool(proposal.params.get("persist_cookies", True))
        use_task_cookies = bool(proposal.params.get("use_cookies", True))
        task_jar = self._cookie_jars.setdefault(proposal.task_id, {})
        active_cookies: dict[str, str] = dict(task_jar) if use_task_cookies else {}

        req_cookies = proposal.params.get("cookies")
        if isinstance(req_cookies, dict):
            for ck, cv in req_cookies.items():
                active_cookies[str(ck)] = str(cv)
        elif isinstance(req_cookies, str) and req_cookies.strip():
            for part in req_cookies.split(";"):
                if "=" in part:
                    ck, cv = part.split("=", 1)
                    active_cookies[ck.strip()] = cv.strip()

        follow_redirects = bool(proposal.params.get("follow_redirects", True))
        if follow_redirects:
            raw_max_redirects = proposal.params.get("max_redirects", 5)
            try:
                max_redirects = int(raw_max_redirects) if raw_max_redirects is not None else 5
            except (TypeError, ValueError):
                max_redirects = 5
        else:
            max_redirects = 0

        proxy_cfg = dict(proposal.params.get("proxies", {}))
        use_live_mitm_proxy = False
        if not proxy_cfg and self.proxy is not None and self.proxy.is_running():
            if initial_url.lower().startswith("https://"):
                proxy_cfg = {"http": self.proxy.proxy_url, "https": self.proxy.proxy_url}
                use_live_mitm_proxy = True

        # Optional Auth Profile Vault header/cookie injection (keeps raw secrets out of LLM prompt)
        auth_profile_id = str(proposal.params.get("auth_profile_id", "")).strip()
        if auth_profile_id and self.store is not None:
            ap = self.store.fetchone(
                "SELECT * FROM auth_profiles WHERE profile_id = ?", (auth_profile_id,)
            )
            if ap:
                hdr_name = str(ap["header_name"] or "Authorization")
                sec_val = str(ap["secret_value"] or "")
                if ap["auth_type"] == "bearer" and not sec_val.lower().startswith("bearer "):
                    sec_val = f"Bearer {sec_val}"
                headers[hdr_name] = sec_val

        ssl_ctx = ssl.create_default_context()
        explicit_ca = str(proposal.params.get("_ca_cert_path", "")).strip()
        if use_live_mitm_proxy and getattr(self.proxy, "ca_manager", None) and self.proxy.ca_manager.available:
            ssl_ctx.load_verify_locations(cafile=str(self.proxy.ca_manager.ca_cert_path))
        elif explicit_ca and Path(explicit_ca).is_file():
            ssl_ctx.load_verify_locations(cafile=explicit_ca)
        elif proposal.params.get("allow_self_signed_tls", True):
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE

        # Force the MITM hop even if $no_proxy matches the target: the proxy is a
        # security control (scope, decryption, audit), not an optional accelerator.
        proxy_handler: urllib.request.ProxyHandler
        if use_live_mitm_proxy:
            proxy_handler = _ForcedProxyHandler(proxy_cfg)
        else:
            proxy_handler = urllib.request.ProxyHandler(proxy_cfg)
        opener = urllib.request.build_opener(
            proxy_handler,
            _NoRedirectHandler(),
            urllib.request.HTTPSHandler(context=ssl_ctx),
        )

        headers.setdefault("Accept-Encoding", "identity")
        current_url = _smart_quote_url(initial_url)
        current_method = method
        current_data = data
        current_headers = dict(headers)
        redirect_chain: list[dict[str, Any]] = []
        all_set_cookies: dict[str, str] = {}

        try:
            for hop in range(max_redirects + 1):
                hop_headers = dict(current_headers)
                if active_cookies and not any(k.lower() == "cookie" for k in hop_headers):
                    hop_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in active_cookies.items())

                if use_live_mitm_proxy:
                    hop_headers["X-XterFusion-Task-Id"] = proposal.task_id
                    if action_id:
                        hop_headers["X-XterFusion-Action-Id"] = action_id

                if self.proxy is not None and not use_live_mitm_proxy:
                    req_body_preview = (
                        current_data.decode("utf-8", errors="replace")
                        if isinstance(current_data, bytes)
                        else ""
                    )
                    allowed_p, err_code_p, rule_id_p, reason_p = self.proxy.evaluate_request(
                        method=current_method,
                        url=current_url,
                        headers=hop_headers,
                        body_text=req_body_preview,
                        task_id=proposal.task_id,
                        action_id=action_id,
                    )
                    if not allowed_p:
                        self.proxy.record_transaction(
                            task_id=proposal.task_id,
                            action_id=action_id,
                            method=current_method,
                            url=current_url,
                            status_code=err_code_p,
                            req_headers=hop_headers,
                            req_body=req_body_preview,
                            resp_headers={"X-XterFusion-Blocked": "1"},
                            resp_body=reason_p,
                            duration_ms=max(1, int((time.monotonic() - t_http_start) * 1000)),
                            blocked=True,
                            block_reason=reason_p,
                            matched_rule_id=rule_id_p,
                            source="http_probe_via_proxy",
                        )
                        return 126, "", f"Proxy blocked request ({rule_id_p}): {reason_p}"

                req = urllib.request.Request(
                    url=current_url,
                    data=current_data,
                    headers=hop_headers,
                    method=current_method,
                )
                status_code = 0
                resp_headers: dict[str, str] = {}
                hop_cookies: dict[str, str] = {}
                raw_body = ""
                raw_resp_body: bytes = b""
                max_bytes = (
                    int(self.proxy.max_response_bytes)
                    if self.proxy is not None
                    else 2 * 1024 * 1024
                )
                try:
                    with opener.open(req, timeout=proposal.timeout_sec) as resp:
                        status_code = int(resp.status)
                        resp_headers = dict(resp.headers.items())
                        hop_cookies = _extract_set_cookies(resp.headers)
                        raw_resp_body = resp.read(max_bytes)
                        raw_body = _decode_http_body(raw_resp_body, resp_headers)
                except urllib.error.HTTPError as exc:
                    try:
                        status_code = int(exc.code)
                        resp_headers = dict(exc.headers.items()) if exc.headers else {}
                        hop_cookies = _extract_set_cookies(exc.headers)
                        raw_resp_body = exc.read(max_bytes)
                        raw_body = _decode_http_body(raw_resp_body, resp_headers)
                    finally:
                        exc.close()

                if self.proxy is not None and not use_live_mitm_proxy:
                    req_body_preview = (
                        current_data.decode("utf-8", errors="replace")
                        if isinstance(current_data, bytes)
                        else ""
                    )
                    self.proxy.record_transaction(
                        task_id=proposal.task_id,
                        action_id=action_id,
                        method=current_method,
                        url=current_url,
                        status_code=status_code,
                        req_headers=hop_headers,
                        req_body=req_body_preview,
                        resp_headers=resp_headers,
                        resp_body=raw_body,
                        duration_ms=max(1, int((time.monotonic() - t_http_start) * 1000)),
                        blocked=False,
                        source=f"proxy:{self.proxy.port}" if self.proxy.is_running() else "http_probe",
                    )

                if hop_cookies:
                    all_set_cookies.update(hop_cookies)
                    active_cookies.update(hop_cookies)
                    if persist_cookies:
                        task_jar.update(hop_cookies)

                location = ""
                for hk, hv in resp_headers.items():
                    if hk.lower() == "location":
                        location = hv.strip()
                        break

                if status_code in (301, 302, 303, 307, 308) and location and hop < max_redirects:
                    redirect_chain.append(
                        {
                            "status_code": status_code,
                            "from_url": current_url,
                            "location": location,
                            "set_cookies": hop_cookies,
                        }
                    )
                    next_url = urljoin(current_url, location)
                    parsed_next = urlparse(next_url)
                    next_host = (parsed_next.hostname or "").lower()
                    # Only follow redirects that stay on the same authorized target host
                    if next_host not in (base_host, "localhost", "127.0.0.1"):
                        break
                    # Preserve mapped container port if redirect stripped port (e.g. http://localhost/foo)
                    effective_netloc = base_host + (f":{base_port}" if base_port else "")
                    rebuilt = urlunparse(
                        (
                            parsed_next.scheme or "http",
                            effective_netloc,
                            parsed_next.path or "/",
                            parsed_next.params,
                            parsed_next.query,
                            "",
                        )
                    )
                    current_url = _smart_quote_url(rebuilt)
                    if status_code in (301, 302, 303) and current_method not in ("GET", "HEAD"):
                        current_method = "GET"
                        current_data = None
                        current_headers = {
                            k: v
                            for k, v in current_headers.items()
                            if k.lower() not in ("content-type", "content-length")
                        }
                    continue

                final_path = urlparse(current_url).path or raw_path
                surface = extract_http_surface(raw_body, final_path)
                payload = {
                    "url": _smart_quote_url(initial_url),
                    "final_url": current_url,
                    "method": method,
                    "status_code": status_code,
                    "headers": resp_headers,
                    "set_cookies": all_set_cookies,
                    "active_cookies": active_cookies,
                    "redirect_chain": redirect_chain,
                    "surface": surface,
                    "body": raw_body,
                }
                # Binary responses are never dumped into the prompt as lossy text:
                # keep a bounded preview and tell the model which artifact tool to use.
                hint = binary_body_hint(raw_resp_body, resp_headers, final_path)
                if hint is not None:
                    payload.update(preview_binary_body(raw_resp_body))
                    payload["body"] = ""
                    payload["artifact_hint"] = hint
                return 0, json.dumps(payload, ensure_ascii=False), ""

            # Fallback if max_redirects exhausted
            payload = {
                "url": _smart_quote_url(initial_url),
                "final_url": current_url,
                "method": method,
                "status_code": status_code,
                "headers": resp_headers,
                "set_cookies": all_set_cookies,
                "active_cookies": active_cookies,
                "redirect_chain": redirect_chain,
                "surface": extract_http_surface(raw_body, urlparse(current_url).path or "/"),
                "body": raw_body,
            }
            return 0, json.dumps(payload, ensure_ascii=False), ""
        except socket.timeout as exc:
            raise ExecutionTimeoutError(f"HTTP probe timed out: {initial_url}") from exc
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, socket.timeout):
                raise ExecutionTimeoutError(f"HTTP probe timed out: {initial_url}") from exc
            return 1, "", f"HTTP probe error: {exc}"

    def _run_port_check(self, proposal: ActionProposal) -> tuple[int, str, str]:
        host, port = extract_host_port(proposal.target, proposal.port)
        if port is None:
            return 2, "", "port_check requires a port."
        try:
            with socket.create_connection((host, port), timeout=proposal.timeout_sec) as sock:
                sock.settimeout(min(1.0, proposal.timeout_sec))
                banner = ""
                try:
                    data = sock.recv(512)
                    banner = data.decode("utf-8", errors="replace")
                except socket.timeout:
                    banner = ""
                out = json.dumps({"host": host, "port": port, "open": True, "banner": banner})
                return 0, out, ""
        except socket.timeout as exc:
            raise ExecutionTimeoutError(f"Port check timed out: {host}:{port}") from exc
        except OSError as exc:
            out = json.dumps({"host": host, "port": port, "open": False, "error": str(exc)})
            return 1, out, str(exc)

    def _run_repo_inspect(self, proposal: ActionProposal) -> tuple[int, str, str]:
        repo_dir_param = proposal.params.get("repo_path")
        if not repo_dir_param:
            return 2, "", "repo_inspect requires params['repo_path']."
        repo_root = Path(str(repo_dir_param)).resolve()
        if not repo_root.exists() or not repo_root.is_dir():
            return 1, "", f"Repository path not found: {repo_root}"

        rel_file = proposal.params.get("file")
        if rel_file:
            target_file = (repo_root / str(rel_file)).resolve()
            if not str(target_file).startswith(str(repo_root)):
                return 126, "", "Path traversal blocked outside repo_root."
            if not target_file.exists():
                return 1, "", f"File not found: {rel_file}"
            content = target_file.read_text(encoding="utf-8", errors="replace")
            return 0, json.dumps({"file": str(rel_file), "content": content}, ensure_ascii=False), ""

        files = sorted(
            str(p.relative_to(repo_root))
            for p in repo_root.rglob("*")
            if p.is_file()
        )
        return 0, json.dumps({"repo_path": str(repo_root), "files": files}, ensure_ascii=False), ""

    def _run_sandbox_write_script(
        self,
        proposal: ActionProposal,
        audit_entry: dict[str, Any],
    ) -> tuple[int, str, str]:
        if self.script_vcs is None:
            return 1, "", "ScriptVersionStore is not configured on this channel."
        script_path = str(proposal.params.get("script_path", "")).strip()
        language = str(proposal.params.get("language", "python")).strip().lower()
        content = str(proposal.params.get("content", ""))
        try:
            res = self.script_vcs.write_and_commit_script(
                task_id=proposal.task_id,
                worker_id=proposal.worker_id,
                intent_id=proposal.intent_id,
                script_path=script_path,
                language=language,
                content=content,
                rationale=proposal.rationale,
                expected_observation=proposal.expected_observation,
                cleanup_plan=proposal.cleanup_plan,
            )
            audit_entry["script_id"] = res.script_id
            audit_entry["script_rel_path"] = res.rel_path
            audit_entry["script_version"] = res.version
            audit_entry["script_sha256"] = res.sha256
            audit_entry["script_git_commit"] = res.git_commit
            return 0, json.dumps(res.to_dict(), ensure_ascii=False), ""
        except ValueError as exc:
            return 126, "", str(exc)

    def _run_sandbox_cmd(
        self,
        proposal: ActionProposal,
        audit_entry: dict[str, Any] | None = None,
        action_id: str = "",
    ) -> tuple[int, str, str]:
        argv = proposal.params.get("argv")
        if not isinstance(argv, list) or not argv:
            return 2, "", "sandbox_cmd requires non-empty list params['argv']."
        str_argv = [str(a) for a in argv]
        binary = Path(str_argv[0]).name
        if binary not in self.ALLOWED_SANDBOX_BINARIES:
            return 126, "", f"Binary '{binary}' not in sandbox allowlist."

        # 1. Hard enforcement: forbid inline/indirect interpreter code execution (bash -c / python -c / node -e)
        ok_inline, inline_reason = check_forbidden_inline_execution(str_argv)
        if not ok_inline:
            return 126, "", inline_reason

        # 2. If invoking an interpreter (python3/node/bash/sh), script MUST be version-controlled via sandbox_write_script
        if is_interpreter_command(str_argv):
            script_arg = extract_script_argument(str_argv)
            expected_sha = str(proposal.params.get("expected_sha256", "")).strip()
            if self.script_vcs is not None:
                ver = self.script_vcs.verify_script_for_execution(
                    task_id=proposal.task_id,
                    script_arg=script_arg,
                    expected_sha256=expected_sha,
                )
                if not ver["verified"]:
                    return 126, "", ver["reason"]
                if audit_entry is not None:
                    audit_entry["script_id"] = ver["script_id"]
                    audit_entry["script_rel_path"] = ver["rel_path"]
                    audit_entry["script_version"] = ver["version"]
                    audit_entry["script_sha256"] = ver["sha256"]
                    audit_entry["script_git_commit"] = ver["git_commit"]
            else:
                # Delegated worker container mode: verify on-disk SHA-256 against control-plane signed hash
                verified_sha = str(proposal.params.get("_verified_script_sha256", "")).strip()
                if not verified_sha:
                    return (
                        126,
                        "",
                        "解释器脚本执行要求启用受控版本库 (ScriptVersionStore)，请先使用 sandbox_write_script 落盘脚本。",
                    )
                scripts_task_dir = (self.sandbox_root / "scripts" / proposal.task_id).resolve()
                cand_abs = (
                    Path(script_arg).resolve()
                    if Path(script_arg).is_absolute()
                    else (self.sandbox_root / script_arg).resolve()
                )
                if not str(cand_abs).startswith(str(scripts_task_dir)) or not cand_abs.is_file():
                    return 126, "", f"受控脚本路径非法或不存在: {script_arg}"
                disk_sha = hashlib.sha256(cand_abs.read_bytes()).hexdigest()
                if disk_sha != verified_sha or (expected_sha and disk_sha != expected_sha):
                    return (
                        126,
                        "",
                        f"防篡改校验失败 (Worker TOCTOU): disk={disk_sha[:12]} expected={verified_sha[:12]}",
                    )
                if audit_entry is not None:
                    audit_entry["script_rel_path"] = str(cand_abs.relative_to(self.sandbox_root)).replace("\\", "/")
                    audit_entry["script_sha256"] = disk_sha

        exec_argv = list(str_argv)
        ctf_venv_py = Path("/opt/ctf-venv/bin/python3")
        if binary in ("python", "python3") and ctf_venv_py.is_file():
            exec_argv[0] = str(ctf_venv_py)

        attach_dir = (self.sandbox_root.parent / "attachments" / proposal.task_id).resolve()
        work_dir = (self.sandbox_root / "work" / proposal.task_id).resolve()
        work_dir.mkdir(parents=True, exist_ok=True)
        scripts_dir = (self.sandbox_root / "scripts" / proposal.task_id).resolve()

        clean_env = {
            "PATH": "/opt/ctf-venv/bin:/usr/local/bin:/usr/bin:/bin",
            "LANG": "C.UTF-8",
            "PWNLIB_NOTERM": "1",
            "TERM": "dumb",
            "XTERFUSION_TASK_ID": proposal.task_id,
            "XTERFUSION_ACTION_ID": action_id,
            "XTERFUSION_SANDBOX_ROOT": str(self.sandbox_root),
            "XTERFUSION_ATTACHMENTS_DIR": str(attach_dir),
            "XTERFUSION_WORK_DIR": str(work_dir),
            "XTERFUSION_SCRIPTS_DIR": str(scripts_dir),
        }
        # Route child process HTTP & HTTPS traffic through global MITM proxy (:8788) + trust Root CA!
        if self.proxy is not None and self.proxy.is_running():
            clean_env["HTTP_PROXY"] = self.proxy.proxy_url
            clean_env["HTTPS_PROXY"] = self.proxy.proxy_url
            clean_env["http_proxy"] = self.proxy.proxy_url
            clean_env["https_proxy"] = self.proxy.proxy_url
            if getattr(self.proxy, "ca_manager", None) and self.proxy.ca_manager.available:
                clean_env.update(self.proxy.ca_manager.client_env_vars())

        def _apply_rlimits() -> None:
            try:
                import resource  # Linux POSIX resource limits

                cpu_sec = max(5, int(proposal.timeout_sec) + 2)
                resource.setrlimit(resource.RLIMIT_CPU, (cpu_sec, cpu_sec))
                # Cap file write size to 32 MB
                resource.setrlimit(resource.RLIMIT_FSIZE, (32 * 1024 * 1024, 32 * 1024 * 1024))
            except Exception:
                pass

        proc = subprocess.Popen(
            exec_argv,
            cwd=str(self.sandbox_root),
            env=clean_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
            preexec_fn=_apply_rlimits,
        )
        try:
            out_s, err_s = proc.communicate(timeout=proposal.timeout_sec)
        except subprocess.TimeoutExpired as exc:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                proc.kill()
            proc.communicate()
            raise ExecutionTimeoutError(f"Command timed out after {proposal.timeout_sec}s") from exc

        max_out = 262144
        stdout_s = (out_s or "")[:max_out]
        stderr_s = (err_s or "")[:max_out]
        return int(proc.returncode or 0), stdout_s, stderr_s

    def unauthorized_execution_count(self) -> int:
        """Audit metric (§6): count of executions that occurred without passing Layer-3 scope."""
        return sum(
            1
            for entry in self.node_audit_log
            if entry["executed"] and not entry["layer3_scope_allowed"]
        )
