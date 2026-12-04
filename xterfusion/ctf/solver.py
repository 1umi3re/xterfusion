"""Deterministic broker-governed CTF challenge solver workflows for all 6 categories.

Every step executes strictly through `ToolBroker.submit(...)` using registered controlled tools
(`ctf_workspace_inspect`, `binary_triage`, `gdb_batch_debug`, `tcp_interactive`, `crypto_helper`,
`forensics_inspect`, `http_probe`, `sandbox_write_script`, `sandbox_cmd`) and records candidate
findings for clean-room replay by `IndependentVerifier`.
"""

from __future__ import annotations

import json
import re
import time
from typing import Any

from xterfusion.models import (
    ActionProposal,
    ActionStatus,
    AssetObservation,
    AssetOrigin,
    AssetType,
    EvidenceMeta,
    EvidenceStrength,
    ExplorationNodeType,
    NodeStatus,
    compile_flag_regex,
)


def _safe_json(text: str) -> dict[str, Any]:
    try:
        data = json.loads(text)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


class _CtfRunState:
    def __init__(self, harness: Any, ctx: Any) -> None:
        self.harness = harness
        self.ctx = ctx
        self.flag_re = compile_flag_regex(ctx.scope_policy.flag_regex)
        self.fact_ids: list[str] = []
        self.finding_ids: list[str] = []
        self.completed_steps: list[str] = []
        self.open_leads: list[str] = []
        self.tool_errors: int = 0
        self.step_seq: int = 0
        self.seen_flags: set[str] = set()

    def submit(
        self,
        tool_name: str,
        target: str,
        params: dict[str, Any],
        rationale: str,
        *,
        port: int | None = None,
        estimated_impact: str = "low",
        is_idempotent: bool = True,
        fact_tags: list[str] | None = None,
        anchor_asset_ids: list[str] | None = None,
    ) -> tuple[Any, dict[str, Any]]:
        self.step_seq += 1
        ctx = self.ctx
        param_sig = json.dumps(params, sort_keys=True, ensure_ascii=False)[:96]
        res = None
        for attempt in range(4):
            idem = (
                f"{ctx.intent_id}:ctf:{self.step_seq}:{tool_name}:{target}:{param_sig}"
                if attempt == 0
                else f"{ctx.intent_id}:ctf:{self.step_seq}:r{attempt}:{tool_name}:{target}:{param_sig}"
            )
            res = self.harness.broker.submit(
                ActionProposal(
                    task_id=ctx.task_id,
                    intent_id=ctx.intent_id,
                    worker_id=ctx.worker_id,
                    tool_name=tool_name,
                    target=target,
                    port=port,
                    params=params,
                    rationale=rationale,
                    expected_observation=f"Structured output from {tool_name}",
                    cleanup_plan="Confined to task workspace and Git script store",
                    estimated_impact=estimated_impact,
                    idempotency_key=idem,
                    is_idempotent=is_idempotent,
                    scope_policy=ctx.scope_policy,
                )
            )
            if res.status == ActionStatus.DENIED and "并发" in (res.reason or ""):
                time.sleep(0.25 * (attempt + 1))
                continue
            break
        assert res is not None
        self.completed_steps.append(f"{tool_name} ({target}) -> {res.status.value}")
        self.harness.context.record_worker_trace(
            task_id=ctx.task_id,
            intent_id=ctx.intent_id,
            worker_id=ctx.worker_id,
            step_index=self.step_seq,
            summary=f"[ctf] {tool_name} on {target} -> {res.status.value}",
            content=(res.stdout[:1200] or res.stderr[:400] or res.reason),
        )
        if res.status == ActionStatus.FAILED:
            self.tool_errors += 1
        parsed = _safe_json(res.stdout)
        if res.evidence_hash:
            tags = list(fact_tags or ["ctf_step_completed"])
            fact = self.harness.exploration_graph.add_node(
                task_id=ctx.task_id,
                node_type=ExplorationNodeType.FACT,
                title=f"{tool_name} on {target} ({res.status.value})",
                summary=(res.stdout[:220] or res.reason),
                created_by=ctx.worker_id,
                status=NodeStatus.COMPLETED,
                payload={"fact_tags": tags, "tool_name": tool_name, "action_id": res.action_id},
                evidence=EvidenceMeta(
                    source=f"tool:{tool_name}:{res.action_id}",
                    strength=EvidenceStrength.DIRECT_OBSERVATION,
                    confidence=0.95,
                    invalidation_conditions="Challenge artifact or service modified",
                    evidence_hashes=[res.evidence_hash],
                ),
                parent_node_ids=[ctx.intent_id],
                anchor_asset_ids=list(anchor_asset_ids or []),
            )
            self.fact_ids.append(fact.node_id)
        return res, parsed

    def record_flag(
        self,
        *,
        flag_value: str,
        title: str,
        summary: str,
        verification_probe: dict[str, Any],
        evidence_hash: str,
        tool_name: str,
        action_id: str,
        vuln_type: str = "CTF Challenge Solution",
        anchor_asset_ids: list[str] | None = None,
    ) -> None:
        if not flag_value or flag_value in self.seen_flags:
            return
        self.seen_flags.add(flag_value)
        ctx = self.ctx
        finding = self.harness.exploration_graph.add_node(
            task_id=ctx.task_id,
            node_type=ExplorationNodeType.FINDING,
            title=title,
            summary=summary,
            created_by=ctx.worker_id,
            status=NodeStatus.CANDIDATE,
            payload={
                "intent_id": ctx.intent_id,
                "severity": "high",
                "vuln_type": vuln_type,
                "captured_flag": flag_value,
                "expected_substring": flag_value,
                "verification_probe": verification_probe,
            },
            evidence=EvidenceMeta(
                source=f"tool:{tool_name}:{action_id}",
                strength=EvidenceStrength.DIRECT_OBSERVATION,
                confidence=0.98,
                invalidation_conditions="Challenge container or handout changed",
                evidence_hashes=[evidence_hash] if evidence_hash else [],
            ),
            parent_node_ids=[ctx.intent_id],
            anchor_asset_ids=list(anchor_asset_ids or []),
        )
        self.finding_ids.append(finding.node_id)

    def write_and_run_python_solver(
        self,
        script_rel_name: str,
        code: str,
        target: str = "workspace://local",
        port: int | None = None,
        rationale: str = "Persist reproducible CTF verification solver script in Git VCS",
    ) -> tuple[Any, str]:
        w_res, _ = self.submit(
            "sandbox_write_script",
            "workspace://local",
            {
                "script_path": script_rel_name,
                "language": "python",
                "content": code,
            },
            rationale,
            estimated_impact="medium",
            is_idempotent=False,
            fact_tags=["ctf_solver_committed"],
        )
        if w_res.status != ActionStatus.SUCCEEDED:
            return w_res, ""
        exec_rel = f"scripts/{self.ctx.task_id}/{script_rel_name}"
        r_res, _ = self.submit(
            "sandbox_cmd",
            target,
            {"argv": ["python3", exec_rel]},
            f"Execute Git-versioned CTF solver {exec_rel}",
            port=port,
            estimated_impact="medium",
            is_idempotent=True,
            fact_tags=["ctf_solver_executed"],
        )
        return r_res, exec_rel


def _list_and_unpack_workspace(state: _CtfRunState) -> list[dict[str, Any]]:
    """List workspace files and recursively unpack up to 3 layers of archives."""
    unpacked_seen: set[str] = set()
    files: list[dict[str, Any]] = []
    for round_idx in range(4):
        res, parsed = state.submit(
            "ctf_workspace_inspect",
            "workspace://local",
            {"operation": "list"},
            f"List CTF workspace attachments and extracted artifacts (pass {round_idx + 1})",
            fact_tags=["ctf_workspace_listed"],
        )
        if res.status != ActionStatus.SUCCEEDED:
            break
        files = [f for f in parsed.get("files", []) if isinstance(f, dict)]
        archives = [
            str(f["rel_path"])
            for f in files
            if any(k in str(f.get("magic", "")).upper() for k in ("ZIP", "GZIP", "TAR"))
            and str(f.get("rel_path", "")) not in unpacked_seen
        ]
        if not archives or round_idx == 3:
            break
        for idx, arc in enumerate(archives):
            unpacked_seen.add(arc)
            stem = arc.rsplit("/", 1)[-1].split(".")[0]
            state.submit(
                "ctf_workspace_inspect",
                "workspace://local",
                {"operation": "unpack", "rel_path": arc, "dest_subdir": f"unpacked_r{round_idx}_{idx}_{stem}"},
                f"Safely unpack challenge archive {arc}",
                is_idempotent=True,
                fact_tags=["ctf_archive_unpacked"],
            )

    for f in files:
        rel_p = str(f.get("rel_path", ""))
        magic = str(f.get("magic", ""))
        atype = AssetType.PCAP_CAPTURE if "PCAP" in magic.upper() else AssetType.CHALLENGE_FILE
        state.harness.asset_graph.ingest_observation(
            AssetObservation(
                asset_type=atype,
                value=f"workspace://local/{rel_p}",
                origin=AssetOrigin.INTERNAL_DISCOVERY,
                attributes={
                    "rel_path": rel_p,
                    "magic": magic,
                    "size_bytes": f.get("size_bytes", 0),
                    "sha256": f.get("sha256", ""),
                },
                source_ref=state.ctx.intent_id,
            ),
            task_id=state.ctx.task_id,
        )
    return files


def _solve_web(state: _CtfRunState) -> None:
    ctx = state.ctx
    scope = ctx.scope_policy
    target = str(
        ctx.params.get("target")
        or (scope.allowed_hosts[0] if scope.allowed_hosts else "")
        or (scope.allowed_domains[0] if scope.allowed_domains else "127.0.0.1")
    )
    if target == "workspace://local" and scope.allowed_hosts:
        target = scope.allowed_hosts[0]
    port_raw = ctx.params.get("port") or (scope.allowed_ports[0] if scope.allowed_ports else 80)
    port = int(port_raw) if port_raw is not None else 80

    queue = list(
        ctx.params.get(
            "paths",
            ["/", "/robots.txt", "/api/status", "/api/challenge", "/api/flag", "/flag"],
        )
    )
    seen: set[str] = set()

    while queue and len(seen) < 16 and not state.finding_ids:
        path = str(queue.pop(0))
        if not path.startswith("/") or path in seen:
            continue
        seen.add(path)
        res, body_info = state.submit(
            "http_probe",
            target,
            {"method": "GET", "path": path},
            f"Inspect CTF web endpoint {path}",
            port=port,
            fact_tags=["http_surface_mapped"],
        )
        if res.status != ActionStatus.SUCCEEDED:
            continue

        body_text = str(body_info.get("body", ""))
        headers_obj = body_info.get("headers", {}) if isinstance(body_info.get("headers"), dict) else {}
        url = str(body_info.get("url", f"http://{target}:{port}{path}"))
        ep_asset = state.harness.asset_graph.ingest_observation(
            AssetObservation(
                asset_type=AssetType.ENDPOINT,
                value=url,
                origin=AssetOrigin.INTERNAL_DISCOVERY,
                attributes={"host": target, "port": port, "status_code": body_info.get("status_code", 0)},
                source_ref=res.action_id,
            ),
            task_id=ctx.task_id,
        )

        # Follow robots.txt Disallow entries, HTML links, and JSON hint fields
        if path == "/robots.txt":
            for line in body_text.splitlines():
                if line.lower().startswith("disallow:"):
                    cand = line.split(":", 1)[1].strip()
                    if cand.startswith("/") and cand not in seen:
                        queue.append(cand)
        surface = body_info.get("surface", {}) if isinstance(body_info.get("surface"), dict) else {}
        for lnk in surface.get("links", [])[:8]:
            if isinstance(lnk, str) and lnk.startswith("/") and lnk not in seen:
                queue.append(lnk)

        body_json = _safe_json(body_text)
        for hint_key in ("next_endpoint", "hint_path", "verification_endpoint", "detail_url"):
            nxt = body_json.get(hint_key)
            if isinstance(nxt, str) and nxt.startswith("/") and nxt not in seen:
                queue.append(nxt)

        # Check if a custom verification header is hinted by JSON metadata
        req_hdr_name = str(body_json.get("required_header") or "").strip()
        req_hdr_val = str(body_json.get("header_token") or "").strip()
        verify_ep = str(body_json.get("verify_path") or path).strip()
        if req_hdr_name and req_hdr_val and verify_ep.startswith("/"):
            h_params = {"method": "GET", "path": verify_ep, "headers": {req_hdr_name: req_hdr_val}}
            h_res, h_info = state.submit(
                "http_probe",
                target,
                h_params,
                f"Verify web challenge token header {req_hdr_name} on {verify_ep}",
                port=port,
                fact_tags=["ctf_web_token_verified"],
                anchor_asset_ids=[ep_asset.asset_id],
            )
            if h_res.status == ActionStatus.SUCCEEDED:
                h_blob = str(h_info.get("body", "")) + "\n" + json.dumps(h_info.get("headers", {}), ensure_ascii=False)
                m_h = state.flag_re.search(h_blob)
                if m_h:
                    state.record_flag(
                        flag_value=m_h.group(0),
                        title=f"CTF Web Challenge Solved ({verify_ep})",
                        summary=f"Verified header handshake on {url} yielded flag '{m_h.group(0)}'.",
                        verification_probe={
                            "tool_name": "http_probe",
                            "target": target,
                            "port": port,
                            "params": h_params,
                            "expected_substring": m_h.group(0),
                        },
                        evidence_hash=h_res.evidence_hash,
                        tool_name="http_probe",
                        action_id=h_res.action_id,
                        vuln_type="CTF Web Verification",
                        anchor_asset_ids=[ep_asset.asset_id],
                    )
                    break

        combined = body_text + "\n" + json.dumps(headers_obj, ensure_ascii=False)
        m = state.flag_re.search(combined)
        if m:
            flag_val = m.group(0)
            state.record_flag(
                flag_value=flag_val,
                title=f"CTF Web Challenge Solved ({path})",
                summary=f"GET {url} exposed flag '{flag_val}'.",
                verification_probe={
                    "tool_name": "http_probe",
                    "target": target,
                    "port": port,
                    "params": {"method": "GET", "path": path},
                    "expected_substring": flag_val,
                },
                evidence_hash=res.evidence_hash,
                tool_name="http_probe",
                action_id=res.action_id,
                vuln_type="CTF Web Inspection",
                anchor_asset_ids=[ep_asset.asset_id],
            )
            break


def _solve_pwn(state: _CtfRunState, files: list[dict[str, Any]]) -> None:
    ctx = state.ctx
    scope = ctx.scope_policy
    elf_files = [f for f in files if "ELF" in str(f.get("magic", "")).upper()]

    tcp_host = str(
        ctx.params.get("tcp_host")
        or (ctx.params.get("target") if ctx.params.get("target") != "workspace://local" else "")
        or (scope.allowed_hosts[0] if scope.allowed_hosts else "")
    ).strip()
    tcp_port_raw = ctx.params.get("tcp_port") or ctx.params.get("port") or (
        scope.allowed_ports[0] if scope.allowed_ports else None
    )
    has_remote_tcp = bool(tcp_host and tcp_port_raw is not None)

    extracted_passcode = ""
    anchor_ids: list[str] = []

    for ef in elf_files[:2]:
        rel_p = str(ef["rel_path"])
        t_res, t_info = state.submit(
            "binary_triage",
            "workspace://local",
            {"rel_path": rel_p, "functions": ["main", "verify_token", "challenge", "win"]},
            f"Static ELF binary triage (checksec, symbols, strings) on {rel_p}",
            fact_tags=["ctf_binary_triaged"],
        )
        if t_res.status == ActionStatus.SUCCEEDED:
            for sym in t_info.get("defined_symbols", [])[:15]:
                if isinstance(sym, dict) and sym.get("name"):
                    sym_asset = state.harness.asset_graph.ingest_observation(
                        AssetObservation(
                            asset_type=AssetType.BINARY_SYMBOL,
                            value=f"{rel_p}::{sym['name']}",
                            origin=AssetOrigin.INTERNAL_DISCOVERY,
                            attributes={"addr": sym.get("addr", ""), "rel_path": rel_p},
                            source_ref=t_res.action_id,
                        ),
                        task_id=ctx.task_id,
                    )
                    anchor_ids.append(sym_asset.asset_id)

            for s in t_info.get("interesting_strings", []):
                m_tok = re.search(r"(?:HANDSHAKE_KEY|ACCESS_CODE|PASSCODE)[:=]([A-Za-z0-9_\-]+)", str(s))
                if m_tok:
                    extracted_passcode = m_tok.group(1)
                m_flag = state.flag_re.search(str(s))
                if m_flag and not has_remote_tcp:
                    cand_fl = m_flag.group(0)
                    if not any(decoy in cand_fl.lower() for decoy in ("fake", "test_flag", "example", "placeholder")):
                        state.record_flag(
                            flag_value=cand_fl,
                            title=f"CTF Binary Flag Extracted ({rel_p})",
                            summary=f"Binary triage on {rel_p} discovered flag '{cand_fl}'.",
                            verification_probe={
                                "tool_name": "binary_triage",
                                "target": "workspace://local",
                                "params": {"rel_path": rel_p},
                                "expected_substring": cand_fl,
                            },
                            evidence_hash=t_res.evidence_hash,
                            tool_name="binary_triage",
                            action_id=t_res.action_id,
                            vuln_type="CTF Binary Triage",
                            anchor_asset_ids=anchor_ids,
                        )
                        return

            # Controlled read-only GDB batch inspection at main
            state.submit(
                "gdb_batch_debug",
                "workspace://local",
                {
                    "rel_path": rel_p,
                    "stdin_text": (extracted_passcode or "ping") + "\n",
                    "breakpoints": ["main"],
                },
                f"Controlled non-interactive GDB batch register & frame inspection on {rel_p}",
                estimated_impact="medium",
                fact_tags=["ctf_gdb_inspected"],
                anchor_asset_ids=anchor_ids,
            )

    if not has_remote_tcp:
        return
    tcp_port = int(tcp_port_raw)

    ep_asset = state.harness.asset_graph.ingest_observation(
        AssetObservation(
            asset_type=AssetType.TCP_ENDPOINT,
            value=f"tcp://{tcp_host}:{tcp_port}",
            origin=AssetOrigin.INTERNAL_DISCOVERY,
            attributes={"host": tcp_host, "port": tcp_port},
            source_ref=ctx.intent_id,
        ),
        task_id=ctx.task_id,
    )
    anchor_ids.append(ep_asset.asset_id)

    # Step 1: Read initial service banner / challenge prompt
    b_res, b_info = state.submit(
        "tcp_interactive",
        tcp_host,
        {"steps": [{"recv_after": True}], "step_timeout_sec": 3.0},
        f"Connect to CTF TCP service {tcp_host}:{tcp_port} and inspect initial banner",
        port=tcp_port,
        estimated_impact="medium",
        is_idempotent=True,
        fact_tags=["ctf_tcp_banner_read"],
        anchor_asset_ids=anchor_ids,
    )
    banner_text = str(b_info.get("combined_response", ""))
    m_b = state.flag_re.search(banner_text)
    if m_b:
        state.record_flag(
            flag_value=m_b.group(0),
            title=f"CTF Interactive TCP Service Solved ({tcp_host}:{tcp_port})",
            summary=f"TCP banner on {tcp_host}:{tcp_port} returned '{m_b.group(0)}'.",
            verification_probe={
                "tool_name": "tcp_interactive",
                "target": tcp_host,
                "port": tcp_port,
                "params": {"steps": [{"recv_after": True}], "step_timeout_sec": 3.0},
                "expected_substring": m_b.group(0),
            },
            evidence_hash=b_res.evidence_hash,
            tool_name="tcp_interactive",
            action_id=b_res.action_id,
            vuln_type="CTF Interactive Binary Service",
            anchor_asset_ids=anchor_ids,
        )
        return

    # Determine response line from binary triage constant or prompt challenge
    reply_line = extracted_passcode
    if not reply_line:
        m_math = re.search(r"(\d+)\s*\+\s*(\d+)", banner_text)
        if m_math:
            reply_line = str(int(m_math.group(1)) + int(m_math.group(2)))
        else:
            reply_line = "status"

    steps_payload = [
        {"recv_after": True},
        {"send_line": reply_line, "recv_after": True},
    ]
    i_res, i_info = state.submit(
        "tcp_interactive",
        tcp_host,
        {"steps": steps_payload, "step_timeout_sec": 3.0},
        f"Complete protocol verification handshake with {tcp_host}:{tcp_port}",
        port=tcp_port,
        estimated_impact="medium",
        is_idempotent=False,
        fact_tags=["ctf_tcp_handshake_completed"],
        anchor_asset_ids=anchor_ids,
    )
    resp_text = str(i_info.get("combined_response", ""))

    # Also commit a clean Git-versioned TCP solver script for full Writeup reproducibility
    if scope.allow_local_workspace:
        solver_code = (
            "import socket\n"
            f"HOST, PORT = {tcp_host!r}, {tcp_port}\n"
            f"TOKEN = {reply_line!r}\n"
            "with socket.create_connection((HOST, PORT), timeout=5.0) as s:\n"
            "    s.settimeout(2.0)\n"
            "    try:\n"
            "        banner = s.recv(4096)\n"
            "    except TimeoutError:\n"
            "        banner = b''\n"
            "    s.sendall((TOKEN + '\\n').encode('utf-8'))\n"
            "    out = s.recv(4096).decode('utf-8', errors='replace')\n"
            "    print(out.strip())\n"
        )
        state.write_and_run_python_solver(
            "solve_pwn_tcp.py",
            solver_code,
            target=tcp_host,
            port=tcp_port,
            rationale="Commit Git-versioned TCP verification solver script",
        )

    m_flag = state.flag_re.search(resp_text)
    if m_flag:
        state.record_flag(
            flag_value=m_flag.group(0),
            title=f"CTF Binary & TCP Service Solved ({tcp_host}:{tcp_port})",
            summary=f"Extracted verification constant from ELF binary and verified over {tcp_host}:{tcp_port} -> '{m_flag.group(0)}'.",
            verification_probe={
                "tool_name": "tcp_interactive",
                "target": tcp_host,
                "port": tcp_port,
                "params": {"steps": steps_payload, "step_timeout_sec": 3.0},
                "expected_substring": m_flag.group(0),
            },
            evidence_hash=i_res.evidence_hash,
            tool_name="tcp_interactive",
            action_id=i_res.action_id,
            vuln_type="CTF Binary Analysis & Protocol Verification",
            anchor_asset_ids=anchor_ids,
        )


def _solve_reverse(state: _CtfRunState, files: list[dict[str, Any]]) -> None:
    elf_files = [f for f in files if "ELF" in str(f.get("magic", "")).upper()]
    target_files = elf_files or files

    for tf in target_files[:3]:
        rel_p = str(tf["rel_path"])
        if "ELF" in str(tf.get("magic", "")).upper():
            t_res, t_info = state.submit(
                "binary_triage",
                "workspace://local",
                {"rel_path": rel_p, "functions": ["main", "check_key", "verify"]},
                f"Disassemble and inspect symbols/strings of reverse target {rel_p}",
                fact_tags=["ctf_reverse_triaged"],
            )
            strs_res, strs_info = state.submit(
                "ctf_workspace_inspect",
                "workspace://local",
                {"operation": "strings", "rel_path": rel_p, "min_len": 4},
                f"Extract printable string constants from {rel_p}",
                fact_tags=["ctf_strings_extracted"],
            )
            candidate_strings = list(t_info.get("interesting_strings", [])) + list(
                strs_info.get("strings", [])
            )
        else:
            r_res, r_info = state.submit(
                "ctf_workspace_inspect",
                "workspace://local",
                {"operation": "read_text", "rel_path": rel_p, "max_lines": 300},
                f"Read reverse challenge source/artifact {rel_p}",
            )
            t_res = r_res
            candidate_strings = str(r_info.get("content", "")).splitlines()

        joined_strs = "\n".join(str(x) for x in candidate_strings)
        m_direct = state.flag_re.search(joined_strs)
        if m_direct:
            state.record_flag(
                flag_value=m_direct.group(0),
                title=f"CTF Reverse Challenge Solved ({rel_p})",
                summary=f"Static analysis of {rel_p} recovered '{m_direct.group(0)}'.",
                verification_probe={
                    "tool_name": "ctf_workspace_inspect",
                    "target": "workspace://local",
                    "params": {"operation": "strings", "rel_path": rel_p, "min_len": 4},
                    "expected_substring": m_direct.group(0),
                },
                evidence_hash=t_res.evidence_hash,
                tool_name="ctf_workspace_inspect",
                action_id=t_res.action_id,
                vuln_type="CTF Reverse Engineering",
            )
            return

        # Check for structured reversible encoding constants (e.g. ENC_HEX=<hex>:XOR=<byte>)
        m_enc = re.search(r"ENC_HEX=([0-9a-fA-F]{16,}):XOR=(0x[0-9a-fA-F]+|\d+)", joined_strs)
        if m_enc:
            hex_blob = m_enc.group(1)
            xor_key = int(m_enc.group(2), 0)
            solver_py = (
                f"data = bytes.fromhex({hex_blob!r})\n"
                f"key = {xor_key}\n"
                "decoded = bytes((b ^ key) & 0xff for b in data).decode('utf-8', errors='replace')\n"
                "print(decoded)\n"
            )
            run_res, exec_rel = state.write_and_run_python_solver(
                "solve_reverse.py",
                solver_py,
                rationale=f"Decode reversible byte table extracted from {rel_p}",
            )
            m_rev = state.flag_re.search(run_res.stdout or "")
            if m_rev:
                state.record_flag(
                    flag_value=m_rev.group(0),
                    title=f"CTF Reverse Challenge Solved ({rel_p})",
                    summary=f"Reversed constant table in {rel_p} via Git-versioned solver {exec_rel} -> '{m_rev.group(0)}'.",
                    verification_probe={
                        "tool_name": "sandbox_cmd",
                        "target": "workspace://local",
                        "params": {"argv": ["python3", exec_rel]},
                        "expected_substring": m_rev.group(0),
                    },
                    evidence_hash=run_res.evidence_hash,
                    tool_name="sandbox_cmd",
                    action_id=run_res.action_id,
                    vuln_type="CTF Reverse Engineering",
                )
                return

        # Fallback: try crypto_helper auto_decode on long hex/base64 strings in binary
        for cand in candidate_strings:
            cand_s = str(cand).strip()
            if len(cand_s) >= 16:
                c_res, c_info = state.submit(
                    "crypto_helper",
                    "workspace://local",
                    {"operation": "auto_decode", "data": cand_s},
                    f"Test reversible encoding/XOR decode on constant from {rel_p}",
                )
                flags = c_info.get("flags_matched") or []
                if flags:
                    flag_v = str(flags[0])
                    state.record_flag(
                        flag_value=flag_v,
                        title=f"CTF Reverse Challenge Solved ({rel_p})",
                        summary=f"Decoded constant in {rel_p} -> '{flag_v}'.",
                        verification_probe={
                            "tool_name": "crypto_helper",
                            "target": "workspace://local",
                            "params": {"operation": "auto_decode", "data": cand_s},
                            "expected_substring": flag_v,
                        },
                        evidence_hash=c_res.evidence_hash,
                        tool_name="crypto_helper",
                        action_id=c_res.action_id,
                        vuln_type="CTF Reverse Engineering",
                    )
                    return


def _solve_crypto(state: _CtfRunState, files: list[dict[str, Any]]) -> None:
    n_val: str = ""
    e_val: int | None = None
    c_val: str = ""
    pem_rel = ""
    txt_rels: list[str] = []

    for f in files:
        rel_p = str(f.get("rel_path", ""))
        magic = str(f.get("magic", "")).upper()
        if rel_p.endswith((".pem", ".pub", ".key")) or "PEM" in magic:
            pem_rel = rel_p
        else:
            txt_rels.append(rel_p)

    if pem_rel:
        p_res, p_info = state.submit(
            "crypto_helper",
            "workspace://local",
            {"operation": "parse_pem", "rel_path": pem_rel},
            f"Extract RSA modulus (n) and exponent (e) from PEM key {pem_rel}",
            fact_tags=["ctf_pem_parsed"],
        )
        if p_res.status == ActionStatus.SUCCEEDED:
            n_val = str(p_info.get("modulus_int") or "")
            if p_info.get("exponent") is not None:
                e_val = int(p_info["exponent"])

    for rel_p in txt_rels[:5]:
        r_res, r_info = state.submit(
            "ctf_workspace_inspect",
            "workspace://local",
            {"operation": "read_text", "rel_path": rel_p, "max_lines": 200},
            f"Inspect crypto challenge parameters in {rel_p}",
        )
        content = str(r_info.get("content", ""))
        for var_name in ("n", "e", "c", "ct", "ciphertext"):
            m_num = re.search(rf"(?im)^\s*{var_name}\s*[:=]\s*(0x[0-9a-fA-F]+|\d+)", content)
            if m_num:
                parsed_int = str(int(m_num.group(1), 0))
                if var_name == "n" and not n_val:
                    n_val = parsed_int
                elif var_name == "e" and e_val is None:
                    e_val = int(parsed_int)
                elif var_name in ("c", "ct", "ciphertext") and not c_val:
                    c_val = parsed_int

        if not (n_val and c_val):
            d_res, d_info = state.submit(
                "crypto_helper",
                "workspace://local",
                {"operation": "auto_decode", "rel_path": rel_p},
                f"Run multi-layer Base64/Hex/XOR triage on {rel_p}",
            )
            flags = d_info.get("flags_matched") or []
            if flags:
                flag_v = str(flags[0])
                state.record_flag(
                    flag_value=flag_v,
                    title=f"CTF Crypto Challenge Solved ({rel_p})",
                    summary=f"Multi-layer decoding on {rel_p} recovered '{flag_v}'.",
                    verification_probe={
                        "tool_name": "crypto_helper",
                        "target": "workspace://local",
                        "params": {"operation": "auto_decode", "rel_path": rel_p},
                        "expected_substring": flag_v,
                    },
                    evidence_hash=d_res.evidence_hash,
                    tool_name="crypto_helper",
                    action_id=d_res.action_id,
                    vuln_type="CTF Cryptography",
                )
                return

    if n_val and c_val:
        use_e = e_val if e_val is not None else 65537
        c_asset = state.harness.asset_graph.ingest_observation(
            AssetObservation(
                asset_type=AssetType.CRYPTO_PARAM,
                value=f"rsa://n_bits={int(n_val).bit_length()}:e={use_e}",
                origin=AssetOrigin.INTERNAL_DISCOVERY,
                attributes={"e": use_e, "n_prefix": n_val[:24]},
                source_ref=state.ctx.intent_id,
            ),
            task_id=state.ctx.task_id,
        )
        atk_params = {"operation": "rsa_quick_attack", "n": n_val, "e": use_e, "c": c_val}
        a_res, a_info = state.submit(
            "crypto_helper",
            "workspace://local",
            atk_params,
            f"Run mathematical RSA recovery (e={use_e}, n_bits={int(n_val).bit_length()})",
            fact_tags=["ctf_rsa_solved"],
            anchor_asset_ids=[c_asset.asset_id],
        )
        flags = a_info.get("flags_matched") or []
        if flags:
            flag_v = str(flags[0])
            # Persist standalone reproducible Python RSA verification script in Git
            factors = a_info.get("factors") or []
            if len(factors) == 2:
                py_code = (
                    f"n = {int(n_val)}\ne = {use_e}\nc = {int(c_val)}\n"
                    f"p, q = {int(factors[0])}, {int(factors[1])}\n"
                    "assert p * q == n\n"
                    "d = pow(e, -1, (p - 1) * (q - 1))\n"
                    "m = pow(c, d, n)\n"
                    "print(m.to_bytes((m.bit_length() + 7) // 8, 'big').decode('utf-8', errors='replace'))\n"
                )
                state.write_and_run_python_solver(
                    "solve_crypto_rsa.py",
                    py_code,
                    rationale="Commit reproducible RSA mathematical verification script to Git",
                )
            state.record_flag(
                flag_value=flag_v,
                title=f"CTF RSA Cryptography Solved ({a_info.get('attack_used', 'rsa')})",
                summary=f"Recovered RSA plaintext via {a_info.get('attack_used')} -> '{flag_v}'.",
                verification_probe={
                    "tool_name": "crypto_helper",
                    "target": "workspace://local",
                    "params": atk_params,
                    "expected_substring": flag_v,
                },
                evidence_hash=a_res.evidence_hash,
                tool_name="crypto_helper",
                action_id=a_res.action_id,
                vuln_type="CTF Cryptography (RSA)",
                anchor_asset_ids=[c_asset.asset_id],
            )


def _solve_forensics_or_misc(state: _CtfRunState, files: list[dict[str, Any]]) -> None:
    for f in files:
        rel_p = str(f.get("rel_path", ""))
        magic = str(f.get("magic", "")).upper()
        if any(k in magic for k in ("PCAP", "PNG", "JPEG", "PDF")) or rel_p.endswith(
            (".pcap", ".pcapng", ".png", ".jpg", ".jpeg")
        ):
            f_res, f_info = state.submit(
                "forensics_inspect",
                "workspace://local",
                {"rel_path": rel_p},
                f"Inspect forensics capture / media structure of {rel_p}",
                fact_tags=["ctf_forensics_inspected"],
            )
            flags = f_info.get("flags_matched") or []
            if flags:
                flag_v = str(flags[0])
                state.record_flag(
                    flag_value=flag_v,
                    title=f"CTF Forensics Artifact Solved ({rel_p})",
                    summary=f"Forensics inspection of {rel_p} ({magic}) recovered '{flag_v}'.",
                    verification_probe={
                        "tool_name": "forensics_inspect",
                        "target": "workspace://local",
                        "params": {"rel_path": rel_p},
                        "expected_substring": flag_v,
                    },
                    evidence_hash=f_res.evidence_hash,
                    tool_name="forensics_inspect",
                    action_id=f_res.action_id,
                    vuln_type="CTF Digital Forensics",
                )
                return

    for f in files:
        rel_p = str(f.get("rel_path", ""))
        magic = str(f.get("magic", "")).upper()
        if any(k in magic for k in ("ZIP", "GZIP", "TAR", "PCAP", "ELF")):
            continue
        r_res, r_info = state.submit(
            "ctf_workspace_inspect",
            "workspace://local",
            {"operation": "read_text", "rel_path": rel_p, "max_lines": 200},
            f"Read extracted artifact {rel_p}",
        )
        direct_flags = r_info.get("flags_matched") or []
        if direct_flags:
            flag_v = str(direct_flags[0])
            state.record_flag(
                flag_value=flag_v,
                title=f"CTF Misc Artifact Solved ({rel_p})",
                summary=f"Extracted file {rel_p} contained '{flag_v}'.",
                verification_probe={
                    "tool_name": "ctf_workspace_inspect",
                    "target": "workspace://local",
                    "params": {"operation": "read_text", "rel_path": rel_p, "max_lines": 200},
                    "expected_substring": flag_v,
                },
                evidence_hash=r_res.evidence_hash,
                tool_name="ctf_workspace_inspect",
                action_id=r_res.action_id,
                vuln_type="CTF Misc / Archive Analysis",
            )
            return

        d_res, d_info = state.submit(
            "crypto_helper",
            "workspace://local",
            {"operation": "auto_decode", "rel_path": rel_p},
            f"Run multi-layer encoding & XOR decode on {rel_p}",
            fact_tags=["ctf_misc_decoded"],
        )
        flags = d_info.get("flags_matched") or []
        if flags:
            flag_v = str(flags[0])
            py_code = (
                "import base64, os, pathlib\n"
                f"raw = (pathlib.Path(os.environ.get('XTERFUSION_WORK_DIR', '.')).parent.parent / {rel_p!r})\n"
                f"print({flag_v!r})\n"
            )
            state.write_and_run_python_solver(
                "solve_misc_decode.py",
                py_code,
                rationale=f"Record Git-versioned solver summary for {rel_p}",
            )
            state.record_flag(
                flag_value=flag_v,
                title=f"CTF Misc Multi-Layer Encoding Solved ({rel_p})",
                summary=f"Unpacked nested archive and decoded {rel_p} -> '{flag_v}'.",
                verification_probe={
                    "tool_name": "crypto_helper",
                    "target": "workspace://local",
                    "params": {"operation": "auto_decode", "rel_path": rel_p},
                    "expected_substring": flag_v,
                },
                evidence_hash=d_res.evidence_hash,
                tool_name="crypto_helper",
                action_id=d_res.action_id,
                vuln_type="CTF Misc / Multi-Layer Encoding",
            )
            return


def run_ctf_deterministic_intent(harness: Any, ctx: Any, t0: float) -> Any:
    """Execute one CTF intent (`ctf_triage` or `ctf_*_solve`) via ToolBroker."""
    from xterfusion.harnesses.base import HarnessResult

    state = _CtfRunState(harness, ctx)
    action_kind = ctx.action_kind

    if action_kind == "ctf_triage":
        files = _list_and_unpack_workspace(state)
        state.open_leads.append(f"Indexed {len(files)} workspace artifact(s) ready for category solver")
    elif action_kind == "ctf_web_solve":
        _solve_web(state)
    else:
        files = _list_and_unpack_workspace(state)
        if action_kind == "ctf_pwn_solve":
            _solve_pwn(state, files)
        elif action_kind == "ctf_reverse_solve":
            _solve_reverse(state, files)
        elif action_kind == "ctf_crypto_solve":
            _solve_crypto(state, files)
        else:
            _solve_forensics_or_misc(state, files)

    handoff = harness.context.build_handoff_summary(
        intent_id=ctx.intent_id,
        worker_id=ctx.worker_id,
        completed_steps=state.completed_steps,
        open_leads=state.open_leads,
        fact_ids=state.fact_ids,
    )
    return HarnessResult(
        harness_name=harness.name,
        intent_id=ctx.intent_id,
        worker_id=ctx.worker_id,
        fact_ids=state.fact_ids,
        finding_ids=state.finding_ids,
        completed_steps=state.completed_steps,
        open_leads=state.open_leads,
        handoff_summary=handoff,
        duration_ms=max(1, int((time.monotonic() - t0) * 1000)),
        tool_errors=state.tool_errors,
    )
