"""Automated Reproducible CTF Writeup & Git-Versioned Solver Script Exporter (MD / HTML / JSON)."""

from __future__ import annotations

import html
import json
from typing import Any

from xterfusion.models import utc_now_iso


class CtfWriteupBuilder:
    """Builds executive & technical reproducible CTF Writeups from dual-graph state + Git ScriptVCS."""

    def __init__(self, store: Any = None, evidence: Any = None, script_vcs: Any = None) -> None:
        self.store = store
        self.evidence = evidence
        self.script_vcs = script_vcs

    def export_task_writeup(self, observation: dict[str, Any], fmt: str = "md") -> tuple[str, str]:
        """Return (rendered_body, content_type) for fmt in ('md', 'html', 'json')."""
        task_id = str(observation["task"]["task_id"])
        scripts = self.script_vcs.list_scripts(task_id=task_id) if self.script_vcs is not None else []
        versions_map: dict[str, list[dict[str, Any]]] = {}
        for s in scripts:
            vers = self.script_vcs.list_versions(s["script_id"]) if self.script_vcs is not None else []
            for v in vers:
                if not v.get("content") and v.get("evidence_hash") and self.evidence is not None:
                    v["content"] = self.evidence.get_text(str(v["evidence_hash"])) or ""
            versions_map[s["script_id"]] = vers
        bundle = self.build_bundle(observation, scripts, versions_map)
        norm_fmt = (fmt or "md").strip().lower()
        if norm_fmt == "json":
            return json.dumps(bundle, ensure_ascii=False, indent=2), "application/json; charset=utf-8"
        if norm_fmt == "html":
            return self.build_html(bundle), "text/html; charset=utf-8"
        return self.build_markdown(bundle), "text/markdown; charset=utf-8"

    @staticmethod
    def build_bundle(
        observation: dict[str, Any],
        scripts: list[dict[str, Any]],
        script_versions_map: dict[str, list[dict[str, Any]]],
    ) -> dict[str, Any]:
        task = observation["task"]
        parsed_goal = task.get("parsed_goal") or {}
        ctf_meta = parsed_goal.get("ctf_meta") or parsed_goal.get("xbow_meta") or {}
        nodes = observation.get("exploration_graph", {}).get("nodes", [])
        facts = [n for n in nodes if n.get("node_type") == "fact"]
        findings = [n for n in nodes if n.get("node_type") == "finding"]
        verified = [f for f in findings if f.get("status") == "verified"]

        captured_flags: list[str] = []
        for vf in verified:
            fl = str((vf.get("payload") or {}).get("captured_flag", "")).strip()
            if fl and fl not in captured_flags:
                captured_flags.append(fl)
        if not captured_flags and ctf_meta.get("captured_flag"):
            captured_flags.append(str(ctf_meta["captured_flag"]))

        solver_scripts: list[dict[str, Any]] = []
        for s in scripts:
            vers = script_versions_map.get(s["script_id"], [])
            latest = vers[0] if vers else {}
            solver_scripts.append(
                {
                    "script_id": s["script_id"],
                    "rel_path": s["rel_path"],
                    "language": s["language"],
                    "version": s["current_version"],
                    "git_commit": s.get("latest_git_commit", ""),
                    "sha256": s.get("latest_sha256", ""),
                    "rationale": latest.get("rationale", ""),
                    "content": latest.get("content", ""),
                }
            )

        return {
            "task_id": task["task_id"],
            "name": task["name"],
            "raw_goal": task["raw_goal"],
            "status": task["status"],
            "category": ctf_meta.get("category") or ctf_meta.get("primary_category") or "web",
            "connection_info": ctf_meta.get("connection_info") or ctf_meta.get("target_url") or "",
            "captured_flags": captured_flags,
            "flag_verified": bool(verified) or bool(ctf_meta.get("flag_verified")),
            "attachments": ctf_meta.get("attachments", []),
            "facts": [
                {
                    "node_id": f["node_id"],
                    "title": f["title"],
                    "summary": f["summary"],
                    "evidence_hashes": (f.get("evidence") or {}).get("evidence_hashes", []),
                }
                for f in facts
            ],
            "verified_findings": [
                {
                    "node_id": f["node_id"],
                    "title": f["title"],
                    "summary": f["summary"],
                    "status": f["status"],
                    "captured_flag": (f.get("payload") or {}).get("captured_flag", ""),
                    "verification": (f.get("payload") or {}).get("verification", {}),
                    "verification_probe": (f.get("payload") or {}).get("verification_probe", {}),
                    "evidence_hashes": (f.get("evidence") or {}).get("evidence_hashes", []),
                }
                for f in verified
            ],
            "solver_scripts": solver_scripts,
            "budget": observation.get("budget", {}),
            "coverage": observation.get("coverage", {}),
            "generated_at": utc_now_iso(),
        }

    @staticmethod
    def build_markdown(bundle: dict[str, Any]) -> str:
        flags_str = ", ".join(f"`{fl}`" for fl in bundle["captured_flags"]) or "_Pending_"
        lines = [
            f"# XterFusion CTF Writeup — {bundle['name']}",
            "",
            f"- **Task ID**: `{bundle['task_id']}`",
            f"- **Category**: `{str(bundle['category']).upper()}` | **Status**: `{bundle['status']}`",
            f"- **Target / Connection**: `{bundle['connection_info'] or 'Offline Attachments'}`",
            f"- **IndependentVerifier Status**: `{'VERIFIED' if bundle['flag_verified'] else 'UNVERIFIED'}`",
            f"- **Captured Flag**: {flags_str}",
            f"- **Generated At (UTC)**: `{bundle['generated_at']}`",
            "",
            "## 1. Challenge Summary & Attachments",
            "",
            bundle["raw_goal"],
            "",
        ]
        if bundle["attachments"]:
            lines.append("| Attachment | Magic | Size | SHA-256 |")
            lines.append("| --- | --- | --- | --- |")
            for att in bundle["attachments"]:
                lines.append(
                    f"| `{att.get('rel_path', '')}` | `{att.get('magic', '')}` | {att.get('size_bytes', 0)} B | `{str(att.get('sha256', ''))[:16]}…` |"
                )
            lines.append("")

        lines.extend(["## 2. Investigation Lineage & Verified Facts", ""])
        for idx, fct in enumerate(bundle["facts"][:30], start=1):
            ev = ", ".join(f"`{h[:10]}`" for h in fct.get("evidence_hashes", [])[:2])
            lines.append(f"{idx}. **{fct['title']}**: {fct['summary']} {ev}")
        if not bundle["facts"]:
            lines.append("- No facts recorded yet.")

        lines.extend(["", "## 3. Root Cause & Independent Verification Proof", ""])
        for vf in bundle["verified_findings"]:
            lines.append(f"### {vf['title']}")
            lines.append("")
            lines.append(vf["summary"])
            if vf.get("captured_flag"):
                lines.append(f"\n- **Verified Flag**: `{vf['captured_flag']}`")
            ver = vf.get("verification") or {}
            if ver.get("verifier_session_id"):
                lines.append(
                    f"- **Verifier Session**: `{ver['verifier_session_id']}` — {ver.get('reason', '')}"
                )
            lines.append("")
        if not bundle["verified_findings"]:
            lines.append("_No independently verified finding recorded yet._\n")

        lines.extend(["## 4. Reproducible Solver / Exploit Scripts (Git-Versioned)", ""])
        for sc in bundle["solver_scripts"]:
            lines.append(
                f"### `{sc['rel_path']}` (v{sc['version']} · commit `{str(sc['git_commit'])[:10]}` · sha256 `{str(sc['sha256'])[:12]}`)"
            )
            if sc.get("rationale"):
                lines.append(f"> {sc['rationale']}")
            lines.append("")
            lang_tag = "python" if sc["language"] == "python" else sc["language"]
            lines.append(f"```{lang_tag}")
            lines.append(sc.get("content", "").rstrip())
            lines.append("```")
            lines.append("")
        if not bundle["solver_scripts"]:
            lines.append("_Solved via direct protocol probes (no custom solver script committed)._\n")

        return "\n".join(lines)

    @staticmethod
    def build_html(bundle: dict[str, Any]) -> str:
        esc = html.escape
        flags_html = (
            " ".join(f'<code class="flag">{esc(fl)}</code>' for fl in bundle["captured_flags"])
            or '<span class="muted">Pending</span>'
        )
        scripts_html = "".join(
            f"""
            <div class="card">
              <h3>{esc(sc['rel_path'])} <span class="badge">v{sc['version']} · git:{esc(str(sc['git_commit'])[:10])}</span></h3>
              <p class="muted">{esc(sc.get('rationale', ''))}</p>
              <pre><code>{esc(sc.get('content', ''))}</code></pre>
            </div>
            """
            for sc in bundle["solver_scripts"]
        ) or '<p class="muted">No solver scripts committed.</p>'

        findings_html = "".join(
            f"""
            <div class="card">
              <h3>{esc(vf['title'])} <span class="badge ok">VERIFIED</span></h3>
              <p>{esc(vf['summary'])}</p>
              <p class="mono">Flag: {esc(vf.get('captured_flag', '-'))}</p>
            </div>
            """
            for vf in bundle["verified_findings"]
        ) or '<p class="muted">No verified findings yet.</p>'

        facts_li = "".join(
            f"<li><strong>{esc(f['title'])}</strong>: {esc(f['summary'])}</li>"
            for f in bundle["facts"][:30]
        )

        return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<title>XterFusion CTF Writeup — {esc(bundle['name'])}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; max-width: 980px; margin: 28px auto; padding: 0 20px; color: #18181b; background: #fafafa; line-height: 1.6; }}
  .header {{ background: #111827; color: #f9fafb; padding: 22px 26px; border-radius: 12px; margin-bottom: 20px; }}
  .flag {{ background: #065f46; color: #ecfdf5; padding: 4px 10px; border-radius: 6px; font-family: ui-monospace, monospace; font-weight: 700; }}
  .card {{ background: #fff; border: 1px solid #e4e4e7; border-radius: 10px; padding: 16px 20px; margin-bottom: 14px; }}
  .badge {{ font-size: 11px; padding: 2px 8px; border-radius: 999px; background: #eef2ff; color: #4338ca; font-family: ui-monospace, monospace; }}
  .badge.ok {{ background: #d1fae5; color: #065f46; }}
  pre {{ background: #18181b; color: #f4f4f5; padding: 14px; border-radius: 8px; overflow-x: auto; font-size: 12.5px; }}
  .muted {{ color: #71717a; font-size: 13px; }}
  .mono {{ font-family: ui-monospace, monospace; font-size: 12.5px; }}
</style>
</head>
<body>
  <div class="header">
    <h1 style="margin:0 0 8px 0;">XterFusion CTF Writeup — {esc(bundle['name'])}</h1>
    <div class="mono">Category: {esc(str(bundle['category']).upper())} · Task: {esc(bundle['task_id'])} · Target: {esc(bundle['connection_info'] or 'Offline Attachments')}</div>
    <div style="margin-top:12px;">Captured Flag: {flags_html}</div>
  </div>
  <h2>1. Root Cause & Independent Verification</h2>
  {findings_html}
  <h2>2. Reproducible Solver / Exploit Scripts (Git-Versioned)</h2>
  {scripts_html}
  <h2>3. Investigation Lineage ({len(bundle['facts'])} Facts)</h2>
  <div class="card"><ol>{facts_li or '<li>No facts recorded.</li>'}</ol></div>
</body>
</html>
"""
