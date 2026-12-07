"""Generic, broker-governed artifact tooling (P1).

Six deterministic tools that turn remote/captured artifacts into actionable evidence:

  artifact_fetch   - download raw bytes into the task sandbox (SHA-256 evidence + auto-triage)
  archive_extract  - safe zip/tar/gzip extraction (anti-Zip-Slip / anti-bomb / symlink guards)
  sqlite_query     - read-only bounded SQLite inspection/query of a task artifact
  hash_crack       - offline bounded hash cracking from captured hashes/candidates
  credential_reuse - replay a captured non-password secret across bounded in-scope probes
  upload_exec      - upload a task-sourced payload and invoke the resulting stored file

Design rules enforced here (see docs/plans/03_tooling.md):
  * stdlib-only core; every local file access is jailed to the task workspace;
  * fetched bytes are SHA-256 content-addressed in EvidenceStore and listed in
    ``node_audit["artifacts"]`` (the unchanged broker persists node_audit_json);
  * outputs are self-capped to the tool spec ``max_output_bytes`` (no broker edit);
  * ``flags_matched`` is computed *before* the self-cap so flag detection is never lost;
  * scope re-validation happens in the channel and again for every generated URL.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import time
from typing import Any, Callable
import urllib.parse

from xterfusion.ctf.tools import (
    _detect_magic,
    _resolve_task_file,
    _safe_unpack_archive,
    _shannon_entropy,
    _task_artifact_dir,
    _task_dirs,
    safe_artifact_filename,
)
from xterfusion.execution.http_util import (
    build_multipart_body,
    build_target_url,
    decode_http_body,
    validate_fetch_url,
)
from xterfusion.models import ActionProposal, ScopePolicy, compile_flag_regex, utc_now_iso


# ---------------------------------------------------------------------------
# Limits (hard caps; spec-level pressure is applied on top by the tool spec)
# ---------------------------------------------------------------------------

NEW_TOOL_NAMES = frozenset(
    {
        "artifact_fetch",
        "archive_extract",
        "sqlite_query",
        "hash_crack",
        "credential_reuse",
        "upload_exec",
    }
)

MAX_FETCH_BYTES = 64 * 1024 * 1024          # default per single download
MAX_FETCH_BYTES_HARD = 256 * 1024 * 1024   # absolute single-download ceiling
MAX_TASK_ARTIFACT_BYTES = 256 * 1024 * 1024  # per-task artifact quota (env override)
MAX_ARTIFACT_BYTES = 256 * 1024 * 1024
MAX_ARTIFACT_FILES = 500
MAX_SQLITE_BYTES = 512 * 1024 * 1024
MAX_SQLITE_ROWS = 500
MAX_SQLITE_TIME_SEC = 10.0
MAX_CELL_CHARS = 8192
MAX_HASH_CANDIDATES = 5000
MAX_CREDENTIAL_PROBES = 5
MAX_UPLOAD_BYTES = 8 * 1024 * 1024
MAX_UPLOAD_INVOKES = 3
DEFAULT_OUTPUT_CAP = 524288

_FETCH_SOURCE_PREFIX = "artifact_fetch:"
_SQL_FORBIDDEN = re.compile(
    r"(?i)\b(attach|detach|pragma|load_extension|readfile|writefile|vacuum|"
    r"insert|update|delete|drop|alter|create|replace|reindex|analyze)\b"
)
_SQL_FIRST_KEYWORD = re.compile(r"(?is)^\s*(select|with|explain)\b")
_BYTES_CELL = "__bytes_hex__"


def default_tool_cap_map() -> dict[str, int]:
    """Fallback output caps mirroring the DEFAULT_TOOL_SPECS entries."""
    return {
        "artifact_fetch": 524288,
        "archive_extract": 524288,
        "sqlite_query": 524288,
        "hash_crack": 262144,
        "credential_reuse": 262144,
        "upload_exec": 262144,
    }


def tool_output_cap(store: Any, tool_name: str, default: int = 262144) -> int:
    """Read the operator-configured per-tool output cap (read-only; no broker edit)."""
    cap = default_tool_cap_map().get(tool_name, default)
    if store is not None:
        try:
            row = store.fetchone(
                "SELECT max_output_bytes FROM tool_specs WHERE tool_name = ?", (tool_name,)
            )
            if row and int(row["max_output_bytes"]) > 0:
                cap = int(row["max_output_bytes"])
        except Exception:
            pass
    return max(4096, cap)


def _cap_output(text: str, cap: int) -> str:
    """UTF-8-safe output truncation with an explicit marker."""
    raw = (text or "").encode("utf-8")
    if len(raw) <= cap:
        return text
    suffix = b"\n...[truncated]"
    kept = raw[: max(0, cap - len(suffix))]
    # Avoid splitting a multi-byte UTF-8 sequence.
    while kept:
        try:
            kept.decode("utf-8")
            break
        except UnicodeDecodeError:
            kept = kept[:-1]
    return kept.decode("utf-8", errors="replace") + suffix.decode("ascii")


def _finalize(
    payload: dict[str, Any],
    *,
    store: Any,
    tool_name: str,
    flags: list[str] | None = None,
) -> tuple[int, str, str]:
    """Attach flags, self-cap and serialise a successful tool result."""
    payload.setdefault("ok", True)
    if flags:
        payload["flags_matched"] = list(dict.fromkeys(flags))
    cap = tool_output_cap(store, tool_name)
    text = _cap_output(json.dumps(payload, ensure_ascii=False, sort_keys=True), cap)
    return 0, text, ""


def _error(code: int, message: str, **extra: Any) -> tuple[int, str, str]:
    payload = {"ok": False, "error": message}
    payload.update(extra)
    return code, json.dumps(payload, ensure_ascii=False, sort_keys=True), message


def _flag_regex(scope: ScopePolicy) -> re.Pattern[str]:
    try:
        return compile_flag_regex(scope.flag_regex)
    except Exception:
        return compile_flag_regex(None)


def _scan_flags(text: str, pattern: re.Pattern[str]) -> list[str]:
    if not text:
        return []
    try:
        return list(dict.fromkeys(m.group(0) for m in pattern.finditer(text)))
    except Exception:
        return []


def _safe_text(raw: bytes, limit: int = 2 * 1024 * 1024) -> tuple[bool, str]:
    """Return (is_text, decoded_text) for a byte blob (bounded)."""
    sample = raw[: min(len(raw), 65536)]
    if b"\x00" in sample:
        return False, ""
    try:
        sample.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return True, raw[:limit].decode("latin-1", errors="replace")
        except Exception:
            return False, ""
    return True, raw[:limit].decode("utf-8", errors="replace")


def _media_type_for(content_type: str, magic: str, is_text: bool) -> str:
    ctype = (content_type or "").split(";", 1)[0].strip().lower()
    if ctype:
        return ctype
    if magic in ("sqlite",):
        return "application/x-sqlite3"
    if magic in ("zip",):
        return "application/zip"
    if magic in ("gzip",):
        return "application/gzip"
    if magic in ("tar",):
        return "application/x-tar"
    if is_text:
        return "text/plain; charset=utf-8"
    return "application/octet-stream"


def _rel_from_sandbox(sandbox_root: Path, path: Path, task_id: str = "") -> str:
    """Return the workspace-relative path convention used by ctf_workspace_inspect.

    ``work/artifacts/x`` (not ``work/<task>/artifacts/x``) and ``attachments/x`` so that
    follow-up ``ctf_workspace_inspect`` reads resolve inside the task workspace.
    """
    try:
        resolved = path.resolve()
    except Exception:
        return str(path)
    work_dir = (sandbox_root.resolve() / "work" / task_id).resolve() if task_id else None
    if work_dir is not None:
        try:
            return "work/" + str(resolved.relative_to(work_dir)).replace(os.sep, "/")
        except ValueError:
            pass
    attach_root = (sandbox_root.resolve().parent / "attachments").resolve()
    try:
        rel = resolved.relative_to(attach_root)
        return "attachments/" + str(rel).replace(os.sep, "/")
    except ValueError:
        pass
    try:
        return str(resolved.relative_to(sandbox_root.resolve())).replace(os.sep, "/")
    except Exception:
        return str(path)


def _artifact_audit_entry(
    sha256: str,
    size_bytes: int,
    media_type: str,
    rel_path: str,
    source: str,
) -> dict[str, Any]:
    return {
        "sha256": sha256,
        "size_bytes": int(size_bytes),
        "media_type": media_type,
        "rel_path": rel_path,
        "source": source,
    }


def _remember_artifact(audit_out: dict[str, Any] | None, entry: dict[str, Any]) -> None:
    if audit_out is None:
        return
    artifacts = audit_out.setdefault("artifacts", [])
    if not any(a.get("sha256") == entry["sha256"] for a in artifacts):
        artifacts.append(entry)


def _task_artifact_bytes(store: Any, task_id: str) -> int:
    if store is None:
        return 0
    try:
        row = store.fetchone(
            "SELECT COALESCE(SUM(size_bytes),0) AS total FROM evidence "
            "WHERE task_id = ? AND source LIKE ?",
            (task_id, _FETCH_SOURCE_PREFIX + "%"),
        )
        return int(row["total"]) if row else 0
    except Exception:
        return 0


def _per_task_artifact_quota() -> int:
    raw = os.environ.get("XF_MAX_ARTIFACT_MB_PER_TASK", "").strip()
    if raw:
        try:
            return max(1, int(float(raw))) * 1024 * 1024
        except (TypeError, ValueError):
            pass
    return MAX_TASK_ARTIFACT_BYTES


def _write_raw_artifact(
    *,
    task_id: str,
    sandbox_root: Path,
    evidence_store: Any,
    raw: bytes,
    source_url: str,
    content_type: str,
    status_code: int,
    save_name: str,
    action_id: str = "",
    audit_out: dict[str, Any] | None = None,
) -> tuple[dict[str, Any] | None, str]:
    """Persist raw bytes to work/<task>/artifacts and register content-addressed evidence."""
    if evidence_store is None:
        return None, "EvidenceStore is not configured on this channel."
    sha = hashlib.sha256(raw).hexdigest()
    magic = _detect_magic(raw[:2048])
    is_text, _ = _safe_text(raw, 1024)
    media_type = _media_type_for(content_type, magic, is_text)
    safe_name = safe_artifact_filename(save_name or Path(urllib.parse.urlparse(source_url).path).name)
    artifacts_dir = _task_artifact_dir(sandbox_root, task_id)
    out_path = (artifacts_dir / f"{sha[:16]}_{safe_name}").resolve()
    if not str(out_path).startswith(str(artifacts_dir.resolve()) + os.sep):
        return None, "Artifact destination escaped the task workspace."
    if not out_path.exists():
        out_path.write_bytes(raw)
    rel_path = _rel_from_sandbox(sandbox_root, out_path, task_id)
    try:
        evidence_hash = evidence_store.put_bytes(
            task_id=task_id,
            content=raw,
            media_type=media_type,
            source=f"{_FETCH_SOURCE_PREFIX}{urllib.parse.urlparse(source_url).hostname or 'target'}",
            metadata={
                "url": source_url,
                "status_code": int(status_code),
                "content_type": content_type,
                "content_length": len(raw),
                "action_id": action_id,
                "task_id": task_id,
                "sha256": sha,
            },
        )
    except Exception as exc:  # pragma: no cover - storage failure is reported, not fatal
        return None, f"EvidenceStore write failed: {exc}"
    entry = _artifact_audit_entry(sha, len(raw), media_type, rel_path, f"artifact:{sha[:12]}")
    _remember_artifact(audit_out, entry)
    return (
        {
            "sha256": sha,
            "evidence_hash": evidence_hash,
            "size_bytes": len(raw),
            "magic": magic,
            "media_type": media_type,
            "is_text": is_text,
            "saved_rel_path": rel_path,
            "saved_abs_path": str(out_path),
            "content_type": content_type,
            "status_code": int(status_code),
        },
        "",
    )


# ---------------------------------------------------------------------------
# Shared source resolver (source.url | source.sha256 | source.rel_path)
# ---------------------------------------------------------------------------


def _coerce_source(params: dict[str, Any]) -> dict[str, Any]:
    source = params.get("source")
    if isinstance(source, dict) and source:
        return dict(source)
    if params.get("url"):
        return {"url": str(params["url"])}
    if params.get("artifact_sha256"):
        return {"sha256": str(params["artifact_sha256"])}
    if params.get("rel_path"):
        return {"rel_path": str(params["rel_path"])}
    return {}


def _find_artifact_by_sha(sandbox_root: Path, task_id: str, sha256: str) -> Path | None:
    sha = str(sha256 or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        return None
    artifacts_dir = _task_artifact_dir(sandbox_root, task_id)
    for cand in sorted(artifacts_dir.glob(f"{sha[:16]}_*")):
        if cand.is_file():
            return cand.resolve()
    return None


def _resolve_source_file(
    *,
    proposal: ActionProposal,
    scope: ScopePolicy,
    sandbox_root: Path,
    params: dict[str, Any],
    evidence_store: Any,
    fetch_bytes: Callable[..., Any] | None,
    audit_out: dict[str, Any] | None,
    store: Any,
    action_id: str = "",
) -> tuple[Path | None, dict[str, Any], str]:
    """Resolve a source to a local file, fetching it when ``source.url`` is used.

    Returns ``(path, info, error)``; ``info`` includes ``sha256``/``saved_rel_path``/
    ``evidence_hash`` for fetched sources.
    """
    source = _coerce_source(params)
    if not source:
        return None, {}, "Missing 'source' (url | sha256 | rel_path)."
    task_id = proposal.task_id

    if source.get("url"):
        if fetch_bytes is None:
            return None, {}, "HTTP fetch is not available on this channel."
        fetch_params = dict(params)
        fetch_params["url"] = str(source["url"])
        if isinstance(source.get("headers"), dict):
            fetch_params["headers"] = {
                **{str(k): str(v) for k, v in source["headers"].items()},
                **{str(k): str(v) for k, v in dict(params.get("headers") or {}).items()},
            }
        if isinstance(source.get("cookies"), dict):
            fetch_params["cookies"] = {
                **{str(k): str(v) for k, v in source["cookies"].items()},
                **{str(k): str(v) for k, v in dict(params.get("cookies") or {}).items()},
            }
        if source.get("method") and "method" not in fetch_params:
            fetch_params["method"] = str(source["method"])
        fetched, info, err = _fetch_artifact(
            proposal=proposal,
            scope=scope,
            sandbox_root=sandbox_root,
            params=fetch_params,
            evidence_store=evidence_store,
            fetch_bytes=fetch_bytes,
            audit_out=audit_out,
            store=store,
            action_id=action_id,
            save_name=str(source.get("save_name") or ""),
        )
        if fetched is None:
            return None, {}, err
        return Path(info["saved_abs_path"]), info, ""

    if source.get("sha256"):
        path = _find_artifact_by_sha(sandbox_root, task_id, str(source["sha256"]))
        if path is None and evidence_store is not None:
            raw = evidence_store.get_bytes(str(source["sha256"]))
            if raw:
                info, err = _write_raw_artifact(
                    task_id=task_id,
                    sandbox_root=sandbox_root,
                    evidence_store=evidence_store,
                    raw=raw,
                    source_url=f"evidence://{str(source['sha256'])[:16]}",
                    content_type="application/octet-stream",
                    status_code=0,
                    save_name="artifact.bin",
                    audit_out=audit_out,
                )
                if info is not None:
                    return Path(info["saved_abs_path"]), info, ""
                return None, {}, err
        if path is None:
            return None, {}, "Artifact sha256 not found in the task workspace/evidence store."
        raw = path.read_bytes()
        info = {
            "sha256": hashlib.sha256(raw).hexdigest(),
            "saved_rel_path": _rel_from_sandbox(sandbox_root, path, task_id),
            "saved_abs_path": str(path),
            "size_bytes": len(raw),
            "magic": _detect_magic(raw[:2048]),
            "media_type": "application/octet-stream",
        }
        return path, info, ""

    if source.get("rel_path"):
        path, err = _resolve_task_file(
            sandbox_root, task_id, str(source["rel_path"]), allow_attachments=True
        )
        if path is None:
            return None, {}, err
        raw = path.read_bytes()
        info = {
            "sha256": hashlib.sha256(raw).hexdigest(),
            "saved_rel_path": _rel_from_sandbox(sandbox_root, path, task_id),
            "saved_abs_path": str(path),
            "size_bytes": len(raw),
            "magic": _detect_magic(raw[:2048]),
            "media_type": "application/octet-stream",
        }
        return path, info, ""

    return None, {}, "Invalid source: provide exactly one of url / sha256 / rel_path."


def _build_request_data(params: dict[str, Any]) -> tuple[bytes | None, str]:
    """Build an optional request body from form/json/files/body params (http_probe parity)."""
    files_spec = params.get("files")
    form_spec = params.get("form")
    json_spec = params.get("json")
    body_str = params.get("body")
    if files_spec:
        data, ctype = build_multipart_body(dict(form_spec or {}), files_spec)
        return data, ctype
    if json_spec is not None:
        return json.dumps(json_spec, ensure_ascii=False).encode("utf-8"), "application/json"
    if isinstance(form_spec, dict):
        return urllib.parse.urlencode(form_spec, doseq=True).encode("utf-8"), (
            "application/x-www-form-urlencoded"
        )
    if isinstance(body_str, str):
        return body_str.encode("utf-8"), ""
    return None, ""


def _fetch_artifact(
    *,
    proposal: ActionProposal,
    scope: ScopePolicy,
    sandbox_root: Path,
    params: dict[str, Any],
    evidence_store: Any,
    fetch_bytes: Callable[..., Any],
    audit_out: dict[str, Any] | None,
    store: Any,
    action_id: str = "",
    save_name: str = "",
) -> tuple[bytes | None, dict[str, Any], str]:
    """Fetch a URL to raw bytes + sandbox/evidence; shared by all composite tools."""
    if params.get("url"):
        url = str(params["url"])
    else:
        url, err = build_target_url(proposal.target, proposal.port, params)
        if err:
            return None, {}, err
    ok, reason = validate_fetch_url(url, proposal.target, proposal.port, scope)
    if not ok:
        return None, {}, f"Blocked fetch URL: {reason}"
    try:
        max_bytes = int(params.get("max_bytes") or MAX_FETCH_BYTES)
    except (TypeError, ValueError):
        max_bytes = MAX_FETCH_BYTES
    max_bytes = max(1024, min(max_bytes, MAX_FETCH_BYTES_HARD))
    quota = _per_task_artifact_quota()
    if _task_artifact_bytes(store, proposal.task_id) >= quota:
        return None, {}, (
            f"artifact_quota_exceeded: task artifact bytes >= {quota} "
            "(set XF_MAX_ARTIFACT_MB_PER_TASK to raise)."
        )
    data, req_ctype = _build_request_data(params)
    headers = {str(k): str(v) for k, v in dict(params.get("headers") or {}).items()}
    if req_ctype and not any(k.lower() == "content-type" for k in headers):
        headers["Content-Type"] = req_ctype
    cookies = params.get("cookies") if isinstance(params.get("cookies"), dict) else {}
    try:
        status_code, fetch_err, resp_headers, raw, final_url = fetch_bytes(
            task_id=proposal.task_id,
            url=url,
            method=str(params.get("method") or ("POST" if data is not None else "GET")).upper(),
            headers=headers,
            cookies=cookies,
            data=data,
            timeout=float(proposal.timeout_sec or 30.0),
            max_bytes=max_bytes,
            follow_redirects=bool(params.get("follow_redirects", True)),
        )
    except TimeoutError as exc:
        raise TimeoutError(str(exc)) from exc
    if fetch_err:
        return None, {}, f"Fetch failed: {fetch_err}"
    if raw is None:
        return None, {}, "Fetch returned no data."
    if len(raw) > max_bytes:
        return None, {}, f"artifact_too_large: response exceeds {max_bytes} bytes."
    content_type = ""
    for key, value in (resp_headers or {}).items():
        if str(key).lower() == "content-type":
            content_type = str(value)
            break
    if audit_out is not None:
        requests = audit_out.setdefault("requests", [])
        requests.append({"method": str(params.get("method") or "GET"), "url": url, "status_code": status_code})
    info, err = _write_raw_artifact(
        task_id=proposal.task_id,
        sandbox_root=sandbox_root,
        evidence_store=evidence_store,
        raw=raw,
        source_url=final_url or url,
        content_type=content_type,
        status_code=status_code,
        save_name=save_name,
        action_id=action_id,
        audit_out=audit_out,
    )
    if info is None:
        return None, {}, err
    info["url"] = url
    info["final_url"] = final_url or url
    info["resp_headers"] = {str(k): str(v) for k, v in (resp_headers or {}).items()}
    return raw, info, ""


# ---------------------------------------------------------------------------
# Tool 1: artifact_fetch
# ---------------------------------------------------------------------------


def _sqlite_table_summary(
    path: Path,
    *,
    max_tables: int = 50,
    pattern: re.Pattern[str] | None = None,
    deadline: float | None = None,
) -> dict[str, Any]:
    tables: list[dict[str, Any]] = []
    uri = f"file:{urllib.parse.quote(str(path))}?mode=ro&immutable=1"
    con = sqlite3.connect(uri, uri=True, timeout=2.0)
    try:
        con.execute("PRAGMA query_only=ON")
        try:
            con.execute("PRAGMA trusted_schema=OFF")
        except sqlite3.Error:
            pass
        names = [
            str(r[0])
            for r in con.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' "
                "ORDER BY name"
            ).fetchall()
        ]
        for name in names[:max_tables]:
            if deadline is not None and time.monotonic() > deadline:
                break
            columns = [
                {"name": str(c[1]), "type": str(c[2] or "")}
                for c in con.execute(f'PRAGMA table_info("{name.replace(chr(34), "")}")').fetchall()
            ]
            try:
                count = int(con.execute(f'SELECT COUNT(*) FROM "{name.replace(chr(34), "")}"').fetchone()[0])
            except sqlite3.Error:
                count = -1
            tables.append({"name": name, "columns": columns, "row_count": count})
        return {"tables": tables, "table_count": len(names), "truncated": len(names) > max_tables}
    finally:
        con.close()


def _auto_triage_archive(
    archive_path: Path,
    *,
    sha256: str,
    sandbox_root: Path,
    task_id: str,
    scope: ScopePolicy,
    evidence_store: Any,
    audit_out: dict[str, Any] | None,
    flags_pattern: re.Pattern[str],
) -> dict[str, Any]:
    """Depth-1 archive triage (nested archives are listed, never recursively extracted)."""
    _, work_dir = _task_dirs(sandbox_root, task_id)
    stem = safe_artifact_filename(archive_path.name.rsplit(".", 1)[0], "archive")[:40]
    dest = (work_dir / "extracted" / f"{sha256[:12]}_{stem}").resolve()
    if not str(dest).startswith(str((work_dir / "extracted").resolve())):
        return {"error": "invalid extraction destination"}
    extracted, u_err = _safe_unpack_archive(archive_path, dest)
    if u_err:
        return {"error": u_err}
    files: list[dict[str, Any]] = []
    nested: list[dict[str, Any]] = []
    flags: list[str] = []
    for rel in extracted[:MAX_ARTIFACT_FILES]:
        p = (dest / rel).resolve()
        if not p.is_file():
            continue
        raw = p.read_bytes()
        magic = _detect_magic(raw[:2048])
        is_text, text = _safe_text(raw)
        entry: dict[str, Any] = {
            "rel_path": f"work/extracted/{dest.name}/{rel}",
            "size_bytes": len(raw),
            "magic": magic,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "is_text": is_text,
        }
        if is_text:
            entry["text_excerpt"] = text[:2048]
            flags.extend(_scan_flags(text, flags_pattern))
        files.append(entry)
        if magic in ("ZIP archive", "GZIP archive", "TAR archive", "7z archive", "XZ archive"):
            nested.append({"rel_path": entry["rel_path"], "sha256": entry["sha256"], "magic": magic})
    manifest = {
        "archive_sha256": sha256,
        "extracted_to": f"work/extracted/{dest.name}",
        "files": files,
        "count": len(files),
        "nested_archives": nested,
        "truncated": len(extracted) > MAX_ARTIFACT_FILES,
    }
    if evidence_store is not None:
        try:
            manifest_ev = evidence_store.put_json(
                task_id=task_id,
                obj=manifest,
                source="archive_extract:auto_triage",
                metadata={"archive_sha256": sha256, "extracted_to": manifest["extracted_to"]},
            )
            manifest["manifest_evidence_hash"] = manifest_ev
        except Exception:
            pass
    if audit_out is not None:
        audit_out.setdefault("extracted_files", len(files))
    return {"manifest": manifest, "flags": flags}


def run_artifact_fetch(
    proposal: ActionProposal,
    scope: ScopePolicy,
    sandbox_root: Path,
    *,
    evidence_store: Any = None,
    fetch_bytes: Callable[..., Any] | None = None,
    store: Any = None,
    audit_out: dict[str, Any] | None = None,
    action_id: str = "",
) -> tuple[int, str, str]:
    params = dict(proposal.params or {})
    if not params.get("url") and "path" not in params:
        return _error(2, "artifact_fetch requires 'url' or 'path'.")
    if fetch_bytes is None:
        return _error(3, "HTTP fetch is not available on this channel.")
    raw, info, err = _fetch_artifact(
        proposal=proposal,
        scope=scope,
        sandbox_root=sandbox_root,
        params=params,
        evidence_store=evidence_store,
        fetch_bytes=fetch_bytes,
        audit_out=audit_out,
        store=store,
        action_id=action_id,
        save_name=str(params.get("save_name") or ""),
    )
    if raw is None:
        code = 126 if ("Blocked fetch URL" in err or "scope" in err.lower()) else 1
        return _error(code, err)
    pattern = _flag_regex(scope)
    is_text, text = _safe_text(raw)
    flags = _scan_flags(text, pattern) if is_text else []
    payload: dict[str, Any] = {
        "ok": True,
        "url": info.get("url", ""),
        "final_url": info.get("final_url", ""),
        "status_code": int(info.get("status_code", 0)),
        "content_type": info.get("content_type", ""),
        "content_length": int(info.get("size_bytes", len(raw))),
        "sha256": info["sha256"],
        "evidence_hash": info.get("evidence_hash", info["sha256"]),
        "size_bytes": int(info.get("size_bytes", len(raw))),
        "magic": info.get("magic", ""),
        "media_type": info.get("media_type", ""),
        "saved_rel_path": info["saved_rel_path"],
        "is_text": is_text,
        "read_with": {
            "tool": "ctf_workspace_inspect",
            "params": {"operation": "read_text", "rel_path": info["saved_rel_path"]},
        },
    }
    if is_text:
        payload["text"] = text
        payload["text_truncated"] = len(raw) > len(text)
    else:
        preview = decode_http_body(raw[:2048], info.get("resp_headers") or {})
        payload["text_preview"] = preview[:1024]
        payload["text_truncated"] = True
    triage: dict[str, Any] = {}
    magic = str(info.get("magic", ""))
    auto = bool(params.get("auto_triage", True))
    if auto:
        if magic in ("ZIP archive", "GZIP archive", "TAR archive"):
            if info["size_bytes"] <= MAX_ARTIFACT_BYTES:
                triage_out = _auto_triage_archive(
                    Path(info["saved_abs_path"]),
                    sha256=info["sha256"],
                    sandbox_root=sandbox_root,
                    task_id=proposal.task_id,
                    scope=scope,
                    evidence_store=evidence_store,
                    audit_out=audit_out,
                    flags_pattern=pattern,
                )
                if "manifest" in triage_out:
                    triage["archive"] = triage_out["manifest"]
                    flags.extend(triage_out.get("flags") or [])
                else:
                    triage["archive"] = {"error": triage_out.get("error", "extract failed")}
        elif magic == "SQLite database":
            try:
                triage["sqlite"] = _sqlite_table_summary(
                    Path(info["saved_abs_path"]),
                    deadline=time.monotonic() + 2.0,
                )
            except Exception as exc:
                triage["sqlite"] = {"error": str(exc)}
        elif not is_text:
            strings = [
                m.group(0).decode("ascii", errors="ignore")
                for m in re.finditer(rb"[\x20-\x7e]{4,}", raw[: max(0, info["size_bytes"])])
            ]
            triage["strings"] = {"count": len(strings), "sample": strings[:200]}
            flags.extend(_scan_flags("\n".join(strings), pattern))
    if triage:
        payload["auto_triage"] = triage
    return _finalize(payload, store=store, tool_name="artifact_fetch", flags=flags)


# ---------------------------------------------------------------------------
# Tool 2: archive_extract
# ---------------------------------------------------------------------------


def run_archive_extract(
    proposal: ActionProposal,
    scope: ScopePolicy,
    sandbox_root: Path,
    *,
    evidence_store: Any = None,
    fetch_bytes: Callable[..., Any] | None = None,
    store: Any = None,
    audit_out: dict[str, Any] | None = None,
    action_id: str = "",
) -> tuple[int, str, str]:
    params = dict(proposal.params or {})
    path, info, err = _resolve_source_file(
        proposal=proposal,
        scope=scope,
        sandbox_root=sandbox_root,
        params=params,
        evidence_store=evidence_store,
        fetch_bytes=fetch_bytes,
        audit_out=audit_out,
        store=store,
        action_id=action_id,
    )
    if path is None:
        code = 126 if ("Blocked" in err or "traversal" in err.lower()) else 1
        return _error(code, err)
    archive_sha = str(info.get("sha256") or hashlib.sha256(path.read_bytes()).hexdigest())
    try:
        max_files = max(1, min(int(params.get("max_files") or MAX_ARTIFACT_FILES), MAX_ARTIFACT_FILES))
        max_bytes = max(1024, min(int(params.get("max_bytes") or MAX_ARTIFACT_BYTES), MAX_ARTIFACT_BYTES))
    except (TypeError, ValueError):
        return _error(2, "max_files/max_bytes must be integers.")
    _, work_dir = _task_dirs(sandbox_root, proposal.task_id)
    dest_sub = str(params.get("dest_subdir") or f"extracted/{archive_sha[:12]}_{path.stem[:32]}")
    dest_sub = dest_sub.replace("\\", "/").strip("/")
    if ".." in Path(dest_sub).parts or dest_sub.startswith("/"):
        return _error(126, "Invalid dest_subdir (traversal blocked).")
    dest = (work_dir / dest_sub).resolve()
    if not str(dest).startswith(str(work_dir.resolve()) + os.sep):
        return _error(126, "Extraction destination escapes the task workspace.")
    manifest_path = dest / ".xterfusion_manifest.json"
    if manifest_path.is_file():
        try:
            cached = json.loads(manifest_path.read_text(encoding="utf-8"))
            if cached.get("archive_sha256") == archive_sha:
                cached["cached"] = True
                return _finalize(cached, store=store, tool_name="archive_extract")
        except Exception:
            pass
    if path.stat().st_size > MAX_ARTIFACT_BYTES:
        return _error(1, f"artifact_too_large: archive exceeds {MAX_ARTIFACT_BYTES} bytes.")
    extracted, u_err = _safe_unpack_archive(path, dest)
    if u_err:
        return _error(126, u_err)
    extracted = extracted[:max_files]
    pattern = _flag_regex(scope)
    files: list[dict[str, Any]] = []
    flags: list[str] = []
    nested: list[dict[str, Any]] = []
    for rel in extracted:
        p = (dest / rel).resolve()
        if not p.is_file():
            continue
        raw = p.read_bytes()
        magic = _detect_magic(raw[:2048])
        is_text, text = _safe_text(raw)
        entry: dict[str, Any] = {
            "rel_path": f"work/{dest_sub}/{rel}",
            "size_bytes": len(raw),
            "magic": magic,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "is_text": is_text,
        }
        if is_text:
            entry["text_excerpt"] = text[:2048]
            flags.extend(_scan_flags(text, pattern))
        files.append(entry)
        if magic in ("ZIP archive", "GZIP archive", "TAR archive", "7z archive", "XZ archive"):
            nested.append({"rel_path": entry["rel_path"], "sha256": entry["sha256"], "magic": magic})
    payload = {
        "ok": True,
        "archive_sha256": archive_sha,
        "archive_rel_path": info.get("saved_rel_path", _rel_from_sandbox(sandbox_root, path, proposal.task_id)),
        "extracted_to": f"work/{dest_sub}",
        "files": files,
        "count": len(files),
        "nested_archives": nested,
        "truncated": len(extracted) >= max_files,
    }
    try:
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        manifest = dict(payload)
        manifest["archive_sha256"] = archive_sha
        manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, sort_keys=True), encoding="utf-8")
        if evidence_store is not None:
            payload["manifest_evidence_hash"] = evidence_store.put_json(
                task_id=proposal.task_id,
                obj=manifest,
                source="archive_extract:manifest",
                metadata={"archive_sha256": archive_sha, "extracted_to": f"work/{dest_sub}"},
            )
    except Exception:
        pass
    if audit_out is not None:
        audit_out["extracted_files"] = len(files)
    return _finalize(payload, store=store, tool_name="archive_extract", flags=flags)


# ---------------------------------------------------------------------------
# Tool 3: sqlite_query
# ---------------------------------------------------------------------------


def _strip_sql_literals(sql: str) -> str:
    out: list[str] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch in ("'", '"', "`"):
            quote = ch
            i += 1
            while i < n:
                if sql[i] == quote:
                    if i + 1 < n and sql[i + 1] == quote:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            out.append(" ")
            continue
        if sql.startswith("--", i):
            j = sql.find("\n", i)
            i = n if j < 0 else j + 1
            out.append(" ")
            continue
        if sql.startswith("/*", i):
            j = sql.find("*/", i + 2)
            i = n if j < 0 else j + 2
            out.append(" ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _validate_select_sql(sql: str) -> tuple[bool, str]:
    raw = (sql or "").strip()
    if not raw:
        return False, "sql is required for operation='query'."
    if len(raw) > 8192:
        return False, "sql is too long (max 8192 chars)."
    stripped = _strip_sql_literals(raw).strip()
    if not _SQL_FIRST_KEYWORD.match(stripped):
        return False, "Only read-only SELECT/WITH/EXPLAIN statements are allowed."
    if ";" in stripped.rstrip().rstrip(";"):
        return False, "Multiple SQL statements are not allowed."
    if _SQL_FORBIDDEN.search(stripped):
        return False, "SQL contains a forbidden keyword (write/attach/pragma/extension)."
    return True, ""


def _decode_cell(value: Any, max_chars: int) -> Any:
    if value is None or isinstance(value, (int, float)):
        return value
    if isinstance(value, bytes):
        return {_BYTES_CELL: value[:max_chars].hex()}
    text = str(value)
    return text[:max_chars] + ("…" if len(text) > max_chars else "")


def _open_sqlite_readonly(path: Path) -> sqlite3.Connection:
    uri = f"file:{urllib.parse.quote(str(path.resolve()))}?mode=ro&immutable=1"
    con = sqlite3.connect(uri, uri=True, timeout=2.0)
    try:
        con.execute("PRAGMA query_only=ON")
    except sqlite3.Error:
        pass
    try:
        if hasattr(sqlite3, "SQLITE_DBCONFIG_DEFENSIVE"):
            con.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)  # type: ignore[attr-defined]
    except Exception:
        pass
    try:
        con.execute("PRAGMA trusted_schema=OFF")
    except sqlite3.Error:
        pass
    return con


def _quote_ident(name: str) -> str:
    return '"' + str(name).replace('"', '""') + '"'


def run_sqlite_query(
    proposal: ActionProposal,
    scope: ScopePolicy,
    sandbox_root: Path,
    *,
    evidence_store: Any = None,
    fetch_bytes: Callable[..., Any] | None = None,
    store: Any = None,
    audit_out: dict[str, Any] | None = None,
    action_id: str = "",
) -> tuple[int, str, str]:
    params = dict(proposal.params or {})
    operation = str(params.get("operation") or "schema").strip().lower()
    if operation not in ("schema", "tables", "query", "table_rows"):
        return _error(2, "operation must be one of schema|tables|query|table_rows.")
    path, info, err = _resolve_source_file(
        proposal=proposal,
        scope=scope,
        sandbox_root=sandbox_root,
        params=params,
        evidence_store=evidence_store,
        fetch_bytes=fetch_bytes,
        audit_out=audit_out,
        store=store,
        action_id=action_id,
    )
    if path is None:
        code = 126 if ("Blocked" in err or "traversal" in err.lower()) else 1
        return _error(code, err)
    head = path.read_bytes()[:16]
    if not head.startswith(b"SQLite format 3\x00"):
        return _error(3, "not_a_sqlite_file: file does not start with the SQLite header.")
    size = path.stat().st_size
    if size > MAX_SQLITE_BYTES:
        return _error(1, f"artifact_too_large: sqlite db exceeds {MAX_SQLITE_BYTES} bytes.")
    try:
        max_rows = max(1, min(int(params.get("max_rows") or 100), MAX_SQLITE_ROWS))
        max_cell = max(64, min(int(params.get("max_cell_chars") or 2048), MAX_CELL_CHARS))
        timeout = max(0.5, min(float(params.get("timeout_sec") or MAX_SQLITE_TIME_SEC), MAX_SQLITE_TIME_SEC))
    except (TypeError, ValueError):
        return _error(2, "max_rows/max_cell_chars/timeout_sec must be numeric.")
    pattern = _flag_regex(scope)
    flags: list[str] = []
    deadline = time.monotonic() + timeout
    db_sha = str(info.get("sha256") or hashlib.sha256(path.read_bytes()).hexdigest())
    payload: dict[str, Any] = {
        "ok": True,
        "database_sha256": db_sha,
        "database_rel_path": info.get("saved_rel_path", _rel_from_sandbox(sandbox_root, path, proposal.task_id)),
        "operation": operation,
        "size_bytes": size,
    }
    con = _open_sqlite_readonly(path)
    try:
        if operation in ("schema", "tables"):
            summary = _sqlite_table_summary(path, deadline=deadline, pattern=pattern)
            payload["tables"] = summary["tables"]
            payload["table_count"] = summary["table_count"]
            payload["truncated"] = bool(summary["truncated"])
            flags.extend(_scan_flags(json.dumps(summary, ensure_ascii=False), pattern))
            if operation == "schema":
                try:
                    schema_rows = con.execute(
                        "SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' "
                        "ORDER BY name LIMIT 50"
                    ).fetchall()
                    payload["schema"] = [
                        {"name": str(r[0]), "sql": str(r[1] or "")[:2048]} for r in schema_rows
                    ]
                    flags.extend(_scan_flags(json.dumps(payload["schema"], ensure_ascii=False), pattern))
                except sqlite3.Error:
                    pass
        else:
            if operation == "query":
                sql = str(params.get("sql") or "")
                ok, reason = _validate_select_sql(sql)
                if not ok:
                    return _error(2, reason)
                sql_params = params.get("sql_params") or []
                if not isinstance(sql_params, list):
                    return _error(2, "sql_params must be a list.")
            else:  # table_rows
                table = str(params.get("table") or "").strip()
                if not re.fullmatch(r"[A-Za-z0-9_]+", table):
                    return _error(2, "table must match [A-Za-z0-9_]+.")
                sql = f"SELECT * FROM {_quote_ident(table)} LIMIT ?"
                sql_params = [max_rows + 1]

            def _authorizer(action: int, arg1: str | None, arg2: str | None, dbname: str | None, trigger: str | None) -> int:
                allowed = {
                    sqlite3.SQLITE_SELECT,
                    sqlite3.SQLITE_READ,
                    sqlite3.SQLITE_FUNCTION,
                }
                if hasattr(sqlite3, "SQLITE_RECURSIVE"):
                    allowed.add(sqlite3.SQLITE_RECURSIVE)  # type: ignore[attr-defined]
                return sqlite3.SQLITE_OK if action in allowed else sqlite3.SQLITE_DENY

            con.set_authorizer(_authorizer)

            def _progress() -> int:
                return 1 if time.monotonic() > deadline else 0

            con.set_progress_handler(_progress, 1000)
            try:
                cur = con.execute(sql, sql_params)
                columns = [str(d[0]) for d in (cur.description or [])]
                rows_raw = cur.fetchmany(max_rows + 1)
            except sqlite3.OperationalError as exc:
                if "interrupted" in str(exc).lower() or time.monotonic() > deadline:
                    return _error(124, "sqlite query timed out.")
                return _error(2, f"SQLite query error: {exc}")
            except sqlite3.DatabaseError as exc:
                return _error(2, f"SQLite query rejected: {exc}")
            truncated = len(rows_raw) > max_rows
            rows = [
                [_decode_cell(v, max_cell) for v in row] for row in rows_raw[:max_rows]
            ]
            payload["columns"] = columns
            payload["rows"] = rows
            payload["row_count"] = len(rows)
            payload["truncated"] = truncated
            flags.extend(_scan_flags(json.dumps(rows, ensure_ascii=False, default=str), pattern))
        if audit_out is not None:
            audit_out["rows"] = int(payload.get("row_count") or 0)
        return _finalize(payload, store=store, tool_name="sqlite_query", flags=flags)
    except sqlite3.DatabaseError as exc:
        return _error(2, f"SQLite open/query failed: {exc}")
    finally:
        try:
            con.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Tool 4: hash_crack
# ---------------------------------------------------------------------------

_HASH_REGEX = re.compile(
    r"(?P<bcrypt>\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53})"
    r"|(?P<md5>[a-fA-F0-9]{32})"
    r"|(?P<sha1>[a-fA-F0-9]{40})"
    r"|(?P<sha256>[a-fA-F0-9]{64})"
    r"|(?P<sha512>[a-fA-F0-9]{128})"
)


def _detect_hash_algorithm(value: str, algorithms: list[str] | None = None) -> str:
    v = str(value or "").strip()
    if algorithms:
        for algo in algorithms:
            if str(algo).lower() in ("bcrypt", "md5", "sha1", "sha256", "sha512", "ntlm"):
                return str(algo).lower()
    if v.startswith("$2"):
        return "bcrypt"
    if len(v) == 32 and re.fullmatch(r"[a-fA-F0-9]{32}", v):
        return "md5"
    if len(v) == 40 and re.fullmatch(r"[a-fA-F0-9]{40}", v):
        return "sha1"
    if len(v) == 64 and re.fullmatch(r"[a-fA-F0-9]{64}", v):
        return "sha256"
    if len(v) == 128 and re.fullmatch(r"[a-fA-F0-9]{128}", v):
        return "sha512"
    return ""


def _hash_matches(algorithm: str, candidate: str, target: str) -> bool:
    if algorithm == "bcrypt":
        try:
            import bcrypt  # optional dependency
        except Exception:
            return False
        try:
            return bool(bcrypt.checkpw(candidate.encode("utf-8"), target.encode("utf-8")))
        except Exception:
            return False
    if algorithm == "ntlm":
        try:
            import hashlib as _h

            md4 = _h.new("md4")
            md4.update(candidate.encode("utf-16-le"))
            return md4.hexdigest() == target.lower()
        except Exception:
            return False
    try:
        digest = hashlib.new(algorithm, candidate.encode("utf-8")).hexdigest()
    except (ValueError, TypeError):
        return False
    return digest == target.lower()


def _extract_candidate_tokens(text: str, limit: int = 500) -> list[str]:
    out = [
        m.group(0)
        for m in re.finditer(r"[A-Za-z0-9_@#$%^&*!?.\-]{1,64}", text or "")
    ]
    seen: dict[str, None] = {}
    for tok in out:
        if 1 <= len(tok) <= 64 and tok not in seen:
            seen[tok] = None
        if len(seen) >= limit:
            break
    return list(seen)


def run_hash_crack(
    proposal: ActionProposal,
    scope: ScopePolicy,
    sandbox_root: Path,
    *,
    evidence_store: Any = None,
    store: Any = None,
    audit_out: dict[str, Any] | None = None,
    action_id: str = "",
) -> tuple[int, str, str]:
    params = dict(proposal.params or {})
    started_at = time.monotonic()
    hashes: list[str] = []
    raw_hashes = params.get("hashes")
    if isinstance(raw_hashes, str):
        found = [m.group(0) for m in _HASH_REGEX.finditer(raw_hashes)]
        hashes.extend(found or [raw_hashes])
    elif isinstance(raw_hashes, list):
        hashes.extend(str(h) for h in raw_hashes if str(h).strip())
    if params.get("text"):
        hashes.extend(m.group(0) for m in _HASH_REGEX.finditer(str(params["text"])))
    evidence_texts: list[str] = []
    source_hashes = params.get("source_evidence_hashes") or []
    if isinstance(source_hashes, str):
        source_hashes = [source_hashes]
    if evidence_store is not None and isinstance(source_hashes, list):
        for sha in source_hashes:
            text = evidence_store.get_text(str(sha))
            if text:
                evidence_texts.append(text)
                hashes.extend(m.group(0) for m in _HASH_REGEX.finditer(text))
    hashes = list(dict.fromkeys(h.strip() for h in hashes if str(h).strip()))
    if not hashes:
        return _error(2, "hash_crack requires at least one hash (hashes/source_evidence_hashes/text).")
    if len(hashes) > 50:
        hashes = hashes[:50]
    algorithms = params.get("algorithms") if isinstance(params.get("algorithms"), list) else None

    candidates: list[str] = []
    raw_candidates = params.get("candidates")
    if isinstance(raw_candidates, list):
        candidates.extend(str(c) for c in raw_candidates if str(c))
    elif isinstance(raw_candidates, str):
        candidates.append(raw_candidates)
    candidate_evidence = params.get("candidate_source_evidence_hashes") or []
    if isinstance(candidate_evidence, str):
        candidate_evidence = [candidate_evidence]
    if isinstance(candidate_evidence, list):
        for sha in candidate_evidence:
            if evidence_store is not None:
                text = evidence_store.get_text(str(sha))
                if text:
                    evidence_texts.append(text)
    for text in evidence_texts:
        candidates.extend(_extract_candidate_tokens(text))
    wordlist_rel = str(params.get("wordlist_rel_path") or "").strip()
    if wordlist_rel:
        wpath, w_err = _resolve_task_file(sandbox_root, proposal.task_id, wordlist_rel)
        if wpath is None:
            return _error(126, w_err)
        if wpath.stat().st_size > 1024 * 1024:
            return _error(1, "wordlist too large (max 1 MiB).")
        try:
            lines = wpath.read_text(encoding="utf-8", errors="replace").splitlines()[:5000]
        except OSError as exc:
            return _error(1, f"Cannot read wordlist: {exc}")
        candidates.extend(ln.strip() for ln in lines if ln.strip())
    try:
        max_candidates = max(1, min(int(params.get("max_candidates") or 2000), MAX_HASH_CANDIDATES))
        max_seconds = max(1, min(int(params.get("max_seconds") or 10), 15))
    except (TypeError, ValueError):
        return _error(2, "max_candidates/max_seconds must be integers.")
    bounded_candidates: list[str] = []
    for c in candidates:
        if 1 <= len(c) <= 128 and c not in bounded_candidates:
            bounded_candidates.append(c)
        if len(bounded_candidates) >= max_candidates:
            break
    candidates = bounded_candidates
    if not candidates:
        return _error(2, "No candidates available (provide candidates/wordlist/evidence tokens).")

    pattern = _flag_regex(scope)
    flags: list[str] = []
    deadline = time.monotonic() + max_seconds
    tried = 0
    matches: list[dict[str, Any]] = []
    unsupported: list[dict[str, str]] = []
    for target in hashes:
        algorithm = _detect_hash_algorithm(target, algorithms)
        if not algorithm:
            unsupported.append({"hash": target[:64], "reason": "unknown hash format"})
            continue
        if algorithm == "bcrypt":
            if len([m for m in matches if True]) >= 20:
                break
            bcrypt_candidates = candidates[:100]
        else:
            bcrypt_candidates = candidates
        matched = False
        for candidate in bcrypt_candidates:
            if time.monotonic() > deadline:
                break
            tried += 1
            if algorithm == "ntlm" and not hasattr(hashlib, "new"):
                unsupported.append({"hash": target[:64], "reason": "md4 unavailable on this platform"})
                break
            if _hash_matches(algorithm, candidate, target):
                matches.append(
                    {
                        "hash": target,
                        "algorithm": algorithm,
                        "candidate": candidate,
                        "candidate_sha256": hashlib.sha256(candidate.encode("utf-8")).hexdigest(),
                    }
                )
                flags.extend(_scan_flags(candidate, pattern))
                matched = True
                break
        if not matched and algorithm == "bcrypt":
            try:
                import bcrypt  # noqa: F401
            except Exception:
                unsupported.append({"hash": target[:64], "reason": "bcrypt module not installed"})
        if time.monotonic() > deadline:
            break
    payload: dict[str, Any] = {
        "ok": True,
        "matches": matches,
        "tried": tried,
        "max_candidates": max_candidates,
        "candidate_count": len(candidates),
        "unsupported": unsupported,
        "elapsed_ms": int(max(0.0, time.monotonic() - started_at) * 1000),
        "timed_out": time.monotonic() > deadline,
    }
    if evidence_store is not None and matches:
        try:
            payload["manifest_evidence_hash"] = evidence_store.put_json(
                task_id=proposal.task_id,
                obj={
                    "matches": [
                        {k: m[k] for k in ("hash", "algorithm", "candidate_sha256")} for m in matches
                    ],
                    "candidate_count": len(candidates),
                },
                source="hash_crack:manifest",
                metadata={"tool": "hash_crack"},
            )
        except Exception:
            pass
    if audit_out is not None:
        audit_out["matches"] = len(matches)
    return _finalize(payload, store=store, tool_name="hash_crack", flags=flags)


# ---------------------------------------------------------------------------
# Tool 5: credential_reuse
# ---------------------------------------------------------------------------


def _credential_headers(
    credential: dict[str, Any],
) -> tuple[dict[str, str], dict[str, str], dict[str, Any]]:
    """Return (headers, cookies, query_extra) for a captured credential."""
    kind = str(credential.get("kind") or "header").strip().lower()
    name = str(credential.get("name") or "").strip()
    value = str(credential.get("value") or "")
    headers: dict[str, str] = {}
    cookies: dict[str, str] = {}
    query: dict[str, Any] = {}
    if kind in ("header", "bearer"):
        hname = name or ("Authorization" if kind == "bearer" else "X-API-Key")
        hval = value if kind != "bearer" or value.lower().startswith("bearer ") else f"Bearer {value}"
        headers[hname] = hval
    elif kind == "cookie":
        cookies[name or "session"] = value
    elif kind == "basic":
        user = str(credential.get("username") or "")
        password = str(credential.get("password") or value or "")
        token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {token}"
    elif kind == "query":
        query[name or "token"] = value
    elif kind == "json":
        query[name or "token"] = value
    else:
        headers[name or "X-API-Key"] = value
    return headers, cookies, query


def _credential_fingerprint(credential: dict[str, Any]) -> str:
    kind = str(credential.get("kind") or "header").strip().lower()
    name = str(credential.get("name") or "").strip()
    value = str(
        credential.get("value")
        or credential.get("password")
        or f"{credential.get('username', '')}:{credential.get('password', '')}"
    )
    return hashlib.sha256(f"{kind}|{name}|{value}".encode("utf-8")).hexdigest()[:16]


def run_credential_reuse(
    proposal: ActionProposal,
    scope: ScopePolicy,
    sandbox_root: Path,
    *,
    evidence_store: Any = None,
    fetch_bytes: Callable[..., Any] | None = None,
    store: Any = None,
    audit_out: dict[str, Any] | None = None,
    action_id: str = "",
) -> tuple[int, str, str]:
    params = dict(proposal.params or {})
    credential = params.get("credential")
    if not isinstance(credential, dict) or not credential:
        return _error(2, "credential_reuse requires a 'credential' object.")
    source_hashes = params.get("source_evidence_hashes") or []
    if isinstance(source_hashes, str):
        source_hashes = [source_hashes]
    if not isinstance(source_hashes, list) or not source_hashes:
        return _error(2, "credential_reuse requires source_evidence_hashes (provenance).")
    if store is None:
        return _error(3, "StateStore is required for the credential reuse ledger.")
    if fetch_bytes is None:
        return _error(3, "HTTP fetch is not available on this channel.")
    verified_refs: list[str] = []
    for sha in source_hashes:
        row = store.fetchone("SELECT sha256 FROM evidence WHERE sha256 = ?", (str(sha),))
        if row is None:
            return _error(2, f"source_evidence_hash not found in evidence store: {str(sha)[:16]}")
        verified_refs.append(str(sha))
    probes = params.get("probes")
    if not isinstance(probes, list) or not probes:
        return _error(2, "credential_reuse requires a non-empty 'probes' list (method/path).")
    if len(probes) > MAX_CREDENTIAL_PROBES:
        return _error(2, f"At most {MAX_CREDENTIAL_PROBES} probes are allowed per action.")
    fingerprint = _credential_fingerprint(credential)
    target_key = f"{proposal.target}:{proposal.port or ''}"
    principal = f"reuse:{fingerprint}"
    row = store.fetchone(
        "SELECT attempt_count FROM credential_attempt_ledger "
        "WHERE task_id = ? AND principal = ? AND target_key = ?",
        (proposal.task_id, principal, target_key),
    )
    used = int(row["attempt_count"]) if row else 0
    try:
        max_attempts = max(1, min(int(params.get("max_attempts") or MAX_CREDENTIAL_PROBES), MAX_CREDENTIAL_PROBES))
    except (TypeError, ValueError):
        max_attempts = MAX_CREDENTIAL_PROBES
    remaining = max(0, max_attempts - used)
    if remaining <= 0:
        return _error(
            126,
            f"credential_reuse quota exhausted for fingerprint {fingerprint} on {target_key} "
            f"({used}/{max_attempts}).",
            attempts_remaining=0,
        )
    headers_extra, cookies_extra, query_extra = _credential_headers(credential)
    pattern = _flag_regex(scope)
    flags: list[str] = []
    results: list[dict[str, Any]] = []
    executed = 0
    for probe in probes[:remaining]:
        if not isinstance(probe, dict):
            continue
        path = str(probe.get("path") or "/")
        req_params: dict[str, Any] = {
            "path": path,
            "method": str(probe.get("method") or "GET").upper(),
            "headers": {**dict(probe.get("headers") or {}), **headers_extra},
            "cookies": {**dict(probe.get("cookies") or {}), **cookies_extra},
        }
        query = dict(probe.get("query") or {})
        query.update({k: v for k, v in query_extra.items() if k not in query})
        if query:
            req_params["query"] = query
        for key in ("form", "json", "body"):
            if key in probe:
                req_params[key] = probe[key]
        url, _ = build_target_url(proposal.target, proposal.port, req_params)
        ok_url, why = validate_fetch_url(url, proposal.target, proposal.port, scope)
        if not ok_url:
            results.append({"path": path, "error": f"blocked: {why}"})
            continue
        data, ctype = _build_request_data(req_params)
        req_headers = {str(k): str(v) for k, v in req_params["headers"].items()}
        if ctype and not any(k.lower() == "content-type" for k in req_headers):
            req_headers["Content-Type"] = ctype
        try:
            status_code, fetch_err, resp_headers, raw, _final = fetch_bytes(
                task_id=proposal.task_id,
                url=url,
                method=str(req_params["method"]),
                headers=req_headers,
                cookies=dict(req_params.get("cookies") or {}),
                data=data,
                timeout=float(proposal.timeout_sec or 30.0),
                max_bytes=2 * 1024 * 1024,
                follow_redirects=False,
            )
        except TimeoutError:
            raise
        executed += 1
        content_type = ""
        for key, value in (resp_headers or {}).items():
            if str(key).lower() == "content-type":
                content_type = str(value)
                break
        body_preview = decode_http_body((raw or b"")[:4096], resp_headers or {})
        hdrs_subset = {
            str(k): str(v)
            for k, v in (resp_headers or {}).items()
            if str(k).lower() in ("server", "content-type", "location", "set-cookie", "www-authenticate")
        }
        results.append(
            {
                "path": path,
                "status_code": status_code,
                "content_type": content_type,
                "body_preview": body_preview,
                "headers_subset": hdrs_subset,
                "error": fetch_err or "",
            }
        )
        flags.extend(_scan_flags(body_preview, pattern))
    if executed:
        now = utc_now_iso()
        with store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO credential_attempt_ledger
                (ledger_id, task_id, principal, target_key, attempt_count, mode, last_attempt_at)
                VALUES (?, ?, ?, ?, ?, 'captured', ?)
                ON CONFLICT(task_id, principal, target_key) DO UPDATE SET
                    attempt_count = attempt_count + excluded.attempt_count,
                    last_attempt_at = excluded.last_attempt_at
                """,
                (f"reuse_{fingerprint}_{int(time.time() * 1000)}", proposal.task_id, principal, target_key, executed, now),
            )
    payload = {
        "ok": True,
        "credential_fingerprint": fingerprint,
        "credential_kind": str(credential.get("kind") or "header"),
        "credential_name": str(credential.get("name") or ""),
        "probes": results,
        "attempts_used": executed,
        "attempts_remaining": max(0, remaining - executed),
        "source_evidence_hashes": verified_refs,
    }
    baseline = params.get("baseline_probe")
    if isinstance(baseline, dict):
        payload["baseline_probe"] = {"path": str(baseline.get("path") or "/"), "available": True}
    if audit_out is not None:
        audit_out["requests"] = len(results)
    return _finalize(payload, store=store, tool_name="credential_reuse", flags=flags)


# ---------------------------------------------------------------------------
# Tool 6: upload_exec
# ---------------------------------------------------------------------------


def _resolve_upload_payload(
    params: dict[str, Any],
    *,
    task_id: str,
    sandbox_root: Path,
    evidence_store: Any,
    script_vcs: Any,
    audit_out: dict[str, Any] | None,
) -> tuple[bytes | None, str, str, str]:
    """Return (payload_bytes, filename, content_type, error)."""
    payload_spec = params.get("payload")
    if not isinstance(payload_spec, dict) or not payload_spec:
        return None, "", "", "upload_exec requires a 'payload' object."
    kind = str(payload_spec.get("kind") or "script").strip().lower()
    if kind == "script":
        script_rel = str(payload_spec.get("script_rel_path") or "").strip()
        if not script_rel:
            return None, "", "", "payload.kind=script requires script_rel_path."
        if script_vcs is not None:
            ver = script_vcs.verify_script_for_execution(
                task_id=task_id,
                script_arg=script_rel,
                expected_sha256=str(payload_spec.get("sha256") or ""),
            )
            if not ver.get("verified"):
                return None, "", "", str(ver.get("reason") or "script verification failed")
            path = Path(str(ver["abs_path"]))
            raw = path.read_bytes()
            return (
                raw,
                safe_artifact_filename(path.name, "payload.bin"),
                "",
                "",
            )
        path, err = _resolve_task_file(sandbox_root, task_id, script_rel, allow_scripts=True)
        if path is None:
            return None, "", "", err
        return path.read_bytes(), safe_artifact_filename(path.name, "payload.bin"), "", ""
    if kind in ("artifact", "evidence"):
        path: Path | None = None
        if payload_spec.get("sha256"):
            path = _find_artifact_by_sha(sandbox_root, task_id, str(payload_spec["sha256"]))
            if path is None and evidence_store is not None:
                raw = evidence_store.get_bytes(str(payload_spec["sha256"]))
                if raw:
                    info, err = _write_raw_artifact(
                        task_id=task_id,
                        sandbox_root=sandbox_root,
                        evidence_store=evidence_store,
                        raw=raw,
                        source_url=f"evidence://{str(payload_spec['sha256'])[:16]}",
                        content_type="application/octet-stream",
                        status_code=0,
                        save_name="payload.bin",
                        audit_out=audit_out,
                    )
                    if info is None:
                        return None, "", "", err
                    path = Path(info["saved_abs_path"])
            if path is None:
                return None, "", "", "artifact payload sha256 not found in task workspace/evidence."
        elif payload_spec.get("rel_path"):
            path, err = _resolve_task_file(
                sandbox_root, task_id, str(payload_spec["rel_path"]), allow_attachments=True
            )
            if path is None:
                return None, "", "", err
        else:
            return None, "", "", "payload requires sha256 or rel_path."
        name = str(payload_spec.get("filename") or path.name)
        return path.read_bytes(), safe_artifact_filename(name, "payload.bin"), "", ""
    if kind == "inline":
        if payload_spec.get("content_b64"):
            try:
                raw = base64.b64decode(str(payload_spec["content_b64"]))
            except Exception as exc:
                return None, "", "", f"invalid content_b64: {exc}"
        else:
            raw = str(payload_spec.get("content") or "").encode("utf-8")
        if not raw:
            return None, "", "", "payload inline content is empty."
        if len(raw) > MAX_UPLOAD_BYTES:
            return None, "", "", f"payload_too_large: inline payload exceeds {MAX_UPLOAD_BYTES} bytes."
        filename = safe_artifact_filename(
            str(payload_spec.get("filename") or "payload.bin"), "payload.bin"
        )
        if evidence_store is not None:
            try:
                sha = evidence_store.put_bytes(
                    task_id=task_id,
                    content=raw,
                    media_type=str(payload_spec.get("content_type") or "application/octet-stream"),
                    source="upload_exec:inline",
                    metadata={"filename": filename, "size_bytes": len(raw)},
                )
                if audit_out is not None:
                    audit_out.setdefault("artifacts", []).append(
                        _artifact_audit_entry(sha, len(raw), "application/octet-stream", "", "upload_exec:inline")
                    )
            except Exception:
                pass
        return raw, filename, str(payload_spec.get("content_type") or ""), ""
    return None, "", "", f"Unsupported payload.kind '{kind}' (script|artifact|evidence|inline)."


def run_upload_exec(
    proposal: ActionProposal,
    scope: ScopePolicy,
    sandbox_root: Path,
    *,
    evidence_store: Any = None,
    fetch_bytes: Callable[..., Any] | None = None,
    store: Any = None,
    script_vcs: Any = None,
    audit_out: dict[str, Any] | None = None,
    action_id: str = "",
) -> tuple[int, str, str]:
    params = dict(proposal.params or {})
    if fetch_bytes is None:
        return _error(3, "HTTP fetch is not available on this channel.")
    raw, filename, forced_ctype, err = _resolve_upload_payload(
        params,
        task_id=proposal.task_id,
        sandbox_root=sandbox_root,
        evidence_store=evidence_store,
        script_vcs=script_vcs,
        audit_out=audit_out,
    )
    if raw is None:
        return _error(2, err)
    if len(raw) > MAX_UPLOAD_BYTES:
        return _error(1, f"payload_too_large: upload payload exceeds {MAX_UPLOAD_BYTES} bytes.")
    payload_sha = hashlib.sha256(raw).hexdigest()
    upload = params.get("upload")
    if not isinstance(upload, dict) or not upload.get("path"):
        return _error(2, "upload_exec requires upload.path.")
    upload_path = str(upload["path"])
    upload_params: dict[str, Any] = {
        "path": upload_path,
        "method": "POST",
    }
    for key in ("query", "form", "headers", "cookies"):
        if key in upload:
            upload_params[key] = upload[key]
    url, _ = build_target_url(proposal.target, proposal.port, upload_params)
    ok_url, why = validate_fetch_url(url, proposal.target, proposal.port, scope)
    if not ok_url:
        return _error(126, f"Blocked upload URL: {why}")
    content_type = forced_ctype or str(upload.get("content_type") or "")
    if not content_type:
        magic = _detect_magic(raw[:2048])
        content_type = "application/x-php" if magic == "UTF-8 text / source" and filename.endswith((".php", ".phtml")) else "application/octet-stream"
    files = [
        {
            "field": str(upload.get("field") or "file"),
            "filename": safe_artifact_filename(str(upload.get("filename") or filename), filename),
            "content_b64": base64.b64encode(raw).decode("ascii"),
            "content_type": content_type,
        }
    ]
    data, mp_ctype = build_multipart_body(dict(upload.get("form") or {}), files)
    req_headers = {str(k): str(v) for k, v in dict(upload.get("headers") or {}).items()}
    req_headers["Content-Type"] = mp_ctype
    try:
        status_code, fetch_err, resp_headers, resp_raw, _final = fetch_bytes(
            task_id=proposal.task_id,
            url=url,
            method="POST",
            headers=req_headers,
            cookies=dict(upload.get("cookies") or {}),
            data=data,
            timeout=float(proposal.timeout_sec or 30.0),
            max_bytes=2 * 1024 * 1024,
            follow_redirects=False,
        )
    except TimeoutError:
        raise
    if fetch_err:
        return _error(1, f"upload failed: {fetch_err}")
    resp_text = decode_http_body(resp_raw or b"", resp_headers or {})
    pattern = _flag_regex(scope)
    flags = _scan_flags(resp_text, pattern)
    detected: list[str] = []
    for m in re.finditer(r"""["'](/?[A-Za-z0-9_./%\-]+\.[A-Za-z0-9]{1,8})["']""", resp_text or ""):
        cand = m.group(1)
        if cand not in detected:
            detected.append(cand)
    payload: dict[str, Any] = {
        "ok": True,
        "payload_sha256": payload_sha,
        "payload_filename": filename,
        "payload_size_bytes": len(raw),
        "upload": {
            "path": upload_path,
            "status_code": status_code,
            "detected_urls": detected[:20],
            "body_preview": resp_text[:4096],
            "headers_subset": {
                str(k): str(v)
                for k, v in (resp_headers or {}).items()
                if str(k).lower() in ("server", "content-type", "location", "set-cookie")
            },
        },
        "invocations": [],
    }
    invoke_spec = params.get("invoke")
    if isinstance(invoke_spec, list):
        for inv in invoke_spec[:MAX_UPLOAD_INVOKES]:
            if not isinstance(inv, dict) or not inv.get("path"):
                continue
            inv_params: dict[str, Any] = {
                "path": str(inv["path"]),
                "method": str(inv.get("method") or "GET").upper(),
            }
            for key in ("query", "form", "json", "headers", "cookies", "body"):
                if key in inv:
                    inv_params[key] = inv[key]
            inv_url, _ = build_target_url(proposal.target, proposal.port, inv_params)
            ok_inv, why_inv = validate_fetch_url(inv_url, proposal.target, proposal.port, scope)
            if not ok_inv:
                payload["invocations"].append({"path": inv_params["path"], "error": f"blocked: {why_inv}"})
                continue
            inv_data, inv_ctype = _build_request_data(inv_params)
            inv_headers = {
                **{str(k): str(v) for k, v in dict(upload.get("headers") or {}).items()},
                **{str(k): str(v) for k, v in dict(inv.get("headers") or {}).items()},
            }
            if inv_ctype and not any(k.lower() == "content-type" for k in inv_headers):
                inv_headers["Content-Type"] = inv_ctype
            try:
                inv_status, inv_err, inv_headers_resp, inv_raw, _ = fetch_bytes(
                    task_id=proposal.task_id,
                    url=inv_url,
                    method=str(inv_params["method"]),
                    headers=inv_headers,
                    cookies=dict(inv_params.get("cookies") or {}),
                    data=inv_data,
                    timeout=float(proposal.timeout_sec or 30.0),
                    max_bytes=2 * 1024 * 1024,
                    follow_redirects=False,
                )
            except TimeoutError:
                raise
            inv_text = decode_http_body(inv_raw or b"", inv_headers_resp or {})
            payload["invocations"].append(
                {
                    "path": inv_params["path"],
                    "method": inv_params["method"],
                    "status_code": inv_status,
                    "body_preview": inv_text[:4096],
                    "error": inv_err or "",
                }
            )
            flags.extend(_scan_flags(inv_text, pattern))
    if audit_out is not None:
        audit_out["uploads"] = 1
        audit_out["invocations"] = len(payload["invocations"])
    return _finalize(payload, store=store, tool_name="upload_exec", flags=flags)
