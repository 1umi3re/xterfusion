"""Managed sandbox script storage with Git version control, SHA-256 lineage, and inline-execution guard."""

from __future__ import annotations

from dataclasses import dataclass
import difflib
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
from typing import Any

from xterfusion.models import new_id, utc_now_iso
from xterfusion.storage.db import StateStore
from xterfusion.storage.evidence import EvidenceStore


INTERPRETER_BINARIES = {
    "python",
    "python3",
    "python3.11",
    "python3.12",
    "python3.13",
    "python3.14",
    "node",
    "nodejs",
    "bash",
    "sh",
    "zsh",
    "dash",
    "perl",
    "ruby",
    "php",
    "lua",
    "pwsh",
    "powershell",
}

FORBIDDEN_INLINE_FLAGS = {
    "-c",
    "-e",
    "--eval",
    "-p",
    "--print",
    "-r",
    "-s",
    "-x",
    "-",
}

LANGUAGE_EXTENSIONS: dict[str, tuple[str, ...]] = {
    "python": (".py",),
    "node": (".js", ".mjs", ".cjs"),
    "sh": (".sh",),
    "gdb": (".gdb",),
    "c": (".c",),
}

ALLOWED_SCRIPT_EXTENSIONS = {".py", ".js", ".mjs", ".cjs", ".sh", ".gdb", ".c"}

# Static patterns that are never allowed in sandbox scripts
DANGEROUS_SCRIPT_PATTERNS = [
    (r"(?i)\brm\s+-rf\s+/", "Destructive root filesystem deletion pattern detected"),
    (r"(?i)\b(mkfs|dd\s+if=/dev/zero|shutdown\s+-h|reboot)\b", "Destructive system command detected"),
]

DANGEROUS_GDB_SCRIPT_PATTERNS = [
    (r"(?im)^\s*(shell|!)\b", "Forbidden GDB shell escape pattern detected"),
]


def check_forbidden_inline_execution(argv: list[str]) -> tuple[bool, str]:
    """
    Deterministically reject any attempt to indirectly execute code via bash/python/node inline flags.
    Returns (allowed, reason).
    """
    if not argv:
        return False, "Empty command argv."

    binary = Path(str(argv[0])).name.lower()
    args = [str(a) for a in argv[1:]]
    full_cmd = " ".join(str(a) for a in argv)

    # 1. Shell wrappers (bash/sh/zsh) must never invoke inline code or indirectly spawn interpreters
    if binary in ("bash", "sh", "zsh", "dash"):
        for tok in args:
            if tok in FORBIDDEN_INLINE_FLAGS or tok.startswith("-c") or tok == "--command":
                return (
                    False,
                    f"禁止通过 {binary} {tok} 内联/间接执行代码，必须先使用 sandbox_write_script 将脚本写入受控文件并纳入版本控制后再执行。",
                )
        # Also block passing another interpreter via shell
        if args:
            first_arg_bin = Path(args[0]).name.lower()
            if first_arg_bin in INTERPRETER_BINARIES:
                return (
                    False,
                    f"禁止通过 {binary} 间接调用解释器 {first_arg_bin}，请先使用 sandbox_write_script 落盘受控脚本后再直接执行。",
                )

    # 2. Interpreters (python/node/perl/ruby/php) must never use inline code flags (-c / -e / -r / stdin -)
    if binary in INTERPRETER_BINARIES:
        for tok in args:
            if tok in FORBIDDEN_INLINE_FLAGS or tok.startswith(("--eval=", "-c", "-e")):
                # Allow legitimate flag names like --endpoint or --count
                if tok.startswith("--") and not tok.startswith(("--eval", "--print")):
                    continue
                if tok in ("-c", "-e", "-r", "-p", "-s", "-") or tok.startswith(("-c", "-e")) and len(tok) > 2 and not tok.startswith("--"):
                    return (
                        False,
                        f"禁止使用 {binary} {tok} 执行内联代码，必须先调用 sandbox_write_script 将脚本落盘并提交版本控制后再按文件路径执行。",
                    )
        # Disallow `python3 -m ...` ad-hoc execution (except none — scripts must be versioned files)
        if "-m" in args:
            return (
                False,
                f"禁止通过 {binary} -m 绕过脚本文件留痕，请先调用 sandbox_write_script 将脚本落盘并纳入版本控制后再执行。",
            )
        # Interpreter invocation MUST provide a script file path as its first non-flag argument
        script_arg = next((a for a in args if not a.startswith("-")), "")
        if not script_arg:
            return (
                False,
                f"解释器 {binary} 必须指定已通过 sandbox_write_script 纳入版本控制的受控脚本路径，禁止交互式/标准输入执行。",
            )

    # 3. Also detect raw shell eval/subshell patterns embedded in any single argument
    if re.search(r"(?i)(^|\s)(eval|exec)\s+['\"]", full_cmd):
        return (
            False,
            "检测到 eval/exec 内联执行模式，必须使用 sandbox_write_script 写入受控脚本文件并纳入版本控制。",
        )

    return True, "Command passes inline-interpreter policy."


def is_interpreter_command(argv: list[str]) -> bool:
    if not argv:
        return False
    return Path(str(argv[0])).name.lower() in INTERPRETER_BINARIES


def extract_script_argument(argv: list[str]) -> str:
    """Return the script file path argument from an interpreter invocation."""
    for tok in argv[1:]:
        s = str(tok)
        if not s.startswith("-"):
            return s
    return ""


@dataclass
class ScriptCommitResult:
    script_id: str
    task_id: str
    rel_path: str
    abs_path: str
    language: str
    version: int
    sha256: str
    git_commit: str
    evidence_hash: str
    diff_text: str
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "script_id": self.script_id,
            "task_id": self.task_id,
            "rel_path": self.rel_path,
            "abs_path": self.abs_path,
            "language": self.language,
            "version": self.version,
            "sha256": self.sha256,
            "git_commit": self.git_commit,
            "evidence_hash": self.evidence_hash,
            "diff_text": self.diff_text,
            "created_at": self.created_at,
        }


class ScriptVersionStore:
    """
    Manages version-controlled scripts inside <sandbox_root>/scripts/.
    Every write via `sandbox_write_script` is:
      1. Path-confined inside scripts/<task_id>/...
      2. Committed to a real local Git repository with structured commit metadata
      3. Archived in EvidenceStore (SHA-256) and indexed in SQLite sandbox_scripts/sandbox_script_versions
      4. Verified against on-disk SHA-256 before `sandbox_cmd` is allowed to execute it (anti-TOCTOU).
    """

    def __init__(
        self,
        store: StateStore,
        evidence_store: EvidenceStore,
        sandbox_root: str | Path,
    ) -> None:
        self.store = store
        self.evidence = evidence_store
        self.sandbox_root = Path(sandbox_root).resolve()
        self.scripts_root = (self.sandbox_root / "scripts").resolve()
        self.scripts_root.mkdir(parents=True, exist_ok=True)
        self._git_bin = shutil.which("git") or ""
        self._ensure_git_repo()

    def _run_git(self, args: list[str]) -> tuple[int, str, str]:
        if not self._git_bin:
            return 127, "", "git binary not found"
        proc = subprocess.run(
            [self._git_bin, *args],
            cwd=str(self.scripts_root),
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()

    def _ensure_git_repo(self) -> None:
        if not self._git_bin:
            return
        if not (self.scripts_root / ".git").exists():
            self._run_git(["init"])
            self._run_git(["config", "user.name", "XterFusion Sandbox"])
            self._run_git(["config", "user.email", "sandbox@xterfusion.local"])
            self._run_git(["config", "commit.gpgsign", "false"])

    def _normalize_script_rel_path(self, task_id: str, raw_path: str, language: str) -> tuple[str, Path]:
        clean = str(raw_path or "").strip().replace("\\", "/").lstrip("/")
        if not clean:
            raise ValueError("script_path is required.")
        if ".." in Path(clean).parts:
            raise ValueError("Path traversal ('..') is forbidden in script_path.")
        # Strip leading scripts/<task_id>/ if caller already prefixed it
        prefix = f"scripts/{task_id}/"
        if clean.startswith(prefix):
            clean = clean[len(prefix) :]
        elif clean.startswith("scripts/"):
            clean = clean[len("scripts/") :]
        if clean.startswith(f"{task_id}/"):
            clean = clean[len(f"{task_id}/") :]

        lang = language.strip().lower()
        allowed_exts = LANGUAGE_EXTENSIONS.get(lang, tuple(ALLOWED_SCRIPT_EXTENSIONS))
        if not any(clean.lower().endswith(ext) for ext in allowed_exts):
            clean = clean + allowed_exts[0]

        rel_under_scripts = f"{task_id}/{clean}"
        rel_from_sandbox = f"scripts/{rel_under_scripts}"
        target_abs = (self.scripts_root / rel_under_scripts).resolve()
        if not str(target_abs).startswith(str(self.scripts_root)):
            raise ValueError("Resolved script_path escapes scripts_root.")
        return rel_from_sandbox, target_abs

    @staticmethod
    def static_scan_content(content: str, language: str = "") -> tuple[bool, str]:
        for pat, msg in DANGEROUS_SCRIPT_PATTERNS:
            if re.search(pat, content):
                return False, msg
        if language.strip().lower() == "gdb":
            for pat, msg in DANGEROUS_GDB_SCRIPT_PATTERNS:
                if re.search(pat, content):
                    return False, msg
        return True, "Static scan passed."

    def write_and_commit_script(
        self,
        task_id: str,
        worker_id: str,
        intent_id: str,
        script_path: str,
        language: str,
        content: str,
        rationale: str,
        expected_observation: str = "",
        cleanup_plan: str = "",
    ) -> ScriptCommitResult:
        if not content or not content.strip():
            raise ValueError("Script content must not be empty.")
        lang = (language or "python").strip().lower()
        if lang not in LANGUAGE_EXTENSIONS:
            raise ValueError(f"Unsupported script language '{lang}'. Allowed: {sorted(LANGUAGE_EXTENSIONS)}")

        ok_scan, scan_reason = self.static_scan_content(content, language=lang)
        if not ok_scan:
            raise ValueError(f"Script static safety check failed: {scan_reason}")

        rel_from_sandbox, abs_path = self._normalize_script_rel_path(task_id, script_path, lang)
        rel_under_scripts = rel_from_sandbox[len("scripts/") :]
        abs_path.parent.mkdir(parents=True, exist_ok=True)

        prev_content = abs_path.read_text(encoding="utf-8", errors="replace") if abs_path.exists() else ""
        abs_path.write_text(content, encoding="utf-8")

        sha256 = hashlib.sha256(content.encode("utf-8")).hexdigest()
        diff_lines = list(
            difflib.unified_diff(
                prev_content.splitlines(keepends=True),
                content.splitlines(keepends=True),
                fromfile=f"a/{rel_from_sandbox}",
                tofile=f"b/{rel_from_sandbox}",
            )
        )
        diff_text = "".join(diff_lines) if diff_lines else "(no diff / identical content)"

        ev_hash = self.evidence.put_bytes(
            task_id=task_id,
            content=content.encode("utf-8"),
            media_type="text/plain; charset=utf-8",
            source=f"script:{lang}:{rel_from_sandbox}",
            metadata={
                "rel_path": rel_from_sandbox,
                "language": lang,
                "worker_id": worker_id,
                "rationale": rationale,
            },
        )

        # Look up existing script record
        existing = self.store.fetchone(
            "SELECT * FROM sandbox_scripts WHERE task_id = ? AND rel_path = ?",
            (task_id, rel_from_sandbox),
        )
        now = utc_now_iso()
        if existing:
            script_id = existing["script_id"]
            version = int(existing["current_version"]) + 1
        else:
            script_id = new_id("scr")
            version = 1

        # Commit to local Git repository for immutable audit trail
        git_commit = f"nogit_{sha256[:12]}"
        if self._git_bin:
            self._ensure_git_repo()
            self._run_git(["add", rel_under_scripts])
            commit_msg = (
                f"[{task_id}] {rel_from_sandbox} v{version} ({lang}) "
                f"by {worker_id} | sha256={sha256[:12]} | {rationale[:120]}"
            )
            rc, _, _ = self._run_git(["commit", "--allow-empty", "-m", commit_msg])
            if rc == 0:
                rc_rev, head_hash, _ = self._run_git(["rev-parse", "HEAD"])
                if rc_rev == 0 and head_hash:
                    git_commit = head_hash

        version_id = new_id("scv")
        with self.store.transaction() as conn:
            if existing:
                conn.execute(
                    """
                    UPDATE sandbox_scripts
                    SET current_version = ?, latest_sha256 = ?, latest_git_commit = ?,
                        updated_at = ?
                    WHERE script_id = ?
                    """,
                    (version, sha256, git_commit, now, script_id),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO sandbox_scripts
                    (script_id, task_id, rel_path, language, current_version,
                     latest_sha256, latest_git_commit, created_by, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        script_id,
                        task_id,
                        rel_from_sandbox,
                        lang,
                        version,
                        sha256,
                        git_commit,
                        worker_id,
                        now,
                        now,
                    ),
                )
            conn.execute(
                """
                INSERT INTO sandbox_script_versions
                (version_id, script_id, task_id, version, sha256, git_commit,
                 evidence_hash, worker_id, intent_id, rationale,
                 expected_observation, cleanup_plan, content, diff_text, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    version_id,
                    script_id,
                    task_id,
                    version,
                    sha256,
                    git_commit,
                    ev_hash,
                    worker_id,
                    intent_id,
                    rationale,
                    expected_observation,
                    cleanup_plan,
                    content,
                    diff_text,
                    now,
                ),
            )

        self.store.record_audit(
            task_id=task_id,
            actor=worker_id,
            event_type="sandbox_script_committed",
            payload={
                "script_id": script_id,
                "rel_path": rel_from_sandbox,
                "version": version,
                "sha256": sha256,
                "git_commit": git_commit,
                "evidence_hash": ev_hash,
                "rationale": rationale,
            },
        )
        return ScriptCommitResult(
            script_id=script_id,
            task_id=task_id,
            rel_path=rel_from_sandbox,
            abs_path=str(abs_path),
            language=lang,
            version=version,
            sha256=sha256,
            git_commit=git_commit,
            evidence_hash=ev_hash,
            diff_text=diff_text,
            created_at=now,
        )

    def verify_script_for_execution(
        self,
        task_id: str,
        script_arg: str,
        expected_sha256: str = "",
    ) -> dict[str, Any]:
        """Verify script exists in version control and on-disk SHA-256 matches committed revision."""
        raw = str(script_arg or "").strip().replace("\\", "/")
        if not raw:
            return {"verified": False, "reason": "未指定受控脚本路径。"}

        # Resolve relative to sandbox_root
        candidate_abs = (
            Path(raw).resolve()
            if Path(raw).is_absolute()
            else (self.sandbox_root / raw).resolve()
        )
        if not str(candidate_abs).startswith(str(self.scripts_root)):
            return {
                "verified": False,
                "reason": (
                    f"脚本路径 '{script_arg}' 不在受控版本库目录 scripts/ 内，"
                    "禁止执行未经 sandbox_write_script 落盘留痕的脚本。"
                ),
            }
        if not candidate_abs.is_file():
            return {"verified": False, "reason": f"受控脚本文件不存在: {script_arg}"}

        rel_from_sandbox = str(candidate_abs.relative_to(self.sandbox_root)).replace("\\", "/")
        rec = self.store.fetchone(
            "SELECT * FROM sandbox_scripts WHERE task_id = ? AND rel_path = ?",
            (task_id, rel_from_sandbox),
        )
        if rec is None:
            return {
                "verified": False,
                "reason": (
                    f"脚本 '{rel_from_sandbox}' 未在当前任务 ({task_id}) 的版本控制表中注册，"
                    "必须先通过 sandbox_write_script 写入并提交版本控制后再执行。"
                ),
            }

        disk_bytes = candidate_abs.read_bytes()
        disk_sha = hashlib.sha256(disk_bytes).hexdigest()
        committed_sha = str(rec["latest_sha256"])
        if disk_sha != committed_sha:
            return {
                "verified": False,
                "reason": (
                    f"防篡改校验失败 (TOCTOU)：磁盘文件 SHA-256 ({disk_sha[:12]}) "
                    f"与版本库已提交哈希 ({committed_sha[:12]}) 不一致，拒绝执行！"
                ),
            }

        if expected_sha256 and disk_sha != expected_sha256:
            return {
                "verified": False,
                "reason": (
                    f"脚本哈希与请求锁定版本不匹配：expected={expected_sha256[:12]} actual={disk_sha[:12]}。"
                ),
            }

        return {
            "verified": True,
            "script_id": rec["script_id"],
            "rel_path": rel_from_sandbox,
            "abs_path": str(candidate_abs),
            "language": rec["language"],
            "version": int(rec["current_version"]),
            "sha256": disk_sha,
            "git_commit": rec["latest_git_commit"],
            "reason": "Version-controlled script integrity verified.",
        }

    def list_scripts(self, task_id: str | None = None) -> list[dict[str, Any]]:
        if task_id:
            rows = self.store.fetchall(
                "SELECT * FROM sandbox_scripts WHERE task_id = ? ORDER BY updated_at DESC",
                (task_id,),
            )
        else:
            rows = self.store.fetchall("SELECT * FROM sandbox_scripts ORDER BY updated_at DESC")
        for r in rows:
            r["current_version"] = int(r["current_version"])
            latest_ver = self.store.fetchone(
                """
                SELECT rationale, expected_observation, cleanup_plan, evidence_hash
                FROM sandbox_script_versions
                WHERE script_id = ? AND version = ?
                """,
                (r["script_id"], r["current_version"]),
            )
            if latest_ver:
                r["latest_rationale"] = latest_ver["rationale"]
                r["evidence_hash"] = latest_ver["evidence_hash"]
        return rows

    def list_versions(self, script_id: str) -> list[dict[str, Any]]:
        rows = self.store.fetchall(
            """
            SELECT * FROM sandbox_script_versions
            WHERE script_id = ?
            ORDER BY version DESC
            """,
            (script_id,),
        )
        for r in rows:
            r["version"] = int(r["version"])
        return rows
