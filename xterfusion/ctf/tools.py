"""Six controlled, broker-governed CTF tools spanning Web, Pwn, Reverse, Crypto, Forensics, and Misc.

All tools are zero-external-Python-dependency first (Python 3 stdlib + Linux binutils/gdb/openssl),
and automatically leverage enhanced binaries (radare2, tshark, exiftool) when running inside the
hardened `xterfusion-ctf-worker` Docker container.
"""

from __future__ import annotations

import base64
import binascii
import gzip
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import struct
import subprocess
import tarfile
import time
from typing import Any
import urllib.parse
import zipfile
import zlib

from xterfusion.control.scope import ScopeEnforcer, extract_host_port
from xterfusion.models import ActionProposal, ScopePolicy, compile_flag_regex


CTF_LOCAL_WORKSPACE_TOOLS = frozenset(
    {
        "ctf_workspace_inspect",
        "binary_triage",
        "gdb_batch_debug",
        "crypto_helper",
        "forensics_inspect",
        "sandbox_write_script",
        "sandbox_cmd",
    }
)

CTF_TOOL_NAMES = frozenset(
    {
        "ctf_workspace_inspect",
        "binary_triage",
        "gdb_batch_debug",
        "tcp_interactive",
        "crypto_helper",
        "forensics_inspect",
    }
)

MAX_UNPACK_FILES = 500
MAX_UNPACK_BYTES = 256 * 1024 * 1024  # 256 MB anti-zip-bomb ceiling

DANGEROUS_BINARY_SINKS = {
    "gets",
    "strcpy",
    "strcat",
    "sprintf",
    "vsprintf",
    "scanf",
    "__isoc99_scanf",
    "sscanf",
    "read",
    "memcpy",
    "printf",
    "fprintf",
    "snprintf",
    "system",
    "execve",
    "popen",
    "mprotect",
    "dlopen",
    "ptrace",
    "strcmp",
    "strncmp",
    "memcmp",
}

FORBIDDEN_GDB_PATTERNS = [
    re.compile(r"(?im)^\s*(shell|!)\b"),
    re.compile(r"(?i)\bpython\b.*\b(os\.system|subprocess|popen|eval|exec)\b"),
]


# ---------------------------------------------------------------------------
# Workspace Path Resolution Helpers (Strict Jail Inside attachments/ + work/)
# ---------------------------------------------------------------------------


def _task_dirs(sandbox_root: Path, task_id: str) -> tuple[Path, Path]:
    """Return (attachments_dir_ro, work_dir_rw) for a task."""
    data_root = sandbox_root.parent
    attach_dir = (data_root / "attachments" / task_id).resolve()
    work_dir = (sandbox_root / "work" / task_id).resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    return attach_dir, work_dir


def _task_artifact_dir(sandbox_root: Path, task_id: str) -> Path:
    """Return the rw artifact directory for a task (created on demand)."""
    _, work_dir = _task_dirs(sandbox_root, task_id)
    artifacts = (work_dir / "artifacts").resolve()
    artifacts.mkdir(parents=True, exist_ok=True)
    return artifacts


def safe_artifact_filename(name: str, fallback: str = "artifact.bin") -> str:
    """Sanitize a downloaded/written artifact filename (no separators/control chars)."""
    raw = str(name or "").strip().replace("\\", "/")
    raw = raw.rsplit("/", 1)[-1]
    raw = re.sub(r"[\x00-\x1f\x7f]", "", raw)
    raw = re.sub(r"[^A-Za-z0-9._-]+", "_", raw).strip("._-")
    if not raw or raw in (".", ".."):
        raw = fallback
    if len(raw) > 100:
        stem, dot, ext = raw.rpartition(".")
        if dot and len(ext) <= 16:
            raw = stem[: 100 - len(ext) - 1] + "." + ext
        else:
            raw = raw[:100]
    return raw


def _ensure_no_symlink(root: Path, candidate: Path) -> tuple[bool, str]:
    """Reject a candidate path if it (or any component below root) is a symlink."""
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        return False, f"Cannot resolve path: {exc}"
    root_s = str(root.resolve())
    cand_s = str(resolved)
    if not (cand_s == root_s or cand_s.startswith(root_s + os.sep)):
        return False, "Path escapes the task workspace root."
    rel = Path(cand_s).relative_to(root_s)
    cursor = Path(root_s)
    for part in rel.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            return False, f"Symlink path component blocked: {cursor.name}"
    return True, ""


def _resolve_task_file(
    sandbox_root: Path,
    task_id: str,
    rel_path: str,
    *,
    allow_attachments: bool = True,
    allow_scripts: bool = True,
) -> tuple[Path | None, str]:
    """Strictly resolve a task-local file (attachments/work/artifacts/scripts).

    Confinement rules: no absolute paths, no ``..``, resolved path must stay under
    the selected task root, symlink components are rejected, and only regular
    files are accepted.  This is the single path jail used by the artifact tools.
    """
    raw = str(rel_path or "").strip().replace("\\", "/")
    if not raw:
        return None, "rel_path/source path is required."
    if raw.startswith("/") or re.match(r"^[A-Za-z]:/", raw):
        return None, f"Absolute path blocked: {raw}"
    if ".." in Path(raw).parts:
        return None, f"Path traversal blocked: {raw}"

    attach_dir, work_dir = _task_dirs(sandbox_root, task_id)
    scripts_dir = (sandbox_root / "scripts" / task_id).resolve()
    artifacts_dir = (work_dir / "artifacts").resolve()

    candidates: list[tuple[Path, Path]] = []
    if raw.startswith("attachments/"):
        if allow_attachments:
            candidates.append((attach_dir, (attach_dir / raw[len("attachments/") :]).resolve()))
    elif raw.startswith("work/"):
        candidates.append((work_dir, (work_dir / raw[len("work/") :]).resolve()))
    elif raw.startswith("scripts/"):
        if allow_scripts:
            candidates.append((scripts_dir, (scripts_dir / raw[len("scripts/") :]).resolve()))
    elif raw.startswith("artifacts/"):
        candidates.append((artifacts_dir, (artifacts_dir / raw[len("artifacts/") :]).resolve()))
    else:
        if allow_attachments:
            candidates.append((attach_dir, (attach_dir / raw).resolve()))
        candidates.append((work_dir, (work_dir / raw).resolve()))

    for root, cand in candidates:
        if not str(cand).startswith(str(root.resolve()) + os.sep) and cand != root.resolve():
            continue
        ok, reason = _ensure_no_symlink(root, cand)
        if not ok:
            continue
        if cand.is_file():
            return cand, ""
    return None, f"File not found inside task workspace: {raw}"


def _resolve_ctf_file(sandbox_root: Path, task_id: str, rel_path: str) -> tuple[Path | None, str]:
    """Safely resolve a challenge file inside either attachments/<task_id> or sandbox/work/<task_id>."""
    raw = str(rel_path or "").strip().replace("\\", "/")
    if not raw:
        return None, "rel_path is required."
    if ".." in Path(raw).parts or raw.startswith("/"):
        return None, f"Path traversal or absolute path blocked: {raw}"

    attach_dir, work_dir = _task_dirs(sandbox_root, task_id)
    candidates: list[tuple[Path, Path]] = []
    if raw.startswith("attachments/"):
        sub = raw[len("attachments/") :]
        candidates.append((attach_dir, (attach_dir / sub).resolve()))
    elif raw.startswith("work/"):
        sub = raw[len("work/") :]
        candidates.append((work_dir, (work_dir / sub).resolve()))
    else:
        candidates.append((attach_dir, (attach_dir / raw).resolve()))
        candidates.append((work_dir, (work_dir / raw).resolve()))

    for root, cand in candidates:
        if not str(cand).startswith(str(root)):
            continue
        if cand.is_file():
            return cand, ""
    return None, f"File not found inside task workspace: {raw}"


def _detect_magic(data: bytes) -> str:
    if data.startswith(b"\x7fELF"):
        return "ELF executable/library"
    if data.startswith(b"MZ"):
        return "PE/DOS executable"
    if data.startswith(b"PK\x03\x04"):
        return "ZIP archive"
    if data.startswith(b"\x1f\x8b"):
        return "GZIP archive"
    if data.startswith(b"\xfd7zXZ\x00"):
        return "XZ archive"
    if data.startswith(b"7z\xbc\xaf'\x1c"):
        return "7z archive"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG image"
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG image"
    if data.startswith((b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1")):
        return "PCAP capture"
    if data.startswith(b"\x0a\x0d\x0d\x0a"):
        return "PCAPNG capture"
    if data.startswith(b"SQLite format 3\x00"):
        return "SQLite database"
    if data.startswith(b"%PDF-"):
        return "PDF document"
    if data.startswith(b"-----BEGIN "):
        return "PEM cryptographic block"
    if b"ustar" in data[257:265]:
        return "TAR archive"
    try:
        data[:1024].decode("utf-8")
        return "UTF-8 text / source"
    except UnicodeDecodeError:
        return "Binary data"


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts: dict[int, int] = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    total = len(data)
    ent = 0.0
    for c in counts.values():
        p = c / total
        ent -= p * math.log2(p)
    return round(ent, 4)


def _run_subprocess_safe(
    argv: list[str],
    cwd: Path,
    timeout_sec: float = 15.0,
    stdin_bytes: bytes | None = None,
    env: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    """Run a subprocess in its own process group and cleanly killpg on timeout."""
    proc = subprocess.Popen(
        argv,
        cwd=str(cwd),
        stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        start_new_session=True,
    )
    try:
        out_b, err_b = proc.communicate(input=stdin_bytes, timeout=timeout_sec)
        return (
            int(proc.returncode or 0),
            out_b.decode("utf-8", errors="replace")[:262144],
            err_b.decode("utf-8", errors="replace")[:131072],
        )
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, 9)
        except OSError:
            proc.kill()
        out_b, err_b = proc.communicate()
        return (
            124,
            out_b.decode("utf-8", errors="replace")[:65536],
            f"Command timed out after {timeout_sec}s. " + err_b.decode("utf-8", errors="replace")[:4096],
        )


# ---------------------------------------------------------------------------
# Tool 1: ctf_workspace_inspect
# ---------------------------------------------------------------------------


def _safe_unpack_archive(archive_path: Path, dest_dir: Path) -> tuple[list[str], str]:
    """Extract zip/tar/gzip safely with anti-Zip-Slip & anti-Zip-Bomb limits."""
    dest_dir = dest_dir.resolve()
    dest_dir.mkdir(parents=True, exist_ok=True)
    extracted: list[str] = []
    total_bytes = 0
    lower = archive_path.name.lower()

    if zipfile.is_zipfile(archive_path):
        with zipfile.ZipFile(archive_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_UNPACK_FILES:
                return [], f"Zip-Bomb guard triggered: archive has {len(infos)} > {MAX_UNPACK_FILES} entries."
            for info in infos:
                if info.is_dir():
                    continue
                if ".." in Path(info.filename).parts or info.filename.startswith("/"):
                    return [], f"Zip-Slip path traversal blocked: {info.filename}"
                total_bytes += int(info.file_size)
                if total_bytes > MAX_UNPACK_BYTES:
                    return [], f"Zip-Bomb guard triggered: uncompressed size exceeds {MAX_UNPACK_BYTES} bytes."
                target = (dest_dir / info.filename).resolve()
                if not str(target).startswith(str(dest_dir)):
                    return [], f"Zip-Slip target escape blocked: {info.filename}"
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst)
                extracted.append(str(target.relative_to(dest_dir)))
        return extracted, ""

    if tarfile.is_tarfile(archive_path):
        with tarfile.open(archive_path, "r:*") as tf:
            members = tf.getmembers()
            if len(members) > MAX_UNPACK_FILES:
                return [], f"Tar-Bomb guard triggered: {len(members)} > {MAX_UNPACK_FILES} entries."
            for m in members:
                if m.issym() or m.islnk() or m.isdev():
                    return [], f"Unsafe symlink/device entry blocked in tar archive: {m.name}"
                if not m.isfile():
                    continue
                if ".." in Path(m.name).parts or m.name.startswith("/"):
                    return [], f"Tar-Slip path traversal blocked: {m.name}"
                total_bytes += int(m.size)
                if total_bytes > MAX_UNPACK_BYTES:
                    return [], f"Tar-Bomb guard triggered: uncompressed size exceeds {MAX_UNPACK_BYTES} bytes."
                target = (dest_dir / m.name).resolve()
                if not str(target).startswith(str(dest_dir)):
                    return [], f"Tar-Slip escape blocked: {m.name}"
                target.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(m)
                if src is not None:
                    with open(target, "wb") as dst:
                        shutil.copyfileobj(src, dst)
                    extracted.append(str(target.relative_to(dest_dir)))
        return extracted, ""

    if lower.endswith(".gz"):
        out_name = archive_path.stem or "decompressed.bin"
        target = (dest_dir / out_name).resolve()
        with gzip.open(archive_path, "rb") as src, open(target, "wb") as dst:
            chunk = src.read(MAX_UNPACK_BYTES + 1)
            if len(chunk) > MAX_UNPACK_BYTES:
                return [], "Gzip-Bomb guard triggered."
            dst.write(chunk)
        return [out_name], ""

    return [], f"Unsupported archive format for {archive_path.name}"


def run_ctf_workspace_inspect(
    proposal: ActionProposal,
    scope: ScopePolicy,
    sandbox_root: Path,
) -> tuple[int, str, str]:
    """Inspect, unpack, read, hexdump, or scan strings in task CTF attachments/work directory."""
    op = str(proposal.params.get("operation", "list")).strip().lower()
    attach_dir, work_dir = _task_dirs(sandbox_root, proposal.task_id)
    flag_re = compile_flag_regex(scope.flag_regex)

    if op == "list":
        files: list[dict[str, Any]] = []
        for label, root in (("attachments", attach_dir), ("work", work_dir)):
            if not root.exists():
                continue
            for p in sorted(root.rglob("*")):
                if not p.is_file():
                    continue
                head = p.read_bytes()[:2048]
                sha = hashlib.sha256(p.read_bytes()).hexdigest()
                files.append(
                    {
                        "rel_path": f"{label}/{p.relative_to(root).as_posix()}",
                        "size_bytes": p.stat().st_size,
                        "magic": _detect_magic(head),
                        "entropy": _shannon_entropy(head),
                        "sha256": sha,
                    }
                )
        return 0, json.dumps({"task_id": proposal.task_id, "files": files, "count": len(files)}, ensure_ascii=False), ""

    rel_path = str(proposal.params.get("rel_path", "")).strip()
    target_file, err = _resolve_ctf_file(sandbox_root, proposal.task_id, rel_path)
    if target_file is None:
        return 1, "", err

    if op == "unpack":
        dest_sub = str(proposal.params.get("dest_subdir", f"extracted_{target_file.stem}")).strip()
        if ".." in Path(dest_sub).parts or dest_sub.startswith("/"):
            return 126, "", "Invalid dest_subdir."
        dest = (work_dir / dest_sub).resolve()
        extracted, u_err = _safe_unpack_archive(target_file, dest)
        if u_err:
            return 126, "", u_err
        return (
            0,
            json.dumps(
                {
                    "archive": rel_path,
                    "extracted_to": f"work/{dest_sub}",
                    "files": [f"work/{dest_sub}/{f}" for f in extracted],
                    "count": len(extracted),
                },
                ensure_ascii=False,
            ),
            "",
        )

    raw_bytes = target_file.read_bytes()

    if op == "read_text":
        start_line = max(1, int(proposal.params.get("start_line", 1)))
        max_lines = min(400, max(1, int(proposal.params.get("max_lines", 200))))
        text = raw_bytes.decode("utf-8", errors="replace")
        lines = text.splitlines()
        sliced = lines[start_line - 1 : start_line - 1 + max_lines]
        flags_found = list(dict.fromkeys(flag_re.findall(text)))
        return (
            0,
            json.dumps(
                {
                    "rel_path": rel_path,
                    "total_lines": len(lines),
                    "start_line": start_line,
                    "content": "\n".join(sliced),
                    "flags_matched": flags_found,
                },
                ensure_ascii=False,
            ),
            "",
        )

    if op == "hexdump":
        offset = max(0, int(proposal.params.get("offset", 0)))
        length = min(4096, max(16, int(proposal.params.get("length", 256))))
        chunk = raw_bytes[offset : offset + length]
        dump_lines = []
        for i in range(0, len(chunk), 16):
            row = chunk[i : i + 16]
            hex_part = " ".join(f"{b:02x}" for b in row).ljust(47)
            asc_part = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
            dump_lines.append(f"{offset + i:08x}  {hex_part}  |{asc_part}|")
        return (
            0,
            json.dumps(
                {
                    "rel_path": rel_path,
                    "offset": offset,
                    "length": len(chunk),
                    "total_size": len(raw_bytes),
                    "hexdump": "\n".join(dump_lines),
                },
                ensure_ascii=False,
            ),
            "",
        )

    if op == "strings":
        min_len = max(3, int(proposal.params.get("min_len", 4)))
        pattern = str(proposal.params.get("filter_regex", "")).strip()
        ascii_strs = [m.group(0).decode("ascii", errors="ignore") for m in re.finditer(rb"[\x20-\x7e]{" + str(min_len).encode() + rb",}", raw_bytes)]
        utf16_strs = [
            m.group(0).decode("utf-16le", errors="ignore")
            for m in re.finditer(rb"(?:[\x20-\x7e]\x00){" + str(min_len).encode() + rb",}", raw_bytes)
        ]
        all_strs = list(dict.fromkeys(ascii_strs + utf16_strs))
        if pattern:
            try:
                filt = re.compile(pattern, re.IGNORECASE)
                all_strs = [s for s in all_strs if filt.search(s)]
            except re.error:
                pass
        flags_found = list(dict.fromkeys(m for s in all_strs for m in flag_re.findall(s)))
        return (
            0,
            json.dumps(
                {
                    "rel_path": rel_path,
                    "count": len(all_strs),
                    "strings": all_strs[:250],
                    "flags_matched": flags_found,
                },
                ensure_ascii=False,
            ),
            "",
        )

    if op == "entropy_scan":
        window = max(256, int(proposal.params.get("window_bytes", 1024)))
        blocks = []
        for off in range(0, min(len(raw_bytes), 65536), window):
            blk = raw_bytes[off : off + window]
            blocks.append({"offset": off, "size": len(blk), "entropy": _shannon_entropy(blk)})
        return (
            0,
            json.dumps(
                {
                    "rel_path": rel_path,
                    "overall_entropy": _shannon_entropy(raw_bytes),
                    "magic": _detect_magic(raw_bytes[:2048]),
                    "blocks": blocks,
                },
                ensure_ascii=False,
            ),
            "",
        )

    return 2, "", f"Unsupported operation '{op}'. Allowed: list, unpack, read_text, hexdump, strings, entropy_scan."


# ---------------------------------------------------------------------------
# Tool 2: binary_triage (Pure-Python ELF checksec + objdump/readelf/r2 + ROP)
# ---------------------------------------------------------------------------


def _parse_elf_checksec(data: bytes) -> dict[str, Any]:
    """Pure-Python ELF header & program header security mitigation analyzer."""
    if not data.startswith(b"\x7fELF") or len(data) < 64:
        return {"is_elf": False, "magic": _detect_magic(data[:64])}

    ei_class = data[4]  # 1=32bit, 2=64bit
    ei_data = data[5]  # 1=LE, 2=BE
    bits = 64 if ei_class == 2 else 32
    endian = "<" if ei_data == 1 else ">"

    if bits == 64:
        e_type, e_machine = struct.unpack(f"{endian}HH", data[16:20])
        e_entry, e_phoff, e_shoff = struct.unpack(f"{endian}QQQ", data[24:48])
        e_phentsize, e_phnum = struct.unpack(f"{endian}HH", data[54:58])
    else:
        e_type, e_machine = struct.unpack(f"{endian}HH", data[16:20])
        e_entry, e_phoff, e_shoff = struct.unpack(f"{endian}III", data[24:36])
        e_phentsize, e_phnum = struct.unpack(f"{endian}HH", data[42:46])

    arch_map = {3: "i386", 62: "x86_64", 40: "arm", 183: "aarch64", 8: "mips", 243: "riscv"}
    arch = arch_map.get(e_machine, f"machine_{e_machine}")

    nx_enabled = True
    has_gnu_relro = False
    rwx_segments = 0
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + e_phentsize > len(data):
            break
        p_type = struct.unpack(f"{endian}I", data[off : off + 4])[0]
        p_flags = struct.unpack(f"{endian}I", data[off + 4 : off + 8])[0] if bits == 64 else struct.unpack(f"{endian}I", data[off + 24 : off + 28])[0]
        if p_type == 0x6474E551:  # PT_GNU_STACK
            nx_enabled = (p_flags & 0x1) == 0
        elif p_type == 0x6474E552:  # PT_GNU_RELRO
            has_gnu_relro = True
        elif p_type == 1 and (p_flags & 0x7) == 0x7:  # PT_LOAD RWX
            rwx_segments += 1

    pie = e_type == 3  # ET_DYN
    canary = b"__stack_chk_fail" in data
    full_relro = has_gnu_relro and (b"BIND_NOW" in data or b"DT_BIND_NOW" in data)
    relro = "Full" if full_relro else ("Partial" if has_gnu_relro else "No RELRO")

    return {
        "is_elf": True,
        "arch": arch,
        "bits": bits,
        "endian": "little" if ei_data == 1 else "big",
        "entry_point": hex(e_entry),
        "pie": pie,
        "nx": nx_enabled,
        "canary": canary,
        "relro": relro,
        "rwx_segments": rwx_segments,
        "has_bin_sh_string": b"/bin/sh" in data,
    }


def _find_x86_rop_gadgets(data: bytes, bits: int = 64) -> list[dict[str, str]]:
    """Fast built-in x86/x86_64 gadget scanner over raw ELF bytes."""
    if not data.startswith(b"\x7fELF") or bits not in (32, 64):
        return []
    # Find executable PT_LOAD segment base vaddr and file offset
    endian = "<" if data[5] == 1 else ">"
    e_phoff = struct.unpack(f"{endian}Q", data[32:40])[0] if bits == 64 else struct.unpack(f"{endian}I", data[28:32])[0]
    e_phentsize, e_phnum = (
        struct.unpack(f"{endian}HH", data[54:58]) if bits == 64 else struct.unpack(f"{endian}HH", data[42:46])
    )
    exec_segs: list[tuple[int, int, int]] = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + e_phentsize > len(data):
            break
        if bits == 64:
            p_type, p_flags, p_offset, p_vaddr, _, p_filesz = struct.unpack(f"{endian}IIQQQQ", data[off : off + 40])
        else:
            p_type, p_offset, p_vaddr, _, p_filesz, _, p_flags = struct.unpack(f"{endian}IIIIIII", data[off : off + 28])
        if p_type == 1 and (p_flags & 1):  # PT_LOAD & PF_X
            exec_segs.append((p_offset, p_vaddr, p_filesz))

    patterns = [
        ("pop rdi; ret", b"\x5f\xc3"),
        ("pop rsi; pop r15; ret", b"\x5e\x41\x5f\xc3"),
        ("pop rsi; ret", b"\x5e\xc3"),
        ("pop rdx; ret", b"\x5a\xc3"),
        ("pop rax; ret", b"\x58\xc3"),
        ("pop rbp; ret", b"\x5d\xc3"),
        ("leave; ret", b"\xc9\xc3"),
        ("syscall; ret", b"\x0f\x05\xc3"),
        ("int 0x80; ret", b"\xcd\x80\xc3"),
        ("ret", b"\xc3"),
    ]
    found: list[dict[str, str]] = []
    for name, seq in patterns:
        for seg_off, seg_vaddr, seg_sz in exec_segs:
            blob = data[seg_off : seg_off + seg_sz]
            idx = blob.find(seq)
            if idx != -1:
                found.append({"gadget": name, "vaddr": hex(seg_vaddr + idx)})
                break
    return found


def _extract_objdump_functions(objdump_text: str, wanted_funcs: list[str]) -> dict[str, str]:
    """Filter `objdump -d -M intel` output to requested functions (keeps LLM context crisp)."""
    sections: dict[str, list[str]] = {}
    current_fn = ""
    fn_header_re = re.compile(r"^[0-9a-fA-F]+\s+<([^>]+)>:")
    for line in objdump_text.splitlines():
        m = fn_header_re.match(line)
        if m:
            current_fn = m.group(1)
            sections[current_fn] = [line]
        elif current_fn:
            if len(sections[current_fn]) < 220:
                sections[current_fn].append(line)

    if not wanted_funcs:
        # Auto-pick interesting non-boilerplate functions
        skip = {
            "_init",
            "_fini",
            "_start",
            "deregister_tm_clones",
            "register_tm_clones",
            "__do_global_dtors_aux",
            "frame_dummy",
            "__libc_csu_init",
            "__libc_csu_fini",
        }
        chosen = [
            fn
            for fn in sections
            if fn not in skip and not fn.endswith("@plt") and not fn.startswith(".")
        ][:8]
    else:
        chosen = []
        for w in wanted_funcs:
            for fn in sections:
                if fn == w or w.lower() in fn.lower():
                    if fn not in chosen:
                        chosen.append(fn)

    return {fn: "\n".join(sections[fn]) for fn in chosen if fn in sections}


def run_binary_triage(
    proposal: ActionProposal,
    scope: ScopePolicy,
    sandbox_root: Path,
) -> tuple[int, str, str]:
    """Structured ELF/PE binary triage: checksec, symbols, dangerous sinks, disassembly, ROP gadgets."""
    rel_path = str(proposal.params.get("rel_path", "")).strip()
    target_file, err = _resolve_ctf_file(sandbox_root, proposal.task_id, rel_path)
    if target_file is None:
        return 1, "", err

    data = target_file.read_bytes()
    checksec = _parse_elf_checksec(data)
    _, work_dir = _task_dirs(sandbox_root, proposal.task_id)

    # 1. Symbols via nm / readelf
    symbols: list[dict[str, str]] = []
    dangerous_imports: list[str] = []
    nm_bin = shutil.which("nm")
    if nm_bin and checksec.get("is_elf"):
        rc, out, _ = _run_subprocess_safe([nm_bin, "-C", "--defined-only", str(target_file)], cwd=work_dir, timeout_sec=8.0)
        if rc == 0:
            for line in out.splitlines()[:200]:
                parts = line.split()
                if len(parts) >= 3:
                    symbols.append({"addr": "0x" + parts[0], "type": parts[1], "name": " ".join(parts[2:])})
        rc_u, out_u, _ = _run_subprocess_safe([nm_bin, "-u", str(target_file)], cwd=work_dir, timeout_sec=8.0)
        if rc_u == 0:
            for line in out_u.splitlines():
                sym = line.strip().split()[-1].split("@")[0] if line.strip() else ""
                if sym in DANGEROUS_BINARY_SINKS and sym not in dangerous_imports:
                    dangerous_imports.append(sym)

    # Fallback check for stripped binaries via raw strings
    if not dangerous_imports:
        for sink in sorted(DANGEROUS_BINARY_SINKS):
            if sink.encode("ascii") in data:
                dangerous_imports.append(sink)

    # 2. Targeted function disassembly via objdump (Intel syntax)
    wanted_funcs = [str(x) for x in (proposal.params.get("functions") or []) if str(x).strip()]
    disasm_map: dict[str, str] = {}
    objdump_bin = shutil.which("objdump")
    if objdump_bin and checksec.get("is_elf"):
        rc_d, out_d, _ = _run_subprocess_safe(
            [objdump_bin, "-d", "-M", "intel", str(target_file)],
            cwd=work_dir,
            timeout_sec=12.0,
        )
        if rc_d == 0:
            disasm_map = _extract_objdump_functions(out_d, wanted_funcs)

    # 3. Interesting strings & flag hints
    flag_re = compile_flag_regex(scope.flag_regex)
    all_strs = [m.group(0).decode("ascii", errors="ignore") for m in re.finditer(rb"[\x20-\x7e]{4,}", data)]
    interesting_strs = [
        s
        for s in all_strs
        if any(
            kw in s.lower()
            for kw in ("flag", "ctf", "win", "shell", "/bin/sh", "correct", "wrong", "pass", "key", "secret", "admin", "cat ")
        )
    ][:80]
    flags_found = list(dict.fromkeys(m for s in all_strs for m in flag_re.findall(s)))

    # 4. Built-in ROP gadget quick scan
    rop_gadgets = _find_x86_rop_gadgets(data, bits=int(checksec.get("bits", 64))) if checksec.get("is_elf") else []

    # 5. Optional radare2 JSON function summary if installed
    r2_functions: list[dict[str, Any]] = []
    r2_bin = shutil.which("r2") or shutil.which("radare2")
    if r2_bin and checksec.get("is_elf") and bool(proposal.params.get("use_radare2", False)):
        rc_r2, out_r2, _ = _run_subprocess_safe(
            [r2_bin, "-q", "-e", "scr.color=0", "-c", "aaa; aflj", str(target_file)],
            cwd=work_dir,
            timeout_sec=15.0,
        )
        if rc_r2 == 0 and out_r2.strip().startswith("["):
            try:
                parsed_r2 = json.loads(out_r2)
                r2_functions = [
                    {"name": f.get("name"), "offset": hex(int(f.get("offset", 0))), "size": f.get("size")}
                    for f in parsed_r2[:40]
                    if isinstance(f, dict)
                ]
            except json.JSONDecodeError:
                pass

    result = {
        "rel_path": rel_path,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "checksec": checksec,
        "dangerous_sinks": sorted(dangerous_imports),
        "defined_symbols": symbols[:100],
        "interesting_strings": interesting_strs,
        "flags_matched": flags_found,
        "rop_gadgets": rop_gadgets,
        "disassembly": disasm_map,
        "r2_functions": r2_functions,
    }
    return 0, json.dumps(result, ensure_ascii=False), ""


# ---------------------------------------------------------------------------
# Tool 3: gdb_batch_debug (Controlled Non-Interactive GDB + De Bruijn Cyclic)
# ---------------------------------------------------------------------------


def de_bruijn_cyclic(length: int, n: int = 4) -> bytes:
    """Pure-Python De Bruijn cyclic pattern generator (like pwntools cyclic)."""
    alphabet = b"abcdefghijklmnopqrstuvwxyz"
    k = len(alphabet)
    a = [0] * (k * n)
    sequence: list[int] = []

    def db(t: int, p: int) -> None:
        if len(sequence) >= length:
            return
        if t > n:
            if n % p == 0:
                sequence.extend(a[1 : p + 1])
        else:
            a[t] = a[t - p]
            db(t + 1, p)
            for j in range(a[t - p] + 1, k):
                if len(sequence) >= length:
                    return
                a[t] = j
                db(t + 1, t)

    db(1, 1)
    return bytes(alphabet[i] for i in sequence[:length])


def find_cyclic_offset(pattern_bytes: bytes, value: int, bits: int = 64) -> int:
    """Locate little-endian 4-byte or 8-byte register/stack value inside cyclic pattern."""
    for width in (4, 8) if bits == 64 else (4,):
        try:
            needle = value.to_bytes(width, "little")
        except OverflowError:
            continue
        idx = pattern_bytes.find(needle[:4])
        if idx != -1:
            return idx
    return -1


def run_gdb_batch_debug(
    proposal: ActionProposal,
    scope: ScopePolicy,
    sandbox_root: Path,
) -> tuple[int, str, str]:
    """Controlled non-interactive GDB batch debugger for crash offset, register & memory inspection."""
    gdb_bin = shutil.which("gdb")
    if not gdb_bin:
        return 127, "", "gdb binary is not installed in this execution environment."

    rel_path = str(proposal.params.get("rel_path", "")).strip()
    target_file, err = _resolve_ctf_file(sandbox_root, proposal.task_id, rel_path)
    if target_file is None:
        return 1, "", err

    _, work_dir = _task_dirs(sandbox_root, proposal.task_id)
    # Copy binary to work_dir with +x if attachments dir is read-only/noexec
    local_bin = (work_dir / f"dbg_{target_file.name}").resolve()
    if not local_bin.exists() or local_bin.read_bytes() != target_file.read_bytes():
        shutil.copy2(target_file, local_bin)
        os.chmod(local_bin, 0o755)

    cyclic_len = int(proposal.params.get("cyclic_length", 0) or 0)
    cyclic_buf = b""
    if cyclic_len > 0:
        cyclic_buf = de_bruijn_cyclic(min(cyclic_len, 4096))
        stdin_bytes = cyclic_buf + b"\n"
    elif proposal.params.get("stdin_hex"):
        stdin_bytes = bytes.fromhex(str(proposal.params["stdin_hex"]).replace(" ", ""))
    else:
        stdin_bytes = str(proposal.params.get("stdin_text", "")).encode("utf-8")

    stdin_file = work_dir / f"gdb_in_{int(time.time() * 1000)}.bin"
    stdin_file.write_bytes(stdin_bytes)

    gdb_cmds: list[str] = [
        "set pagination off",
        "set confirm off",
        "set disable-randomization on",
    ]
    for bp in proposal.params.get("breakpoints") or []:
        bp_s = str(bp).strip()
        if bp_s:
            gdb_cmds.append(f"break {bp_s}")

    gdb_cmds.append(f"run < {stdin_file}")
    gdb_cmds.append("info registers")
    gdb_cmds.append("bt 8")
    gdb_cmds.append("x/8gx $rsp")
    for ex in proposal.params.get("examine") or []:
        ex_s = str(ex).strip()
        if ex_s:
            gdb_cmds.append(ex_s)

    # Validate every GDB command against shell-escape patterns
    joined = "\n".join(gdb_cmds)
    for pat in FORBIDDEN_GDB_PATTERNS:
        if pat.search(joined):
            return 126, "", "Blocked forbidden shell escape pattern in gdb_batch_debug commands."

    argv = [gdb_bin, "-batch", "-nx"]
    for c in gdb_cmds:
        argv.extend(["-ex", c])
    argv.append(str(local_bin))

    rc, out, err_s = _run_subprocess_safe(argv, cwd=work_dir, timeout_sec=min(float(proposal.timeout_sec), 25.0))
    try:
        stdin_file.unlink(missing_ok=True)
    except OSError:
        pass

    # Parse crash registers & compute cyclic offset automatically!
    crash_info: dict[str, Any] = {"crashed": "SIGSEGV" in out or "SIGABRT" in out}
    for reg in ("rip", "eip", "rbp", "ebp", "rsp", "esp", "rax", "rdi", "rsi"):
        m = re.search(rf"(?m)^{reg}\s+(0x[0-9a-fA-F]+)", out)
        if m:
            crash_info[reg] = m.group(1)

    if cyclic_buf:
        offsets: dict[str, int] = {}
        for reg in ("rip", "eip", "rbp", "ebp"):
            if reg in crash_info:
                off = find_cyclic_offset(cyclic_buf, int(crash_info[reg], 16))
                if off >= 0:
                    offsets[reg] = off
        # Also inspect top qword on $rsp (common when return address is non-canonical 64-bit)
        m_rsp_val = re.search(r"0x[0-9a-fA-F]+:\s+(0x[0-9a-fA-F]+)", out)
        if m_rsp_val:
            off_rsp = find_cyclic_offset(cyclic_buf, int(m_rsp_val.group(1), 16))
            if off_rsp >= 0:
                offsets["rsp_top_ret_addr"] = off_rsp
        crash_info["cyclic_offsets"] = offsets

    return (
        0 if rc in (0, 1) else rc,
        json.dumps(
            {
                "rel_path": rel_path,
                "returncode": rc,
                "crash_info": crash_info,
                "gdb_stdout": out[:16384],
                "gdb_stderr": err_s[:4096],
            },
            ensure_ascii=False,
        ),
        err_s if rc not in (0, 1) else "",
    )


# ---------------------------------------------------------------------------
# Tool 4: tcp_interactive (Multi-Step Raw TCP / TLS Netcat Client for CTF)
# ---------------------------------------------------------------------------


def run_tcp_interactive(
    proposal: ActionProposal,
    scope: ScopePolicy,
    proxy: Any = None,
    action_id: str = "",
) -> tuple[int, str, str]:
    """Structured multi-turn raw TCP / TLS interactive client (`nc host port` replacement)."""
    t0 = time.monotonic()
    host, port = extract_host_port(proposal.target, proposal.port)
    if not host or port is None:
        return 2, "", "tcp_interactive requires valid target host and port."

    sc = ScopeEnforcer.check_target(scope, host, port)
    if not sc.allowed:
        return 126, "", f"tcp_interactive scope denied: {sc.reason}"

    use_tls = bool(proposal.params.get("tls", False))
    step_timeout = min(float(proposal.params.get("step_timeout_sec", 3.0)), float(proposal.timeout_sec))
    steps = list(proposal.params.get("steps") or [])
    flag_re = compile_flag_regex(scope.flag_regex)

    transcript: list[dict[str, Any]] = []
    raw_req_chunks: list[str] = []
    raw_resp_chunks: list[str] = []

    def _recv_until(sock: socket.socket, expect: str = "", expect_regex: str = "", max_bytes: int = 16384) -> bytes:
        buf = bytearray()
        deadline = time.monotonic() + step_timeout
        sock.settimeout(min(0.4, step_timeout))
        exp_b = expect.encode("utf-8") if expect else b""
        exp_re = re.compile(expect_regex.encode("utf-8"), re.DOTALL) if expect_regex else None
        while time.monotonic() < deadline and len(buf) < max_bytes:
            try:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
                if exp_b and exp_b in buf:
                    break
                if exp_re and exp_re.search(bytes(buf)):
                    break
            except socket.timeout:
                if buf and not exp_b and not exp_re:
                    break
                continue
        return bytes(buf)

    try:
        raw_sock = socket.create_connection((host, port), timeout=min(5.0, float(proposal.timeout_sec)))
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock: socket.socket = ctx.wrap_socket(raw_sock, server_hostname=host)
        else:
            sock = raw_sock

        with sock:
            # Always capture initial banner if no explicit first expect or before first send
            if not steps:
                banner = _recv_until(sock)
                b_txt = banner.decode("utf-8", errors="replace")
                raw_resp_chunks.append(b_txt)
                transcript.append({"step": 0, "dir": "recv", "text": b_txt, "hex": banner.hex()[:1024]})
            else:
                for idx, st in enumerate(steps[:20]):
                    if not isinstance(st, dict):
                        continue
                    if st.get("recv_first", idx == 0) or st.get("expect") or st.get("expect_regex"):
                        got = _recv_until(
                            sock,
                            expect=str(st.get("expect", "")),
                            expect_regex=str(st.get("expect_regex", "")),
                        )
                        g_txt = got.decode("utf-8", errors="replace")
                        raw_resp_chunks.append(g_txt)
                        transcript.append({"step": idx, "dir": "recv", "text": g_txt, "hex": got.hex()[:1024]})

                    send_bytes: bytes | None = None
                    if "send_hex" in st and st["send_hex"] is not None:
                        send_bytes = bytes.fromhex(str(st["send_hex"]).replace(" ", ""))
                    elif "send_b64" in st and st["send_b64"] is not None:
                        send_bytes = base64.b64decode(str(st["send_b64"]))
                    elif "send_line" in st and st["send_line"] is not None:
                        send_bytes = (str(st["send_line"]) + "\n").encode("utf-8")
                    elif "send_text" in st and st["send_text"] is not None:
                        send_bytes = str(st["send_text"]).encode("utf-8")

                    if send_bytes is not None:
                        sock.sendall(send_bytes)
                        s_txt = send_bytes.decode("utf-8", errors="replace")
                        raw_req_chunks.append(s_txt)
                        transcript.append({"step": idx, "dir": "send", "text": s_txt, "hex": send_bytes.hex()[:1024]})
                        # Read immediate reply after send if requested or on last step
                        if st.get("recv_after", idx == len(steps) - 1):
                            rep = _recv_until(sock)
                            r_txt = rep.decode("utf-8", errors="replace")
                            raw_resp_chunks.append(r_txt)
                            transcript.append({"step": idx, "dir": "recv_after", "text": r_txt, "hex": rep.hex()[:1024]})
    except OSError as exc:
        return 1, "", f"tcp_interactive error connecting to {host}:{port}: {exc}"

    combined_resp = "\n".join(raw_resp_chunks)
    flags_found = list(dict.fromkeys(flag_re.findall(combined_resp)))
    dur_ms = max(1, int((time.monotonic() - t0) * 1000))

    if proxy is not None and hasattr(proxy, "record_transaction"):
        try:
            proxy.record_transaction(
                task_id=proposal.task_id,
                action_id=action_id,
                method="TCP",
                url=f"{'tcps' if use_tls else 'tcp'}://{host}:{port}",
                status_code=200,
                req_headers={"X-Protocol": "raw-tcp-interactive"},
                req_body="\n".join(raw_req_chunks)[:8192],
                resp_headers={"Content-Type": "text/plain"},
                resp_body=combined_resp[:16384],
                duration_ms=dur_ms,
                blocked=False,
                source="tcp_interactive",
            )
        except Exception:
            pass

    return (
        0,
        json.dumps(
            {
                "host": host,
                "port": port,
                "tls": use_tls,
                "duration_ms": dur_ms,
                "transcript": transcript,
                "combined_response": combined_resp[:16384],
                "flags_matched": flags_found,
            },
            ensure_ascii=False,
        ),
        "",
    )


# ---------------------------------------------------------------------------
# Tool 5: crypto_helper (Multi-Layer Decoder + PEM/RSA Parameter Extractor)
# ---------------------------------------------------------------------------


def _iroot(k: int, n: int) -> tuple[int, bool]:
    """Exact integer k-th root via Newton's method (Python stdlib, arbitrary precision)."""
    if n < 0:
        return 0, False
    if n < 2:
        return n, True
    hi = 1 << ((n.bit_length() + k - 1) // k)
    lo = 0
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid**k <= n:
            lo = mid
        else:
            hi = mid - 1
    return lo, (lo**k == n)


def _fermat_factor(n: int, max_steps: int = 50000) -> tuple[int, int] | None:
    if n % 2 == 0:
        return 2, n // 2
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_steps):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            p, q = a - b, a + b
            if p > 1 and q > 1:
                return p, q
        a += 1
    return None


def _wiener_check(e: int, n: int) -> int | None:
    """Continued fraction attack for small RSA private exponent d < n^(1/4)/3."""
    def _cf(num: int, den: int) -> list[int]:
        out = []
        while den:
            q, r = divmod(num, den)
            out.append(q)
            num, den = den, r
        return out

    cf = _cf(e, n)
    p0, p1 = 0, 1
    q0, q1 = 1, 0
    for a in cf:
        p2 = a * p1 + p0
        q2 = a * q1 + q0
        p0, p1 = p1, p2
        q0, q1 = q1, q2
        k, d = p2, q2
        if k == 0 or (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k
        b = n - phi + 1
        disc = b * b - 4 * n
        if disc >= 0:
            sq = math.isqrt(disc)
            if sq * sq == disc and (b + sq) % 2 == 0:
                p = (b + sq) // 2
                q = (b - sq) // 2
                if p * q == n and p > 1 and q > 1:
                    return d
    return None


def _printable_score(data: bytes) -> float:
    if not data:
        return 0.0
    printable = sum(1 for b in data if 32 <= b <= 126 or b in (9, 10, 13))
    alnum = sum(
        1
        for b in data
        if (48 <= b <= 57) or (65 <= b <= 90) or (97 <= b <= 122) or b in (32, 43, 47, 61, 95, 123, 125)
    )
    return (printable / len(data)) * 0.6 + (alnum / len(data)) * 0.4


def run_crypto_helper(
    proposal: ActionProposal,
    scope: ScopePolicy,
    sandbox_root: Path,
) -> tuple[int, str, str]:
    """Deterministic crypto triage: multi-layer decoding, single-byte XOR, PEM/RSA extraction & fast attacks."""
    op = str(proposal.params.get("operation", "auto_decode")).strip().lower()
    flag_re = compile_flag_regex(scope.flag_regex)
    raw_text = str(proposal.params.get("data", ""))
    rel_path = str(proposal.params.get("rel_path", "")).strip()
    if not raw_text and rel_path:
        f_path, err = _resolve_ctf_file(sandbox_root, proposal.task_id, rel_path)
        if f_path is None:
            return 1, "", err
        raw_text = f_path.read_text(encoding="utf-8", errors="replace")

    if op == "auto_decode":
        layers: list[dict[str, Any]] = []
        current = raw_text.strip()
        for step in range(8):
            decoded = ""
            method = ""
            # Try hex
            clean_hex = re.sub(r"\s+", "", current)
            if len(clean_hex) >= 8 and len(clean_hex) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", clean_hex):
                try:
                    cand = bytes.fromhex(clean_hex)
                    if _printable_score(cand) > 0.72:
                        decoded = cand.decode("utf-8", errors="replace")
                        method = "hex"
                except ValueError:
                    pass
            # Try base64
            if not decoded and len(current) >= 8 and re.fullmatch(r"[A-Za-z0-9+/=\r\n\-_]+", current):
                try:
                    padded = current.replace("-", "+").replace("_", "/")
                    padded += "=" * ((4 - len(padded) % 4) % 4)
                    cand = base64.b64decode(padded, validate=False)
                    if cand and _printable_score(cand) > 0.75:
                        decoded = cand.decode("utf-8", errors="replace")
                        method = "base64"
                except Exception:
                    pass
            # Try base32
            if not decoded and len(current) >= 8 and re.fullmatch(r"[A-Z2-7=\r\n]+", current):
                try:
                    cand = base64.b32decode(current)
                    if cand and _printable_score(cand) > 0.75:
                        decoded = cand.decode("utf-8", errors="replace")
                        method = "base32"
                except Exception:
                    pass
            # Try URL decode
            if not decoded and "%" in current:
                unq = urllib.parse.unquote(current)
                if unq != current:
                    decoded = unq
                    method = "url_decode"

            if not decoded or decoded == current:
                break
            layers.append({"step": step + 1, "method": method, "preview": decoded[:1024]})
            current = decoded.strip()

        # Also check single-byte XOR if hex/raw bytes provided
        xor_hits: list[dict[str, Any]] = []
        try:
            hex_c = re.sub(r"\s+", "", raw_text.strip())
            xor_src = bytes.fromhex(hex_c) if re.fullmatch(r"[0-9a-fA-F]{8,}", hex_c) and len(hex_c) % 2 == 0 else raw_text.encode("utf-8")
            scored = []
            for k in range(1, 256):
                x = bytes(b ^ k for b in xor_src[:512])
                sc_val = _printable_score(x)
                txt = x.decode("ascii", errors="ignore")
                if sc_val > 0.85 or flag_re.search(txt):
                    scored.append((sc_val + (1.0 if flag_re.search(txt) else 0.0), k, txt[:300]))
            scored.sort(reverse=True)
            for sc_v, k, txt in scored[:5]:
                xor_hits.append({"key_hex": hex(k), "score": round(sc_v, 3), "plaintext": txt})
        except Exception:
            pass

        all_found_text = "\n".join([current] + [h["plaintext"] for h in xor_hits])
        flags = list(dict.fromkeys(flag_re.findall(all_found_text)))
        return (
            0,
            json.dumps(
                {
                    "layers": layers,
                    "final_text": current[:4096],
                    "single_byte_xor_candidates": xor_hits,
                    "flags_matched": flags,
                },
                ensure_ascii=False,
            ),
            "",
        )

    if op == "rsa_quick_attack":
        n = int(str(proposal.params.get("n", "0")), 0)
        e = int(str(proposal.params.get("e", "65537")), 0)
        c = int(str(proposal.params.get("c", "0")), 0)
        # Also parse n/e/c from text file if not directly passed
        if n == 0 and raw_text:
            for kname in ("n", "e", "c"):
                m = re.search(rf"(?m)\b{kname}\s*=\s*(0x[0-9a-fA-F]+|\d+)", raw_text)
                if m:
                    val = int(m.group(1), 0)
                    if kname == "n":
                        n = val
                    elif kname == "e":
                        e = val
                    elif kname == "c":
                        c = val
        if n <= 1 or c <= 0:
            return 2, "", "rsa_quick_attack requires valid integers n, e, c (either in params or file)."

        attack_used = ""
        plaintext_bytes = b""
        factors: list[int] = []

        # 1. Small e exact integer root (c < n)
        if e <= 17:
            root, exact = _iroot(e, c)
            if exact:
                attack_used = f"small_e_exact_root (e={e})"
                plaintext_bytes = root.to_bytes((root.bit_length() + 7) // 8, "big")

        # 2. Small trial factors
        if not plaintext_bytes:
            for cand_p in range(3, 100000, 2):
                if n % cand_p == 0:
                    factors = [cand_p, n // cand_p]
                    attack_used = "small_factor_trial_division"
                    break

        # 3. Fermat close-primes factorization
        if not plaintext_bytes and not factors:
            ff = _fermat_factor(n)
            if ff:
                factors = [ff[0], ff[1]]
                attack_used = "fermat_close_primes"

        # 4. Wiener small-d attack
        if not plaintext_bytes and not factors:
            d_w = _wiener_check(e, n)
            if d_w:
                m_int = pow(c, d_w, n)
                plaintext_bytes = m_int.to_bytes((m_int.bit_length() + 7) // 8, "big")
                attack_used = "wiener_small_d"

        if not plaintext_bytes and len(factors) == 2:
            p, q = factors
            phi = (p - 1) * (q - 1)
            d = pow(e, -1, phi)
            m_int = pow(c, d, n)
            plaintext_bytes = m_int.to_bytes((m_int.bit_length() + 7) // 8, "big")

        pt_text = plaintext_bytes.decode("utf-8", errors="replace") if plaintext_bytes else ""
        flags = list(dict.fromkeys(flag_re.findall(pt_text)))
        return (
            0,
            json.dumps(
                {
                    "n_bits": n.bit_length(),
                    "e": e,
                    "solved": bool(plaintext_bytes),
                    "attack_used": attack_used,
                    "factors": [str(f) for f in factors],
                    "plaintext": pt_text,
                    "plaintext_hex": plaintext_bytes.hex(),
                    "flags_matched": flags,
                },
                ensure_ascii=False,
            ),
            "",
        )

    if op == "parse_pem":
        openssl_bin = shutil.which("openssl")
        if not openssl_bin:
            return 127, "", "openssl binary not found."
        _, work_dir = _task_dirs(sandbox_root, proposal.task_id)
        if rel_path:
            pem_file, err = _resolve_ctf_file(sandbox_root, proposal.task_id, rel_path)
            if pem_file is None:
                return 1, "", err
        else:
            pem_file = work_dir / "tmp_key.pem"
            pem_file.write_text(raw_text, encoding="utf-8")
        rc, out, err_s = _run_subprocess_safe(
            [openssl_bin, "pkey", "-pubin", "-in", str(pem_file), "-text", "-noout"],
            cwd=work_dir,
            timeout_sec=8.0,
        )
        if rc != 0:
            rc, out, err_s = _run_subprocess_safe(
                [openssl_bin, "pkey", "-in", str(pem_file), "-text", "-noout"],
                cwd=work_dir,
                timeout_sec=8.0,
            )
        # Parse Modulus & Exponent hex
        mod_hex = ""
        m_mod = re.search(r"Modulus:\s*([0-9a-fA-F:\s]+?)(?:Exponent:|publicExponent:)", out, re.DOTALL)
        if m_mod:
            mod_hex = re.sub(r"[^0-9a-fA-F]", "", m_mod.group(1))
        exp_m = re.search(r"Exponent:\s*(\d+)", out)
        return (
            0 if rc == 0 else rc,
            json.dumps(
                {
                    "modulus_int": str(int(mod_hex, 16)) if mod_hex else "",
                    "modulus_hex": mod_hex,
                    "exponent": int(exp_m.group(1)) if exp_m else None,
                    "openssl_text": out[:8192],
                },
                ensure_ascii=False,
            ),
            err_s if rc != 0 else "",
        )

    return 2, "", f"Unsupported crypto_helper operation '{op}'. Allowed: auto_decode, rsa_quick_attack, parse_pem."


# ---------------------------------------------------------------------------
# Tool 6: forensics_inspect (Pure-Python PCAP/PCAPNG + PNG IHDR CRC Repair)
# ---------------------------------------------------------------------------


def _parse_pcap_packets(data: bytes) -> list[bytes]:
    """Extract raw link-layer packets from standard PCAP or PCAPNG bytes without external deps."""
    packets: list[bytes] = []
    if len(data) < 24:
        return packets
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        off = 24
        while off + 16 <= len(data) and len(packets) < 5000:
            _, _, incl_len, _ = struct.unpack(f"{endian}IIII", data[off : off + 16])
            off += 16
            if off + incl_len > len(data):
                break
            packets.append(data[off : off + incl_len])
            off += incl_len
    elif magic == b"\x0a\x0d\x0d\x0a":
        # PCAPNG blocks
        off = 0
        while off + 12 <= len(data) and len(packets) < 5000:
            btype, blen = struct.unpack("<II", data[off : off + 8])
            if blen < 12 or off + blen > len(data):
                break
            if btype == 6 and blen >= 32:  # Enhanced Packet Block
                cap_len = struct.unpack("<I", data[off + 20 : off + 24])[0]
                packets.append(data[off + 28 : off + 28 + cap_len])
            off += blen
    return packets


def _analyze_pcap(data: bytes, flag_re: re.Pattern[str]) -> dict[str, Any]:
    packets = _parse_pcap_packets(data)
    tcp_streams: dict[str, bytearray] = {}
    udp_streams: dict[str, bytearray] = {}
    dns_queries: list[str] = []
    http_snippets: list[str] = []

    for pkt in packets:
        # Handle Ethernet (14B) or Linux SLL (16B) or Raw IP
        ip_off = -1
        if len(pkt) >= 34 and pkt[12:14] == b"\x08\x00":
            ip_off = 14
        elif len(pkt) >= 36 and pkt[14:16] == b"\x08\x00":
            ip_off = 16
        elif len(pkt) >= 20 and (pkt[0] >> 4) == 4:
            ip_off = 0
        if ip_off < 0:
            continue

        ihl = (pkt[ip_off] & 0x0F) * 4
        proto = pkt[ip_off + 9]
        src_ip = socket.inet_ntoa(pkt[ip_off + 12 : ip_off + 16])
        dst_ip = socket.inet_ntoa(pkt[ip_off + 16 : ip_off + 20])
        l4_off = ip_off + ihl

        if proto == 6 and len(pkt) >= l4_off + 20:  # TCP
            sport, dport = struct.unpack("!HH", pkt[l4_off : l4_off + 4])
            data_off = ((pkt[l4_off + 12] >> 4) & 0x0F) * 4
            payload = pkt[l4_off + data_off :]
            if payload:
                key = f"{src_ip}:{sport}->{dst_ip}:{dport}"
                tcp_streams.setdefault(key, bytearray()).extend(payload)
        elif proto == 17 and len(pkt) >= l4_off + 8:  # UDP
            sport, dport = struct.unpack("!HH", pkt[l4_off : l4_off + 4])
            payload = pkt[l4_off + 8 :]
            if payload:
                key = f"{src_ip}:{sport}->{dst_ip}:{dport}"
                udp_streams.setdefault(key, bytearray()).extend(payload)
                if dport == 53 or sport == 53:
                    # Parse DNS QNAME
                    if len(payload) > 12:
                        idx = 12
                        labels = []
                        while idx < len(payload):
                            ln = payload[idx]
                            if ln == 0 or idx + 1 + ln > len(payload):
                                break
                            labels.append(payload[idx + 1 : idx + 1 + ln].decode("ascii", errors="ignore"))
                            idx += 1 + ln
                        if labels:
                            qname = ".".join(labels)
                            if qname not in dns_queries:
                                dns_queries.append(qname)

    tcp_summaries = []
    all_text_parts: list[str] = []
    for k, buf in list(tcp_streams.items())[:30]:
        txt = bytes(buf).decode("utf-8", errors="replace")
        all_text_parts.append(txt)
        if any(txt.startswith(m) for m in ("GET ", "POST ", "PUT ", "HTTP/1.")):
            http_snippets.append(f"[{k}] {txt[:600]}")
        tcp_summaries.append({"flow": k, "bytes": len(buf), "preview": txt[:1024]})

    udp_summaries = []
    for k, buf in list(udp_streams.items())[:20]:
        txt = bytes(buf).decode("utf-8", errors="replace")
        all_text_parts.append(txt)
        udp_summaries.append({"flow": k, "bytes": len(buf), "preview": txt[:512]})

    all_text_parts.extend(dns_queries)
    flags = list(dict.fromkeys(m for t in all_text_parts for m in flag_re.findall(t)))
    return {
        "packet_count": len(packets),
        "tcp_streams": tcp_summaries,
        "udp_streams": udp_summaries,
        "dns_queries": dns_queries[:100],
        "http_snippets": http_snippets[:20],
        "flags_matched": flags,
    }


def _analyze_png(data: bytes, flag_re: re.Pattern[str], work_dir: Path, filename: str) -> dict[str, Any]:
    """Parse PNG chunks, detect IHDR CRC32 dimension tampering & auto-repair, extract text & trailing bytes."""
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return {"is_png": False}
    off = 8
    chunks: list[dict[str, Any]] = []
    text_chunks: list[dict[str, str]] = []
    ihdr_info: dict[str, Any] = {}
    iend_end = 0

    while off + 12 <= len(data):
        length = struct.unpack("!I", data[off : off + 4])[0]
        ctype = data[off + 4 : off + 8].decode("latin1")
        cdata = data[off + 8 : off + 8 + length]
        stored_crc = struct.unpack("!I", data[off + 8 + length : off + 12 + length])[0]
        calc_crc = zlib.crc32(data[off + 4 : off + 8 + length]) & 0xFFFFFFFF
        crc_ok = stored_crc == calc_crc
        chunks.append({"type": ctype, "length": length, "crc_ok": crc_ok})

        if ctype == "IHDR" and length == 13:
            w, h, bit_d, color_t, comp, filt, interlace = struct.unpack("!IIBBBBB", cdata)
            ihdr_info = {
                "width": w,
                "height": h,
                "crc_ok": crc_ok,
                "stored_crc": hex(stored_crc),
                "calculated_crc": hex(calc_crc),
            }
            if not crc_ok:
                # Auto brute-force true (width, height) matching stored IHDR CRC32!
                tail = cdata[8:13]
                repaired = None
                for cand_h in range(1, 3000):
                    test_hdr = b"IHDR" + struct.pack("!II", w, cand_h) + tail
                    if (zlib.crc32(test_hdr) & 0xFFFFFFFF) == stored_crc:
                        repaired = (w, cand_h)
                        break
                if repaired is None:
                    for cand_w in range(1, 2000):
                        for cand_h in range(1, 2000):
                            test_hdr = b"IHDR" + struct.pack("!II", cand_w, cand_h) + tail
                            if (zlib.crc32(test_hdr) & 0xFFFFFFFF) == stored_crc:
                                repaired = (cand_w, cand_h)
                                break
                        if repaired is not None:
                            break
                if repaired is not None:
                    ihdr_info["repaired_width"] = repaired[0]
                    ihdr_info["repaired_height"] = repaired[1]
                    fixed_bytes = bytearray(data)
                    fixed_bytes[off + 8 : off + 16] = struct.pack("!II", repaired[0], repaired[1])
                    out_file = work_dir / f"repaired_{filename}"
                    out_file.write_bytes(bytes(fixed_bytes))
                    ihdr_info["repaired_file"] = f"work/repaired_{filename}"

        elif ctype in ("tEXt", "iTXt"):
            txt = cdata.decode("utf-8", errors="replace").replace("\x00", ": ")
            text_chunks.append({"type": ctype, "text": txt[:2048]})
        elif ctype == "zTXt" and b"\x00" in cdata:
            k, rest = cdata.split(b"\x00", 1)
            try:
                val = zlib.decompress(rest[1:]).decode("utf-8", errors="replace")
            except Exception:
                val = ""
            text_chunks.append({"type": ctype, "text": f"{k.decode('latin1')}: {val[:2048]}"})

        off += 12 + length
        if ctype == "IEND":
            iend_end = off
            break

    trailing = data[iend_end:] if iend_end and iend_end < len(data) else b""
    trailing_text = trailing.decode("utf-8", errors="replace") if trailing else ""
    all_str = "\n".join([t["text"] for t in text_chunks] + [trailing_text])
    flags = list(dict.fromkeys(flag_re.findall(all_str)))
    return {
        "is_png": True,
        "ihdr": ihdr_info,
        "chunks": chunks[:50],
        "text_chunks": text_chunks,
        "trailing_bytes_len": len(trailing),
        "trailing_preview": trailing_text[:2048],
        "trailing_hex": trailing[:256].hex(),
        "flags_matched": flags,
    }


def _scan_embedded_signatures(data: bytes) -> list[dict[str, Any]]:
    sigs = [
        ("ZIP archive", b"PK\x03\x04"),
        ("PNG image", b"\x89PNG\r\n\x1a\n"),
        ("JPEG image", b"\xff\xd8\xff"),
        ("GZIP stream", b"\x1f\x8b\x08"),
        ("ELF binary", b"\x7fELF"),
        ("PDF document", b"%PDF-"),
    ]
    hits: list[dict[str, Any]] = []
    for label, magic in sigs:
        start = 0
        while True:
            idx = data.find(magic, start)
            if idx == -1 or len(hits) >= 40:
                break
            hits.append({"type": label, "offset": idx, "hex_offset": hex(idx)})
            start = idx + len(magic)
    hits.sort(key=lambda x: x["offset"])
    return hits


def run_forensics_inspect(
    proposal: ActionProposal,
    scope: ScopePolicy,
    sandbox_root: Path,
) -> tuple[int, str, str]:
    """Inspect PCAP/PCAPNG captures, PNG chunks/IHDR CRC, trailing EOF data, and embedded file signatures."""
    rel_path = str(proposal.params.get("rel_path", "")).strip()
    target_file, err = _resolve_ctf_file(sandbox_root, proposal.task_id, rel_path)
    if target_file is None:
        return 1, "", err

    data = target_file.read_bytes()
    flag_re = compile_flag_regex(scope.flag_regex)
    _, work_dir = _task_dirs(sandbox_root, proposal.task_id)
    magic = _detect_magic(data[:2048])

    out: dict[str, Any] = {
        "rel_path": rel_path,
        "size_bytes": len(data),
        "magic": magic,
        "embedded_signatures": _scan_embedded_signatures(data),
        "flags_matched": [],
    }

    if "PCAP" in magic:
        pcap_res = _analyze_pcap(data, flag_re)
        out["pcap"] = pcap_res
        out["flags_matched"] = list(dict.fromkeys(out["flags_matched"] + pcap_res.get("flags_matched", [])))
    elif "PNG" in magic:
        png_res = _analyze_png(data, flag_re, work_dir, target_file.name)
        out["png"] = png_res
        out["flags_matched"] = list(dict.fromkeys(out["flags_matched"] + png_res.get("flags_matched", [])))
    elif "JPEG" in magic:
        eoi = data.rfind(b"\xff\xd9")
        trailing = data[eoi + 2 :] if eoi != -1 and eoi + 2 < len(data) else b""
        t_txt = trailing.decode("utf-8", errors="replace")
        out["jpeg"] = {
            "trailing_bytes_len": len(trailing),
            "trailing_preview": t_txt[:2048],
            "trailing_hex": trailing[:256].hex(),
        }
        out["flags_matched"] = list(dict.fromkeys(out["flags_matched"] + flag_re.findall(t_txt)))

    # Optional exiftool enrichment if installed in ctf-worker
    exif_bin = shutil.which("exiftool")
    if exif_bin and any(k in magic for k in ("PNG", "JPEG", "PDF")):
        rc_ex, out_ex, _ = _run_subprocess_safe([exif_bin, "-j", str(target_file)], cwd=work_dir, timeout_sec=8.0)
        if rc_ex == 0 and out_ex.strip().startswith("["):
            try:
                out["exiftool"] = json.loads(out_ex)[0]
                out["flags_matched"] = list(dict.fromkeys(out["flags_matched"] + flag_re.findall(out_ex)))
            except Exception:
                pass

    return 0, json.dumps(out, ensure_ascii=False), ""
