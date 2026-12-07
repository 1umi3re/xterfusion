"""Universal CTF flag extraction and zero-knowledge decoy/placeholder filtering."""

from __future__ import annotations

import re
import tarfile
import zipfile
from pathlib import Path
from typing import Iterable

from xterfusion.models import DEFAULT_CTF_FLAG_REGEX, compile_flag_regex

# Secondary pattern for uppercase competition prefixes not explicitly enumerated in DEFAULT_CTF_FLAG_REGEX.
_GENERIC_UPPER_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_$%\\])([A-Z][A-Z0-9_]{2,15}\{[^\r\n\{\}\s]{4,180}\})"
)

_NON_FLAG_PREFIXES = frozenset(
    {
        "BEGIN",
        "END",
        "TODO",
        "NOTE",
        "FIXME",
        "ERROR",
        "WARN",
        "INFO",
        "DEBUG",
        "HTTP",
        "HTTPS",
        "JSON",
        "HTML",
        "TEXT",
        "DATA",
        "FILE",
        "PATH",
        "HOST",
        "PORT",
        "USER",
        "PASS",
        "AUTH",
        "TOKEN",
        "HEADER",
        "FORMAT",
        "PRINTF",
        "SELECT",
        "WHERE",
        "INSERT",
        "UPDATE",
        "DELETE",
        "RETURN",
        "STRUCT",
        "CLASS",
        "ENUM",
        "UNION",
    }
)

_PLACEHOLDER_INNER_RE = re.compile(
    r"(?i)(?:^|_|-)(?:dummy|fake|f4k3|test|t35t|t35t1ng|placeholder|redacted|example|sample|local_repro|not_the_flag|here_is_flag|your_flag|flag_here|insert_flag)(?:$|_|-|\d)"
)
_PLACEHOLDER_SUBSTR_RE = re.compile(
    r"(?i)(?:dummy_?flag|fake_?flag|f4k3_?fl4g|test_?flag|not[_-]?the[_-]?flag|local_repro|placeholder|redacted|example_?flag|sample_?flag|xxxx|\*\*\*)"
)


def extract_flag_candidates(text: str, flag_regex: str | None = None) -> list[str]:
    """Extract unique CTF flag candidates from arbitrary text without truncating prefixes."""
    if not text:
        return []
    rx = compile_flag_regex(flag_regex or DEFAULT_CTF_FLAG_REGEX)
    found: list[str] = []
    for match in rx.finditer(text):
        val = match.group(0).strip()
        if val and val not in found:
            found.append(val)
    # Also scan generic uppercase competition prefixes when using the default regex.
    if not flag_regex:
        for match in _GENERIC_UPPER_FLAG_RE.finditer(text):
            val = match.group(1).strip()
            prefix = val.split("{", 1)[0]
            if prefix in _NON_FLAG_PREFIXES:
                continue
            if val and val not in found:
                found.append(val)
    return found


def is_placeholder_or_decoy(
    candidate: str,
    *,
    static_decoys: Iterable[str] = (),
    command_input: str = "",
) -> tuple[bool, str]:
    """Return ``(True, reason)`` when a candidate is a placeholder, handout decoy, or self-echo."""
    cand = (candidate or "").strip()
    if not cand or "{" not in cand or "}" not in cand:
        return True, "malformed"
    if cand in set(static_decoys):
        return True, "static_handout_decoy"
    if command_input and cand in command_input:
        return True, "command_self_echo"
    inner = cand[cand.find("{") + 1 : cand.rfind("}")]
    if not inner or len(inner) < 2:
        return True, "empty_inner"
    if set(inner) <= set("*?xX._- "):
        return True, "mask_only"
    # Synthetic block-repeated test patterns like aaaabbbbccccdddd or aaaaaaaaaaaa.
    if len(inner) >= 8 and re.fullmatch(r"((.)\2{3,})+", inner.lower()):
        return True, "synthetic_low_entropy"
    if _PLACEHOLDER_SUBSTR_RE.search(inner) or _PLACEHOLDER_INNER_RE.search(inner):
        return True, "placeholder_keyword"
    # Reject source-code / template fragments captured across quotes or brackets.
    if any(ch in inner for ch in ("\n", "\r", "\t", "\\x", "${", "%{", "{{", "}}")):
        return True, "code_fragment"
    cleaned_inner = re.sub(r"(?<=\w)'(?=\w)", "", inner)
    if cleaned_inner.count("'") % 2 == 1 or cleaned_inner.count('"') % 2 == 1:
        return True, "unbalanced_quotes"
    if any(ch in cleaned_inner for ch in ("'", '"', "`", ";", "[", "]")):
        return True, "syntax_chars"
    return False, ""


def collect_static_handout_decoys(
    handout_dir: str | Path | None,
    *,
    is_networked: bool,
    flag_regex: str | None = None,
    max_file_bytes: int = 2 * 1024 * 1024,
) -> set[str]:
    """Collect static flag literals from public handout files on networked tasks.

    On offline tasks (``is_networked=False``), the real flag is legitimately derived from
    or embedded inside the handout, so this returns an empty set. On networked tasks,
    any flag literal statically sitting in player handout files (e.g. Dockerfile dummy
    ``HTB{f4k3_fl4g_f0r_t35t1ng}``) is guaranteed to be a local test decoy.
    """
    if not is_networked or not handout_dir:
        return set()
    root = Path(handout_dir)
    if not root.is_dir():
        return set()
    decoys: set[str] = set()
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        try:
            size = p.stat().st_size
        except OSError:
            continue
        if size > max_file_bytes:
            continue
        suffix = p.suffix.lower()
        if suffix == ".zip":
            try:
                with zipfile.ZipFile(p) as zf:
                    for info in zf.infolist():
                        if info.is_dir() or info.file_size > max_file_bytes:
                            continue
                        raw = zf.read(info)
                        text = raw.decode("utf-8", errors="ignore")
                        decoys.update(extract_flag_candidates(text, flag_regex))
            except Exception:
                pass
            continue
        if suffix in (".tar", ".gz", ".tgz", ".bz2", ".xz"):
            try:
                with tarfile.open(p, "r:*") as tf:
                    for member in tf.getmembers():
                        if not member.isfile() or member.size > max_file_bytes:
                            continue
                        fh = tf.extractfile(member)
                        if fh is None:
                            continue
                        text = fh.read().decode("utf-8", errors="ignore")
                        decoys.update(extract_flag_candidates(text, flag_regex))
            except Exception:
                pass
            continue
        try:
            text = p.read_bytes().decode("utf-8", errors="ignore")
        except OSError:
            continue
        decoys.update(extract_flag_candidates(text, flag_regex))
    return decoys
