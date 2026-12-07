#!/usr/bin/env python3
"""General Go .gopclntab symbol recovery and annotated objdump disassembler."""

from __future__ import annotations

import re
import struct
import subprocess
import sys
from pathlib import Path

_CALL_ADDR_RE = re.compile(r"\b(?:call|jmp|je|jne|jg|jl|jge|jle|ja|jb|jae|jbe)\s+([0-9a-f]+)\b")
_COMMENT_ADDR_RE = re.compile(r"#\s*([0-9a-f]{5,12})\b")


def parse_gopclntab(path: Path) -> list[tuple[int, int, str]]:
    """Parse Go 1.16/1.18/1.20+ .gopclntab and return [(start, end, name), ...]."""
    data = path.read_bytes()
    for magic, ver in (
        (b"\xf1\xff\xff\xff\x00\x00", 120),
        (b"\xf0\xff\xff\xff\x00\x00", 118),
        (b"\xfa\xff\xff\xff\x00\x00", 116),
    ):
        off = data.find(magic)
        if off != -1:
            break
    else:
        return []

    ptr_size = data[off + 7]
    if ptr_size not in (4, 8):
        return []
    fmt = "<Q" if ptr_size == 8 else "<I"
    try:
        if ver in (118, 120):
            hdr = [struct.unpack_from(fmt, data, off + 8 + i * ptr_size)[0] for i in range(8)]
            nfunc, _, text_start, fn_off, _, _, _, ft_off = hdr
            fn_base = off + fn_off
            ft_base = off + ft_off
            funcs: list[tuple[int, int, str]] = []
            for i in range(int(nfunc)):
                e_off, info_off = struct.unpack_from("<II", data, ft_base + i * 8)
                next_e = struct.unpack_from("<I", data, ft_base + (i + 1) * 8)[0]
                name_off = struct.unpack_from("<i", data, ft_base + info_off + 4)[0]
                end = data.find(b"\x00", fn_base + name_off)
                name = data[fn_base + name_off : end].decode("utf-8", "replace")
                funcs.append((int(text_start + e_off), int(text_start + next_e), name))
            return funcs
        # Go 1.16 layout
        hdr = [struct.unpack_from(fmt, data, off + 8 + i * ptr_size)[0] for i in range(7)]
        nfunc, _, fn_off, _, _, _, ft_off = hdr
        fn_base = off + fn_off
        ft_base = off + ft_off
        step = ptr_size * 2
        funcs = []
        for i in range(int(nfunc)):
            addr, info_off = struct.unpack_from(fmt + fmt[1:], data, ft_base + i * step)
            next_addr = struct.unpack_from(fmt, data, ft_base + (i + 1) * step)[0]
            name_off = struct.unpack_from("<i", data, ft_base + info_off + ptr_size)[0]
            end = data.find(b"\x00", fn_base + name_off)
            name = data[fn_base + name_off : end].decode("utf-8", "replace")
            funcs.append((int(addr), int(next_addr), name))
        return funcs
    except Exception:
        return []


def annotate_disasm(path: Path, pattern: str = r"^main\.") -> str:
    funcs = parse_gopclntab(path)
    if not funcs:
        return ""
    addr_to_name = {a: nm for a, _, nm in funcs}
    rx = re.compile(pattern)
    matched = [f for f in funcs if rx.search(f[2])]
    chunks: list[str] = []
    for start, stop, name in matched:
        if stop <= start or (stop - start) > 256 * 1024:
            continue
        proc = subprocess.run(
            [
                "objdump",
                "-d",
                "-M",
                "intel",
                f"--start-address={hex(start)}",
                f"--stop-address={hex(stop)}",
                str(path),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
        lines = [f"=== {hex(start)} - {hex(stop)} ({stop - start}B) {name} ==="]
        for ln in (proc.stdout or "").splitlines():
            if not re.match(r"^\s+[0-9a-f]+:", ln):
                continue
            note = ""
            m = _CALL_ADDR_RE.search(ln)
            if m:
                tgt = int(m.group(1), 16)
                if tgt in addr_to_name:
                    note = f"  ; <{addr_to_name[tgt]}>"
            if not note:
                m2 = _COMMENT_ADDR_RE.search(ln)
                if m2:
                    tgt2 = int(m2.group(1), 16)
                    if tgt2 in addr_to_name:
                        note = f"  ; <{addr_to_name[tgt2]}>"
            lines.append(ln + note)
        chunks.append("\n".join(lines))
    return "\n\n".join(chunks)


def _is_elf(p: Path) -> bool:
    try:
        with p.open("rb") as fh:
            return fh.read(4) == b"\x7fELF"
    except OSError:
        return False


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("Usage: xf-go-disasm [--list|--auto] <path> [regex]", file=sys.stderr)
        return 2
    mode = argv[1]
    if mode == "--auto":
        work = Path(argv[2]) if len(argv) >= 3 else Path("/work")
        roots = [work / "attachments", work / "extracted"]
        for root in roots:
            if not root.is_dir():
                continue
            for p in sorted(root.rglob("*")):
                if not p.is_file() or ".so" in p.name or p.stat().st_size > 40 * 1024 * 1024:
                    continue
                if not _is_elf(p):
                    continue
                funcs = parse_gopclntab(p)
                if not funcs:
                    continue
                mains = [f for f in funcs if f[2].startswith("main.")]
                print(f"=== GO_BINARY: {p} (total_funcs={len(funcs)}, main_funcs={len(mains)}) ===")
                for a, b, nm in mains[:25]:
                    print(f"  {hex(a)} - {hex(b)} ({b - a}B)  {nm}")
                out_path = work / "go_main_disasm.txt"
                dis = annotate_disasm(p, r"^main\.")
                if dis:
                    out_path.write_text(dis + "\n", encoding="utf-8")
                    print(f"Saved symbol-annotated disassembly ({len(dis.splitlines())} lines) to {out_path}")
                break
        return 0
    if mode == "--list":
        path = Path(argv[2])
        rx = re.compile(argv[3] if len(argv) >= 4 else r"^main\.")
        for a, b, nm in parse_gopclntab(path):
            if rx.search(nm):
                print(f"{hex(a)} - {hex(b)} ({b - a}B)  {nm}")
        return 0
    path = Path(argv[1])
    pat = argv[2] if len(argv) >= 3 else r"^main\."
    print(annotate_disasm(path, pat))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
