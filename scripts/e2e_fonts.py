#!/usr/bin/env python3
"""Ensure a CJK-capable fontconfig for headless-Chromium E2E screenshots.

The Playwright/Chromium builds used by the E2E scripts have no bundled CJK font,
so Chinese UI text renders as tofu boxes unless fontconfig sees a CJK font. This
helper is idempotent and safe to call from every E2E runner:

  1. Reuse $FONTCONFIG_FILE when it already resolves a CJK font.
  2. Reuse an existing CJK font already installed on the host (fc-list :lang=zh).
  3. Reuse a previously downloaded font under .temp/e2e_fonts/ (or legacy .temp/fonts/).
  4. Otherwise download Noto Sans CJK SC (≈16MB) from a CDN into .temp/e2e_fonts/.

It then writes a minimal fontconfig file that includes the font directory,
rebuilds the cache and prints the config path on stdout (diagnostics on stderr).

Usage:
  python3 scripts/e2e_fonts.py --print-config   # prints FONTCONFIG_FILE path
  python3 scripts/e2e_fonts.py                 # same, human-readable summary
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[1]
FONT_DIR = REPO_ROOT / ".temp" / "e2e_fonts" / "fonts"
CONF_DIR = REPO_ROOT / ".temp" / "e2e_fonts"
CONF_FILE = CONF_DIR / "fonts.conf"
LEGACY_FONT_DIR = REPO_ROOT / ".temp" / "fonts"
FONT_FILENAME = "NotoSansCJKsc-Regular.otf"
DOWNLOAD_URLS = (
    "https://cdn.jsdelivr.net/gh/notofonts/noto-cjk@main/Sans/OTF/SimplifiedChinese/"
    "NotoSansCJKsc-Regular.otf",
    "https://github.com/notofonts/noto-cjk/raw/main/Sans/OTF/SimplifiedChinese/"
    "NotoSansCJKsc-Regular.otf",
)
MIN_FONT_BYTES = 4 * 1024 * 1024


def log(msg: str) -> None:
    print(f"[e2e-fonts] {msg}", file=sys.stderr, flush=True)


def _valid_config(path: str | None) -> str:
    if not path:
        return ""
    conf = Path(path)
    if not conf.is_file():
        return ""
    try:
        out = subprocess.run(
            ["fc-list", ":lang=zh", "file"],
            capture_output=True,
            text=True,
            timeout=20,
            env={**os.environ, "FONTCONFIG_FILE": str(conf)},
        ).stdout.strip()
    except Exception:
        return ""
    return str(conf) if out else ""


def _system_cjk_font() -> str:
    try:
        out = subprocess.run(
            ["fc-list", ":lang=zh", "file"],
            capture_output=True,
            text=True,
            timeout=20,
        ).stdout.strip()
    except Exception:
        return ""
    for line in out.splitlines():
        path = line.split(":")[0].strip()
        if path and Path(path).is_file():
            return path
    return ""


def _write_config(font_dirs: list[Path]) -> str:
    CONF_DIR.mkdir(parents=True, exist_ok=True)
    cache_dir = CONF_DIR / "cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    dirs_xml = "\n".join(f"  <dir>{d}</dir>" for d in font_dirs)
    CONF_FILE.write_text(
        '<?xml version="1.0"?>\n'
        '<!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">\n'
        "<fontconfig>\n"
        f"{dirs_xml}\n"
        f"  <cachedir>{cache_dir}</cachedir>\n"
        "  <!-- fall back to system fonts for non-CJK glyphs -->\n"
        '  <include ignore_missing="yes">/etc/fonts/fonts.conf</include>\n'
        "</fontconfig>\n",
        encoding="utf-8",
    )
    subprocess.run(
        ["fc-cache", "-f"],
        capture_output=True,
        text=True,
        timeout=120,
        env={**os.environ, "FONTCONFIG_FILE": str(CONF_FILE)},
    )
    return str(CONF_FILE)


def _download_font(target: Path) -> bool:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".part")
    for url in DOWNLOAD_URLS:
        try:
            log(f"downloading CJK font: {url}")
            req = urllib.request.Request(url, headers={"User-Agent": "xterfusion-e2e-fonts/1.0"})
            with urllib.request.urlopen(req, timeout=180) as resp, tmp.open("wb") as fh:
                shutil.copyfileobj(resp, fh)
            if tmp.stat().st_size >= MIN_FONT_BYTES:
                tmp.replace(target)
                log(f"font ready: {target} ({target.stat().st_size} bytes)")
                return True
            log(f"download too small ({tmp.stat().st_size} bytes), trying next mirror")
            tmp.unlink(missing_ok=True)
        except Exception as exc:  # noqa: BLE001 - try every mirror
            log(f"download failed: {type(exc).__name__}: {exc}")
            tmp.unlink(missing_ok=True)
    return False


def ensure_cjk_fontconfig(allow_download: bool = True) -> str:
    """Return a fontconfig file path that makes Chromium render CJK glyphs."""
    existing = _valid_config(os.environ.get("FONTCONFIG_FILE"))
    if existing:
        log(f"using existing FONTCONFIG_FILE: {existing}")
        return existing

    system_font = _system_cjk_font()
    if system_font:
        conf = _write_config([Path(system_font).parent])
        if _valid_config(conf):
            log(f"using system CJK font: {system_font}")
            return conf

    for candidate_dir in (FONT_DIR, LEGACY_FONT_DIR):
        if candidate_dir.is_dir() and any(candidate_dir.glob("*.otf")):
            conf = _write_config([candidate_dir])
            if _valid_config(conf):
                log(f"using cached CJK font dir: {candidate_dir}")
                return conf

    target = FONT_DIR / FONT_FILENAME
    if allow_download and _download_font(target):
        conf = _write_config([FONT_DIR])
        if _valid_config(conf):
            return conf
    raise RuntimeError(
        "No CJK font available for Chromium screenshots. Install a Noto CJK font "
        f"or place {FONT_FILENAME} under {FONT_DIR} (download mirrors: {', '.join(DOWNLOAD_URLS)})."
    )


def main(argv: list[str]) -> int:
    print_config = "--print-config" in argv
    try:
        conf = ensure_cjk_fontconfig()
    except Exception as exc:  # noqa: BLE001 - explicit non-zero exit for runners
        log(f"FAILED: {exc}")
        return 1
    if print_config:
        print(conf)
    else:
        print(json.dumps({"fontconfig_file": conf}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
