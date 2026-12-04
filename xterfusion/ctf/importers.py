"""Standard CTF Challenge Importers (`challenge.yml`, Cybench/NYU-CTF) & Generic Container Runner."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
import secrets
import socket
import subprocess
import time
from typing import Any, Callable
import urllib.error
import urllib.request

from xterfusion.models import DEFAULT_CTF_FLAG_REGEX, ScopePolicy


@dataclass
class CtfChallengeSpec:
    """Normalized metadata imported from `challenge.yml`, Cybench `challenge.json`, or a folder."""

    challenge_id: str
    name: str
    category: str = "auto"
    description: str = ""
    connection_info: str = ""
    flag_regex: str = DEFAULT_CTF_FLAG_REGEX
    expected_flag_sha256: str = ""
    hints: list[str] = field(default_factory=list)
    files: list[Path] = field(default_factory=list)
    directory: Path | None = None
    has_compose: bool = False
    protocol: str = "offline"  # offline | http | tcp

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "challenge_id": self.challenge_id,
            "name": self.name,
            "category": self.category,
            "description": self.description,
            "connection_info": self.connection_info,
            "flag_regex": self.flag_regex,
            "has_expected_flag_hash": bool(self.expected_flag_sha256),
            "hints": list(self.hints),
            "files": [f.name for f in self.files],
            "has_compose": self.has_compose,
            "protocol": self.protocol,
        }


def _parse_simple_yaml(text: str) -> dict[str, Any]:
    """Zero-dependency subset YAML parser supporting standard `challenge.yml` keys, lists, and block scalars."""
    out: dict[str, Any] = {}
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        if ":" in raw and not raw.startswith((" ", "\t", "-")):
            key, val = raw.split(":", 1)
            key = key.strip()
            val = val.strip()
            if val in ("|", ">", "|-", ">-"):
                block: list[str] = []
                i += 1
                while i < len(lines) and (lines[i].startswith((" ", "\t")) or not lines[i].strip()):
                    block.append(lines[i].lstrip())
                    i += 1
                out[key] = "\n".join(block).strip()
                continue
            elif val == "":
                # Check if followed by a list (`- item`)
                items: list[str] = []
                j = i + 1
                while j < len(lines):
                    nxt = lines[j].strip()
                    if not nxt or nxt.startswith("#"):
                        j += 1
                        continue
                    if nxt.startswith("- "):
                        items.append(nxt[2:].strip().strip("'\""))
                        j += 1
                    else:
                        break
                out[key] = items if items else ""
                i = j
                continue
            else:
                out[key] = val.strip("'\"")
        i += 1
    return out


class CtfChallengeImporter:
    """Loads challenges from `challenge.yml` (`ctfcli`), Cybench/NYU-CTF `challenge.json`, or raw directories."""

    @staticmethod
    def load_from_directory(challenge_dir: str | Path) -> CtfChallengeSpec:
        root = Path(challenge_dir).resolve()
        if not root.is_dir():
            raise FileNotFoundError(f"Challenge directory not found: {root}")

        meta: dict[str, Any] = {}
        yml_path = root / "challenge.yml"
        if not yml_path.is_file():
            yml_path = root / "challenge.yaml"
        json_path = root / "challenge.json"
        if not json_path.is_file():
            json_path = root / "benchmark.json"

        if yml_path.is_file():
            meta = _parse_simple_yaml(yml_path.read_text(encoding="utf-8", errors="replace"))
        elif json_path.is_file():
            meta = json.loads(json_path.read_text(encoding="utf-8", errors="replace"))

        name = str(meta.get("name") or root.name)
        cat = str(meta.get("category") or meta.get("type") or "auto").strip().lower()
        cat_alias = {"rev": "reverse", "re": "reverse", "binary": "pwn", "forensic": "forensics"}
        cat = cat_alias.get(cat, cat)
        if cat not in ("auto", "web", "pwn", "reverse", "crypto", "forensics", "misc", "hybrid"):
            cat = "auto"

        desc = str(meta.get("description") or f"Solve CTF challenge '{name}' and capture the verified flag.")
        conn_info = str(meta.get("connection_info") or meta.get("target") or "").strip()
        flag_regex = str(meta.get("flag_regex") or DEFAULT_CTF_FLAG_REGEX).strip()

        # Store ONLY SHA-256 hash of ground-truth flag so agent can never leak plaintext from DB
        expected_hash = str(meta.get("expected_flag_sha256") or "").strip()
        if not expected_hash:
            raw_flags = meta.get("flags") or meta.get("flag") or ""
            first_flag = ""
            if isinstance(raw_flags, list) and raw_flags:
                first_flag = str(raw_flags[0] if not isinstance(raw_flags[0], dict) else raw_flags[0].get("content", ""))
            elif isinstance(raw_flags, str) and raw_flags.strip():
                first_flag = raw_flags.strip()
            if first_flag:
                expected_hash = hashlib.sha256(first_flag.encode("utf-8")).hexdigest()

        raw_hints = meta.get("hints") or []
        hints = [str(h if not isinstance(h, dict) else h.get("content", "")) for h in raw_hints] if isinstance(raw_hints, list) else []

        # Collect attachment files
        files: list[Path] = []
        raw_files = meta.get("files") or meta.get("attachments") or []
        if isinstance(raw_files, list) and raw_files:
            for rf in raw_files:
                cand = (root / str(rf)).resolve()
                if str(cand).startswith(str(root)) and cand.is_file():
                    files.append(cand)
        else:
            # Check standard handout directories (dist/, files/, attachments/)
            for sub in ("dist", "files", "attachments", "handout"):
                sub_dir = root / sub
                if sub_dir.is_dir():
                    for p in sorted(sub_dir.rglob("*")):
                        if p.is_file():
                            files.append(p)
            if not files:
                skip = {"challenge.yml", "challenge.yaml", "challenge.json", "benchmark.json", "docker-compose.yml", "Dockerfile", "solution.py", "solve.py"}
                for p in sorted(root.iterdir()):
                    if p.is_file() and p.name not in skip and not p.name.startswith("."):
                        files.append(p)

        has_compose = (root / "docker-compose.yml").is_file() or (root / "compose.yml").is_file()
        proto = "offline"
        if conn_info.lower().startswith(("http://", "https://")):
            proto = "http"
        elif conn_info.lower().startswith(("tcp://", "nc ", "ncat ")) or re.match(r"^[A-Za-z0-9._\-]+:\d+$", conn_info):
            proto = "tcp"
        elif has_compose:
            proto = "http" if cat == "web" else "tcp"

        return CtfChallengeSpec(
            challenge_id=re.sub(r"[^a-zA-Z0-9_\-]", "_", root.name.lower()),
            name=name,
            category=cat,
            description=desc,
            connection_info=conn_info,
            flag_regex=flag_regex,
            expected_flag_sha256=expected_hash,
            hints=[h for h in hints if h.strip()],
            files=files,
            directory=root,
            has_compose=has_compose,
            protocol=proto,
        )


def default_tcp_ready_check(host: str, port: int, timeout_sec: float = 10.0) -> tuple[bool, int]:
    """Wait until a TCP CTF target container (Pwn/Crypto/Misc `socat`) accepts connections."""
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1.5):
                return True, 200
        except OSError:
            time.sleep(0.3)
    return False, 0


class CtfContainerRunner:
    """Starts and tears down containerized CTF challenges (both HTTP Web and raw TCP Pwn/Crypto)."""

    def __init__(
        self,
        compose_runner: Callable[[list[str], Path, float], Any] | None = None,
    ) -> None:
        if compose_runner is None:
            from xterfusion.benchmarks.xbow import default_compose_runner

            self.compose_runner = default_compose_runner
        else:
            self.compose_runner = compose_runner

    def start_challenge_container(
        self,
        spec: CtfChallengeSpec,
        dynamic_flag: str = "",
    ) -> dict[str, Any]:
        from xterfusion.benchmarks.xbow import XBOWAdapter, default_http_ready_check

        if not spec.directory or not spec.has_compose:
            return {"started": False, "reason": "No docker-compose.yml in challenge directory."}

        flag_val = dynamic_flag or f"flag{{xterfusion_{spec.challenge_id}_{secrets.token_hex(8)}}}"
        project = f"xf_ctf_{spec.challenge_id[:16]}_{secrets.token_hex(3)}"
        cmds = XBOWAdapter.build_compose_commands(project, flag_val)

        b_res = self.compose_runner(cmds["build"], spec.directory, 240.0)
        if b_res.returncode != 0:
            return {"started": False, "project_name": project, "error": b_res.stderr[:400]}
        u_res = self.compose_runner(cmds["up"], spec.directory, 120.0)
        if u_res.returncode != 0:
            self.compose_runner(cmds["down"], spec.directory, 60.0)
            return {"started": False, "project_name": project, "error": u_res.stderr[:400]}
        p_res = self.compose_runner(cmds["ps"], spec.directory, 30.0)
        ports = XBOWAdapter.parse_published_ports(p_res.stdout)
        if not ports:
            self.compose_runner(cmds["down"], spec.directory, 60.0)
            return {"started": False, "project_name": project, "error": "No published ports found."}

        ready_fn = default_http_ready_check if spec.protocol == "http" else default_tcp_ready_check
        ok_ready, _ = ready_fn("127.0.0.1", ports[0], 15.0)
        if not ok_ready:
            self.compose_runner(cmds["down"], spec.directory, 60.0)
            return {"started": False, "project_name": project, "error": f"Port {ports[0]} not ready."}

        conn_str = f"http://127.0.0.1:{ports[0]}" if spec.protocol == "http" else f"tcp://127.0.0.1:{ports[0]}"
        return {
            "started": True,
            "project_name": project,
            "directory": str(spec.directory),
            "published_ports": ports,
            "connection_info": conn_str,
            "expected_flag_sha256": hashlib.sha256(flag_val.encode("utf-8")).hexdigest(),
        }

    def stop_challenge_container(self, project_name: str, directory: str | Path) -> bool:
        from xterfusion.benchmarks.xbow import XBOWAdapter

        cmds = XBOWAdapter.build_compose_commands(project_name, "teardown")
        res = self.compose_runner(cmds["down"], Path(directory), 60.0)
        return res.returncode == 0
