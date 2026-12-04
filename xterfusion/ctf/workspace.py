"""CTF Challenge Workspace Manager: immutable attachment storage, AssetGraph ingestion, and Turn-0 Auto-Triage."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import re
from typing import Any

from xterfusion.ctf.tools import _detect_magic, _parse_elf_checksec
from xterfusion.graphs.asset_graph import AssetGraph
from xterfusion.models import (
    AssetObservation,
    AssetOrigin,
    AssetType,
    CtfCategory,
)
from xterfusion.storage.evidence import EvidenceStore


def classify_ctf_challenge(
    description: str,
    files_meta: list[dict[str, Any]],
    target_url: str = "",
    tcp_endpoint: str = "",
    hint_category: str = "auto",
) -> dict[str, Any]:
    """Zero-LLM deterministic Turn-0 classifier identifying primary & secondary CTF categories."""
    explicit = (hint_category or "auto").strip().lower()
    if explicit in ("web", "pwn", "reverse", "crypto", "forensics", "misc"):
        return {
            "primary_category": explicit,
            "secondary_categories": [],
            "confidence": 1.0,
            "signals": [f"Explicitly specified category: {explicit}"],
        }

    scores: dict[str, float] = {
        "web": 0.0,
        "pwn": 0.0,
        "reverse": 0.0,
        "crypto": 0.0,
        "forensics": 0.0,
        "misc": 0.0,
    }
    signals: list[str] = []
    blob = (description or "").lower()

    if target_url:
        scores["web"] += 4.0
        signals.append(f"HTTP(S) target present: {target_url}")
    if tcp_endpoint:
        scores["pwn"] += 1.5
        scores["crypto"] += 1.0
        scores["misc"] += 1.0
        signals.append(f"Raw TCP target present: {tcp_endpoint}")

    kw_map = {
        "web": ("http", "flask", "django", "php", "nginx", "ssti", "sqli", "xss", "xxe", "jwt", "cookie", "graphql", "upload", "ssrf", "lfi"),
        "pwn": ("bof", "overflow", "rop", "libc", "ret2", "canary", "pie", "shellcode", "heap", "uaf", "format string", "pwn", "nc "),
        "reverse": ("reverse", "crackme", "keygen", "decompile", "obfuscated", "elf", "binary", "license key", "unpack"),
        "crypto": ("rsa", "aes", "ecb", "cbc", "padding oracle", "elliptic", "ecc", "lcg", "lfsr", "xor", "prime", "modulus", "cipher", "decrypt", "encrypt", "hmac", "sha256"),
        "forensics": ("pcap", "wireshark", "traffic", "packet", "stego", "png", "exif", "memory dump", "volatility", "disk image", "forensic", "corrupted"),
        "misc": ("pyjail", "jail", "sandbox", "osint", "qr", "morse", "zip", "archive", "encoding", "misc", "pow"),
    }
    for cat, kws in kw_map.items():
        for kw in kws:
            if kw in blob:
                scores[cat] += 1.2

    has_elf = False
    for fm in files_meta:
        name_l = str(fm.get("name", "")).lower()
        magic = str(fm.get("magic", ""))
        preview = str(fm.get("text_preview", "")).lower()
        if "ELF" in magic or "PE/DOS" in magic:
            has_elf = True
            if tcp_endpoint or "libc" in name_l:
                scores["pwn"] += 4.5
                signals.append(f"ELF binary + TCP/libc detected ({fm.get('name')})")
            else:
                scores["reverse"] += 4.0
                signals.append(f"Offline ELF/PE binary detected ({fm.get('name')})")
        elif "PCAP" in magic or name_l.endswith((".pcap", ".pcapng")):
            scores["forensics"] += 5.0
            signals.append(f"PCAP capture detected ({fm.get('name')})")
        elif "PNG" in magic or "JPEG" in magic or name_l.endswith((".png", ".jpg", ".jpeg", ".bmp", ".wav")):
            scores["forensics"] += 3.5
            signals.append(f"Media/Stego artifact detected ({fm.get('name')})")
        elif "PEM" in magic or name_l.endswith((".pem", ".pub", ".enc", ".sage")):
            scores["crypto"] += 4.5
            signals.append(f"Cryptographic artifact detected ({fm.get('name')})")
        elif name_l.endswith((".py", ".sage")):
            if any(k in preview for k in ("crypto.util", "getprime", "bytes_to_long", "pow(", "aes.new", "rsa", "xor", "cipher")):
                scores["crypto"] += 4.5
                signals.append(f"Crypto Python source detected ({fm.get('name')})")
            elif any(k in preview for k in ("flask", "fastapi", "django", "render_template", "sqlite3", "http.server")):
                scores["web"] += 4.0
                signals.append(f"Web Python source detected ({fm.get('name')})")
            else:
                scores["misc"] += 2.0
        elif name_l.endswith((".zip", ".tar.gz", ".tgz", ".7z", ".gz")):
            scores["misc"] += 1.5
            signals.append(f"Archive bundle attached ({fm.get('name')})")

    if has_elf and tcp_endpoint:
        scores["pwn"] += 2.0

    ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)
    primary, top_score = ranked[0]
    if top_score <= 0.0:
        primary = "misc"
    secondary = [cat for cat, sc in ranked[1:3] if sc >= max(1.5, top_score * 0.5)]

    return {
        "primary_category": primary,
        "secondary_categories": secondary,
        "scores": {k: round(v, 2) for k, v in scores.items()},
        "confidence": round(min(0.99, 0.55 + top_score / 10.0), 2),
        "signals": signals,
    }


def parse_connection_string(conn_str: str) -> dict[str, Any]:
    """Parse `nc host port`, `tcp://host:port`, or `http(s)://host:port/path` into structured target info."""
    raw = (conn_str or "").strip()
    if not raw:
        return {"kind": "offline", "host": "", "port": None, "url": ""}

    # `nc host port` or `ncat host port`
    m_nc = re.match(r"^(?:nc|ncat|netcat)\s+([A-Za-z0-9._\-]+)\s+(\d+)$", raw, flags=re.IGNORECASE)
    if m_nc:
        host, port = m_nc.group(1), int(m_nc.group(2))
        return {"kind": "tcp", "host": host, "port": port, "url": f"tcp://{host}:{port}"}

    if raw.lower().startswith(("http://", "https://")):
        from urllib.parse import urlparse

        p = urlparse(raw)
        host = (p.hostname or "").strip()
        port = p.port or (443 if p.scheme.lower() == "https" else 80)
        return {"kind": "http", "host": host, "port": port, "url": raw}

    if raw.lower().startswith(("tcp://", "tcps://")):
        from urllib.parse import urlparse

        p = urlparse(raw)
        host = (p.hostname or "").strip()
        return {"kind": "tcp", "host": host, "port": p.port, "url": raw}

    # Bare `host:port`
    m_hp = re.match(r"^([A-Za-z0-9._\-]+):(\d+)$", raw)
    if m_hp:
        host, port = m_hp.group(1), int(m_hp.group(2))
        return {"kind": "tcp", "host": host, "port": port, "url": f"tcp://{host}:{port}"}

    return {"kind": "unknown", "host": raw, "port": None, "url": raw}


class CtfWorkspaceManager:
    """Manages immutable per-task CTF challenge attachments, SHA-256 evidence, and Turn-0 triage."""

    def __init__(
        self,
        data_dir: str | Path,
        evidence_store: EvidenceStore,
        asset_graph: AssetGraph,
    ) -> None:
        self.data_dir = Path(data_dir).resolve()
        self.attachments_root = self.data_dir / "attachments"
        self.attachments_root.mkdir(parents=True, exist_ok=True)
        self.evidence = evidence_store
        self.assets = asset_graph

    def task_attachments_dir(self, task_id: str) -> Path:
        d = (self.attachments_root / task_id).resolve()
        d.mkdir(parents=True, exist_ok=True)
        return d

    def ingest_attachments(
        self,
        task_id: str,
        attachments: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Persist uploaded/copied challenge files into attachments/<task_id>/, EvidenceStore, and AssetGraph."""
        dest_root = self.task_attachments_dir(task_id)
        ingested: list[dict[str, Any]] = []

        for item in attachments:
            raw_name = str(item.get("filename") or item.get("name") or "").strip().replace("\\", "/").lstrip("/")
            if not raw_name or ".." in Path(raw_name).parts:
                continue

            content_bytes: bytes
            if "content_bytes" in item and isinstance(item["content_bytes"], (bytes, bytearray)):
                content_bytes = bytes(item["content_bytes"])
            elif "content_b64" in item and item["content_b64"]:
                content_bytes = base64.b64decode(str(item["content_b64"]))
            elif "source_path" in item and Path(str(item["source_path"])).is_file():
                content_bytes = Path(str(item["source_path"])).read_bytes()
            elif "content" in item:
                content_bytes = str(item["content"]).encode("utf-8")
            else:
                continue

            out_path = (dest_root / raw_name).resolve()
            if not str(out_path).startswith(str(dest_root)):
                continue
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(content_bytes)

            magic = _detect_magic(content_bytes[:2048])
            sha256 = hashlib.sha256(content_bytes).hexdigest()
            ev_hash = self.evidence.put_bytes(
                task_id=task_id,
                content=content_bytes,
                media_type="application/octet-stream",
                source=f"ctf_attachment:{raw_name}",
                metadata={"filename": raw_name, "magic": magic, "size_bytes": len(content_bytes)},
            )

            # Determine AssetType for AssetGraph
            if "ELF" in magic or "PE/DOS" in magic:
                atype = AssetType.BINARY_SAMPLE
            elif "PCAP" in magic or raw_name.lower().endswith((".pcap", ".pcapng")):
                atype = AssetType.PCAP_CAPTURE
            elif "PEM" in magic or raw_name.lower().endswith((".pem", ".pub", ".enc")):
                atype = AssetType.CRYPTO_PARAM
            else:
                atype = AssetType.CHALLENGE_FILE

            attrs: dict[str, Any] = {
                "task_id": task_id,
                "rel_path": f"attachments/{raw_name}",
                "magic": magic,
                "size_bytes": len(content_bytes),
                "sha256": sha256,
                "evidence_hash": ev_hash,
            }
            checksec = _parse_elf_checksec(content_bytes) if "ELF" in magic else None
            if checksec and checksec.get("is_elf"):
                attrs["checksec"] = checksec

            asset_rec = self.assets.ingest_observation(
                AssetObservation(
                    asset_type=atype,
                    value=f"attachments/{raw_name}",
                    origin=AssetOrigin.USER_SEED,
                    attributes=attrs,
                    source_ref=ev_hash,
                ),
                task_id=task_id,
            )

            text_preview = ""
            if "text" in magic or raw_name.lower().endswith((".py", ".txt", ".c", ".h", ".js", ".php", ".yml", ".yaml", ".json", ".md", ".sage")):
                text_preview = content_bytes[:1500].decode("utf-8", errors="replace")

            ingested.append(
                {
                    "name": raw_name,
                    "rel_path": f"attachments/{raw_name}",
                    "asset_id": asset_rec.asset_id,
                    "asset_type": atype.value,
                    "size_bytes": len(content_bytes),
                    "magic": magic,
                    "sha256": sha256,
                    "evidence_hash": ev_hash,
                    "checksec": checksec,
                    "text_preview": text_preview,
                }
            )

        return ingested

    def build_turn0_triage(
        self,
        task_id: str,
        description: str,
        files_meta: list[dict[str, Any]],
        connection_info: str = "",
        hint_category: str = "auto",
    ) -> dict[str, Any]:
        conn = parse_connection_string(connection_info)
        target_url = conn["url"] if conn["kind"] == "http" else ""
        tcp_ep = conn["url"] if conn["kind"] == "tcp" else ""

        # Register remote HTTP or TCP service in AssetGraph if present
        if conn["kind"] == "http" and conn["host"]:
            self.assets.ingest_observation(
                AssetObservation(
                    asset_type=AssetType.ENDPOINT,
                    value=conn["url"],
                    origin=AssetOrigin.USER_SEED,
                    attributes={"task_id": task_id, "host": conn["host"], "port": conn["port"]},
                ),
                task_id=task_id,
            )
        elif conn["kind"] == "tcp" and conn["host"] and conn["port"]:
            self.assets.ingest_observation(
                AssetObservation(
                    asset_type=AssetType.TCP_ENDPOINT,
                    value=conn["url"],
                    origin=AssetOrigin.USER_SEED,
                    attributes={"task_id": task_id, "host": conn["host"], "port": conn["port"]},
                ),
                task_id=task_id,
            )

        classification = classify_ctf_challenge(
            description=description,
            files_meta=files_meta,
            target_url=target_url,
            tcp_endpoint=tcp_ep,
            hint_category=hint_category,
        )
        return {
            "task_id": task_id,
            "connection": conn,
            "classification": classification,
            "attachments": [
                {
                    "rel_path": f["rel_path"],
                    "size_bytes": f["size_bytes"],
                    "magic": f["magic"],
                    "sha256": f["sha256"],
                    "checksec": f.get("checksec"),
                }
                for f in files_meta
            ],
        }
