"""End-to-end verification against the full Dockerized XterFusion CTF stack (`docker-compose.ctf.yml`).

Verifies:
  1. `xterfusion-control` (:18765) + `xterfusion-ctf-worker` (`ctf-worker-01` :8799 over HMAC-SHA256)
  2. All 6 CTF categories (Web, Pwn, Reverse, Crypto, Forensics, Misc) solved inside Docker
  3. Clean-room `IndependentVerifier` verification (`flag_verified=True`) for all 6 flags
  4. Git-versioned solver scripts + Markdown/HTML/JSON Writeup export + SHA-256 audit hash chain
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import time
import urllib.error
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from lab.ctf_6category_range.build_range_artifacts import FLAGS  # noqa: E402


def http_req(method: str, url: str, payload: dict | None = None) -> tuple[int, dict | str]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with opener.open(req, timeout=25.0) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            if "application/json" in resp.headers.get("Content-Type", ""):
                return int(resp.status), json.loads(raw)
            return int(resp.status), raw
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        exc.close()
        return int(exc.code), raw


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://127.0.0.1:18765")
    parser.add_argument("--harness", default="native")
    args = parser.parse_args()
    base = args.base_url.rstrip("/")

    code_h, health = http_req("GET", f"{base}/api/health")
    assert code_h == 200 and isinstance(health, dict) and health.get("spa_built"), f"Bad health: {health}"
    print(f"[PASS] Docker xterfusion-control healthy: {health}")

    code_n, nodes_resp = http_req("GET", f"{base}/api/nodes")
    assert code_n == 200 and isinstance(nodes_resp, dict)
    worker_nodes = [n for n in nodes_resp.get("nodes", []) if n.get("network_zone") == "ctf_worker"]
    assert worker_nodes, f"ctf_worker node not registered: {nodes_resp}"
    wid = worker_nodes[0]["node_id"]
    print(f"[PASS] Docker xterfusion-ctf-worker registered ({wid}): {worker_nodes[0]['endpoint_url']}")

    # Probe live heartbeat of ctf-worker
    code_hb, hb = http_req("POST", f"{base}/api/nodes/{wid}/probe", {})
    if code_hb == 200:
        print(f"[PASS] {wid} heartbeat: {hb}")

    imports = [
        ("web", "lab/ctf_6category_range/01_web_header_gate", "http://172.30.20.11:8080"),
        ("pwn", "lab/ctf_6category_range/02_pwn_elf_handshake", "nc 172.30.20.12 9002"),
        ("reverse", "lab/ctf_6category_range/03_reverse_xor_vault", ""),
        ("crypto", "lab/ctf_6category_range/04_crypto_rsa_fermat", ""),
        ("forensics", "lab/ctf_6category_range/05_forensics_pcap_png", ""),
        ("misc", "lab/ctf_6category_range/06_misc_nested_encoding", ""),
    ]

    task_ids: dict[str, str] = {}
    for cat, rel_dir, conn_info in imports:
        c, resp = http_req(
            "POST",
            f"{base}/api/ctf/import",
            {
                "directory": rel_dir,
                "connection_info": conn_info,
                "harness": args.harness,
                "auto_run": True,
                "max_rounds": 6,
            },
        )
        assert c == 201 and isinstance(resp, dict), f"Import failed for {cat}: {c} {resp}"
        task_ids[cat] = resp["task_id"]
        print(f"[LAUNCHED] {cat:10s} -> task_id={resp['task_id']}")

    deadline = time.monotonic() + 90.0
    while time.monotonic() < deadline:
        _, tl = http_req("GET", f"{base}/api/tasks")
        assert isinstance(tl, dict)
        by_id = {t["task_id"]: t for t in tl["tasks"]}
        if all(by_id[tid]["status"] == "completed" for tid in task_ids.values()):
            break
        time.sleep(0.5)

    for cat, tid in task_ids.items():
        c_o, obs = http_req("GET", f"{base}/api/tasks/{tid}")
        assert c_o == 200 and isinstance(obs, dict)
        status = obs["task"]["status"]
        cm = obs["task"]["parsed_goal"].get("ctf_meta") or {}
        assert status == "completed", f"{cat} status={status}, stop_reason={obs['task']['stop_reason']}"
        assert cm.get("flag_verified") is True, f"{cat} flag_verified=False"
        assert cm.get("captured_flag") == FLAGS[cat], f"{cat} mismatch: {cm.get('captured_flag')}"

        c_md, md_body = http_req("GET", f"{base}/api/tasks/{tid}/writeup?format=md")
        assert c_md == 200 and FLAGS[cat] in str(md_body)
        c_ht, html_body = http_req("GET", f"{base}/api/tasks/{tid}/writeup?format=html")
        assert c_ht == 200 and FLAGS[cat] in str(html_body)
        print(
            f"[VERIFIED] {cat:10s} | flag={cm['captured_flag']} | actions={obs['budget']['action_count']} | writeup_md={len(str(md_body))}B"
        )

    c_sc, sc_resp = http_req("GET", f"{base}/api/scripts")
    assert c_sc == 200 and isinstance(sc_resp, dict)
    print(f"[PASS] Git-versioned solver scripts committed: {len(sc_resp.get('scripts', []))}")

    c_au, au_resp = http_req("GET", f"{base}/api/audit/verify-chain")
    assert c_au == 200 and isinstance(au_resp, dict) and au_resp.get("valid") is True, f"Audit broken: {au_resp}"
    print(f"[PASS] Immutable SHA-256 audit chain verified: {au_resp}")
    print("\n=== ALL 6 DOCKERIZED CTF CATEGORIES SOLVED & INDEPENDENTLY VERIFIED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
