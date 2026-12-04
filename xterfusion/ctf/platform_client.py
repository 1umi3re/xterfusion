"""Opt-in CTFd / GZCTF Online CTF Platform Connector with Verified-Only Anti-Spam Flag Submission Ledger."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from typing import Any, Callable
import urllib.error
import urllib.request

from xterfusion.models import ExplorationNodeType, NodeStatus, new_id, utc_now_iso
from xterfusion.storage.db import StateStore


HttpRequester = Callable[[str, str, dict[str, str], dict[str, Any] | None], tuple[int, dict[str, Any]]]


def _default_http_request(
    method: str,
    url: str,
    headers: dict[str, str],
    body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
    req_hdrs = dict(headers)
    if data is not None:
        req_hdrs.setdefault("Content-Type", "application/json")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, data=data, headers=req_hdrs, method=method)
    try:
        with opener.open(req, timeout=15.0) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return int(resp.status), json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        exc.close()
        try:
            return int(exc.code), json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError:
            return int(exc.code), {"error": raw[:300]}


class CtfPlatformClient:
    """
    Optional CTFd / GZCTF API connector (disabled by default until explicitly enabled).
    Safety guarantees:
      1. NEVER submits an unverified guess — requires an IndependentVerifier-VERIFIED Finding node.
      2. Idempotent SHA-256 deduplication prevents submitting the same flag twice.
      3. Enforces per-challenge max_attempts and cooldown_sec to prevent platform rate-limit bans.
    """

    DEFAULT_CONFIG_ID = "default_ctf_platform"

    def __init__(
        self,
        store: StateStore,
        http_requester: HttpRequester | None = None,
    ) -> None:
        self.store = store
        self._request = http_requester or _default_http_request
        self._ensure_default_config()

    def _ensure_default_config(self) -> None:
        row = self.store.fetchone(
            "SELECT config_id FROM ctf_platform_configs WHERE config_id = ?",
            (self.DEFAULT_CONFIG_ID,),
        )
        if row is None:
            with self.store.transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO ctf_platform_configs
                    (config_id, platform_type, base_url, api_token, enabled,
                     auto_submit_verified, max_attempts_per_challenge, cooldown_sec, updated_at)
                    VALUES (?, 'ctfd', '', '', 0, 0, 3, 15, ?)
                    """,
                    (self.DEFAULT_CONFIG_ID, utc_now_iso()),
                )

    def get_config(self, include_secret: bool = False) -> dict[str, Any]:
        row = self.store.fetchone(
            "SELECT * FROM ctf_platform_configs WHERE config_id = ?",
            (self.DEFAULT_CONFIG_ID,),
        )
        assert row is not None
        tok = str(row["api_token"] or "")
        masked = f"{tok[:4]}...{tok[-3:]}" if len(tok) > 8 else ("***" if tok else "")
        out = {
            "config_id": row["config_id"],
            "platform_type": row["platform_type"],
            "base_url": row["base_url"],
            "api_token_masked": masked,
            "enabled": bool(row["enabled"]),
            "auto_submit_verified": bool(row["auto_submit_verified"]),
            "max_attempts_per_challenge": int(row["max_attempts_per_challenge"]),
            "cooldown_sec": int(row["cooldown_sec"]),
            "updated_at": row["updated_at"],
        }
        if include_secret:
            out["api_token"] = tok
        return out

    def update_config(self, patch: dict[str, Any]) -> dict[str, Any]:
        cur = self.get_config(include_secret=True)
        platform_type = str(patch.get("platform_type", cur["platform_type"])).strip().lower()
        if platform_type not in ("ctfd", "gzctf"):
            platform_type = "ctfd"
        base_url = str(patch.get("base_url", cur["base_url"])).strip().rstrip("/")
        api_token = cur["api_token"]
        if "api_token" in patch and str(patch["api_token"]).strip() and "..." not in str(patch["api_token"]):
            api_token = str(patch["api_token"]).strip()
        enabled = bool(patch.get("enabled", cur["enabled"]))
        auto_submit = bool(patch.get("auto_submit_verified", cur["auto_submit_verified"]))
        max_att = max(1, min(10, int(patch.get("max_attempts_per_challenge", cur["max_attempts_per_challenge"]))))
        cooldown = max(1, min(300, int(patch.get("cooldown_sec", cur["cooldown_sec"]))))

        with self.store.transaction() as conn:
            conn.execute(
                """
                UPDATE ctf_platform_configs
                SET platform_type = ?, base_url = ?, api_token = ?, enabled = ?,
                    auto_submit_verified = ?, max_attempts_per_challenge = ?, cooldown_sec = ?, updated_at = ?
                WHERE config_id = ?
                """,
                (
                    platform_type,
                    base_url,
                    api_token,
                    1 if enabled else 0,
                    1 if auto_submit else 0,
                    max_att,
                    cooldown,
                    utc_now_iso(),
                    self.DEFAULT_CONFIG_ID,
                ),
            )
        return self.get_config()

    def _auth_headers(self, cfg: dict[str, Any]) -> dict[str, str]:
        tok = cfg.get("api_token", "")
        if cfg["platform_type"] == "ctfd":
            return {"Authorization": f"Token {tok}"} if tok else {}
        return {"Authorization": f"Bearer {tok}"} if tok else {}

    def fetch_remote_challenges(self) -> list[dict[str, Any]]:
        cfg = self.get_config(include_secret=True)
        if not cfg["enabled"] or not cfg["base_url"]:
            raise PermissionError("CTF platform connector is disabled or missing base_url.")
        endpoint = (
            f"{cfg['base_url']}/api/v1/challenges"
            if cfg["platform_type"] == "ctfd"
            else f"{cfg['base_url']}/api/game/challenges"
        )
        code, data = self._request("GET", endpoint, self._auth_headers(cfg), None)
        if code != 200:
            raise RuntimeError(f"Failed to fetch challenges from {endpoint} (HTTP {code}): {data}")
        items = data.get("data") if isinstance(data, dict) else data
        if not isinstance(items, list):
            return []
        return [
            {
                "remote_challenge_id": str(c.get("id", "")),
                "name": str(c.get("name") or c.get("title") or "Untitled"),
                "category": str(c.get("category") or "auto").lower(),
                "value": int(c.get("value") or c.get("score") or 0),
                "description": str(c.get("description") or ""),
                "connection_info": str(c.get("connection_info") or ""),
            }
            for c in items
            if isinstance(c, dict)
        ]

    def submit_verified_flag(
        self,
        task_id: str,
        remote_challenge_id: str,
        flag: str,
        finding_id: str,
    ) -> dict[str, Any]:
        """Submit a flag ONLY if backed by an IndependentVerifier-VERIFIED Finding and within rate limits."""
        cfg = self.get_config(include_secret=True)
        if not cfg["enabled"] or not cfg["base_url"]:
            raise PermissionError("CTF platform connector is disabled; enable it before submitting flags.")

        # 1. Hard gate: verify that finding_id is a VERIFIED FINDING belonging to task_id
        f_row = self.store.fetchone(
            "SELECT * FROM exploration_nodes WHERE node_id = ? AND task_id = ? AND node_type = ?",
            (finding_id, task_id, ExplorationNodeType.FINDING.value),
        )
        if not f_row or f_row["status"] != NodeStatus.VERIFIED.value:
            raise PermissionError(
                f"Anti-spam guard: finding '{finding_id}' is not IndependentVerifier-VERIFIED; unverified flag submission blocked."
            )

        clean_flag = (flag or "").strip()
        if not clean_flag:
            raise ValueError("Flag must not be empty.")
        flag_hash = hashlib.sha256(clean_flag.encode("utf-8")).hexdigest()
        preview = f"{clean_flag[:10]}...{clean_flag[-4:]}" if len(clean_flag) > 16 else clean_flag

        # 2. Idempotent deduplication check
        dup = self.store.fetchone(
            "SELECT * FROM ctf_flag_submissions WHERE task_id = ? AND remote_challenge_id = ? AND flag_sha256 = ?",
            (task_id, remote_challenge_id, flag_hash),
        )
        if dup:
            return {
                "submission_id": dup["submission_id"],
                "status": dup["status"],
                "deduplicated": True,
                "remote_response": json.loads(dup["remote_response_json"] or "{}"),
            }

        # 3. Anti-ban rate-limit & max-attempts ledger check
        prior = self.store.fetchall(
            "SELECT created_at FROM ctf_flag_submissions WHERE task_id = ? AND remote_challenge_id = ? ORDER BY created_at DESC",
            (task_id, remote_challenge_id),
        )
        if len(prior) >= cfg["max_attempts_per_challenge"]:
            raise PermissionError(
                f"Anti-ban cap reached: {len(prior)}/{cfg['max_attempts_per_challenge']} submissions already sent for challenge {remote_challenge_id}."
            )
        if prior:
            try:
                last_dt = datetime.fromisoformat(prior[0]["created_at"])
                elapsed = (datetime.now(timezone.utc) - last_dt).total_seconds()
                if elapsed < cfg["cooldown_sec"]:
                    raise PermissionError(
                        f"Cooldown active: wait {round(cfg['cooldown_sec'] - elapsed, 1)}s before next submission."
                    )
            except ValueError:
                pass

        # 4. Perform platform submission
        if cfg["platform_type"] == "ctfd":
            url = f"{cfg['base_url']}/api/v1/challenges/attempt"
            payload = {"challenge_id": int(remote_challenge_id) if remote_challenge_id.isdigit() else remote_challenge_id, "submission": clean_flag}
        else:
            url = f"{cfg['base_url']}/api/game/challenges/{remote_challenge_id}/submit"
            payload = {"flag": clean_flag}

        code, resp = self._request("POST", url, self._auth_headers(cfg), payload)
        resp_status = str((resp.get("data") or {}).get("status") if isinstance(resp.get("data"), dict) else resp.get("status", ""))
        accepted = code == 200 and resp_status.lower() in ("correct", "already_solved", "accepted", "ok")
        status_label = "accepted" if accepted else ("rejected" if code in (200, 400) else f"error_{code}")

        sub_id = new_id("sub")
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO ctf_flag_submissions
                (submission_id, task_id, remote_challenge_id, flag_sha256, flag_preview,
                 finding_id, status, remote_response_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sub_id,
                    task_id,
                    remote_challenge_id,
                    flag_hash,
                    preview,
                    finding_id,
                    status_label,
                    json.dumps(resp, ensure_ascii=False),
                    utc_now_iso(),
                ),
            )
        self.store.record_audit(
            task_id=task_id,
            actor="ctf_platform_client",
            event_type="ctf_flag_submitted",
            payload={
                "submission_id": sub_id,
                "remote_challenge_id": remote_challenge_id,
                "finding_id": finding_id,
                "status": status_label,
            },
        )
        return {
            "submission_id": sub_id,
            "status": status_label,
            "accepted": accepted,
            "deduplicated": False,
            "remote_response": resp,
        }

    def list_submissions(self, task_id: str | None = None) -> list[dict[str, Any]]:
        if task_id:
            rows = self.store.fetchall(
                "SELECT * FROM ctf_flag_submissions WHERE task_id = ? ORDER BY created_at DESC",
                (task_id,),
            )
        else:
            rows = self.store.fetchall("SELECT * FROM ctf_flag_submissions ORDER BY created_at DESC LIMIT 100")
        for r in rows:
            r["remote_response"] = json.loads(r.pop("remote_response_json", "{}"))
        return rows
