"""Enterprise 4-Role RBAC Authentication, Separation-of-Duties Guard, and Session Manager."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import secrets
from typing import Any

from xterfusion.models import new_id, utc_now_iso
from xterfusion.storage.db import StateStore


ROLES = ("director", "safety_officer", "red_operator", "blue_observer")

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "director": {
        "campaign:manage",
        "stage_gate:approve",
        "approval:decide",
        "rule:manage",
        "resource:manage",
        "emergency:stop",
        "task:manage",
        "node:manage",
        "script:write",
        "red:observe",
        "blue:ingest",
        "report:export",
        "audit:verify",
        "mcp:manage",
        "adapter:manage",
        "notify:manage",
        "kb:manage",
        "trigger:manage",
        "webshell:exec",
    },
    "safety_officer": {
        "stage_gate:approve",
        "approval:decide",
        "rule:manage",
        "resource:manage",
        "emergency:stop",
        "node:manage",
        "red:observe",
        "report:export",
        "audit:verify",
        "mcp:manage",
        "adapter:manage",
        "notify:manage",
        "kb:manage",
        "trigger:manage",
    },
    "red_operator": {
        "campaign:view",
        "task:manage",
        "script:write",
        "red:observe",
        "report:export",
        # Deliberately NO approval:decide, NO stage_gate:approve (Separation of Duties!)
    },
    "blue_observer": {
        "campaign:view",
        "blue:ingest",
        "report:export",
        "audit:verify",
        # Deliberately NO red:observe (prevents peeking at live red-team thinking during active drills)
    },
}

DEFAULT_USERS: list[tuple[str, str, str, str]] = [
    ("usr_director", "director", "演练总导演 (Director)", "director"),
    ("usr_safety", "safety", "安全审批官 (Safety Officer)", "safety_officer"),
    ("usr_red", "redops", "红队操作员 (Red Operator)", "red_operator"),
    ("usr_blue", "blueobs", "蓝队观察员 (Blue Observer)", "blue_observer"),
]


def _hash_password(password: str, salt: str) -> str:
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000)
    return f"{salt}${dk.hex()}"


def _verify_password(password: str, stored_hash: str) -> bool:
    if "$" not in stored_hash:
        return False
    salt, _ = stored_hash.split("$", 1)
    return hmac.compare_digest(_hash_password(password, salt), stored_hash)


class AuthManager:
    """Handles RBAC users, sessions, and strict separation-of-duties authorization."""

    def __init__(self, store: StateStore, mode: str = "off") -> None:
        self.store = store
        self.mode = mode.strip().lower() if mode else "off"
        self._seed_default_users()

    @property
    def rbac_enabled(self) -> bool:
        return self.mode == "rbac"

    def _seed_default_users(self) -> None:
        now = utc_now_iso()
        if self.store.fetchone("SELECT COUNT(*) AS c FROM users")["c"] > 0:  # type: ignore[index]
            return
        with self.store.transaction() as conn:
            for uid, username, display, role in DEFAULT_USERS:
                salt = secrets.token_hex(8)
                pw_hash = _hash_password(f"{username}123", salt)
                conn.execute(
                    """
                    INSERT OR IGNORE INTO users
                    (user_id, username, display_name, role, password_hash, enabled, created_at)
                    VALUES (?, ?, ?, ?, ?, 1, ?)
                    """,
                    (uid, username, display, role, pw_hash, now),
                )

    def authenticate(self, username: str, password: str) -> dict[str, Any] | None:
        row = self.store.fetchone(
            "SELECT * FROM users WHERE username = ? AND enabled = 1",
            (username.strip().lower(),),
        )
        if not row or not _verify_password(password, row["password_hash"]):
            return None
        token = f"xf_{secrets.token_hex(24)}"
        now_dt = datetime.now(timezone.utc)
        exp_dt = now_dt + timedelta(hours=12)
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO user_sessions (token, user_id, role, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (token, row["user_id"], row["role"], exp_dt.isoformat(), now_dt.isoformat()),
            )
        return {
            "token": token,
            "user_id": row["user_id"],
            "username": row["username"],
            "display_name": row["display_name"],
            "role": row["role"],
            "permissions": sorted(ROLE_PERMISSIONS.get(row["role"], set())),
            "expires_at": exp_dt.isoformat(),
        }

    def get_session_user(self, token: str) -> dict[str, Any] | None:
        if not token:
            return None
        row = self.store.fetchone(
            """
            SELECT s.token, s.expires_at, u.user_id, u.username, u.display_name, u.role
            FROM user_sessions s
            JOIN users u ON s.user_id = u.user_id
            WHERE s.token = ? AND u.enabled = 1
            """,
            (token.strip(),),
        )
        if not row:
            return None
        if datetime.now(timezone.utc) >= datetime.fromisoformat(row["expires_at"]):
            with self.store.transaction() as conn:
                conn.execute("DELETE FROM user_sessions WHERE token = ?", (token.strip(),))
            return None
        return {
            "user_id": row["user_id"],
            "username": row["username"],
            "display_name": row["display_name"],
            "role": row["role"],
            "permissions": sorted(ROLE_PERMISSIONS.get(row["role"], set())),
        }

    def logout(self, token: str) -> None:
        if not token:
            return
        with self.store.transaction() as conn:
            conn.execute("DELETE FROM user_sessions WHERE token = ?", (token.strip(),))

    def list_users(self) -> list[dict[str, Any]]:
        rows = self.store.fetchall(
            "SELECT user_id, username, display_name, role, enabled, created_at FROM users ORDER BY created_at ASC"
        )
        for r in rows:
            r["enabled"] = bool(r["enabled"])
        return rows

    def check_permission(
        self,
        user: dict[str, Any] | None,
        permission: str,
    ) -> tuple[bool, str]:
        if not self.rbac_enabled:
            return True, "RBAC disabled (single-operator mode)."
        if user is None:
            return False, "Authentication required (--auth-mode rbac)."
        role = str(user.get("role", ""))
        perms = ROLE_PERMISSIONS.get(role, set())
        if permission not in perms:
            return (
                False,
                f"职责分离拦截 (RBAC): 角色 '{role}' 无权执行 '{permission}' 操作。",
            )
        return True, "Authorized."
