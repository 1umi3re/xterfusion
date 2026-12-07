"""Fire-and-forget notification hooks used by control-plane components.

Components get an optional ``notifier`` attribute wired by XterFusionApp.  Hook failures
must never affect the governed execution path, so everything is swallowed after logging-less
best effort (the audit trail remains the authoritative record).
"""

from __future__ import annotations

from typing import Any


def emit_safe(
    notifier: Any,
    *,
    event_type: str,
    severity: str,
    title: str,
    summary: str = "",
    payload: dict[str, Any] | None = None,
    task_id: str = "",
    dedupe_key: str = "",
) -> bool:
    if notifier is None:
        return False
    try:
        from xterfusion.notify import NotificationEvent

        notifier.emit(
            NotificationEvent(
                event_type=event_type,
                severity=severity,
                title=title,
                summary=summary,
                payload=dict(payload or {}),
                task_id=task_id,
                dedupe_key=dedupe_key,
            )
        )
        return True
    except Exception:  # noqa: BLE001 - notifications must never break execution
        return False


def get_notifier(component: Any) -> Any:
    return getattr(component, "notifier", None)
