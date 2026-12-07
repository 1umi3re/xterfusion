"""Notifications subsystem: multi-channel event fan-out with secure channel config.

Public API::

    from xterfusion.notify import NotificationEvent, NotificationService

    service = NotificationService(store)
    channel = service.add_channel("telegram", "ops", {"bot_token": "...", "chat_id": "..."})
    service.emit(NotificationEvent(event_type="task.completed", severity="high",
                                   title="任务完成", summary="全部目标已验证"))
    service.dispatch_pending()

The package is wired into the application by the integration layer; nothing here
starts threads or performs network I/O on import.
"""

from .channels import (
    ALLOW_LOCAL_ENV,
    CHANNEL_KINDS,
    CHANNEL_SPECS,
    SIGNATURE_HEADER,
    ChannelConfigError,
    ChannelError,
    ChannelSpec,
    PermanentError,
    get_channel_spec,
    is_blocked_target_address,
    is_blocked_target_ip,
    is_channel_kind,
    mask_config_for_kind,
    merge_config,
    prepare_config_update,
    validate_config,
    allow_local_targets,
    dingtalk_signed_url,
    feishu_signature,
    send_channel,
    webhook_signature,
)
from .render import (
    CHANNEL_SIZE_CAPS,
    MASK_SENTINEL,
    SEVERITY_LABELS,
    SEVERITY_ORDER,
    SEVERITY_RANK,
    RenderedMessage,
    has_secret_value,
    is_masked,
    mask_config,
    mask_value,
    redact_secrets,
    redact_target,
    render_event,
    render_html,
    render_json_payload,
    render_markdown,
    severity_label,
    severity_rank,
    truncate_bytes,
    truncate_chars,
)
from .service import (
    DEFAULT_DISPATCH_INTERVAL_SEC,
    MAX_DELIVERY_ATTEMPTS,
    NOTIFICATION_SCHEMA_SQL,
    RETRY_BACKOFF_SECONDS,
    NotificationEvent,
    NotificationService,
)

__all__ = [
    # channels
    "ALLOW_LOCAL_ENV",
    "CHANNEL_KINDS",
    "CHANNEL_SPECS",
    "SIGNATURE_HEADER",
    "ChannelConfigError",
    "ChannelError",
    "ChannelSpec",
    "PermanentError",
    "allow_local_targets",
    "dingtalk_signed_url",
    "feishu_signature",
    "get_channel_spec",
    "is_blocked_target_address",
    "is_blocked_target_ip",
    "is_channel_kind",
    "mask_config_for_kind",
    "merge_config",
    "prepare_config_update",
    "send_channel",
    "validate_config",
    "webhook_signature",
    # render
    "CHANNEL_SIZE_CAPS",
    "MASK_SENTINEL",
    "SEVERITY_LABELS",
    "SEVERITY_ORDER",
    "SEVERITY_RANK",
    "RenderedMessage",
    "has_secret_value",
    "is_masked",
    "mask_config",
    "mask_value",
    "redact_secrets",
    "redact_target",
    "render_event",
    "render_html",
    "render_json_payload",
    "render_markdown",
    "severity_label",
    "severity_rank",
    "truncate_bytes",
    "truncate_chars",
    # service
    "DEFAULT_DISPATCH_INTERVAL_SEC",
    "MAX_DELIVERY_ATTEMPTS",
    "NOTIFICATION_SCHEMA_SQL",
    "RETRY_BACKOFF_SECONDS",
    "NotificationEvent",
    "NotificationService",
]
