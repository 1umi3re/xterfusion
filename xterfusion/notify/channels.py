"""Leaf notification channel adapters: validation, masking, SSRF guard and delivery.

This module is deliberately dependency-free (standard library only).  Channel
configuration travels as a plain ``dict`` in the
``notification_channels.config_json`` column and is never retained on the adapter,
so one registry instance can be reused concurrently by every configured bot.

Security invariants enforced here:

* credentials never appear in public config output (``mask_config``) and are never
  carried over to a *new* destination when a channel's target changes
  (``prepare_config_update``);
* delivery URLs are resolved once, every resolved address is checked against the
  local/link-local/multicast block list and the socket is dialled to that same
  validated IP (covers DNS rebinding); redirects are followed manually for at most
  two hops and must stay on the same host;
* error strings never embed the full delivery URL, because DingTalk/WeCom/Feishu
  and Telegram credentials live in the URL path or query string.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
import hashlib
import hmac
import html as html_module
import http.client
import ipaddress
import json
import os
import re
import smtplib
import socket
import ssl
import time
from typing import Any, Callable
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from .render import (
    MASK_SENTINEL,
    RenderedMessage,
    has_secret_value,
    is_masked,
    mask_value,
    redact_secrets,
    redact_target,
)


CHANNEL_KINDS: tuple[str, ...] = ("dingtalk", "feishu", "wecom", "telegram", "email", "webhook")

ALLOW_LOCAL_ENV = "XF_NOTIFY_ALLOW_LOCAL"
REQUEST_TIMEOUT_SEC = 15.0
RESPONSE_READ_LIMIT = 8 * 1024
MAX_REDIRECTS = 2
SIGNATURE_HEADER = "X-XF-Signature"
USER_AGENT = "XterFusion-Notify/1.0"

_RESERVED_HEADERS = {"host", "content-length", "transfer-encoding", "connection"}
_EMAIL_ADDRESS_RE = re.compile(r"^[^@\s]+@[^@\s]+$")
_MISSING = object()


class ChannelError(Exception):
    """Transient delivery failure: the delivery should be retried with backoff."""


class PermanentError(ChannelError):
    """Non-retryable delivery failure (bad credentials/config, target rejected)."""


class ChannelConfigError(ValueError):
    """Invalid channel configuration; the message is meant for the operator."""


# ---------------------------------------------------------------------------
# config helpers
# ---------------------------------------------------------------------------


def _cfg_text(config: dict[str, Any], key: str) -> str:
    value = config.get(key)
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    return ""


def _cfg_int(config: dict[str, Any], key: str, default: int = 0) -> int:
    value = config.get(key)
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str) and value.strip():
        try:
            return int(value.strip())
        except ValueError:
            return default
    return default


def _cfg_bool(config: dict[str, Any], key: str, default: bool = False) -> bool:
    value = config.get(key)
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in ("1", "true", "yes", "on"):
            return True
        if normalized in ("0", "false", "no", "off"):
            return False
        return default
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return bool(value)
    return default


def _cfg_str_list(config: dict[str, Any], key: str) -> list[str]:
    value = config.get(key)
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, (list, tuple)):
        out = [str(item).strip() for item in value if not isinstance(item, (dict, list))]
        return [item for item in out if item]
    return []


def _require_text(config: dict[str, Any], key: str, label: str) -> str:
    value = _cfg_text(config, key)
    if not value:
        raise ChannelConfigError(f"缺少{label}（{key}）")
    return value


def _validate_http_url(url: str, label: str = "Webhook 地址") -> None:
    if not url:
        raise ChannelConfigError(f"缺少{label}")
    if any(character.isspace() or ord(character) < 32 for character in url):
        raise ChannelConfigError(f"{label}无效：包含空白或控制字符")
    try:
        parts = urlsplit(url)
    except ValueError as exc:  # pragma: no cover - urlsplit rarely raises
        raise ChannelConfigError(f"{label}无效：无法解析") from exc
    if parts.scheme.lower() not in ("http", "https"):
        raise ChannelConfigError(f"{label}无效：仅支持 http/https 协议")
    if not parts.hostname:
        raise ChannelConfigError(f"{label}无效：缺少主机名")
    if parts.username or parts.password:
        raise ChannelConfigError(f"{label}不允许内嵌用户名/密码")
    try:
        _ = parts.port
    except ValueError as exc:
        raise ChannelConfigError(f"{label}无效：端口不是合法数字") from exc


def _validate_email_address(address: str, label: str) -> None:
    if not _EMAIL_ADDRESS_RE.match(address):
        raise ChannelConfigError(f"{label}不是合法邮箱地址: {address!r}")


# ---------------------------------------------------------------------------
# masking / config update (destination-change rule)
# ---------------------------------------------------------------------------


def _same_config_value(left: Any, right: Any) -> bool:
    """Compare two config values, treating "empty" as equivalent to "absent"."""

    def _blank(value: Any) -> bool:
        return value is None or (isinstance(value, str) and not value.strip())

    if _blank(left) and _blank(right):
        return True
    try:
        encoded_left = json.dumps(left, ensure_ascii=False, sort_keys=True, default=str)
        encoded_right = json.dumps(right, ensure_ascii=False, sort_keys=True, default=str)
    except (TypeError, ValueError):  # pragma: no cover - unserializable payload
        return left is right
    return encoded_left == encoded_right


def merge_config(stored: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    """Merge a partial config patch over the stored config.

    Rules: a mask sentinel keeps the stored value; an empty string explicitly
    clears the field; anything else overwrites.  Keys absent from *patch* are
    preserved (partial-update semantics).
    """
    merged: dict[str, Any] = dict(stored or {})
    for key, value in (patch or {}).items():
        if is_masked(value):
            continue
        if isinstance(value, str) and not value.strip():
            merged.pop(key, None)
            continue
        merged[key] = value
    return merged


def prepare_config_update(
    kind: str, existing_config: dict[str, Any], patch: dict[str, Any]
) -> dict[str, Any]:
    """Merge a channel config update, enforcing the destination-change rule.

    The channel credential is masked in API output, but a partial PATCH that only
    rewrites the *destination* must not silently reuse the stored credential: that
    would hand the credential to an operator-chosen endpoint.  Whenever a
    destination key changes and the stored config still holds a credential for
    the channel, every credential key must be explicitly re-entered (a new value,
    or an explicit empty string meaning "no credential anymore"); the mask
    sentinel and omitted keys are rejected.
    """
    spec = get_channel_spec(kind)
    stored = existing_config if isinstance(existing_config, dict) else {}
    if not isinstance(patch, dict):
        raise ChannelConfigError("config 必须是 JSON 对象")

    secret_keys = spec.secret_keys()
    for key, value in patch.items():
        if key in secret_keys:
            if not isinstance(value, str) and contains_masked_value(value):
                raise ChannelConfigError(
                    f"凭据字段 {key!r} 内容中不能夹带掩码标记 {MASK_SENTINEL}："
                    "该字段只能整体沿用或整体提交新值"
                )
        elif contains_masked_value(value):
            raise ChannelConfigError(
                f"字段 {key!r} 不是凭据字段，不能使用掩码占位值 {MASK_SENTINEL}"
            )

    changed = [
        key
        for key in spec.destination_keys()
        if key in patch
        and not is_masked(patch[key])
        and not _same_config_value(patch[key], stored.get(key))
    ]
    if changed:
        missing: list[str] = []
        for key in secret_keys:
            if _is_blank(stored.get(key)):
                continue  # nothing stored to protect for this credential
            value = patch.get(key, _MISSING)
            if value is _MISSING or is_masked(value):
                missing.append(key)
        if missing:
            changed_text = "、".join(changed)
            missing_text = "、".join(missing)
            raise ChannelConfigError(
                f"目标地址（{changed_text}）已变更，请同时重新填写凭据字段（{missing_text}）："
                "填入新值，或显式留空表示不再需要凭据。"
                "原凭据只对旧地址有效，继续沿用等于把它交给新地址。"
            )

    merged = merge_config(stored, patch)
    spec.validate(merged)
    return merged


def contains_masked_value(value: Any) -> bool:
    """Return True when a mask sentinel is present anywhere inside *value*."""
    if isinstance(value, str):
        return value.startswith(MASK_SENTINEL)
    if isinstance(value, dict):
        return any(contains_masked_value(item) for item in value.values())
    if isinstance(value, (list, tuple)):
        return any(contains_masked_value(item) for item in value)
    return False


def _is_blank(value: Any) -> bool:
    return value is None or (isinstance(value, str) and not value.strip())


def mask_config_for_kind(kind: str, config: dict[str, Any]) -> dict[str, Any]:
    """Mask every credential key declared by *kind*'s channel spec."""
    spec = get_channel_spec(kind)
    masked = dict(config or {})
    for key in spec.secret_keys():
        if key in masked and has_secret_value(masked[key]):
            masked[key] = mask_value(masked[key])
    return masked


def validate_config(kind: str, config: dict[str, Any]) -> None:
    """Validate a *new* channel config; mask sentinels are rejected on create."""
    spec = get_channel_spec(kind)
    if not isinstance(config, dict):
        raise ChannelConfigError("config 必须是 JSON 对象")
    if contains_masked_value(config):
        raise ChannelConfigError(f"新建渠道不能使用掩码占位值 {MASK_SENTINEL}")
    spec.validate(config)


# ---------------------------------------------------------------------------
# SSRF guard: resolve once, vet every address, dial the vetted address
# ---------------------------------------------------------------------------


def allow_local_targets() -> bool:
    """Return True when delivery to loopback/link-local targets is explicitly allowed."""
    raw = os.environ.get(ALLOW_LOCAL_ENV, "").strip().lower()
    return raw in ("1", "true", "yes", "on")


def is_blocked_target_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True for loopback/link-local/multicast/unspecified addresses.

    RFC1918 private ranges are *not* blocked: internal Mattermost / SMTP relays are
    a legitimate deployment.  The block list targets loopback (same-host admin
    ports), link-local (cloud metadata 169.254.169.254) and multicast/unspecified.
    """
    if isinstance(ip, ipaddress.IPv6Address):
        mapped = ip.ipv4_mapped
        if mapped is not None:
            return is_blocked_target_ip(mapped)
        return bool(ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified)
    return bool(ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified)


def is_blocked_target_address(address: str) -> bool:
    """Return True when the literal IP/host string names a blocked delivery target."""
    text = str(address or "").strip().strip("[]")
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False  # hostname: the dial-time resolver performs the actual check
    return is_blocked_target_ip(ip)


def _resolve_target(host: str, port: int) -> list[tuple[int, int, int, str, tuple[Any, ...]]]:
    """Resolve *host* and return vetted getaddrinfo tuples.

    Resolution happens exactly once; the returned sockaddr values are what the
    caller dials, so a DNS-rebinding second answer cannot bypass the check.
    """
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        reason = exc.strerror or "DNS 解析失败"
        raise ChannelError(f"无法解析投递目标 {redact_secrets(host)}: {reason}") from exc
    if not infos:
        raise ChannelError(f"投递目标 {redact_secrets(host)} 没有可用地址")
    vetted: list[tuple[int, int, int, str, tuple[Any, ...]]] = []
    blocked: set[str] = set()
    for info in infos:
        family, socktype, proto, canonname, sockaddr = info
        try:
            ip = ipaddress.ip_address(str(sockaddr[0]))
        except ValueError as exc:  # pragma: no cover - getaddrinfo always returns IPs
            raise ChannelError("投递目标解析结果不是合法 IP 地址") from exc
        if is_blocked_target_ip(ip):
            blocked.add(str(ip))
        vetted.append((family, socktype, proto, canonname, sockaddr))
    if blocked and not allow_local_targets():
        raise PermanentError(
            "拒绝投递到本机/链路本地地址 "
            + ", ".join(sorted(blocked))
            + f"（如确需投递到本机服务，设置 {ALLOW_LOCAL_ENV}=1）"
        )
    return vetted


def _dial(host: str, port: int, timeout: float) -> socket.socket:
    """Connect to *host*/*port* using the validated address list."""
    vetted = _resolve_target(host, port)
    last_error = ""
    for family, socktype, proto, _canonname, sockaddr in vetted:
        sock = socket.socket(family, socktype, proto)
        try:
            sock.settimeout(timeout)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last_error = str(exc)
            sock.close()
            continue
    raise ChannelError(f"连接投递目标 {redact_secrets(host)} 失败: {redact_secrets(last_error)}")


class _GuardedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection whose socket is opened through the SSRF dial guard."""

    def connect(self) -> None:  # noqa: D401 - stdlib override
        timeout = self.timeout if self.timeout is not None else REQUEST_TIMEOUT_SEC
        self.sock = _dial(self.host, self.port, float(timeout))


class _GuardedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection with the same dial guard and normal certificate verification."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        timeout: float = REQUEST_TIMEOUT_SEC,
        context: ssl.SSLContext | None = None,
    ) -> None:
        context = context or ssl.create_default_context()
        super().__init__(host, port, timeout=timeout, context=context)
        self._guard_context = context

    def connect(self) -> None:  # noqa: D401 - stdlib override
        timeout = self.timeout if self.timeout is not None else REQUEST_TIMEOUT_SEC
        raw_socket = _dial(self.host, self.port, float(timeout))
        try:
            self.sock = self._guard_context.wrap_socket(raw_socket, server_hostname=self.host)
        except OSError:
            raw_socket.close()
            raise


def _effective_port(parts: Any) -> int:
    try:
        port = parts.port
    except ValueError:
        return -1
    if port:
        return port
    return 443 if parts.scheme.lower() == "https" else 80


def _same_redirect_target(origin_url: str, redirect_url: str) -> bool:
    """Only same-host, same-port, same-scheme redirects are followed."""
    origin = urlsplit(origin_url)
    redirect = urlsplit(redirect_url)
    if redirect.scheme.lower() not in ("http", "https"):
        return False
    return (
        redirect.scheme.lower() == origin.scheme.lower()
        and (redirect.hostname or "").lower() == (origin.hostname or "").lower()
        and _effective_port(redirect) == _effective_port(origin)
    )


def _request_once(
    method: str, url: str, body: bytes | None, headers: dict[str, str]
) -> tuple[int, bytes, list[tuple[str, str]]]:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise PermanentError("投递地址只支持 http/https")
    host = parts.hostname
    if not host:
        raise PermanentError("投递地址缺少主机名")
    try:
        port = parts.port
    except ValueError as exc:
        raise PermanentError("投递地址端口无效") from exc
    port = port or (443 if scheme == "https" else 80)
    target_path = parts.path or "/"
    if parts.query:
        target_path = f"{target_path}?{parts.query}"

    if scheme == "https":
        connection: http.client.HTTPConnection = _GuardedHTTPSConnection(
            host, port, timeout=REQUEST_TIMEOUT_SEC
        )
    else:
        connection = _GuardedHTTPConnection(host, port, timeout=REQUEST_TIMEOUT_SEC)
    try:
        connection.request(method, target_path, body=body, headers=headers)
        response = connection.getresponse()
        status = response.status
        response_body = response.read(RESPONSE_READ_LIMIT)
        return status, response_body, list(response.getheaders())
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        raise ChannelError(f"网络请求失败: {redact_secrets(str(exc))}") from exc
    except ValueError as exc:
        raise PermanentError(f"请求构造失败: {redact_secrets(str(exc))}") from exc
    finally:
        try:
            connection.close()
        except Exception:  # noqa: BLE001 - best-effort socket cleanup
            pass


def _request_following_redirects(
    method: str, url: str, body: bytes | None, headers: dict[str, str]
) -> tuple[int, bytes, str]:
    """Perform the request, following at most MAX_REDIRECTS same-host redirects."""
    current_url = url
    current_method = method
    current_body = body
    for hop in range(MAX_REDIRECTS + 1):
        status, response_body, response_headers = _request_once(
            current_method, current_url, current_body, headers
        )
        location = ""
        for name, value in response_headers:
            if name.lower() == "location":
                location = value
                break
        if status not in (301, 302, 303, 307, 308) or not location:
            return status, response_body, current_url
        if hop >= MAX_REDIRECTS:
            raise PermanentError("投递地址重定向次数过多")
        redirect_url = urljoin(current_url, location)
        if not _same_redirect_target(current_url, redirect_url):
            raise PermanentError(
                f"拒绝跨主机重定向（{redact_target(current_url)} → {redact_target(redirect_url)}）"
            )
        if status == 303 or (status in (301, 302) and current_method not in ("GET", "HEAD")):
            current_method, current_body = "GET", None
        current_url = redirect_url
    raise PermanentError("投递地址重定向次数过多")  # pragma: no cover


def _check_response_status(status: int, url: str) -> None:
    if 200 <= status < 300:
        return
    if status in (408, 425, 429) or status >= 500:
        raise ChannelError(f"投递失败: HTTP {status}（{redact_target(url)}）")
    raise PermanentError(f"投递失败: HTTP {status}（{redact_target(url)}）")


def _default_headers() -> dict[str, str]:
    return {
        "Content-Type": "application/json; charset=utf-8",
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    }


def _post_json(
    url: str, payload: Any, extra_headers: dict[str, str] | None = None
) -> tuple[int, bytes]:
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    headers = _default_headers()
    if extra_headers:
        headers.update({str(key): str(value) for key, value in extra_headers.items()})
    status, response_body, _effective_url = _request_following_redirects("POST", url, raw, headers)
    _check_response_status(status, url)
    return status, response_body


def _post_raw(
    method: str, url: str, raw_body: bytes, extra_headers: dict[str, str]
) -> tuple[int, bytes]:
    headers = _default_headers()
    headers.update({str(key): str(value) for key, value in extra_headers.items()})
    status, response_body, _effective_url = _request_following_redirects(
        method, url, raw_body, headers
    )
    _check_response_status(status, url)
    return status, response_body


def _parse_json_response(response_body: bytes) -> dict[str, Any]:
    try:
        decoded = json.loads(response_body.decode("utf-8", "replace"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ChannelError("投递响应不是合法 JSON") from exc
    if not isinstance(decoded, dict):
        raise ChannelError("投递响应不是 JSON 对象")
    return decoded


# ---------------------------------------------------------------------------
# message helpers (channels accept a string or a RenderedMessage)
# ---------------------------------------------------------------------------


def _message_title_markdown(message: Any) -> tuple[str, str]:
    if isinstance(message, RenderedMessage):
        return message.title, message.markdown
    text = str(message)
    return "", text


def _message_html(message: Any) -> str:
    if isinstance(message, RenderedMessage):
        return message.html or message.markdown
    return html_module.escape(str(message), quote=False)


def _message_payload(message: Any) -> tuple[dict[str, Any], str]:
    if isinstance(message, RenderedMessage):
        return message.payload, message.json_text
    if isinstance(message, dict):
        text = json.dumps(message, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        return message, text
    text = json.dumps({"text": str(message)}, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return {"text": str(message)}, text


# ---------------------------------------------------------------------------
# signing helpers
# ---------------------------------------------------------------------------


def dingtalk_signed_url(webhook: str, secret: str, timestamp_ms: int | None = None) -> str:
    """Append DingTalk's ``timestamp``/``sign`` query parameters when a secret is set."""
    if not secret:
        return webhook
    timestamp = str(timestamp_ms if timestamp_ms is not None else int(time.time() * 1000))
    digest = hmac.new(secret.encode("utf-8"), f"{timestamp}\n{secret}".encode("utf-8"), hashlib.sha256)
    signature = base64.b64encode(digest.digest()).decode("ascii")
    parts = urlsplit(webhook)
    query = list(parse_qsl(parts.query, keep_blank_values=True))
    query.extend([("timestamp", timestamp), ("sign", signature)])
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))


def feishu_signature(secret: str, timestamp: str) -> str:
    """Feishu custom-bot signature: HMAC key is ``timestamp + "\\n" + secret``, empty body."""
    signing_key = f"{timestamp}\n{secret}".encode("utf-8")
    digest = hmac.new(signing_key, b"", hashlib.sha256)
    return base64.b64encode(digest.digest()).decode("ascii")


def webhook_signature(secret: str, body: bytes) -> str:
    """Hex HMAC-SHA256 of the exact request body, sent as ``X-XF-Signature``."""
    return hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def _json_fragment(value: Any) -> str:
    """JSON-escape *value* for safe substitution inside a JSON body template."""
    return json.dumps(str(value if value is not None else ""), ensure_ascii=False)[1:-1]


def render_body_template(template: str, payload: dict[str, Any]) -> str:
    """Substitute ``{{field}}`` / ``{{json}}`` placeholders in a webhook body template."""
    values = {
        "{{json}}": json.dumps(payload, ensure_ascii=False, sort_keys=True),
        "{{event_type}}": _json_fragment(payload.get("event_type", "")),
        "{{severity}}": _json_fragment(payload.get("severity", "")),
        "{{title}}": _json_fragment(payload.get("title", "")),
        "{{summary}}": _json_fragment(payload.get("summary", "")),
        "{{task_id}}": _json_fragment(payload.get("task_id", "")),
    }
    rendered = template
    for placeholder, replacement in values.items():
        rendered = rendered.replace(placeholder, replacement)
    return rendered


# ---------------------------------------------------------------------------
# channel implementations
# ---------------------------------------------------------------------------


def _validate_dingtalk(config: dict[str, Any]) -> None:
    _validate_http_url(_require_text(config, "webhook", "Webhook 地址"))
    secret = config.get("secret")
    if secret is not None and not isinstance(secret, str):
        raise ChannelConfigError("secret 必须是字符串")


def _validate_feishu(config: dict[str, Any]) -> None:
    _validate_http_url(_require_text(config, "webhook", "Webhook 地址"))
    secret = config.get("secret")
    if secret is not None and not isinstance(secret, str):
        raise ChannelConfigError("secret 必须是字符串")


def _validate_wecom(config: dict[str, Any]) -> None:
    _validate_http_url(_require_text(config, "webhook", "Webhook 地址"))


def _validate_telegram(config: dict[str, Any]) -> None:
    _require_text(config, "bot_token", "Bot Token")
    _require_text(config, "chat_id", "Chat ID")
    base_url = _cfg_text(config, "base_url")
    if base_url:
        _validate_http_url(base_url, "API 地址")


def _validate_email(config: dict[str, Any]) -> None:
    _require_text(config, "host", "SMTP 服务器地址")
    port_given = config.get("port")
    if port_given is not None and port_given != "":
        port = _cfg_int(config, "port")
        if port <= 0 or port > 65535:
            raise ChannelConfigError("SMTP 端口无效（应为 1-65535）")
    sender = _require_text(config, "from", "发件人地址")
    _validate_email_address(sender, "发件人地址")
    recipients = _cfg_str_list(config, "to")
    if not recipients:
        raise ChannelConfigError("至少需要一个收件人地址（to）")
    for recipient in recipients:
        _validate_email_address(recipient, "收件人地址")
    username = config.get("username")
    if username is not None and not isinstance(username, str):
        raise ChannelConfigError("username 必须是字符串")
    password = config.get("password")
    if password is not None and not isinstance(password, str):
        raise ChannelConfigError("password 必须是字符串")


def _validate_webhook(config: dict[str, Any]) -> None:
    _validate_http_url(_require_text(config, "url", "Webhook URL"), "Webhook URL")
    method = config.get("method")
    if method is not None and not isinstance(method, str):
        raise ChannelConfigError("method 必须是字符串")
    normalized_method = (_cfg_text(config, "method") or "POST").upper()
    if normalized_method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
        raise ChannelConfigError("method 仅支持 GET/POST/PUT/PATCH/DELETE")
    headers = config.get("headers")
    if headers is not None:
        if not isinstance(headers, dict):
            raise ChannelConfigError("headers 必须是 JSON 对象")
        for key, value in headers.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise ChannelConfigError("headers 的键和值都必须是字符串")
            if key.strip().lower() in _RESERVED_HEADERS:
                raise ChannelConfigError(f"headers 不能覆盖系统头 {key!r}")
    template = config.get("body_template")
    if template is not None and not isinstance(template, str):
        raise ChannelConfigError("body_template 必须是字符串")
    secret = config.get("secret")
    if secret is not None and not isinstance(secret, str):
        raise ChannelConfigError("secret 必须是字符串")


def _send_dingtalk(config: dict[str, Any], message: Any) -> tuple[int, str]:
    _validate_dingtalk(config)
    title, markdown = _message_title_markdown(message)
    endpoint = dingtalk_signed_url(_cfg_text(config, "webhook"), _cfg_text(config, "secret"))
    payload = {"msgtype": "markdown", "markdown": {"title": title or "XterFusion 通知", "text": markdown}}
    _status, response_body = _post_json(endpoint, payload)
    result = _parse_json_response(response_body)
    errcode = _cfg_int(result, "errcode", 0)
    if errcode:
        raise PermanentError(
            f"钉钉返回错误 {errcode}: {redact_secrets(str(result.get('errmsg', '')))[:200]}"
        )
    return 1, ""


def _send_feishu(config: dict[str, Any], message: Any) -> tuple[int, str]:
    _validate_feishu(config)
    _title, markdown = _message_title_markdown(message)
    payload: dict[str, Any] = {"msg_type": "text", "content": {"text": markdown}}
    secret = _cfg_text(config, "secret")
    if secret:
        timestamp = str(int(time.time() * 1000))
        payload["timestamp"] = timestamp
        payload["sign"] = feishu_signature(secret, timestamp)
    _status, response_body = _post_json(_cfg_text(config, "webhook"), payload)
    result = _parse_json_response(response_body)
    code = result.get("code", result.get("StatusCode", 0))
    try:
        code_value = int(code or 0)
    except (TypeError, ValueError):
        code_value = 0
    if code_value != 0:
        message_text = result.get("msg", result.get("StatusMessage", ""))
        raise PermanentError(
            f"飞书返回错误 {code_value}: {redact_secrets(str(message_text))[:200]}"
        )
    return 1, ""


def _send_wecom(config: dict[str, Any], message: Any) -> tuple[int, str]:
    _validate_wecom(config)
    _title, markdown = _message_title_markdown(message)
    payload = {"msgtype": "markdown", "markdown": {"content": markdown}}
    _status, response_body = _post_json(_cfg_text(config, "webhook"), payload)
    result = _parse_json_response(response_body)
    errcode = _cfg_int(result, "errcode", 0)
    if errcode:
        detail = redact_secrets(str(result.get("errmsg", "")))[:200]
        if errcode == 45009:  # platform quota window rolls; backoff can recover
            raise ChannelError(f"企业微信限流 {errcode}: {detail}")
        raise PermanentError(f"企业微信返回错误 {errcode}: {detail}")
    return 1, ""


def _send_telegram(config: dict[str, Any], message: Any) -> tuple[int, str]:
    _validate_telegram(config)
    token = _cfg_text(config, "bot_token")
    base_url = _cfg_text(config, "base_url") or "https://api.telegram.org"
    endpoint = f"{base_url.rstrip('/')}/bot{token}/sendMessage"
    payload = {
        "chat_id": _cfg_text(config, "chat_id"),
        "text": _message_html(message),
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }
    _status, response_body = _post_json(endpoint, payload)
    result = _parse_json_response(response_body)
    if not result.get("ok"):
        error_code = _cfg_int(result, "error_code", 0)
        description = redact_secrets(str(result.get("description", "")))[:200]
        if error_code == 429:
            raise ChannelError(f"Telegram 限流 {error_code}: {description}")
        raise PermanentError(f"Telegram 返回错误 {error_code}: {description}")
    return 1, ""


def _send_email(config: dict[str, Any], message: Any) -> tuple[int, str]:
    _validate_email(config)
    host = _cfg_text(config, "host")
    port = _cfg_int(config, "port", 465) or 465
    sender = _cfg_text(config, "from")
    recipients = _cfg_str_list(config, "to")
    username = _cfg_text(config, "username")
    password = _cfg_text(config, "password")
    use_tls = _cfg_bool(config, "use_tls", True)
    title, markdown = _message_title_markdown(message)
    html_body = _message_html(message)

    email_message = EmailMessage()
    email_message["Subject"] = title or "XterFusion 通知"
    email_message["From"] = sender
    email_message["To"] = ", ".join(recipients)
    email_message["Date"] = formatdate(localtime=False)
    email_message["Message-ID"] = make_msgid(domain="xterfusion.local")
    email_message.set_content(markdown or "")
    if html_body and html_body != markdown:
        email_message.add_alternative(html_body, subtype="html")

    # Vets loopback/link-local before smtplib connects; RFC1918 relays are allowed.
    _resolve_target(host, port)

    client: smtplib.SMTP | smtplib.SMTP_SSL
    try:
        if use_tls:
            client = smtplib.SMTP_SSL(
                host, port, timeout=REQUEST_TIMEOUT_SEC, context=ssl.create_default_context()
            )
        else:
            client = smtplib.SMTP(host, port, timeout=REQUEST_TIMEOUT_SEC)
    except (smtplib.SMTPException, OSError) as exc:
        raise ChannelError(f"连接 SMTP 服务器失败: {redact_secrets(str(exc))[:200]}") from exc
    try:
        client.ehlo()
        encrypted = use_tls
        if not use_tls:
            try:
                if client.has_extn("starttls"):
                    client.starttls(context=ssl.create_default_context())
                    client.ehlo()
                    encrypted = True
            except (smtplib.SMTPException, OSError) as exc:
                raise ChannelError(f"SMTP STARTTLS 失败: {redact_secrets(str(exc))[:200]}") from exc
        if username:
            if not encrypted:
                raise PermanentError(
                    "拒发凭据：SMTP 连接未加密。请启用 use_tls（465 隐式 TLS）"
                    "或使用支持 STARTTLS 的端口。"
                )
            try:
                client.login(username, password)
            except smtplib.SMTPAuthenticationError as exc:
                raise PermanentError(
                    f"SMTP 认证失败: {exc.smtp_code} {redact_secrets(str(exc.smtp_error))[:120]}"
                ) from exc
            except smtplib.SMTPException as exc:
                raise PermanentError(f"SMTP 认证失败: {redact_secrets(str(exc))[:200]}") from exc
        try:
            client.send_message(email_message)
        except smtplib.SMTPRecipientsRefused as exc:
            refused = ", ".join(sorted(exc.recipients))
            raise PermanentError(f"收件人被 SMTP 服务器拒绝: {redact_secrets(refused)[:200]}") from exc
        except smtplib.SMTPSenderRefused as exc:
            raise PermanentError(
                f"发件人被 SMTP 服务器拒绝: {exc.smtp_code} {redact_secrets(str(exc.smtp_error))[:120]}"
            ) from exc
        except smtplib.SMTPDataError as exc:
            detail = f"SMTP 数据阶段失败: {exc.smtp_code} {redact_secrets(str(exc.smtp_error))[:120]}"
            if 500 <= int(exc.smtp_code) < 600:
                raise PermanentError(detail) from exc
            raise ChannelError(detail) from exc
        except (smtplib.SMTPException, OSError) as exc:
            raise ChannelError(f"发送邮件失败: {redact_secrets(str(exc))[:200]}") from exc
    finally:
        try:
            client.quit()
        except (smtplib.SMTPException, OSError):
            pass
    return 1, ""


def _send_webhook(config: dict[str, Any], message: Any) -> tuple[int, str]:
    _validate_webhook(config)
    url = _cfg_text(config, "url")
    method = (_cfg_text(config, "method") or "POST").upper()
    payload, json_text = _message_payload(message)
    template = config.get("body_template")
    if isinstance(template, str) and template.strip():
        rendered_template = render_body_template(template, payload)
        try:
            json.loads(rendered_template)
        except json.JSONDecodeError as exc:
            raise PermanentError(f"body_template 渲染结果不是合法 JSON: {exc.msg}") from exc
        raw_body = rendered_template.encode("utf-8")
    else:
        raw_body = json_text.encode("utf-8")

    headers: dict[str, str] = {}
    custom_headers = config.get("headers")
    if isinstance(custom_headers, dict):
        headers = {str(key): str(value) for key, value in custom_headers.items()}
    secret = _cfg_text(config, "secret")
    if secret:
        headers[SIGNATURE_HEADER] = webhook_signature(secret, raw_body)
    _status, _response_body = _post_raw(method, url, raw_body, headers)
    return 1, ""


# ---------------------------------------------------------------------------
# registry
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ChannelSpec:
    """Per-kind channel adapter contract (validation + secrets + delivery)."""

    kind: str
    validate: Callable[[dict[str, Any]], None]
    secret_keys: Callable[[], tuple[str, ...]]
    destination_keys: Callable[[], tuple[str, ...]]
    send: Callable[[dict[str, Any], Any], tuple[int, str]]
    default_rate_per_min: Callable[[], int]


def _constant(value: int) -> Callable[[], int]:
    return lambda: value


CHANNEL_SPECS: dict[str, ChannelSpec] = {
    spec.kind: spec
    for spec in (
        ChannelSpec(
            kind="dingtalk",
            validate=_validate_dingtalk,
            secret_keys=lambda: ("webhook", "secret"),
            destination_keys=lambda: ("webhook",),
            send=_send_dingtalk,
            default_rate_per_min=_constant(20),
        ),
        ChannelSpec(
            kind="feishu",
            validate=_validate_feishu,
            secret_keys=lambda: ("webhook", "secret"),
            destination_keys=lambda: ("webhook",),
            send=_send_feishu,
            default_rate_per_min=_constant(100),
        ),
        ChannelSpec(
            kind="wecom",
            validate=_validate_wecom,
            secret_keys=lambda: ("webhook",),
            destination_keys=lambda: ("webhook",),
            send=_send_wecom,
            default_rate_per_min=_constant(20),
        ),
        ChannelSpec(
            kind="telegram",
            validate=_validate_telegram,
            secret_keys=lambda: ("bot_token",),
            destination_keys=lambda: ("base_url",),
            send=_send_telegram,
            default_rate_per_min=_constant(20),
        ),
        ChannelSpec(
            kind="email",
            validate=_validate_email,
            secret_keys=lambda: ("password",),
            destination_keys=lambda: ("host", "port", "use_tls"),
            send=_send_email,
            default_rate_per_min=_constant(60),
        ),
        ChannelSpec(
            kind="webhook",
            validate=_validate_webhook,
            # The URL often embeds a token and custom headers usually carry auth,
            # so both are treated as credentials; changing the URL then forces the
            # operator to restate the headers (blocks credential exfiltration).
            secret_keys=lambda: ("url", "headers", "secret"),
            destination_keys=lambda: ("url",),
            send=_send_webhook,
            default_rate_per_min=_constant(0),
        ),
    )
}


def get_channel_spec(kind: str) -> ChannelSpec:
    """Return the registered spec for *kind* or raise :class:`ChannelConfigError`."""
    spec = CHANNEL_SPECS.get(str(kind or "").strip().lower())
    if spec is None:
        raise ChannelConfigError(
            f"不支持的通知渠道类型: {kind!r}（可选: {', '.join(CHANNEL_KINDS)}）"
        )
    return spec


def is_channel_kind(kind: str) -> bool:
    """Return True when *kind* is a registered channel kind."""
    return str(kind or "").strip().lower() in CHANNEL_SPECS


def send_channel(kind: str, config: dict[str, Any], message: Any) -> tuple[int, str]:
    """Deliver *message* through the adapter registered for *kind*."""
    return get_channel_spec(kind).send(config, message)
