"""Deterministic, secret-free rendering of notification events for each channel kind.

The renderer is a leaf helper: it knows nothing about SQLite, threads or delivery
state.  Its only job is to turn a :class:`~xterfusion.notify.service.NotificationEvent`
into a message body that is stable for identical input, safe to embed in IM clients
(untrusted titles must not become clickable links or image beacons) and never
contains credentials (payload values whose keys look secret are masked, URL query
secrets are redacted and bearer/bot tokens are scrubbed from free text).
"""

from __future__ import annotations

from dataclasses import dataclass
import html
import json
import re
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

if TYPE_CHECKING:  # pragma: no cover - import only for type checkers
    from .service import NotificationEvent


SEVERITY_ORDER: tuple[str, ...] = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK: dict[str, int] = {name: rank for rank, name in enumerate(SEVERITY_ORDER)}
SEVERITY_LABELS: dict[str, str] = {
    "info": "ℹ️ 信息",
    "low": "🔵 低危",
    "medium": "🟡 中危",
    "high": "🟠 高危",
    "critical": "🔴 严重",
}

# kind -> (limit, unit).  WeCom caps markdown *bytes*, Telegram caps the HTML text
# *runes*; using the wrong unit silently over-truncates CJK content, so each channel
# declares its own unit here.
CHANNEL_SIZE_CAPS: dict[str, tuple[int, str]] = {
    "dingtalk": (20_000, "bytes"),
    "feishu": (24_000, "bytes"),
    "wecom": (4_096, "bytes"),
    "telegram": (4_096, "chars"),
    "email": (262_144, "bytes"),
    "webhook": (65_536, "bytes"),
}

MASK_SENTINEL = "__masked__"

MAX_TITLE_CHARS = 200
MAX_SUMMARY_CHARS = 4_000
MAX_FIELD_VALUE_CHARS = 300
MAX_LINK_COUNT = 5
MAX_PAYLOAD_DEPTH = 5

_SECRET_KEY_RE = re.compile(
    r"(?:secret|token|passw(?:or)?d|api[_-]?key|apikey|authorization|auth|credential|cookie|session|signature)",
    re.IGNORECASE,
)
# ``name=value`` pairs in free text / URLs where ``name`` is credential-like.
_SECRET_PAIR_RE = re.compile(
    r"(?i)\b(access_token|bot_token|refresh_token|id_token|api[_-]?key|apikey|secret|password|passwd|sign|token|key)"
    r"=([^&\s\"'<>]+)"
)
_TELEGRAM_TOKEN_RE = re.compile(r"/bot\d+:[A-Za-z0-9_-]+")
_BEARER_RE = re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}")
_URL_USERINFO_RE = re.compile(r"(?i)\b(https?://)[^/\s@]+@")

_MARKDOWN_ESCAPE_TABLE = str.maketrans(
    {
        "\\": "\\\\",
        "`": "\\`",
        "*": "\\*",
        "_": "\\_",
        "[": "\\[",
        "]": "\\]",
        "(": "\\(",
        ")": "\\)",
        "!": "\\!",
        "#": "\\#",
        ">": "\\>",
        "|": "\\|",
        "~": "\\~",
        "-": "\\-",
        "+": "\\+",
        "=": "\\=",
    }
)


def severity_rank(severity: str) -> int:
    """Return the ordinal of *severity*; unknown/empty severities rank as 0 (info)."""
    return SEVERITY_RANK.get(str(severity or "").strip().lower(), 0)


def severity_label(severity: str) -> str:
    """Return a human label for *severity*, echoing unknown values verbatim."""
    key = str(severity or "").strip().lower()
    return SEVERITY_LABELS.get(key, str(severity or "info"))


def truncate_bytes(text: str, max_bytes: int) -> str:
    """Truncate *text* to <= *max_bytes* UTF-8 bytes without cutting a character."""
    if max_bytes <= 0 or len(text.encode("utf-8")) <= max_bytes:
        return text
    suffix = "…"
    budget = max_bytes - len(suffix.encode("utf-8"))
    if budget < 0:
        budget = max_bytes
        suffix = ""
    encoded = text.encode("utf-8")[:budget]
    # Drop a trailing partial multi-byte sequence.
    while encoded:
        try:
            decoded = encoded.decode("utf-8")
        except UnicodeDecodeError:
            encoded = encoded[:-1]
            continue
        return decoded + suffix
    return suffix


def truncate_chars(text: str, max_chars: int) -> str:
    """Truncate *text* to <= *max_chars* characters, appending an ellipsis when cut."""
    if max_chars <= 0:
        return text
    runes = list(text)
    if len(runes) <= max_chars:
        return text
    if max_chars <= 1:
        return "".join(runes[:max_chars])
    return "".join(runes[: max_chars - 1]) + "…"


def one_line(text: Any, max_chars: int = 0) -> str:
    """Collapse *text* to a single line and optionally truncate it."""
    collapsed = " ".join(str(text or "").split())
    return truncate_chars(collapsed, max_chars) if max_chars else collapsed


def redact_secrets(text: str) -> str:
    """Scrub credential-looking material from free text (errors, titles, summaries)."""
    if not text:
        return ""
    scrubbed = _SECRET_PAIR_RE.sub(lambda match: f"{match.group(1)}=***", text)
    scrubbed = _TELEGRAM_TOKEN_RE.sub("/bot***", scrubbed)
    scrubbed = _BEARER_RE.sub(lambda match: f"{match.group(1)}***", scrubbed)
    scrubbed = _URL_USERINFO_RE.sub(lambda match: f"{match.group(1)}***@", scrubbed)
    return scrubbed


def redact_target(url: str) -> str:
    """Return only ``scheme://host[:port]`` so error messages never leak path tokens."""
    try:
        parts = urlsplit(str(url or ""))
    except ValueError:
        return "<invalid-url>"
    if not parts.scheme or not parts.hostname:
        return "<invalid-url>"
    host = parts.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError:
        port = None
    return f"{parts.scheme}://{host}" + (f":{port}" if port else "")


def mask_value(value: Any) -> Any:
    """Mask a credential for public API output as ``__masked__:<last6>``.

    Values shorter than 7 characters are masked without a tail hint so the whole
    secret is never disclosed.  Non-string containers are masked wholesale.
    """
    if not isinstance(value, str):
        return MASK_SENTINEL
    if not value:
        return ""
    if len(value) <= 6:
        return MASK_SENTINEL
    return f"{MASK_SENTINEL}:{value[-6:]}"


def is_masked(value: Any) -> bool:
    """Return True if *value* is a mask sentinel meaning "keep the stored secret"."""
    return isinstance(value, str) and value.startswith(MASK_SENTINEL)


def has_secret_value(value: Any) -> bool:
    """Return True when *value* carries an actual credential worth masking."""
    return not (value is None or value == "" or value == {} or value == [])


def mask_config(kind: str, config: dict[str, Any], secret_keys: tuple[str, ...]) -> dict[str, Any]:
    """Return a copy of *config* with the channel's credential fields masked."""
    masked: dict[str, Any] = dict(config or {})
    for key in secret_keys:
        if key in masked and has_secret_value(masked[key]):
            masked[key] = mask_value(masked[key])
    return masked


def contains_masked(value: Any) -> bool:
    """Return True when a mask sentinel is present anywhere inside *value*."""
    if isinstance(value, str):
        return value.startswith(MASK_SENTINEL)
    if isinstance(value, dict):
        return any(contains_masked(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return any(contains_masked(v) for v in value)
    return False


def _escape_markdown(text: str) -> str:
    return str(text).translate(_MARKDOWN_ESCAPE_TABLE)


def _escape_html(text: str) -> str:
    return html.escape(str(text), quote=True)


def _html_lines(text: str) -> str:
    return _escape_html(text).replace("\n", "<br>")


def _redact_url(url: str) -> str:
    """Redact credential-like query values and userinfo from a URL."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return redact_secrets(url)
    netloc = parts.netloc
    if parts.username or parts.password:
        host = parts.hostname or ""
        port = f":{parts.port}" if parts.port else ""
        netloc = f"{host}{port}"
    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        query = urlencode(
            [(key, "***" if _SECRET_KEY_RE.search(key) else value) for key, value in pairs],
            doseq=True,
        )
    return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))


def _sanitize_value(value: Any, depth: int = 0) -> Any:
    """Recursively scrub a payload value; secret-keyed entries become masks."""
    if depth > MAX_PAYLOAD_DEPTH:
        return "<max-depth>"
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for raw_key in sorted(value, key=lambda item: str(item)):
            key = str(raw_key)
            if _SECRET_KEY_RE.search(key):
                sanitized[key] = MASK_SENTINEL
            else:
                sanitized[key] = _sanitize_value(value[raw_key], depth + 1)
        return sanitized
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(item, depth + 1) for item in list(value)[:50]]
    if isinstance(value, str):
        cleaned = redact_secrets(value)
        if "://" in cleaned[:16]:
            cleaned = _redact_url(cleaned)
        return truncate_chars(cleaned, MAX_FIELD_VALUE_CHARS)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return truncate_chars(redact_secrets(str(value)), MAX_FIELD_VALUE_CHARS)


def _payload(event: "NotificationEvent") -> dict[str, Any]:
    payload = getattr(event, "payload", None)
    return payload if isinstance(payload, dict) else {}


def _event_links(event: "NotificationEvent") -> list[dict[str, str]]:
    """Extract safe http(s) links from ``payload["links"]`` (strings or dicts)."""
    raw_links = _payload(event).get("links") or []
    if not isinstance(raw_links, (list, tuple)):
        return []
    links: list[dict[str, str]] = []
    for raw in list(raw_links)[:MAX_LINK_COUNT]:
        if isinstance(raw, str):
            url, label = raw.strip(), raw.strip()
        elif isinstance(raw, dict):
            url = str(raw.get("url") or raw.get("href") or "").strip()
            label = str(raw.get("label") or raw.get("title") or url).strip()
        else:
            continue
        try:
            parts = urlsplit(url)
        except ValueError:
            continue
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            continue
        links.append({"label": one_line(redact_secrets(label), 120) or url, "url": _redact_url(url)})
    return links


def _event_fields(event: "NotificationEvent") -> dict[str, str]:
    """Build the deterministic ``fields`` mapping rendered under the summary."""
    fields: dict[str, str] = {}
    event_type = str(getattr(event, "event_type", "") or "").strip()
    if event_type:
        fields["event_type"] = event_type
    task_id = str(getattr(event, "task_id", "") or "").strip()
    if task_id:
        fields["task_id"] = task_id
    asset_ids = getattr(event, "asset_ids", None) or []
    if isinstance(asset_ids, (list, tuple)) and asset_ids:
        fields["asset_ids"] = ", ".join(str(asset) for asset in list(asset_ids)[:8])
    dedupe_key = str(getattr(event, "dedupe_key", "") or "").strip()
    if dedupe_key:
        fields["dedupe_key"] = dedupe_key

    payload = _payload(event)
    explicit_fields = payload.get("fields")
    if isinstance(explicit_fields, dict):
        for raw_key in sorted(explicit_fields, key=lambda item: str(item)):
            fields[str(raw_key)] = explicit_fields[raw_key]
    for raw_key in sorted(payload, key=lambda item: str(item)):
        key = str(raw_key)
        if key in ("fields", "links"):
            continue
        fields[key] = payload[raw_key]

    rendered: dict[str, str] = {}
    for key, value in fields.items():
        if _SECRET_KEY_RE.search(key):
            rendered[one_line(key)] = MASK_SENTINEL
            continue
        sanitized = _sanitize_value(value)
        if isinstance(sanitized, (dict, list)):
            text = json.dumps(sanitized, ensure_ascii=False, sort_keys=True, default=str)
        else:
            text = str(sanitized)
        rendered[one_line(key, 80)] = one_line(text, MAX_FIELD_VALUE_CHARS)
    return rendered


def render_markdown(event: "NotificationEvent") -> str:
    """Render the event as escaped markdown (used by DingTalk/WeCom/Feishu/email)."""
    raw_title = str(getattr(event, "title", "") or getattr(event, "event_type", "") or "")
    title = one_line(redact_secrets(raw_title), MAX_TITLE_CHARS)
    severity = str(getattr(event, "severity", "") or "info").strip().lower()
    lines = [f"### {_escape_markdown(severity_label(severity))} · {_escape_markdown(title)}"]

    summary = truncate_chars(redact_secrets(str(getattr(event, "summary", "") or "")), MAX_SUMMARY_CHARS)
    summary = summary.strip()
    if summary:
        lines.append("")
        lines.append(_escape_markdown(summary))

    fields = _event_fields(event)
    if fields:
        lines.append("")
        for key, value in fields.items():
            lines.append(f"- **{_escape_markdown(key)}**: {_escape_markdown(value)}")

    links = _event_links(event)
    if links:
        lines.append("")
        for link in links:
            destination = link["url"].replace(" ", "%20").replace("(", "%28").replace(")", "%29")
            lines.append(f"[{_escape_markdown(link['label'])}]({destination})")
    return "\n".join(lines)


def render_html(event: "NotificationEvent") -> str:
    """Render the event as escaped HTML (used by Telegram and email fallback)."""
    raw_title = str(getattr(event, "title", "") or getattr(event, "event_type", "") or "")
    title = one_line(redact_secrets(raw_title), MAX_TITLE_CHARS)
    severity = str(getattr(event, "severity", "") or "info").strip().lower()
    parts = [f"<div><b>{_escape_html(severity_label(severity))} · {_escape_html(title)}</b></div>"]

    summary = truncate_chars(redact_secrets(str(getattr(event, "summary", "") or "")), MAX_SUMMARY_CHARS)
    if summary.strip():
        parts.append(f"<div>{_html_lines(summary.strip())}</div>")

    fields = _event_fields(event)
    if fields:
        rows = [f"<div><b>{_escape_html(key)}</b>: {_escape_html(value)}</div>" for key, value in fields.items()]
        parts.append("".join(rows))

    links = _event_links(event)
    if links:
        anchors = [
            f'<div><a href="{_escape_html(link["url"])}">{_escape_html(link["label"])}</a></div>'
            for link in links
        ]
        parts.append("".join(anchors))
    return "".join(parts)


def render_json_payload(event: "NotificationEvent") -> dict[str, Any]:
    """Render the event as a JSON-safe dict for generic webhooks."""
    raw_title = str(getattr(event, "title", "") or getattr(event, "event_type", "") or "")
    severity = str(getattr(event, "severity", "") or "info").strip().lower()
    asset_ids = getattr(event, "asset_ids", None) or []
    return {
        "event_type": str(getattr(event, "event_type", "") or ""),
        "severity": severity,
        "title": one_line(redact_secrets(raw_title), MAX_TITLE_CHARS),
        "summary": truncate_chars(
            redact_secrets(str(getattr(event, "summary", "") or "")), MAX_SUMMARY_CHARS
        ),
        "task_id": str(getattr(event, "task_id", "") or ""),
        "asset_ids": [str(asset) for asset in list(asset_ids)[:50]]
        if isinstance(asset_ids, (list, tuple))
        else [],
        "fields": _event_fields(event),
        "links": _event_links(event),
    }


@dataclass(frozen=True)
class RenderedMessage:
    """A fully rendered notification ready to hand to one channel adapter."""

    kind: str
    title: str
    markdown: str
    html: str
    payload: dict[str, Any]
    json_text: str

    @property
    def text(self) -> str:
        """The primary body for the channel kind (HTML, JSON or markdown)."""
        if self.kind == "telegram":
            return self.html
        if self.kind == "webhook":
            return self.json_text
        return self.markdown


def _fit_json_payload(payload: dict[str, Any], max_bytes: int) -> tuple[dict[str, Any], str]:
    """Ensure the serialized JSON payload fits *max_bytes*, shrinking deterministically."""
    def _dump(value: dict[str, Any]) -> str:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))

    text = _dump(payload)
    if len(text.encode("utf-8")) <= max_bytes:
        return payload, text
    minimal: dict[str, Any] = {
        "event_type": payload.get("event_type", ""),
        "severity": payload.get("severity", "info"),
        "title": truncate_chars(str(payload.get("title", "")), 200),
        "summary": truncate_chars(str(payload.get("summary", "")), 500),
        "truncated": True,
    }
    text = _dump(minimal)
    if len(text.encode("utf-8")) > max_bytes:
        minimal = {"event_type": str(payload.get("event_type", ""))[:64], "truncated": True}
        text = _dump(minimal)
    return minimal, text


def render_event(event: "NotificationEvent", kind: str) -> RenderedMessage:
    """Render *event* for *kind*, enforcing that channel's size cap.

    Rendering is deterministic: identical input produces byte-identical output and
    field ordering never depends on hash iteration order.
    """
    channel_kind = str(kind or "").strip().lower()
    if channel_kind not in CHANNEL_SIZE_CAPS:
        raise ValueError(f"not a notification channel kind: {kind!r}")

    limit, unit = CHANNEL_SIZE_CAPS[channel_kind]
    raw_title = str(getattr(event, "title", "") or getattr(event, "event_type", "") or "")
    title = one_line(redact_secrets(raw_title), MAX_TITLE_CHARS)
    markdown = render_markdown(event)
    html_body = render_html(event)
    payload = render_json_payload(event)

    if unit == "bytes":
        markdown = truncate_bytes(markdown, limit)
        html_body = truncate_bytes(html_body, limit)
    else:
        markdown = truncate_chars(markdown, limit)
        html_body = truncate_chars(html_body, limit)

    payload, json_text = _fit_json_payload(payload, limit)
    return RenderedMessage(
        kind=channel_kind,
        title=title,
        markdown=markdown,
        html=html_body,
        payload=payload,
        json_text=json_text,
    )
