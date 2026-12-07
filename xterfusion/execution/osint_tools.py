"""Passive OSINT provider tools: Shodan / FOFA / Quake / ZoomEye / VirusTotal.

This module is the *read-only* external-attack-surface layer of XterFusion.  Every
tool is a passive third-party lookup: it never connects to the target itself, it
only asks a public cyber-threat-intelligence API what has already been observed.
That property is why a whole class of queries can be authorised by the passive
OSINT gate (:func:`check_passive_scope`) even when active scanning is forbidden.

Design notes
------------
* **stdlib only** -- the repository ships with zero runtime dependencies.
* **API keys live in the state DB, never in proposals/logs.**  ``api_keys`` stores
  the plaintext value for outbound requests plus a pre-computed masked form for
  display; :func:`list_api_keys` never returns plaintext.
* **Injectable HTTP** -- every provider accepts ``get`` (or a richer
  ``get(url, headers, timeout, method=..., body=...)`` callable) so tests never
  touch the network.  The default transport is ``urllib`` which honours
  ``HTTP_PROXY`` / ``HTTPS_PROXY`` / ``NO_PROXY`` from the environment, verifies
  TLS certificates, and caps response bodies at 2 MiB.
* **Bounded normalisation** -- provider JSON is heterogeneous; each provider
  normalises into one shared item shape and hard-caps a page at 100 items.
* **Per-provider token bucket** -- an in-process bucket keyed by provider with
  ``rpm`` read from ``api_keys``.  The clock is injectable, so rate limiting is
  deterministic in tests.
"""

from __future__ import annotations

import base64
import inspect
import ipaddress
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

from xterfusion.control.scope import ScopeEnforcer
from xterfusion.models import ScopePolicy, utc_now_iso
from xterfusion.storage.db import StateStore

__all__ = [
    "DEFAULT_RPM",
    "MAX_HTTP_BODY_BYTES",
    "MAX_ITEMS_PER_PROVIDER",
    "OSINT_PROVIDERS",
    "OSINT_TOOL_NAMES",
    "PROVIDER_BY_TOOL",
    "FofaProvider",
    "OsintHTTPError",
    "OsintProviderError",
    "OsintRateLimitedError",
    "QuakeProvider",
    "ShodanProvider",
    "TokenBucket",
    "VirusTotalProvider",
    "ZoomEyeProvider",
    "check_passive_scope",
    "ensure_api_keys_schema",
    "extract_scope_identifiers",
    "get_api_key",
    "http_get_json",
    "list_api_keys",
    "mask_api_key",
    "reset_rate_limits",
    "run_osint_tool",
    "set_api_key",
]

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

OSINT_TOOL_NAMES = frozenset(
    {
        "shodan_search",
        "fofa_search",
        "quake_search",
        "zoomeye_search",
        "virustotal_lookup",
    }
)

PROVIDER_BY_TOOL: dict[str, str] = {
    "shodan_search": "shodan",
    "fofa_search": "fofa",
    "quake_search": "quake",
    "zoomeye_search": "zoomeye",
    "virustotal_lookup": "virustotal",
}

DEFAULT_RPM = 30
MAX_ITEMS_PER_PROVIDER = 100
MAX_HTTP_BODY_BYTES = 2 * 1024 * 1024
DEFAULT_HTTP_TIMEOUT = 20
_MAX_HTTP_TIMEOUT = 60

#: ``get(url, headers, timeout) -> (status, bytes | str)`` -- injectable transport.
HttpGetter = Callable[..., tuple[int, Any]]
Clock = Callable[[], float]


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class OsintError(Exception):
    """Base class for every OSINT-layer failure surfaced by the dispatcher."""


class OsintHTTPError(OsintError):
    """Transport-level or non-2xx HTTP failure (``status == 0`` means no response)."""

    def __init__(self, status: int, message: str) -> None:
        self.status = int(status)
        self.message = str(message)
        super().__init__(f"HTTP {self.status}: {self.message}" if self.status else self.message)


class OsintRateLimitedError(OsintHTTPError):
    """The *provider* answered HTTP 429 (distinct from the local token bucket)."""

    def __init__(self, message: str = "provider API rate limit exceeded (HTTP 429)") -> None:
        super().__init__(429, message)


class OsintProviderError(OsintError):
    """The provider answered 2xx with a structured error or an unusable payload."""

    def __init__(self, code: str, message: str) -> None:
        self.code = str(code)
        self.message = str(message)
        super().__init__(f"{self.code}: {self.message}")


# ---------------------------------------------------------------------------
# API-key vault
# ---------------------------------------------------------------------------

_API_KEYS_SCHEMA = """
CREATE TABLE IF NOT EXISTS api_keys (
    provider TEXT PRIMARY KEY,
    key_value TEXT NOT NULL DEFAULT '',
    masked TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    rpm INTEGER NOT NULL DEFAULT 30,
    updated_at TEXT NOT NULL DEFAULT ''
)
"""

#: Columns guaranteed on ``api_keys`` (used by tests / schema consumers).
API_KEYS_COLUMNS: tuple[str, ...] = (
    "provider",
    "key_value",
    "masked",
    "enabled",
    "rpm",
    "updated_at",
)


def ensure_api_keys_schema(store: StateStore) -> None:
    """Create the ``api_keys`` vault table if it does not exist (idempotent)."""
    store.execute(_API_KEYS_SCHEMA)


def _normalize_provider(provider: Any) -> str:
    return str(provider or "").strip().lower()


def _clamp_rpm(value: Any, default: int = DEFAULT_RPM) -> int:
    try:
        rpm = int(value)
    except (TypeError, ValueError):
        rpm = default
    return max(1, min(rpm, 600))


def mask_api_key(value: str) -> str:
    """Return a non-reversible-enough display mask that never leaks the key.

    Long keys keep a short prefix/suffix (useful for key identification in the
    UI); short keys are fully redacted so that masking can never reveal more
    than a few characters of a short secret.
    """
    raw = str(value or "").strip()
    if not raw:
        return ""
    if len(raw) <= 8:
        return "*" * len(raw)
    if len(raw) <= 12:
        return raw[:2] + "*" * (len(raw) - 4) + raw[-2:]
    return raw[:4] + "*" * (len(raw) - 8) + raw[-4:]


def set_api_key(
    store: StateStore,
    provider: str,
    value: str,
    rpm: int | None = DEFAULT_RPM,
) -> str:
    """Insert/update one provider API key and return its masked display form.

    ``rpm`` defaults to 30; pass ``None`` to preserve an existing custom rate.
    """
    normalized = _normalize_provider(provider)
    if not normalized:
        raise ValueError("provider must be a non-empty string")
    raw_value = str(value or "").strip()
    if not raw_value:
        raise ValueError("API key value must be a non-empty string")
    ensure_api_keys_schema(store)
    if rpm is None:
        existing = store.fetchone(
            "SELECT rpm FROM api_keys WHERE provider = ?", (normalized,)
        )
        rpm_value = _clamp_rpm(existing["rpm"]) if existing else DEFAULT_RPM
    else:
        rpm_value = _clamp_rpm(rpm)
    masked = mask_api_key(raw_value)
    store.execute(
        """
        INSERT INTO api_keys (provider, key_value, masked, enabled, rpm, updated_at)
        VALUES (?, ?, ?, 1, ?, ?)
        ON CONFLICT(provider) DO UPDATE SET
            key_value = excluded.key_value,
            masked = excluded.masked,
            enabled = 1,
            rpm = excluded.rpm,
            updated_at = excluded.updated_at
        """,
        (normalized, raw_value, masked, rpm_value, utc_now_iso()),
    )
    return masked


def get_api_key(store: StateStore, provider: str) -> str:
    """Return the plaintext key for ``provider`` or ``""`` when absent/disabled."""
    normalized = _normalize_provider(provider)
    if not normalized:
        return ""
    ensure_api_keys_schema(store)
    row = store.fetchone(
        "SELECT key_value, enabled FROM api_keys WHERE provider = ?", (normalized,)
    )
    if not row or not int(row.get("enabled") or 0):
        return ""
    return str(row.get("key_value") or "").strip()


def get_api_key_rpm(store: StateStore, provider: str) -> int:
    """Return the configured per-minute limit for ``provider`` (default 30)."""
    normalized = _normalize_provider(provider)
    if not normalized:
        return DEFAULT_RPM
    ensure_api_keys_schema(store)
    row = store.fetchone(
        "SELECT rpm, enabled FROM api_keys WHERE provider = ?", (normalized,)
    )
    if not row or not int(row.get("enabled") or 0):
        return DEFAULT_RPM
    return _clamp_rpm(row.get("rpm"))


def list_api_keys(store: StateStore) -> list[dict[str, Any]]:
    """List configured providers with masked keys only (never plaintext)."""
    ensure_api_keys_schema(store)
    rows = store.fetchall(
        """
        SELECT provider, masked, enabled, rpm, updated_at
        FROM api_keys
        ORDER BY provider ASC
        """
    )
    return [
        {
            "provider": str(row.get("provider") or ""),
            "masked": str(row.get("masked") or ""),
            "enabled": bool(int(row.get("enabled") or 0)),
            "rpm": _clamp_rpm(row.get("rpm")),
            "updated_at": str(row.get("updated_at") or ""),
        }
        for row in rows
    ]


# ---------------------------------------------------------------------------
# HTTP abstraction
# ---------------------------------------------------------------------------


def _read_capped(stream: Any, status: int = 0) -> bytes:
    """Read a response body, refusing payloads above :data:`MAX_HTTP_BODY_BYTES`."""
    data = stream.read(MAX_HTTP_BODY_BYTES + 1)
    if isinstance(data, str):
        data = data.encode("utf-8", errors="replace")
    if len(data) > MAX_HTTP_BODY_BYTES:
        raise OsintHTTPError(
            status,
            f"response body exceeds the {MAX_HTTP_BODY_BYTES // (1024 * 1024)} MiB cap",
        )
    return data


def default_get(
    url: str,
    headers: dict[str, str] | None = None,
    timeout: float = DEFAULT_HTTP_TIMEOUT,
    *,
    method: str = "GET",
    body: bytes | str | None = None,
) -> tuple[int, bytes]:
    """Default ``urllib`` transport.

    Uses the process-wide proxy configuration from the environment, the default
    certificate store (TLS verification on), follows redirects, and caps the
    response body at 2 MiB.  HTTP error statuses are returned (not raised) so the
    caller can apply one consistent policy; transport failures are raised as
    :class:`OsintHTTPError` with ``status == 0``.
    """
    payload: bytes | None = None
    if body is not None:
        payload = body.encode("utf-8") if isinstance(body, str) else bytes(body)
    request = urllib.request.Request(
        url,
        data=payload,
        headers=dict(headers or {}),
        method=str(method or "GET").upper(),
    )
    try:
        with urllib.request.urlopen(request, timeout=float(timeout)) as response:
            return int(getattr(response, "status", 0) or 0), _read_capped(
                response, int(getattr(response, "status", 0) or 0)
            )
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        try:
            data = _read_capped(exc, status)
        finally:
            exc.close()
        return status, data
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        raise OsintHTTPError(0, f"request to {url} failed: {reason}") from exc


def _getter_accepts_method_and_body(getter: HttpGetter) -> bool:
    """Return True when the injected getter understands ``method`` / ``body``."""
    try:
        parameters = inspect.signature(getter).parameters
    except (TypeError, ValueError):
        return False
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in parameters.values()):
        return True
    return "method" in parameters and "body" in parameters


def _coerce_getter_result(result: Any) -> tuple[int, Any]:
    """Validate/normalise an injected getter result to ``(status, body)``."""
    if not isinstance(result, (tuple, list)) or len(result) != 2:
        raise OsintHTTPError(
            0, "injected getter must return a (status, body) pair"
        )
    try:
        status = int(result[0])
    except (TypeError, ValueError) as exc:
        raise OsintHTTPError(0, "injected getter returned a non-integer status") from exc
    body = result[1]
    if isinstance(body, (dict, list)):
        body = json.dumps(body, ensure_ascii=False)
    return status, body


def _invoke_getter(
    getter: HttpGetter | None,
    url: str,
    headers: dict[str, str] | None,
    timeout: float,
    *,
    method: str = "GET",
    body: bytes | str | None = None,
) -> tuple[int, str]:
    """Call the injectable transport (or :func:`default_get`) and decode the body."""
    effective_headers = dict(headers or {})
    if getter is None:
        try:
            status, raw_body = default_get(
                url,
                effective_headers,
                timeout,
                method=method,
                body=body,
            )
        except OsintHTTPError:
            raise
        except Exception as exc:  # pragma: no cover - defensive transport guard
            raise OsintHTTPError(0, f"request to {url} failed: {exc}") from exc
    else:
        try:
            if _getter_accepts_method_and_body(getter):
                raw_result = getter(
                    url,
                    effective_headers,
                    timeout,
                    method=method,
                    body=body,
                )
            else:
                # Documented 3-argument contract: GET only.  A body cannot be
                # represented, but response parsing remains testable.
                raw_result = getter(url, effective_headers, timeout)
        except OsintError:
            raise
        except Exception as exc:
            raise OsintHTTPError(0, f"injected HTTP getter failed: {exc}") from exc
        status, raw_body = _coerce_getter_result(raw_result)
    if isinstance(raw_body, bytes):
        text = raw_body.decode("utf-8", errors="replace")
    elif isinstance(raw_body, str):
        text = raw_body
    else:
        raise OsintHTTPError(0, "HTTP getter returned an unsupported body type")
    return status, text


def _http_request_json(
    url: str,
    headers: dict[str, str] | None = None,
    timeout: float = DEFAULT_HTTP_TIMEOUT,
    *,
    method: str = "GET",
    body: bytes | str | None = None,
    get: HttpGetter | None = None,
) -> Any:
    """Perform one request and decode its JSON body with a uniform error policy."""
    status, text = _invoke_getter(
        get, url, headers, timeout, method=method, body=body
    )
    if status == 429:
        raise OsintRateLimitedError()
    if status < 200 or status >= 300:
        preview = text[:240].strip()
        raise OsintHTTPError(
            status,
            f"provider returned HTTP {status}" + (f": {preview}" if preview else ""),
        )
    if not text.strip():
        raise OsintProviderError("empty_body", "provider returned an empty response body")
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError) as exc:
        raise OsintProviderError(
            "invalid_json",
            f"provider returned a non-JSON body: {text[:200].strip()}",
        ) from exc


def http_get_json(
    url: str,
    headers: dict[str, str] | None = None,
    timeout: float = DEFAULT_HTTP_TIMEOUT,
    get: HttpGetter | None = None,
) -> Any:
    """GET ``url`` and return the decoded JSON payload.

    ``get`` is injectable for tests and has the documented shape
    ``get(url, headers, timeout) -> (status, body)``; callables that additionally
    accept ``method``/``body`` keywords may also be used for POST providers.
    """
    return _http_request_json(url, headers=headers, timeout=timeout, get=get)


# ---------------------------------------------------------------------------
# Shared normalisation helpers
# ---------------------------------------------------------------------------


def _as_int(value: Any, default: int = 0) -> int:
    try:
        if value is None or value == "":
            return default
        return int(value)
    except (TypeError, ValueError):
        return default


def _as_text(value: Any, limit: int = 300) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        merged = " / ".join(_as_text(item, limit) for item in value)
        return " ".join(merged.split())[:limit]
    if isinstance(value, dict):
        return ""
    return " ".join(str(value).split())[:limit]


def _bounded_port(value: Any) -> int:
    port = _as_int(value, 0)
    return port if 0 <= port <= 65535 else 0


def _dig(data: Any, *path: str) -> Any:
    current = data
    for key in path:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def _web_url(host: Any, port: Any = 0, scheme_hint: str = "") -> str:
    """Build a best-effort browse URL for a normalised host/port pair."""
    raw = _as_text(host, 256)
    if not raw:
        return ""
    if "://" in raw:
        return raw[:512]
    port_int = _bounded_port(port)
    hint = _as_text(scheme_hint, 16).lower()
    scheme = (
        "https"
        if hint in {"https", "ssl", "tls"} or port_int in {443, 8443, 6443}
        else "http"
    )
    host_part = raw
    if ":" in raw and not raw.startswith("["):
        host_part = f"[{raw}]"
    if port_int and port_int not in {80, 443}:
        return f"{scheme}://{host_part}:{port_int}"
    return f"{scheme}://{host_part}"


def _base_item(
    provider: str,
    value: Any,
    *,
    port: Any = 0,
    title: Any = "",
    product: Any = "",
    country: Any = "",
    url: Any = "",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """The one normalised item shape shared by every provider."""
    return {
        "provider": provider,
        "value": _as_text(value, 256),
        "port": _bounded_port(port),
        "title": _as_text(title, 200),
        "product": _as_text(product, 120),
        "country": _as_text(country, 80),
        "url": _as_text(url, 512),
        "extra": dict(extra or {}),
    }


def _page_and_size(options: dict[str, Any], default_size: int = 50) -> tuple[int, int]:
    page = max(1, _as_int(options.get("page"), 1))
    size = _as_int(options.get("size"), default_size)
    size = max(1, min(size, MAX_ITEMS_PER_PROVIDER))
    return page, size


def _timeout(options: dict[str, Any]) -> float:
    raw = options.get("timeout", DEFAULT_HTTP_TIMEOUT)
    try:
        value = float(raw)
    except (TypeError, ValueError):
        value = float(DEFAULT_HTTP_TIMEOUT)
    return max(1.0, min(value, float(_MAX_HTTP_TIMEOUT)))


def _pack_result(
    provider: str,
    query: str,
    page: int,
    total: Any,
    items: list[dict[str, Any]],
) -> dict[str, Any]:
    bounded = list(items)[:MAX_ITEMS_PER_PROVIDER]
    total_int = _as_int(total, len(bounded))
    if total_int < len(bounded):
        total_int = len(bounded)
    return {
        "provider": provider,
        "query": query,
        "page": max(1, page),
        "total": total_int,
        "items": bounded,
    }


# ---------------------------------------------------------------------------
# Providers
# ---------------------------------------------------------------------------


class _BaseProvider:
    """Common provider interface: ``search(query, options, key, get=None) -> dict``."""

    provider = ""
    default_size = 50

    def search(
        self,
        query: str,
        options: dict[str, Any],
        key: str,
        get: HttpGetter | None = None,
    ) -> dict[str, Any]:
        raise NotImplementedError

    def __repr__(self) -> str:  # pragma: no cover - debug helper
        return f"<{type(self).__name__} provider={self.provider!r}>"


class ShodanProvider(_BaseProvider):
    """Shodan host search (``/shodan/host/search``)."""

    provider = "shodan"
    endpoint = "https://api.shodan.io/shodan/host/search"
    default_size = 100

    def search(self, query, options, key, get=None):
        page, _size = _page_and_size(options, self.default_size)
        params = {"key": key, "query": query, "page": page}
        url = f"{self.endpoint}?{urllib.parse.urlencode(params)}"
        payload = http_get_json(
            url,
            headers={"Accept": "application/json"},
            timeout=_timeout(options),
            get=get,
        )
        if not isinstance(payload, dict):
            raise OsintProviderError("bad_payload", "Shodan response is not a JSON object")
        if payload.get("error"):
            raise OsintProviderError("shodan_error", _as_text(payload.get("error"), 300))
        matches = payload.get("matches")
        if not isinstance(matches, list):
            matches = []
        items = [
            self._normalize(match) for match in matches if isinstance(match, dict)
        ]
        return _pack_result(
            self.provider, query, page, payload.get("total"), items
        )

    def _normalize(self, match: dict[str, Any]) -> dict[str, Any]:
        ip = _as_text(match.get("ip_str") or match.get("ip"), 128)
        hostnames = [
            _as_text(name, 128)
            for name in (match.get("hostnames") or [])
            if _as_text(name, 128)
        ]
        value = ip or (hostnames[0] if hostnames else "")
        port = _as_int(match.get("port"), 0)
        http_info = match.get("http") if isinstance(match.get("http"), dict) else {}
        location = (
            match.get("location") if isinstance(match.get("location"), dict) else {}
        )
        title = _as_text(http_info.get("title") or match.get("title"), 200)
        product = _as_text(match.get("product") or http_info.get("server"), 120)
        country = _as_text(
            location.get("country_name") or location.get("country_code"), 80
        )
        extra = {
            "org": _as_text(match.get("org"), 160),
            "os": _as_text(match.get("os"), 80),
            "transport": _as_text(match.get("transport"), 16),
            "hostnames": hostnames[:10],
            "server": _as_text(http_info.get("server"), 160),
            "banner": _as_text(match.get("data"), 500),
            "timestamp": _as_text(match.get("timestamp"), 40),
        }
        return _base_item(
            self.provider,
            value,
            port=port,
            title=title,
            product=product,
            country=country,
            url=_web_url(value, port),
            extra=extra,
        )


class FofaProvider(_BaseProvider):
    """FOFA search (``/api/v1/search/all``) with the standard field projection."""

    provider = "fofa"
    endpoint = "https://fofa.info/api/v1/search/all"
    default_size = 50
    fields: tuple[str, ...] = ("host", "ip", "port", "title", "domain", "server")

    def search(self, query, options, key, get=None):
        page, size = _page_and_size(options, self.default_size)
        qbase64 = base64.b64encode(str(query).encode("utf-8")).decode("ascii")
        params = {
            "key": key,
            "qbase64": qbase64,
            "size": size,
            "page": page,
            "fields": ",".join(self.fields),
        }
        url = f"{self.endpoint}?{urllib.parse.urlencode(params)}"
        payload = http_get_json(
            url,
            headers={"Accept": "application/json"},
            timeout=_timeout(options),
            get=get,
        )
        if not isinstance(payload, dict):
            raise OsintProviderError("bad_payload", "FOFA response is not a JSON object")
        if payload.get("error"):
            message = (
                payload.get("errmsg")
                or payload.get("message")
                or payload.get("error")
                or "FOFA API error"
            )
            raise OsintProviderError("fofa_error", _as_text(message, 300))
        results = payload.get("results")
        if not isinstance(results, list):
            results = []
        items: list[dict[str, Any]] = []
        for row in results:
            if len(items) >= MAX_ITEMS_PER_PROVIDER:
                break
            if isinstance(row, dict):
                items.append(self._normalize(row))
            elif isinstance(row, (list, tuple)):
                items.append(self._normalize(dict(zip(self.fields, row))))
        return _pack_result(self.provider, query, page, payload.get("total"), items)

    def _normalize(self, row: dict[str, Any]) -> dict[str, Any]:
        host = _as_text(row.get("host"), 256)
        ip = _as_text(row.get("ip"), 128)
        value = ip or host
        port = _as_int(row.get("port"), 0)
        domain = _as_text(row.get("domain"), 160)
        server = _as_text(row.get("server"), 160)
        url = host if "://" in host else _web_url(value, port)
        extra = {
            "host": host,
            "domain": domain,
            "server": server,
        }
        return _base_item(
            self.provider,
            value,
            port=port,
            title=_as_text(row.get("title"), 200),
            product=server,
            country=_as_text(row.get("country") or row.get("country_name"), 80),
            url=url,
            extra=extra,
        )


class QuakeProvider(_BaseProvider):
    """Quake service search (``POST /api/v3/search/quake_service``)."""

    provider = "quake"
    endpoint = "https://quake.360.net/api/v3/search/quake_service"
    default_size = 50
    include_fields: tuple[str, ...] = (
        "ip",
        "port",
        "hostname",
        "domain",
        "location",
        "service",
        "components",
        "transport",
    )

    def search(self, query, options, key, get=None):
        page, size = _page_and_size(options, self.default_size)
        body = json.dumps(
            {
                "query": query,
                "start": (page - 1) * size,
                "size": size,
                "ignore_cache": True,
                "include": list(self.include_fields),
            },
            ensure_ascii=False,
        ).encode("utf-8")
        headers = {
            "X-QuakeToken": key,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        payload = _http_request_json(
            self.endpoint,
            headers=headers,
            timeout=_timeout(options),
            method="POST",
            body=body,
            get=get,
        )
        if not isinstance(payload, dict):
            raise OsintProviderError("bad_payload", "Quake response is not a JSON object")
        code = payload.get("code")
        if code not in (None, 0, "0"):
            raise OsintProviderError(
                f"quake_code_{code}", _as_text(payload.get("message"), 300) or "Quake API error"
            )
        data = payload.get("data")
        if not isinstance(data, list):
            data = []
        pagination = _dig(payload, "meta", "pagination")
        total = (
            payload.get("total_count")
            or (pagination.get("total") if isinstance(pagination, dict) else None)
            or _dig(payload, "meta", "total")
            or len(data)
        )
        items = [self._normalize(row) for row in data if isinstance(row, dict)]
        return _pack_result(self.provider, query, page, total, items)

    def _normalize(self, row: dict[str, Any]) -> dict[str, Any]:
        ip = _as_text(row.get("ip"), 128)
        hostname = _as_text(row.get("hostname") or row.get("domain"), 160)
        value = ip or hostname
        port = _as_int(row.get("port"), 0)
        service = row.get("service") if isinstance(row.get("service"), dict) else {}
        http_info = service.get("http") if isinstance(service.get("http"), dict) else {}
        title = _as_text(http_info.get("title") or service.get("title"), 200)
        product = ""
        components = row.get("components")
        if isinstance(components, list) and components and isinstance(components[0], dict):
            product = _as_text(
                components[0].get("product_name_cn")
                or components[0].get("product_name_en")
                or components[0].get("product_name")
                or components[0].get("product_vendor_cn"),
                120,
            )
        server = _as_text(
            http_info.get("server") or service.get("server"), 160
        )
        if not product:
            product = server
        location = row.get("location") if isinstance(row.get("location"), dict) else {}
        country = _as_text(
            location.get("country_en") or location.get("country_cn") or location.get("country"),
            80,
        )
        component_names: list[str] = []
        if isinstance(components, list):
            for component in components[:5]:
                if isinstance(component, dict):
                    name = _as_text(
                        component.get("product_name_cn")
                        or component.get("product_name_en")
                        or component.get("product_name"),
                        120,
                    )
                    if name:
                        component_names.append(name)
        extra = {
            "hostname": hostname,
            "domain": _as_text(row.get("domain"), 160),
            "org": _as_text(row.get("org"), 160),
            "asn": _as_int(row.get("asn"), 0),
            "transport": _as_text(row.get("transport"), 16),
            "service": _as_text(service.get("name"), 40),
            "server": server,
            "status_code": _as_int(http_info.get("status_code"), 0),
            "time": _as_text(row.get("time"), 40),
            "components": component_names,
        }
        web_hint = _as_text(service.get("name"), 32).lower()
        return _base_item(
            self.provider,
            value,
            port=port,
            title=title,
            product=product,
            country=country,
            url=_web_url(hostname or ip, port, web_hint),
            extra=extra,
        )


class ZoomEyeProvider(_BaseProvider):
    """ZoomEye v2 asset search (``POST https://api.zoomeye.ai/v2/search``).

    The v2 API requires a JSON body carrying ``qbase64``.  Query and page are
    also mirrored in the URL query string so the request URL is self-describing
    (and matches the documented endpoint shape).
    """

    provider = "zoomeye"
    endpoint = "https://api.zoomeye.ai/v2/search"
    default_size = 50
    #: Fields accepted by API v2; ``title``/``banner`` are best-effort extras.
    host_fields = (
        "ip",
        "port",
        "service",
        "product",
        "version",
        "os",
        "banner",
        "title",
        "country.name",
        "city.name",
        "domain",
        "hostname",
        "protocol",
    )
    success_codes = (0, 60000, "0", "60000")

    def search(self, query, options, key, get=None):
        page, size = _page_and_size(options, self.default_size)
        sub_type = _as_text(options.get("sub_type") or "v4", 8).lower() or "v4"
        fields = _as_text(options.get("fields") or ",".join(self.host_fields), 512)
        url = (
            f"{self.endpoint}?"
            + urllib.parse.urlencode({"query": query, "page": page})
        )
        body = json.dumps(
            {
                "qbase64": base64.b64encode(str(query).encode("utf-8")).decode("ascii"),
                "page": page,
                "pagesize": size,
                "sub_type": sub_type,
                "fields": fields,
            },
            ensure_ascii=False,
        ).encode("utf-8")
        headers = {
            "API-KEY": key,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        payload = _http_request_json(
            url,
            headers=headers,
            timeout=_timeout(options),
            method="POST",
            body=body,
            get=get,
        )
        if not isinstance(payload, dict):
            raise OsintProviderError(
                "bad_payload", "ZoomEye response is not a JSON object"
            )
        code = payload.get("code")
        if code not in self.success_codes and code is not None:
            raise OsintProviderError(
                f"zoomeye_code_{code}",
                _as_text(payload.get("message"), 300) or "ZoomEye API error",
            )
        data = payload.get("data")
        if not isinstance(data, list):
            data = []
        items = [self._normalize(row) for row in data if isinstance(row, dict)]
        return _pack_result(
            self.provider, query, page, payload.get("total"), items
        )

    @staticmethod
    def _field(row: dict[str, Any], key: str) -> Any:
        if key in row:
            return row[key]
        nested = _dig(row, *key.split("."))
        if nested is not None:
            return nested
        return row.get(key)

    def _normalize(self, row: dict[str, Any]) -> dict[str, Any]:
        ip = _as_text(self._field(row, "ip"), 128)
        hostname = _as_text(
            self._field(row, "hostname") or self._field(row, "domain"), 160
        )
        domain = _as_text(self._field(row, "domain"), 160)
        value = ip or hostname or domain
        port = _as_int(self._field(row, "port"), 0)
        country = _as_text(
            self._field(row, "country.name") or self._field(row, "country"), 80
        )
        city = _as_text(self._field(row, "city.name") or self._field(row, "city"), 80)
        product = _as_text(
            self._field(row, "product")
            or self._field(row, "header.server.name"),
            120,
        )
        server = _as_text(
            self._field(row, "header.server.name")
            or self._field(row, "header.server.version"),
            160,
        )
        title = _as_text(self._field(row, "title"), 200)
        service = _as_text(self._field(row, "service"), 40)
        raw_url = _as_text(row.get("url"), 512)
        extra = {
            "hostname": hostname,
            "domain": domain,
            "service": service,
            "protocol": _as_text(self._field(row, "protocol"), 16),
            "version": _as_text(self._field(row, "version"), 80),
            "os": _as_text(self._field(row, "os"), 80),
            "device": _as_text(self._field(row, "device"), 80),
            "city": city,
            "server": server,
            "banner": _as_text(self._field(row, "banner"), 500),
        }
        return _base_item(
            self.provider,
            value,
            port=port,
            title=title,
            product=product,
            country=country,
            url=raw_url or _web_url(hostname or ip, port, service),
            extra=extra,
        )


class VirusTotalProvider(_BaseProvider):
    """VirusTotal v3 lookups with automatic IP/domain/hash/URL mode selection."""

    provider = "virustotal"
    base_url = "https://www.virustotal.com/api/v3"
    modes = frozenset({"ip", "domain", "hash", "url"})

    @staticmethod
    def infer_mode(target: str) -> str:
        """Infer the lookup mode from the target string.

        URLs -> ``url``; IP literals -> ``ip``; hex digests of 32/40/64 chars ->
        ``hash``; anything else that looks like a hostname -> ``domain``.
        """
        raw = str(target or "").strip()
        if not raw:
            return ""
        lowered = raw.lower()
        if lowered.startswith(("http://", "https://")):
            return "url"
        try:
            ipaddress.ip_address(raw)
            return "ip"
        except ValueError:
            pass
        if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", raw):
            return "hash"
        host = raw.split("/")[0].split(":")[0]
        if re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", host) and "." in host:
            return "domain"
        return ""

    def search(self, query, options, key, get=None):
        target = str(query or "").strip()
        mode = str(options.get("mode") or "").strip().lower()
        if not mode:
            mode = self.infer_mode(target)
        if mode not in self.modes:
            raise OsintProviderError(
                "unsupported_mode",
                f"cannot infer VirusTotal mode for target {target!r}; pass mode=ip|domain|hash|url",
            )
        headers = {"x-apikey": key, "Accept": "application/json"}
        timeout = _timeout(options)
        if mode == "url":
            body = urllib.parse.urlencode({"url": target}).encode("utf-8")
            payload = _http_request_json(
                f"{self.base_url}/urls",
                headers={**headers, "Content-Type": "application/x-www-form-urlencoded"},
                timeout=timeout,
                method="POST",
                body=body,
                get=get,
            )
        else:
            quoted = urllib.parse.quote(target, safe="")
            if mode == "ip":
                endpoint = f"{self.base_url}/ip_addresses/{quoted}"
            elif mode == "domain":
                endpoint = f"{self.base_url}/domains/{quoted}"
            else:
                endpoint = f"{self.base_url}/files/{quoted.lower()}"
            payload = http_get_json(endpoint, headers=headers, timeout=timeout, get=get)
        if not isinstance(payload, dict):
            raise OsintProviderError(
                "bad_payload", "VirusTotal response is not a JSON object"
            )
        error = payload.get("error")
        if error:
            if isinstance(error, dict):
                code = _as_text(error.get("code"), 80) or "error"
                message = _as_text(error.get("message"), 300)
            else:
                code, message = "error", _as_text(error, 300)
            raise OsintProviderError(f"virustotal_{code}", message or "VirusTotal API error")
        item = self._normalize(target, mode, payload)
        result = {
            "provider": self.provider,
            "query": target,
            "page": 1,
            "mode": mode,
            "total": 1,
            "items": [item],
        }
        return result

    def _normalize(
        self, target: str, mode: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        data = payload.get("data")
        if isinstance(data, list):
            data = data[0] if data else None
        if not isinstance(data, dict):
            raise OsintProviderError(
                "bad_payload", "VirusTotal response is missing the 'data' object"
            )
        attributes = data.get("attributes")
        if not isinstance(attributes, dict):
            attributes = {}
        object_type = _as_text(data.get("type"), 40) or mode
        stats = (
            attributes.get("last_analysis_stats")
            or attributes.get("stats")
            or {}
        )
        if not isinstance(stats, dict):
            stats = {}
        analysis_stats = {
            "harmless": _as_int(stats.get("harmless"), 0),
            "malicious": _as_int(stats.get("malicious"), 0),
            "suspicious": _as_int(stats.get("suspicious"), 0),
            "undetected": _as_int(stats.get("undetected"), 0),
            "timeout": _as_int(stats.get("timeout"), 0),
        }
        gui_base = "https://www.virustotal.com/gui"
        extra: dict[str, Any] = {
            "mode": mode,
            "object_type": object_type,
            "analysis_stats": analysis_stats,
            "malicious": analysis_stats["malicious"],
            "suspicious": analysis_stats["suspicious"],
            "reputation": _as_int(attributes.get("reputation"), 0),
            "last_analysis_date": _as_int(attributes.get("last_analysis_date"), 0),
        }
        title = ""
        product = ""
        country = ""
        url = ""
        port = 0
        value = target
        if mode == "ip":
            country = _as_text(attributes.get("country"), 80)
            extra.update(
                {
                    "asn": _as_int(attributes.get("asn"), 0),
                    "as_owner": _as_text(attributes.get("as_owner"), 160),
                    "network": _as_text(attributes.get("network"), 80),
                    "continent": _as_text(attributes.get("continent"), 8),
                    "regional_internet_registry": _as_text(
                        attributes.get("regional_internet_registry"), 40
                    ),
                }
            )
            url = f"{gui_base}/ip-address/{urllib.parse.quote(target, safe='')}"
        elif mode == "domain":
            extra.update(
                {
                    "registrar": _as_text(attributes.get("registrar"), 160),
                    "creation_date": _as_int(attributes.get("creation_date"), 0),
                    "categories": {
                        _as_text(k, 80): _as_text(v, 80)
                        for k, v in list(
                            (attributes.get("categories") or {}).items()
                        )[:8]
                    }
                    if isinstance(attributes.get("categories"), dict)
                    else {},
                }
            )
            url = f"{gui_base}/domain/{urllib.parse.quote(target, safe='')}"
        elif mode == "hash":
            title = _as_text(attributes.get("meaningful_name"), 200)
            product = _as_text(attributes.get("type_description"), 120)
            names = [
                _as_text(name, 160)
                for name in (attributes.get("names") or [])
                if _as_text(name, 160)
            ][:10]
            extra.update(
                {
                    "type_tag": _as_text(attributes.get("type_tag"), 40),
                    "size": _as_int(attributes.get("size"), 0),
                    "md5": _as_text(attributes.get("md5"), 64),
                    "sha1": _as_text(attributes.get("sha1"), 64),
                    "sha256": _as_text(attributes.get("sha256"), 64),
                    "names": names,
                }
            )
            url = f"{gui_base}/file/{urllib.parse.quote(target, safe='')}"
        else:  # url submission / analysis object
            analysis_id = _as_text(data.get("id"), 120)
            title = _as_text(attributes.get("title"), 200)
            try:
                value = urllib.parse.urlsplit(target).hostname or target
            except ValueError:
                value = target
            extra.update(
                {
                    "analysis_id": analysis_id,
                    "last_final_url": _as_text(attributes.get("last_final_url"), 512),
                    "status": _as_text(attributes.get("status"), 40),
                    "url": target,
                }
            )
            try:
                port = urllib.parse.urlsplit(target).port or 0
            except ValueError:
                port = 0
            url = target
        return _base_item(
            self.provider,
            value,
            port=port,
            title=title,
            product=product,
            country=country,
            url=url,
            extra=extra,
        )


OSINT_PROVIDERS: dict[str, _BaseProvider] = {
    "shodan": ShodanProvider(),
    "fofa": FofaProvider(),
    "quake": QuakeProvider(),
    "zoomeye": ZoomEyeProvider(),
    "virustotal": VirusTotalProvider(),
}


# ---------------------------------------------------------------------------
# Passive-OSINT scope gate
# ---------------------------------------------------------------------------

_URL_RE = re.compile(r"(?i)\bhttps?://[^\s\"'<>`\\]+")
_CIDR_RE = re.compile(
    r"(?<![\w.])((?:\d{1,3}\.){3}\d{1,3}/\d{1,2})(?![\w.])"
    r"|(?<![\w])([0-9A-Fa-f:]{2,45}/\d{1,3})(?![\w:])"
)
_IP_RE = re.compile(
    r"(?<![\w.])((?:\d{1,3}\.){3}\d{1,3})(?![\w.])"
    r"|(?<![\w])((?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f:]{1,15})(?![\w:])"
    r"|(?<![\w])(::(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4})(?![\w:])"
)
_DOMAIN_RE = re.compile(
    r"(?i)(?<![\w.@\-])"
    r"((?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}))"
    r"(?![\w\-])"
)

#: Common file-extension-looking tokens that must not be misread as domains.
_NON_DOMAIN_TLDS = frozenset(
    {
        "php", "html", "htm", "jpg", "jpeg", "png", "gif", "svg", "json", "xml",
        "txt", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "zip", "tar",
        "gz", "rar", "exe", "dll", "so", "bin", "py", "js", "ts", "css", "yml",
        "yaml", "sh", "bat", "ps1", "conf", "ini", "log", "bak", "old", "tmp",
        "mp3", "mp4", "avi",
    }
)


def _normalize_identifier_host(host: str) -> str:
    return str(host or "").strip().lower().rstrip(".")


def extract_scope_identifiers(query: str) -> list[str]:
    """Extract the explicitly named targets (IPs/CIDRs/domains/URLs) from a query.

    A passive OSINT query such as ``domain:corp.example port:443`` names a target
    that must already be authorised by :class:`ScopePolicy`; a free-text query
    such as ``apache tomcat login`` names no target at all and is governed by
    ``ScopePolicy.allow_passive_osint`` instead.

    Identifiers are returned in order of first appearance, normalised
    (lower-case hosts, canonical CIDRs) and de-duplicated.  Ports carried by a
    URL are preserved so port restrictions are honoured.
    """
    text = str(query or "")
    found: list[tuple[int, str]] = []
    # Higher-priority matches (URL > CIDR > IP > domain) claim their span so a
    # single token is never reported twice (e.g. "10.0.0.0/24" must not also
    # yield the bare "10.0.0.0" IP).
    claimed: list[tuple[int, int]] = []

    def claim(start: int, end: int) -> bool:
        for claimed_start, claimed_end in claimed:
            if claimed_start < end and start < claimed_end:
                return False
        claimed.append((start, end))
        return True

    for match in _URL_RE.finditer(text):
        raw_url = match.group(0).rstrip(".,;)]}>\"'")
        try:
            parts = urllib.parse.urlsplit(raw_url)
        except ValueError:
            continue
        host = _normalize_identifier_host(parts.hostname or "")
        if not host or not claim(match.start(), match.end()):
            continue
        try:
            port = parts.port
        except ValueError:
            port = None
        host_part = f"[{host}]" if ":" in host else host
        netloc = f"{host_part}:{port}" if port else host_part
        scheme = (parts.scheme or "http").lower()
        found.append((match.start(), f"{scheme}://{netloc}"))

    for match in _CIDR_RE.finditer(text):
        candidate = next((g for g in match.groups() if g), "")
        if not candidate:
            continue
        try:
            network = ipaddress.ip_network(candidate, strict=False)
        except ValueError:
            continue
        if not claim(match.start(), match.end()):
            continue
        found.append((match.start(), str(network)))

    for match in _IP_RE.finditer(text):
        candidate = next((g for g in match.groups() if g), "")
        if not candidate:
            continue
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if not claim(match.start(), match.end()):
            continue
        found.append((match.start(), str(address)))

    for match in _DOMAIN_RE.finditer(text):
        candidate = _normalize_identifier_host(match.group(1))
        if not candidate or "." not in candidate:
            continue
        tld = candidate.rsplit(".", 1)[-1]
        if tld in _NON_DOMAIN_TLDS:
            continue
        if not claim(match.start(), match.end()):
            continue
        found.append((match.start(), candidate))

    identifiers: list[str] = []
    seen: set[str] = set()
    for _position, value in sorted(found, key=lambda item: item[0]):
        if value not in seen:
            seen.add(value)
            identifiers.append(value)
    return identifiers


def check_passive_scope(scope: ScopePolicy, query: str) -> tuple[bool, str]:
    """Authorise one passive OSINT query against a :class:`ScopePolicy`.

    * free-text query with **no** target identifiers -> requires
      ``scope.allow_passive_osint``;
    * query naming identifiers -> every identifier must pass
      :meth:`ScopeEnforcer.check_target` (explicitly in-scope targets are
      allowed even when ``allow_passive_osint`` is ``False``);
    * any out-of-scope identifier -> denied.
    """
    if not isinstance(scope, ScopePolicy):
        return False, "A ScopePolicy is required to authorise passive OSINT."
    raw_query = str(query or "").strip()
    if not raw_query:
        return False, "Empty passive OSINT query."
    identifiers = extract_scope_identifiers(raw_query)
    if not identifiers:
        if scope.allow_passive_osint:
            return (
                True,
                "Free-text passive OSINT query allowed by ScopePolicy.allow_passive_osint.",
            )
        return (
            False,
            (
                "Passive OSINT query names no in-scope identifier and "
                "ScopePolicy.allow_passive_osint=False."
            ),
        )
    denied: list[str] = []
    in_scope = 0
    for identifier in identifiers:
        result = ScopeEnforcer.check_target(scope, identifier)
        if result.allowed:
            in_scope += 1
        else:
            denied.append(f"{identifier} ({result.reason})")
    if denied:
        return (
            False,
            "Passive OSINT query contains out-of-scope identifier(s): "
            + "; ".join(denied[:5]),
        )
    return (
        True,
        f"{in_scope} identifier(s) explicitly in scope for passive OSINT.",
    )


# ---------------------------------------------------------------------------
# Per-provider token-bucket rate limiting
# ---------------------------------------------------------------------------


class TokenBucket:
    """A simple thread-safe token bucket with a refill rate of ``rpm`` tokens/min."""

    def __init__(self, rpm: int = DEFAULT_RPM, clock: Clock | None = None) -> None:
        self._lock = threading.Lock()
        self.clock: Clock = clock or time.monotonic
        self.rpm = _clamp_rpm(rpm)
        self.capacity = float(self.rpm)
        self.tokens = float(self.rpm)
        self.updated_at = self.clock()

    def _refill_locked(self) -> None:
        now = self.clock()
        try:
            elapsed = max(0.0, float(now) - float(self.updated_at))
        except (TypeError, ValueError):
            elapsed = 0.0
        self.updated_at = now
        if elapsed > 0.0:
            self.tokens = min(self.capacity, self.tokens + elapsed * (self.rpm / 60.0))

    def try_acquire(self, amount: float = 1.0) -> bool:
        with self._lock:
            self._refill_locked()
            if self.tokens + 1e-9 >= amount:
                self.tokens -= amount
                return True
            return False

    def retry_after_seconds(self) -> float:
        with self._lock:
            self._refill_locked()
            deficit = max(0.0, 1.0 - self.tokens)
            return deficit / (self.rpm / 60.0) if self.rpm > 0 else 60.0

    def set_rpm(self, rpm: int) -> None:
        with self._lock:
            normalized = _clamp_rpm(rpm)
            if normalized == self.rpm:
                return
            self._refill_locked()
            self.rpm = normalized
            self.capacity = float(normalized)
            self.tokens = min(self.tokens, self.capacity)

    def replace_clock(self, clock: Clock | None) -> None:
        """Rebase the bucket when a different (e.g. injected) clock is supplied."""
        candidate = clock or time.monotonic
        with self._lock:
            if candidate is not self.clock:
                self.clock = candidate
                self.updated_at = candidate()


_RATE_BUCKETS: dict[str, TokenBucket] = {}


def reset_rate_limits(provider: str | None = None) -> None:
    """Clear token buckets (all providers, or just one) -- mainly for tests."""
    if provider is None:
        _RATE_BUCKETS.clear()
        return
    _RATE_BUCKETS.pop(_normalize_provider(provider), None)


def _bucket_for(provider: str, rpm: int, clock: Clock | None) -> TokenBucket:
    bucket = _RATE_BUCKETS.get(provider)
    if bucket is None:
        bucket = TokenBucket(rpm, clock)
        _RATE_BUCKETS[provider] = bucket
    else:
        bucket.set_rpm(rpm)
        bucket.replace_clock(clock)
    return bucket


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------


def _build_request(
    tool_name: str, provider: str, params: dict[str, Any]
) -> tuple[str, dict[str, Any]]:
    """Validate tool params and return ``(query, provider_options)``."""
    page = max(1, _as_int(params.get("page"), 1))
    raw_size = params.get("size", params.get("limit"))
    size = _as_int(raw_size, OSINT_PROVIDERS[provider].default_size)
    size = max(1, min(size, MAX_ITEMS_PER_PROVIDER))
    options: dict[str, Any] = {
        "page": page,
        "size": size,
        "timeout": _timeout(params),
    }
    if provider == "virustotal":
        target = str(params.get("target") or params.get("query") or "").strip()
        if not target:
            raise ValueError(
                "virustotal_lookup requires 'target' (or 'query') to look up"
            )
        mode = str(params.get("mode") or "").strip().lower()
        if not mode:
            mode = VirusTotalProvider.infer_mode(target)
        if mode not in VirusTotalProvider.modes:
            raise ValueError(
                "virustotal_lookup could not infer the lookup mode; "
                "pass mode=ip|domain|hash|url"
            )
        options.update({"page": 1, "mode": mode})
        return target, options
    query = str(params.get("query") or params.get("q") or "").strip()
    if not query:
        raise ValueError(f"{tool_name} requires a non-empty 'query' parameter")
    if provider == "zoomeye":
        sub_type = str(params.get("sub_type") or "v4").strip().lower()
        if sub_type not in {"v4", "v6", "web", "all"}:
            raise ValueError("zoomeye sub_type must be one of v4, v6, web, all")
        options["sub_type"] = sub_type
        if params.get("fields"):
            options["fields"] = str(params["fields"])
    return query, options


def run_osint_tool(
    tool_name: str,
    params: dict[str, Any] | None,
    store: StateStore,
    get: HttpGetter | None = None,
    *,
    clock: Clock | None = None,
    scope: ScopePolicy | None = None,
) -> dict[str, Any]:
    """Dispatch one passive-OSINT tool call and return a JSON-ready result.

    Success::

        {"ok": True, "passive": True, "provider": "shodan", "query": "...",
         "page": 1, "total": 1234, "items": [...], "latency_ms": 12}

    Failure: ``{"ok": False, "error": ..., "provider": ...}`` where ``error`` is
    one of ``unknown_tool``, ``invalid_request``, ``missing_api_key``,
    ``scope_denied``, ``rate_limited``, ``http_error``, ``network_error`` or
    ``provider_error``.

    ``scope`` is optional: when supplied, the passive-OSINT gate is enforced
    here; otherwise the broker/router owns scope enforcement (the tool is
    passive by construction).
    """
    started = time.monotonic()
    tool = str(tool_name or "").strip()
    provider = PROVIDER_BY_TOOL.get(tool)
    if provider is None:
        return {
            "ok": False,
            "error": "unknown_tool",
            "tool": tool,
            "available": sorted(OSINT_TOOL_NAMES),
        }
    request_params = params if isinstance(params, dict) else {}
    try:
        query, options = _build_request(tool, provider, request_params)
    except ValueError as exc:
        return {
            "ok": False,
            "error": "invalid_request",
            "provider": provider,
            "message": str(exc),
        }
    key = get_api_key(store, provider)
    if not key:
        return {"ok": False, "error": "missing_api_key", "provider": provider}
    if scope is not None:
        allowed, reason = check_passive_scope(scope, query)
        if not allowed:
            return {
                "ok": False,
                "error": "scope_denied",
                "provider": provider,
                "message": reason,
            }
    rpm = get_api_key_rpm(store, provider)
    bucket = _bucket_for(provider, rpm, clock)
    if not bucket.try_acquire():
        return {
            "ok": False,
            "error": "rate_limited",
            "provider": provider,
            "source": "local",
            "rpm": rpm,
            "retry_after_ms": int(round(bucket.retry_after_seconds() * 1000.0)),
        }
    try:
        result = OSINT_PROVIDERS[provider].search(query, options, key, get=get)
    except OsintRateLimitedError as exc:
        return {
            "ok": False,
            "error": "rate_limited",
            "provider": provider,
            "source": "provider",
            "message": exc.message,
        }
    except OsintProviderError as exc:
        return {
            "ok": False,
            "error": "provider_error",
            "provider": provider,
            "code": exc.code,
            "message": exc.message,
        }
    except OsintHTTPError as exc:
        return {
            "ok": False,
            "error": "http_error" if exc.status else "network_error",
            "provider": provider,
            "status": exc.status,
            "message": exc.message,
        }
    except Exception as exc:  # pragma: no cover - defensive dispatcher guard
        return {
            "ok": False,
            "error": "internal_error",
            "provider": provider,
            "message": str(exc),
        }
    latency_ms = int(max(0.0, (time.monotonic() - started) * 1000.0))
    items = result.get("items")
    if not isinstance(items, list):
        items = []
    return {
        "ok": True,
        "passive": True,
        "provider": provider,
        "query": query,
        "page": max(1, _as_int(result.get("page"), 1)),
        "total": max(0, _as_int(result.get("total"), len(items))),
        "items": items[:MAX_ITEMS_PER_PROVIDER],
        "latency_ms": latency_ms,
    }
