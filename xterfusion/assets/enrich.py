"""Asset enrichment: asynchronous DNS resolution and HTTP fingerprinting.

The engine enriches assets already present in the deterministic Asset Graph:

* **DNS** resolves a domain/subdomain/host to IP addresses and imports the IPs
  (plus parent relations) through ``AssetGraph.import_external_batch`` with
  ``source_version="enrich"``.  The original asset records its ``dns_ips``.
* **HTTP** probes app/service/endpoint/ip assets and merges ``status``,
  ``title``, ``technologies`` and ``content_type`` attributes onto the asset.
  Probes are scope-gated with :class:`xterfusion.control.scope.ScopeEnforcer`
  against a caller-provided :class:`xterfusion.models.ScopePolicy`; when no
  scope is configured, probes are denied (fail-closed).

The worker pool is a bounded queue (1024) with per-asset cooldown, so repeated
submissions cannot amplify traffic.  Tests can use :meth:`EnrichEngine.drain`.
"""

from __future__ import annotations

import html
import ipaddress
import queue
import re
import socket
import threading
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

from xterfusion.assets.importers import bound_attributes
from xterfusion.control.scope import ScopeEnforcer
from xterfusion.graphs.asset_graph import AssetGraph
from xterfusion.models import (
    AssetObservation,
    AssetOrigin,
    AssetType,
    ScopePolicy,
    utc_now_iso,
)
from xterfusion.storage.db import StateStore


DEFAULT_HTTP_TIMEOUT = 8.0
MAX_HTTP_BODY_BYTES = 256 * 1024
DEFAULT_QUEUE_SIZE = 1024
MAX_TECHNOLOGIES = 20
_USER_AGENT = "XterFusion-AssetEnrich/1.0 (+authorized-scope)"

_PARENT_TYPES: frozenset[AssetType] = frozenset(
    {
        AssetType.DOMAIN,
        AssetType.SUBDOMAIN,
        AssetType.IP,
        AssetType.INTERNAL_HOST,
        AssetType.ENDPOINT,
        AssetType.SERVICE,
        AssetType.PORT,
    }
)

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_CHARSET_RE = re.compile(r"charset\s*=\s*[\"']?([\w\-]+)", re.IGNORECASE)

_TECH_SIGNATURES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("wordpress", re.compile(r"wp-content|wp-includes", re.IGNORECASE)),
    ("drupal", re.compile(r"drupal", re.IGNORECASE)),
    ("joomla", re.compile(r"joomla", re.IGNORECASE)),
    ("nginx", re.compile(r"\bnginx\b", re.IGNORECASE)),
    ("apache", re.compile(r"\bapache\b", re.IGNORECASE)),
    ("iis", re.compile(r"microsoft-iis", re.IGNORECASE)),
    ("tomcat", re.compile(r"\btomcat\b", re.IGNORECASE)),
    ("php", re.compile(r"php", re.IGNORECASE)),
    ("asp.net", re.compile(r"asp\.net", re.IGNORECASE)),
    ("django", re.compile(r"\bdjango\b", re.IGNORECASE)),
    ("flask", re.compile(r"\bflask\b", re.IGNORECASE)),
    ("express", re.compile(r"\bexpress\b", re.IGNORECASE)),
    ("react", re.compile(r"\breact\b", re.IGNORECASE)),
    ("vue", re.compile(r"\bvue(?:\.js)?\b", re.IGNORECASE)),
    ("angular", re.compile(r"\bangular\b", re.IGNORECASE)),
    ("jquery", re.compile(r"jquery", re.IGNORECASE)),
    ("bootstrap", re.compile(r"bootstrap", re.IGNORECASE)),
    ("cloudflare", re.compile(r"cloudflare", re.IGNORECASE)),
    ("next.js", re.compile(r"__NEXT_DATA__|_next/static", re.IGNORECASE)),
)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disable urllib redirects so a probe stays on the authorized URL."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def default_resolver(host: str) -> list[str]:
    """Resolve ``host`` to deduplicated A/AAAA address strings."""
    candidate = str(host or "").strip().strip("[]").rstrip(".")
    if not candidate:
        return []
    infos = socket.getaddrinfo(candidate, None, type=socket.SOCK_STREAM)
    addresses: list[str] = []
    for family, _socktype, _proto, _canonname, sockaddr in infos:
        if family not in (socket.AF_INET, socket.AF_INET6):
            continue
        address = str(sockaddr[0])
        if address and address not in addresses:
            addresses.append(address)
    return addresses


def _decode_body(raw: bytes, headers: Any) -> tuple[str, str]:
    content_type = ""
    charset = ""
    if headers is not None:
        try:
            content_type = str(headers.get("Content-Type") or "")
        except AttributeError:
            content_type = ""
        match = _CHARSET_RE.search(content_type)
        if match:
            charset = match.group(1)
    try:
        body = raw.decode(charset or "utf-8", errors="replace")
    except LookupError:
        body = raw.decode("utf-8", errors="replace")
    return body, content_type


def _extract_title(body: str) -> str:
    match = _TITLE_RE.search(body or "")
    if not match:
        return ""
    title = html.unescape(re.sub(r"\s+", " ", match.group(1))).strip()
    return title[:200]


def _detect_technologies(headers: Any, body: str) -> list[str]:
    technologies: list[str] = []

    def add(value: Any) -> None:
        text = str(value or "").strip()[:120]
        if not text:
            return
        lowered = text.lower()
        if all(lowered != existing.lower() for existing in technologies) and len(technologies) < MAX_TECHNOLOGIES:
            technologies.append(text)

    if headers is not None:
        for header_name in ("Server", "X-Powered-By", "X-Generator", "Via"):
            try:
                header_value = headers.get(header_name)
            except AttributeError:
                header_value = None
            if header_value:
                add(header_value)
    for name, pattern in _TECH_SIGNATURES:
        if pattern.search(body or ""):
            add(name)
    return technologies


def default_http_prober(
    url: str,
    proxy_url: str = "",
    timeout: float = DEFAULT_HTTP_TIMEOUT,
) -> dict[str, Any]:
    """GET ``url`` (no redirects, 256KB cap) and return status/title/technologies.

    A ``proxy_url`` forces that proxy; otherwise urllib's environment proxy
    support (``HTTP_PROXY``/``HTTPS_PROXY``/``NO_PROXY``) is honored.
    """
    handlers: list[Any] = [_NoRedirectHandler()]
    if proxy_url:
        handlers.append(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
    opener = urllib.request.build_opener(*handlers)
    request = urllib.request.Request(
        url,
        headers={"User-Agent": _USER_AGENT, "Accept": "*/*"},
        method="GET",
    )
    status = 0
    headers: Any = None
    raw = b""
    try:
        with opener.open(request, timeout=float(timeout)) as response:
            status = int(getattr(response, "status", 0) or 0)
            headers = response.headers
            raw = response.read(MAX_HTTP_BODY_BYTES)
    except urllib.error.HTTPError as exc:
        status = int(exc.code or 0)
        headers = exc.headers
        try:
            raw = exc.read(MAX_HTTP_BODY_BYTES) or b""
        except Exception:  # pragma: no cover - response may already be closed
            raw = b""
    body, content_type = _decode_body(raw, headers)
    return {
        "status": status,
        "title": _extract_title(body),
        "technologies": _detect_technologies(headers, body),
        "content_type": content_type,
        "url": url,
        "body_bytes": len(raw),
    }


def _as_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(str(value or "").strip().strip("[]")))
    except ValueError:
        return ""


def _coerce_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


class EnrichEngine:
    """Bounded, scope-gated background enrichment (DNS + HTTP) for graph assets."""

    def __init__(
        self,
        store: StateStore,
        asset_graph: AssetGraph | None = None,
        proxy_url: str = "",
        resolver: Callable[[str], list[str]] | None = None,
        http_prober: Callable[[str], dict[str, Any]] | None = None,
        workers: int = 4,
        cooldown_sec: float = 300,
        scope: ScopePolicy | None = None,
    ) -> None:
        self.store = store
        self.asset_graph = asset_graph if asset_graph is not None else AssetGraph(store)
        self.proxy_url = str(proxy_url or "")
        self.resolver = resolver if resolver is not None else default_resolver
        self.http_prober = (
            http_prober
            if http_prober is not None
            else (lambda url: default_http_prober(url, proxy_url=self.proxy_url))
        )
        self.workers = max(1, int(workers))
        self.cooldown_sec = max(0.0, float(cooldown_sec))

        self._queue: queue.Queue[tuple[str, str] | None] = queue.Queue(maxsize=DEFAULT_QUEUE_SIZE)
        self._lock = threading.RLock()
        self._condition = threading.Condition(self._lock)
        self._stop_event = threading.Event()
        self._worker_threads: list[threading.Thread] = []
        self._running = False
        self._pending = 0
        self._cooldowns: dict[str, float] = {}
        self._scope: ScopePolicy | None = scope
        self._stats: dict[str, Any] = {
            "submitted": 0,
            "processed": 0,
            "skipped": 0,
            "failed": 0,
            "denied": 0,
            "dropped": 0,
            "dns": 0,
            "http": 0,
        }
        self._errors: list[dict[str, Any]] = []

    # -- lifecycle ---------------------------------------------------------
    def set_scope(self, scope: ScopePolicy | None) -> None:
        """Set (or clear) the scope policy used to authorize HTTP probes."""
        with self._lock:
            self._scope = scope

    def start(self) -> "EnrichEngine":
        """Start the worker pool (idempotent)."""
        with self._lock:
            if self._running:
                return self
            self._running = True
            self._stop_event.clear()
            self._worker_threads = [
                threading.Thread(
                    target=self._worker_loop,
                    name=f"asset-enrich-{index}",
                    daemon=True,
                )
                for index in range(self.workers)
            ]
            for thread in self._worker_threads:
                thread.start()
        return self

    def stop(self) -> "EnrichEngine":
        """Stop the worker pool and drop still-queued work."""
        with self._lock:
            threads = list(self._worker_threads)
            self._worker_threads = []
            self._running = False
            self._stop_event.set()
        for thread in threads:
            thread.join(timeout=2.0)
        with self._condition:
            while True:
                try:
                    item = self._queue.get_nowait()
                except queue.Empty:
                    break
                try:
                    self._queue.task_done()
                except ValueError:  # pragma: no cover - defensive
                    pass
                if item is not None and self._pending > 0:
                    self._pending -= 1
                    self._stats["skipped"] += 1
            self._condition.notify_all()
        return self

    def drain(self, timeout: float = 5) -> bool:
        """Block until the queue is empty and all in-flight work finished."""
        deadline = time.monotonic() + max(0.0, float(timeout))
        with self._condition:
            while self._pending > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._condition.wait(min(remaining, 0.1))
            return True

    # -- submission --------------------------------------------------------
    def submit(self, asset_id: str, kind: str = "auto") -> bool:
        """Queue an asset for enrichment.

        Returns ``False`` when the asset is within its cooldown window or the
        bounded queue is full.  Submitting auto-starts the worker pool.
        """
        asset_key = str(asset_id or "").strip()
        if not asset_key:
            raise ValueError("EnrichEngine.submit requires a non-empty asset_id.")
        normalized_kind = str(kind or "auto").strip().lower()
        if normalized_kind not in ("auto", "dns", "http"):
            raise ValueError(f"Unsupported enrichment kind: {kind!r}")
        now = time.monotonic()
        with self._lock:
            last = self._cooldowns.get(asset_key)
            if last is not None and self.cooldown_sec > 0 and (now - last) < self.cooldown_sec:
                self._stats["skipped"] += 1
                return False
            self._cooldowns[asset_key] = now
            self._pending += 1
        try:
            self._queue.put_nowait((asset_key, normalized_kind))
        except queue.Full:
            with self._condition:
                self._pending = max(0, self._pending - 1)
                self._cooldowns.pop(asset_key, None)
                self._stats["dropped"] += 1
                self._condition.notify_all()
            return False
        with self._condition:
            self._stats["submitted"] += 1
            self._condition.notify_all()
        if not self._running:
            self.start()
        return True

    # -- stats -------------------------------------------------------------
    def stats(self) -> dict[str, Any]:
        """Return a snapshot of engine counters and queue state."""
        with self._lock:
            stats = dict(self._stats)
            stats.update(
                {
                    "queued": self._queue.qsize(),
                    "pending": self._pending,
                    "running": self._running,
                    "workers": len(self._worker_threads),
                    "cooldowns": len(self._cooldowns),
                    "scope_set": self._scope is not None,
                    "errors": list(self._errors[-20:]),
                }
            )
            return stats

    # -- worker plumbing ---------------------------------------------------
    def _worker_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                item = self._queue.get(timeout=0.2)
            except queue.Empty:
                continue
            try:
                if item is None:
                    break
                asset_id, kind = item
                try:
                    self._process(asset_id, kind)
                except Exception as exc:  # pragma: no cover - defensive boundary
                    with self._lock:
                        self._stats["failed"] += 1
                        self._remember_error(asset_id, kind, f"worker error: {exc}")
            finally:
                try:
                    self._queue.task_done()
                except ValueError:  # pragma: no cover - defensive
                    pass
                with self._condition:
                    self._pending = max(0, self._pending - 1)
                    self._condition.notify_all()

    def _remember_error(self, asset_id: str, kind: str, message: str) -> None:
        self._errors.append(
            {
                "asset_id": asset_id,
                "kind": kind,
                "error": str(message)[:500],
                "at": utc_now_iso(),
            }
        )
        del self._errors[:-50]

    def _release_cooldown(self, asset_id: str) -> None:
        with self._lock:
            self._cooldowns.pop(asset_id, None)

    def _process(self, asset_id: str, kind: str) -> None:
        asset = self.asset_graph.get_asset(asset_id)
        if asset is None:
            with self._lock:
                self._stats["skipped"] += 1
                self._remember_error(asset_id, kind, "unknown asset_id")
            return
        with self._lock:
            self._stats["processed"] += 1
        for enrich_kind in self._resolve_kinds(asset.asset_type, kind):
            if enrich_kind == "dns":
                self._enrich_dns(asset)
            elif enrich_kind == "http":
                self._enrich_http(asset)

    @staticmethod
    def _resolve_kinds(asset_type: AssetType, requested: str) -> list[str]:
        if requested in ("dns", "http"):
            return [requested]
        if asset_type in (AssetType.DOMAIN, AssetType.SUBDOMAIN):
            return ["dns"]
        if asset_type in (
            AssetType.ENDPOINT,
            AssetType.SERVICE,
            AssetType.IP,
            AssetType.INTERNAL_HOST,
            AssetType.PORT,
        ):
            return ["http"]
        return []

    # -- asset introspection helpers --------------------------------------
    @staticmethod
    def _asset_host(asset: Any) -> str:
        key = str(getattr(asset, "canonical_key", "") or "")
        prefix, _, rest = key.partition(":")
        if prefix in ("domain", "subdomain", "host"):
            return rest.strip().strip("[]").lower().rstrip(".")
        if prefix == "internal_host":
            return rest.strip().strip("[]").lower().rstrip(".")
        if prefix == "endpoint":
            parsed = urllib.parse.urlparse(rest if "://" in rest else f"//{rest}")
            return (parsed.hostname or "").lower().rstrip(".")
        if prefix == "service":
            candidate = rest.split("/")[0]
            port_part = candidate.rsplit(":", 1)
            if len(port_part) == 2 and port_part[1].isdigit():
                candidate = port_part[0]
            return candidate.strip().strip("[]").lower().rstrip(".")
        if prefix == "port":
            return rest.rsplit(":", 1)[0].strip().strip("[]").lower().rstrip(".")
        if prefix == "cidr":
            return ""
        return str(getattr(asset, "display_value", "") or "").strip().lower().rstrip(".")

    def _probe_url(self, asset: Any) -> str:
        attributes = dict(getattr(asset, "attributes", {}) or {})
        for candidate_key in ("url", "base_url", "endpoint", "probe_url"):
            candidate = attributes.get(candidate_key)
            if isinstance(candidate, str) and candidate.strip().startswith(("http://", "https://")):
                return candidate.strip()
        key = str(getattr(asset, "canonical_key", "") or "")
        if key.startswith("endpoint:"):
            raw = key[len("endpoint:") :]
            if raw.startswith(("http://", "https://")):
                return raw
            display = str(getattr(asset, "display_value", "") or "")
            if display.startswith(("http://", "https://")):
                return display
        host = self._asset_host(asset)
        if not host:
            return ""
        port = attributes.get("port")
        try:
            port_number = int(port) if port is not None and str(port).strip() else None
        except (TypeError, ValueError):
            port_number = None
        scheme = str(attributes.get("scheme") or "").strip().lower()
        if scheme not in ("http", "https"):
            scheme = "https" if port_number == 443 else "http"
        host_part = f"[{host}]" if ":" in host and not host.startswith("[") else host
        default_port = (scheme == "http" and port_number == 80) or (scheme == "https" and port_number == 443)
        if port_number is not None and not default_port:
            return f"{scheme}://{host_part}:{port_number}"
        return f"{scheme}://{host_part}"

    # -- DNS enrichment ----------------------------------------------------
    def _enrich_dns(self, asset: Any) -> None:
        host = self._asset_host(asset)
        if not host or _as_ip(host):
            with self._lock:
                self._stats["skipped"] += 1
            self._release_cooldown(asset.asset_id)
            return
        try:
            resolved = self.resolver(host)
        except Exception as exc:
            with self._lock:
                self._stats["failed"] += 1
                self._remember_error(asset.asset_id, "dns", f"resolver failed for {host}: {exc}")
            return
        addresses: list[str] = []
        for candidate in resolved or []:
            normalized = _as_ip(str(candidate))
            if normalized and normalized not in addresses:
                addresses.append(normalized)
        addresses = addresses[:32]
        if not addresses:
            with self._lock:
                self._stats["skipped"] += 1
                self._remember_error(asset.asset_id, "dns", f"no addresses resolved for {host}")
            self._release_cooldown(asset.asset_id)
            return
        now = utc_now_iso()
        parent_type = asset.asset_type if asset.asset_type in _PARENT_TYPES else None
        observations = [
            AssetObservation(
                asset_type=AssetType.IP,
                value=address,
                origin=AssetOrigin.INTERNAL_DISCOVERY,
                parent_type=parent_type,
                parent_value=asset.display_value if parent_type is not None else None,
                owner=asset.owner,
                attributes={
                    "enrich_kind": "dns",
                    "resolved_from": asset.canonical_key,
                    "resolved_at": now,
                },
                source_ref="enrich:dns",
            )
            for address in addresses
        ]
        self.asset_graph.import_external_batch(
            observations,
            task_id="enrich",
            source_version="enrich",
        )
        self.asset_graph.ingest_observation(
            AssetObservation(
                asset_type=asset.asset_type,
                value=asset.display_value,
                origin=AssetOrigin.INTERNAL_DISCOVERY,
                owner=asset.owner,
                attributes={"dns_ips": addresses, "dns_resolved_at": now},
                source_ref="enrich:dns",
            ),
            task_id="enrich",
        )
        with self._lock:
            self._stats["dns"] += 1

    # -- HTTP enrichment ---------------------------------------------------
    def _enrich_http(self, asset: Any) -> None:
        url = self._probe_url(asset)
        if not url:
            with self._lock:
                self._stats["skipped"] += 1
            self._release_cooldown(asset.asset_id)
            return
        with self._lock:
            scope = self._scope
        if scope is None:
            with self._lock:
                self._stats["denied"] += 1
                self._remember_error(
                    asset.asset_id,
                    "http",
                    "no ScopePolicy configured; HTTP enrichment is denied (fail-closed)",
                )
            self._release_cooldown(asset.asset_id)
            return
        scope_result = ScopeEnforcer.check_target(scope, url)
        if not scope_result.allowed:
            with self._lock:
                self._stats["denied"] += 1
                self._remember_error(
                    asset.asset_id,
                    "http",
                    f"scope denied {url}: {scope_result.reason}",
                )
            self._release_cooldown(asset.asset_id)
            return
        try:
            result = self.http_prober(url)
        except Exception as exc:
            with self._lock:
                self._stats["failed"] += 1
                self._remember_error(asset.asset_id, "http", f"probe failed for {url}: {exc}")
            return
        if not isinstance(result, dict):
            with self._lock:
                self._stats["failed"] += 1
                self._remember_error(asset.asset_id, "http", "prober returned a non-dict result")
            return
        status = _coerce_int(result.get("status"), 0)
        if status <= 0:
            with self._lock:
                self._stats["failed"] += 1
                self._remember_error(
                    asset.asset_id,
                    "http",
                    f"probe for {url} returned no HTTP status: {result.get('error', '')}",
                )
            return
        raw_technologies = result.get("technologies") or []
        if isinstance(raw_technologies, str):
            raw_technologies = [part for part in re.split(r"[,;|]", raw_technologies) if part.strip()]
        technologies: list[str] = []
        for item in list(raw_technologies)[:MAX_TECHNOLOGIES]:
            text = str(item).strip()[:120]
            if text:
                technologies.append(text)
        attributes = bound_attributes(
            {
                "status": status,
                "http_status": status,
                "title": str(result.get("title") or "").strip()[:200],
                "technologies": technologies,
                "content_type": str(result.get("content_type") or "").strip()[:200],
                "probe_url": str(result.get("url") or url)[:500],
                "enriched_at": utc_now_iso(),
                "enrich_kind": "http",
            }
        )
        self.asset_graph.ingest_observation(
            AssetObservation(
                asset_type=asset.asset_type,
                value=asset.display_value,
                origin=AssetOrigin.INTERNAL_DISCOVERY,
                owner=asset.owner,
                attributes=attributes,
                source_ref="enrich:http",
            ),
            task_id="enrich",
        )
        with self._lock:
            self._stats["http"] += 1
