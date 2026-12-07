"""Shared HTTP helpers for controlled target requests (http_probe + artifact tools).

Behaviour-preserving extraction of the request machinery previously inlined in
``xterfusion/execution/sandbox.py``.  Keeping one implementation avoids drift
between ``http_probe`` (text observation) and the artifact tools (raw bytes).

The module is deliberately stdlib-only and side-effect free; callers own the
scope check, cookie jar and audit/evidence integration.
"""

from __future__ import annotations

import base64
import gzip
import ipaddress
import re
import secrets
from typing import Any
import urllib.parse
import urllib.request
import zlib

from xterfusion.control.scope import ScopeEnforcer
from xterfusion.models import ScopePolicy


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disable automatic urllib redirects so callers can capture Set-Cookie and lock hosts."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


class ForcedProxyHandler(urllib.request.ProxyHandler):
    """Proxy handler that ignores the process-wide ``$no_proxy`` list.

    XterFusion's live MITM proxy enforces ScopePolicy, decrypts TLS and records
    traffic.  ``urllib``'s stock handler silently connects directly when the
    target host matches ``no_proxy``, bypassing those controls (and leaving no
    audit record at all).
    """

    def proxy_open(self, req: urllib.request.Request, proxy: str, type: str) -> Any:  # noqa: A002
        orig_type = req.type
        parsed = urllib.parse.urlparse(proxy if "://" in proxy else f"http://{proxy}")
        proxy_type = parsed.scheme or "http"
        hostport = parsed.netloc.rsplit("@", 1)[-1]
        if parsed.username and parsed.password:
            user_pass = (
                f"{urllib.parse.unquote(parsed.username)}:"
                f"{urllib.parse.unquote(parsed.password)}"
            )
            creds = base64.b64encode(user_pass.encode()).decode("ascii")
            req.add_header("Proxy-authorization", "Basic " + creds)
        req.set_proxy(hostport, proxy_type)
        if orig_type == proxy_type or orig_type == "https":
            return None
        return self.parent.open(req, timeout=req.timeout)


def smart_quote_url(url: str) -> str:
    """Quote unsafe URL characters (spaces, quotes, braces) without double-encoding %XX."""
    placeholder = "__PCT__"
    protected = re.sub(r"%([0-9A-Fa-f]{2})", rf"{placeholder}\1", url)
    quoted = urllib.parse.quote(protected, safe=":/?#[]@!$&'()*+,;=-._~")
    return re.sub(rf"{placeholder}([0-9A-Fa-f]{{2}})", r"%\1", quoted)


def extract_set_cookies(headers: Any) -> dict[str, str]:
    """Extract cookie name=value pairs from HTTP response headers."""
    cookies: dict[str, str] = {}
    if headers is None:
        return cookies
    raw_list: list[str] = []
    if hasattr(headers, "get_all"):
        raw_list = list(headers.get_all("Set-Cookie") or [])
    elif isinstance(headers, dict):
        for k, v in headers.items():
            if k.lower() == "set-cookie":
                if isinstance(v, list):
                    raw_list.extend(str(x) for x in v)
                else:
                    raw_list.append(str(v))
    for item in raw_list:
        first_part = item.split(";", 1)[0].strip()
        if "=" in first_part:
            cname, cval = first_part.split("=", 1)
            cname = cname.strip()
            cval = cval.strip()
            if len(cval) >= 2 and cval[0] == '"' and cval[-1] == '"':
                cval = cval[1:-1]
            if cname:
                cookies[cname] = cval
    return cookies


def build_multipart_body(
    form_fields: dict[str, Any],
    files_spec: Any,
) -> tuple[bytes, str]:
    """Construct a standard multipart/form-data payload from form fields and file specs."""
    boundary = f"----XterFusionBoundary{secrets.token_hex(8)}"
    chunks: list[bytes] = []

    for k, v in (form_fields or {}).items():
        chunks.append(f"--{boundary}\r\n".encode("utf-8"))
        chunks.append(
            f'Content-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode("utf-8")
        )

    normalized_files: list[dict[str, Any]] = []
    if isinstance(files_spec, dict):
        for field_name, f_info in files_spec.items():
            if isinstance(f_info, dict):
                item = dict(f_info)
                item.setdefault("field", field_name)
                normalized_files.append(item)
            else:
                normalized_files.append(
                    {"field": field_name, "filename": f"{field_name}.txt", "content": str(f_info)}
                )
    elif isinstance(files_spec, list):
        for f_info in files_spec:
            if isinstance(f_info, dict):
                normalized_files.append(f_info)

    for f_item in normalized_files:
        field_name = str(f_item.get("field", "file"))
        filename = str(f_item.get("filename", "upload.bin"))
        content_type = str(f_item.get("content_type", "application/octet-stream"))
        if "content_b64" in f_item and f_item["content_b64"]:
            file_bytes = base64.b64decode(str(f_item["content_b64"]))
        else:
            file_bytes = str(f_item.get("content", "")).encode("utf-8")
        chunks.append(f"--{boundary}\r\n".encode("utf-8"))
        chunks.append(
            (
                f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'
                f"Content-Type: {content_type}\r\n\r\n"
            ).encode("utf-8")
        )
        chunks.append(file_bytes)
        chunks.append(b"\r\n")

    chunks.append(f"--{boundary}--\r\n".encode("utf-8"))
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


def decode_http_body(raw: bytes, headers: dict[str, str]) -> str:
    """Decode an HTTP response body, including gzip/deflate content encodings."""
    data = raw or b""
    encoding = ""
    for key, value in (headers or {}).items():
        if str(key).lower() == "content-encoding":
            encoding = str(value).lower()
            break
    if "gzip" in encoding or data[:2] == b"\x1f\x8b":
        try:
            data = gzip.decompress(data)
        except Exception:
            pass
    elif "deflate" in encoding:
        try:
            data = zlib.decompress(data)
        except Exception:
            try:
                data = zlib.decompress(data, -zlib.MAX_WBITS)
            except Exception:
                pass
    charset = "utf-8"
    for key, value in (headers or {}).items():
        if str(key).lower() == "content-type":
            m = re.search(r"charset=([A-Za-z0-9._-]+)", str(value), re.I)
            if m:
                charset = m.group(1)
            break
    return data.decode(charset, errors="replace")


# ---------------------------------------------------------------------------
# URL / target validation for raw artifact downloads (SSRF defence in depth)
# ---------------------------------------------------------------------------

ALLOWED_FETCH_SCHEMES = frozenset({"http", "https"})
# Never fetch these unless they are literally the authorized target host.
_BLOCKED_LITERAL_HOSTS = frozenset(
    {
        "169.254.169.254",
        "metadata.google.internal",
        "metadata",
        "0.0.0.0",
        "::1",
    }
)


def _header_value(headers: dict[str, str], name: str) -> str:
    for key, value in (headers or {}).items():
        if str(key).lower() == name.lower():
            return str(value)
    return ""


def build_target_url(
    target: str,
    port: int | None,
    params: dict[str, Any],
) -> tuple[str, str]:
    """Build the initial absolute URL from an ActionProposal target/port/params.

    Returns ``(url, error)``; mirrors ``http_probe``'s container-port mapping and
    scheme selection so artifact fetches behave identically.
    """
    raw_target = str(target or "").strip()
    path = str(params.get("path", "/") or "/")
    is_absolute = "://" in raw_target
    if is_absolute:
        parsed = urllib.parse.urlparse(raw_target)
        base_host = (parsed.hostname or "").lower()
        base_port = port if port is not None else parsed.port
        if "path" in params:
            path = path if path.startswith("/") else "/" + path
            netloc = base_host + (f":{base_port}" if base_port else "")
            url = f"{parsed.scheme}://{netloc}{path}"
        else:
            url = raw_target
    else:
        path = path if path.startswith("/") else "/" + path
        scheme = str(
            params.get("scheme")
            or ("https" if port in (443, 8443, 9443, 18443, 19443) else "http")
        ).lower()
        base_host = raw_target.lower()
        base_port = port
        netloc = base_host + (f":{base_port}" if base_port else "")
        url = f"{scheme}://{netloc}{path}"
    query = params.get("query")
    if isinstance(query, dict) and query:
        qs = urllib.parse.urlencode(query, doseq=True)
        url = f"{url}&{qs}" if "?" in url else f"{url}?{qs}"
    return url, ""


def validate_fetch_url(
    url: str,
    target: str,
    port: int | None,
    scope: ScopePolicy,
) -> tuple[bool, str]:
    """Validate that ``url`` points at the authorized target host/scheme/port."""
    raw = str(url or "").strip()
    if not raw or len(raw) > 8192:
        return False, "Empty or over-long URL."
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return False, "URL contains control characters."
    parsed = urllib.parse.urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_FETCH_SCHEMES:
        return False, f"URL scheme '{scheme or '(none)'}' is not allowed for artifact fetch."
    if parsed.username or parsed.password:
        return False, "URL userinfo (user:pass@) is not allowed."
    if parsed.fragment:
        return False, "URL fragments are not allowed."
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return False, "URL has no host."
    url_port = parsed.port
    if url_port is None:
        url_port = 443 if scheme == "https" else 80

    target_host = str(target or "").strip().lower()
    if "://" in target_host:
        target_host = (urllib.parse.urlparse(target_host).hostname or "").lower().rstrip(".")
    target_host = target_host.split("/")[0]
    target_port = port
    if target_port is None and ":" in target_host:
        maybe_host, maybe_port = target_host.rsplit(":", 1)
        if maybe_port.isdigit():
            target_host, target_port = maybe_host, int(maybe_port)
    target_host = target_host.strip("[]").lower().rstrip(".")
    if target_port is None:
        target_port = 443 if scheme == "https" else 80
    if url_port != int(target_port):
        return False, (
            f"URL port {url_port} does not match the authorized target port {target_port}."
        )
    if host != target_host:
        # Only accept a URL host that itself passes the scope check (e.g. explicit alias).
        sc = ScopeEnforcer.check_target(scope, host, url_port)
        if not sc.allowed:
            return False, f"URL host '{host}' is not the authorized target host '{target_host}'."
        return True, ""

    # The literal target may itself be a loopback/link-local test fixture; the
    # ScopeEnforcer (broker + channel) already authorized it.  Do not block it.
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return True, ""
    if str(ip) in _BLOCKED_LITERAL_HOSTS and host != target_host:
        return False, f"Restricted address '{host}' is not allowed."
    return True, ""


def is_binary_content_type(content_type: str) -> bool:
    """Heuristic: content types that should never be decoded as text into the prompt."""
    ctype = (content_type or "").lower()
    if not ctype:
        return False
    if ctype.startswith(("text/", "application/json", "application/xml", "application/javascript")):
        return False
    if any(
        marker in ctype
        for marker in (
            "application/zip",
            "application/x-zip",
            "application/gzip",
            "application/x-gzip",
            "application/x-tar",
            "application/octet-stream",
            "application/x-sqlite3",
            "application/vnd.sqlite3",
            "application/pdf",
            "application/x-7z-compressed",
            "application/x-rar",
            "image/",
            "audio/",
            "video/",
            "font/",
        )
    ):
        return True
    return False


def binary_magic_kind(head: bytes) -> str:
    """Return a short artifact kind from magic bytes ('' if it looks like text)."""
    data = head or b""
    if data.startswith(b"PK\x03\x04"):
        return "zip"
    if data.startswith(b"\x1f\x8b"):
        return "gzip"
    if data.startswith(b"SQLite format 3\x00"):
        return "sqlite"
    if data.startswith(b"7z\xbc\xaf'\x1c"):
        return "7z"
    if data.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if data.startswith(b"%PDF-"):
        return "pdf"
    if data.startswith(b"\x7fELF"):
        return "elf"
    if data.startswith(b"MZ"):
        return "pe"
    if len(data) > 262 and data[257:265] == b"ustar\x0000":
        return "tar"
    if len(data) > 262 and b"ustar" in data[257:265]:
        return "tar"
    if b"\x00" in data[:4096]:
        return "binary"
    return ""


def binary_body_hint(
    raw: bytes,
    headers: dict[str, str],
    path: str,
) -> dict[str, Any] | None:
    """Return an ``artifact_hint`` for binary responses, or None for text responses."""
    content_type = _header_value(headers, "Content-Type")
    try:
        content_length = int(_header_value(headers, "Content-Length") or len(raw or b""))
    except (TypeError, ValueError):
        content_length = len(raw or b"")
    kind = binary_magic_kind((raw or b"")[:4096])
    if not is_binary_content_type(content_type) and not kind:
        return None
    suggested = ["artifact_fetch"]
    if kind in ("zip", "gzip", "tar", "7z", "xz"):
        suggested.append("archive_extract")
    elif kind == "sqlite":
        suggested.append("sqlite_query")
    return {
        "suggested_tools": suggested,
        "content_type": content_type,
        "content_length": content_length,
        "magic": kind,
        "path": path,
    }


def preview_binary_body(raw: bytes, max_chars: int = 1024) -> dict[str, Any]:
    """Return a bounded, prompt-safe representation of a binary body."""
    data = (raw or b"")[: max(0, max_chars)]
    return {
        "body_omitted": True,
        "body_size": len(raw or b""),
        "body_preview_b64": base64.b64encode(data).decode("ascii"),
        "body_preview_hex": data[:256].hex(),
    }
