"""Unit tests for the passive OSINT provider tools.

No real network access is performed: every provider test injects a fake
``get(url, headers, timeout, method, body)`` transport that replays canned JSON
exactly as the upstream API would return it.  The state database is a real
temporary SQLite file created through :class:`StateStore`.
"""

from __future__ import annotations

import base64
import io
import json
import os
import tempfile
import unittest
import urllib.parse

from xterfusion.execution.osint_tools import (
    API_KEYS_COLUMNS,
    DEFAULT_RPM,
    MAX_HTTP_BODY_BYTES,
    MAX_ITEMS_PER_PROVIDER,
    OSINT_PROVIDERS,
    OSINT_TOOL_NAMES,
    PROVIDER_BY_TOOL,
    FofaProvider,
    OsintHTTPError,
    OsintProviderError,
    OsintRateLimitedError,
    QuakeProvider,
    ShodanProvider,
    TokenBucket,
    VirusTotalProvider,
    ZoomEyeProvider,
    _read_capped,
    check_passive_scope,
    ensure_api_keys_schema,
    extract_scope_identifiers,
    get_api_key,
    http_get_json,
    list_api_keys,
    mask_api_key,
    reset_rate_limits,
    run_osint_tool,
    set_api_key,
)
from xterfusion.models import ScopePolicy
from xterfusion.storage import StateStore

# ---------------------------------------------------------------------------
# Canned provider payloads (shaped like the real APIs)
# ---------------------------------------------------------------------------

SHODAN_PAYLOAD = {
    "total": 2,
    "matches": [
        {
            "ip_str": "203.0.113.10",
            "port": 80,
            "product": "nginx",
            "http": {"title": "Acme Portal", "server": "nginx/1.18.0"},
            "location": {"country_name": "United States", "country_code": "US"},
            "hostnames": ["portal.example.com", "www.example.com"],
            "org": "ACME Corp",
            "os": "Linux",
            "transport": "tcp",
            "data": "HTTP/1.1 200 OK\r\nServer: nginx",
            "timestamp": "2026-01-02T03:04:05",
        },
        {
            "ip_str": "198.51.100.7",
            "port": 443,
            "product": "Apache httpd",
            "http": {"title": "Admin"},
            "location": {"country_code": "DE"},
        },
    ],
}

FOFA_PAYLOAD = {
    "error": False,
    "size": 2,
    "page": 1,
    "total": 42,
    "results": [
        ["https://203.0.113.10:443", "203.0.113.10", "443", "Acme Portal", "example.com", "nginx"],
        ["198.51.100.7:80", "198.51.100.7", 80, "Admin", "", "Apache"],
    ],
}

QUAKE_PAYLOAD = {
    "code": 0,
    "message": "Successful.",
    "data": [
        {
            "ip": "203.0.113.20",
            "port": 8443,
            "hostname": "dns.example.com",
            "domain": "example.com",
            "location": {"country_en": "United States", "country_cn": "美国"},
            "service": {
                "name": "http",
                "http": {"title": "Acme DNS", "server": "nginx", "status_code": 200},
            },
            "components": [{"product_name_en": "nginx", "product_name_cn": "Nginx"}],
            "transport": "tcp",
            "org": "Acme",
            "asn": 64500,
            "time": "2026-01-03T00:00:00",
        },
        {
            "ip": "203.0.113.21",
            "port": 22,
            "hostname": "",
            "service": {"name": "ssh"},
            "location": {},
        },
    ],
    "meta": {"pagination": {"count": 2, "page_index": 1, "page_size": 2, "total": 77}},
}

ZOOMEYE_PAYLOAD = {
    "code": 60000,
    "message": "success",
    "query": 'app="nginx"',
    "total": 5,
    "data": [
        {
            "ip": "203.0.113.30",
            "port": 443,
            "domain": "portal.example.com",
            "hostname": "portal.example.com",
            "service": "https",
            "product": "Nginx",
            "version": "1.24",
            "os": "linux",
            "title": ["Acme Portal", "Login"],
            "banner": "HTTP/1.1 200 OK",
            "protocol": "tcp",
            "country.name": "United States",
            "city.name": "Ashburn",
            "url": "https://portal.example.com",
        },
        {
            "ip": "203.0.113.31",
            "port": 80,
            "hostname": "web2.example.com",
            "country": {"name": "Germany"},
            "title": "Admin",
            "product": "Apache",
        },
    ],
}

SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

VT_IP_PAYLOAD = {
    "data": {
        "type": "ip_address",
        "id": "203.0.113.10",
        "attributes": {
            "country": "US",
            "asn": 64500,
            "as_owner": "Acme Corp",
            "network": "203.0.113.0/24",
            "reputation": -3,
            "last_analysis_date": 1767225600,
            "last_analysis_stats": {
                "harmless": 80,
                "malicious": 2,
                "suspicious": 1,
                "undetected": 5,
                "timeout": 0,
            },
        },
    }
}

VT_DOMAIN_PAYLOAD = {
    "data": {
        "type": "domain",
        "id": "example.com",
        "attributes": {
            "registrar": "Acme Registrar",
            "creation_date": 1500000000,
            "reputation": 10,
            "last_analysis_stats": {
                "harmless": 70,
                "malicious": 0,
                "suspicious": 0,
                "undetected": 3,
                "timeout": 0,
            },
            "categories": {"Forcepoint": "informational"},
        },
    }
}

VT_FILE_PAYLOAD = {
    "data": {
        "type": "file",
        "id": SHA256,
        "attributes": {
            "meaningful_name": "invoice.exe",
            "type_description": "Win32 EXE",
            "type_tag": "peexe",
            "size": 12345,
            "md5": "d41d8cd98f00b204e9800998ecf8427e",
            "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            "sha256": SHA256,
            "names": ["invoice.exe", "invoice2.exe"],
            "last_analysis_stats": {
                "harmless": 0,
                "malicious": 55,
                "suspicious": 2,
                "undetected": 3,
                "timeout": 0,
            },
        },
    }
}

VT_URL_PAYLOAD = {
    "data": {
        "type": "analysis",
        "id": "u-abc123-1767225600",
        "attributes": {"status": "queued"},
    }
}

COMMON_ITEM_KEYS = {
    "provider",
    "value",
    "port",
    "title",
    "product",
    "country",
    "url",
    "extra",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _json_response(payload, status: int = 200):
    return status, json.dumps(payload, ensure_ascii=False).encode("utf-8")


class _Recorder:
    """Injectable HTTP getter that records calls and replays canned replies.

    A single reply is replayed for every call; with several replies they are
    consumed in order.  Replies may be exception instances to simulate transport
    failures.
    """

    def __init__(self, *replies) -> None:
        self._replies = list(replies)
        self.calls: list[dict] = []

    def __call__(self, url, headers, timeout, method="GET", body=None):
        self.calls.append(
            {
                "url": url,
                "headers": dict(headers or {}),
                "timeout": timeout,
                "method": method,
                "body": body,
            }
        )
        if not self._replies:
            raise AssertionError(f"unexpected HTTP call to {url}")
        reply = self._replies.pop(0) if len(self._replies) > 1 else self._replies[0]
        if isinstance(reply, BaseException):
            raise reply
        return reply

    @property
    def last_call(self) -> dict:
        return self.calls[-1]

    @property
    def call_count(self) -> int:
        return len(self.calls)


def _legacy_getter(payload):
    """A strict 3-argument getter (the documented minimal injection contract)."""

    def _getter(url, headers, timeout):
        return _json_response(payload)

    return _getter


class _ItemAssertions(unittest.TestCase):
    def assert_common_item(self, item: dict, provider: str) -> None:
        self.assertIsInstance(item, dict)
        self.assertEqual(set(item), COMMON_ITEM_KEYS)
        self.assertEqual(item["provider"], provider)
        self.assertIsInstance(item["value"], str)
        self.assertIsInstance(item["port"], int)
        self.assertIsInstance(item["title"], str)
        self.assertIsInstance(item["product"], str)
        self.assertIsInstance(item["country"], str)
        self.assertIsInstance(item["url"], str)
        self.assertIsInstance(item["extra"], dict)


class _StoreTestCase(_ItemAssertions):
    """Base class providing a tempfile-backed :class:`StateStore`."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="osint-test-")
        self.db_path = os.path.join(self._tmpdir.name, "state.db")
        self.store = StateStore(self.db_path)
        reset_rate_limits()

    def tearDown(self) -> None:
        reset_rate_limits()
        try:
            self.store.close()
        finally:
            self._tmpdir.cleanup()


def _scope(**overrides) -> ScopePolicy:
    base = dict(
        allowed_hosts=["10.1.1.5"],
        allowed_domains=["example.com"],
        allowed_cidrs=["10.20.0.0/24"],
        allowed_ports=[80, 443],
        allow_cidr_targets=True,
        allow_passive_osint=False,
    )
    base.update(overrides)
    return ScopePolicy(**base)


# ---------------------------------------------------------------------------
# API-key vault
# ---------------------------------------------------------------------------


class TestApiKeyVault(_StoreTestCase):
    def test_ensure_schema_is_idempotent_and_exact(self) -> None:
        ensure_api_keys_schema(self.store)
        ensure_api_keys_schema(self.store)
        ensure_api_keys_schema(self.store)
        columns = [
            row["name"]
            for row in self.store.fetchall("PRAGMA table_info(api_keys)")
        ]
        self.assertEqual(columns, list(API_KEYS_COLUMNS))
        set_api_key(self.store, "shodan", "abcdef1234567890")
        ensure_api_keys_schema(self.store)
        rows = self.store.fetchall("SELECT * FROM api_keys")
        self.assertEqual(len(rows), 1)

    def test_set_get_roundtrip_and_masking(self) -> None:
        value = "SUPERSECRET-SHODAN-KEY-123456"
        masked = set_api_key(self.store, "shodan", value, rpm=7)
        self.assertEqual(masked, mask_api_key(value))
        self.assertNotIn(value, masked)
        self.assertEqual(get_api_key(self.store, "shodan"), value)
        rows = list_api_keys(self.store)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["provider"], "shodan")
        self.assertEqual(rows[0]["masked"], masked)
        self.assertTrue(rows[0]["enabled"])
        self.assertEqual(rows[0]["rpm"], 7)
        self.assertTrue(rows[0]["updated_at"])

    def test_list_api_keys_never_returns_plaintext(self) -> None:
        set_api_key(self.store, "quake", "quake-secret-value-abcdef", rpm=5)
        set_api_key(self.store, "shodan", "shodan-secret-value-ghijkl", rpm=10)
        rows = list_api_keys(self.store)
        self.assertEqual([row["provider"] for row in rows], ["quake", "shodan"])
        encoded = json.dumps(rows)
        self.assertNotIn("quake-secret-value-abcdef", encoded)
        self.assertNotIn("shodan-secret-value-ghijkl", encoded)
        for row in rows:
            self.assertNotIn("key_value", row)

    def test_default_rpm_and_preserve_rpm(self) -> None:
        set_api_key(self.store, "fofa", "fofa-key-abcdef1234")
        self.assertEqual(list_api_keys(self.store)[0]["rpm"], DEFAULT_RPM)
        set_api_key(self.store, "fofa", "fofa-key-abcdef1234", rpm=11)
        self.assertEqual(list_api_keys(self.store)[0]["rpm"], 11)
        set_api_key(self.store, "fofa", "fofa-key-NEW-abcdef", rpm=None)
        row = list_api_keys(self.store)[0]
        self.assertEqual(row["rpm"], 11)
        self.assertEqual(get_api_key(self.store, "fofa"), "fofa-key-NEW-abcdef")

    def test_rpm_is_clamped(self) -> None:
        set_api_key(self.store, "zoomeye", "zoom-key-abcdef12", rpm=99999)
        self.assertEqual(list_api_keys(self.store)[0]["rpm"], 600)
        set_api_key(self.store, "zoomeye", "zoom-key-abcdef12", rpm=0)
        self.assertEqual(list_api_keys(self.store)[0]["rpm"], 1)

    def test_invalid_values_rejected(self) -> None:
        with self.assertRaises(ValueError):
            set_api_key(self.store, "", "value")
        with self.assertRaises(ValueError):
            set_api_key(self.store, "shodan", "   ")
        self.assertEqual(get_api_key(self.store, ""), "")
        self.assertEqual(get_api_key(self.store, "missing"), "")

    def test_disabled_key_is_hidden_until_reconfigured(self) -> None:
        set_api_key(self.store, "shodan", "shodan-key-abcdef12")
        self.store.execute("UPDATE api_keys SET enabled = 0 WHERE provider = 'shodan'")
        self.assertEqual(get_api_key(self.store, "shodan"), "")
        row = list_api_keys(self.store)[0]
        self.assertFalse(row["enabled"])
        set_api_key(self.store, "shodan", "shodan-key-abcdef12")
        self.assertTrue(list_api_keys(self.store)[0]["enabled"])
        self.assertEqual(get_api_key(self.store, "shodan"), "shodan-key-abcdef12")

    def test_mask_api_key_edge_cases(self) -> None:
        self.assertEqual(mask_api_key(""), "")
        self.assertEqual(mask_api_key("short"), "*****")
        self.assertEqual(mask_api_key("12345678"), "********")
        mid = mask_api_key("1234567890ab")
        self.assertEqual(mid, "12********ab")
        self.assertNotIn("1234567890ab", mid)
        long_key = "abcdefghijklmnopqrstuvwxyz"
        masked = mask_api_key(long_key)
        self.assertTrue(masked.startswith("abcd"))
        self.assertTrue(masked.endswith("wxyz"))
        self.assertNotIn(long_key, masked)


# ---------------------------------------------------------------------------
# HTTP abstraction
# ---------------------------------------------------------------------------


class TestHttpAbstraction(unittest.TestCase):
    def test_http_get_json_parses_and_records_request(self) -> None:
        recorder = _Recorder(_json_response({"hello": "world"}))
        payload = http_get_json(
            "https://api.example.test/v1",
            headers={"Accept": "application/json"},
            timeout=5,
            get=recorder,
        )
        self.assertEqual(payload, {"hello": "world"})
        call = recorder.last_call
        self.assertEqual(call["url"], "https://api.example.test/v1")
        self.assertEqual(call["method"], "GET")
        self.assertEqual(call["headers"]["Accept"], "application/json")
        self.assertEqual(call["timeout"], 5)

    def test_http_error_status_raises(self) -> None:
        recorder = _Recorder((401, b'{"error": "Invalid API key"}'))
        with self.assertRaises(OsintHTTPError) as ctx:
            http_get_json("https://api.example.test/v1", get=recorder)
        self.assertEqual(ctx.exception.status, 401)
        self.assertIn("401", ctx.exception.message)

    def test_http_429_raises_rate_limited(self) -> None:
        recorder = _Recorder((429, b'{"error": "too many requests"}'))
        with self.assertRaises(OsintRateLimitedError) as ctx:
            http_get_json("https://api.example.test/v1", get=recorder)
        self.assertEqual(ctx.exception.status, 429)

    def test_invalid_json_raises_provider_error(self) -> None:
        recorder = _Recorder((200, b"<html>not json</html>"))
        with self.assertRaises(OsintProviderError) as ctx:
            http_get_json("https://api.example.test/v1", get=recorder)
        self.assertEqual(ctx.exception.code, "invalid_json")

    def test_empty_body_raises_provider_error(self) -> None:
        recorder = _Recorder((200, b"   "))
        with self.assertRaises(OsintProviderError) as ctx:
            http_get_json("https://api.example.test/v1", get=recorder)
        self.assertEqual(ctx.exception.code, "empty_body")

    def test_transport_failure_is_wrapped(self) -> None:
        recorder = _Recorder(TimeoutError("timed out"))
        with self.assertRaises(OsintHTTPError) as ctx:
            http_get_json("https://api.example.test/v1", get=recorder)
        self.assertEqual(ctx.exception.status, 0)
        self.assertIn("timed out", ctx.exception.message)

    def test_legacy_three_argument_getter_is_supported(self) -> None:
        payload = http_get_json(
            "https://api.example.test/v1", get=_legacy_getter({"ok": True})
        )
        self.assertEqual(payload, {"ok": True})

    def test_injected_getter_may_return_a_mapping(self) -> None:
        payload = http_get_json(
            "https://api.example.test/v1", get=lambda url, headers, timeout: (200, {"a": 1})
        )
        self.assertEqual(payload, {"a": 1})

    def test_malformed_getter_result_is_rejected(self) -> None:
        with self.assertRaises(OsintHTTPError):
            http_get_json(
                "https://api.example.test/v1", get=lambda url, headers, timeout: "nope"
            )

    def test_response_body_is_capped_at_two_megabytes(self) -> None:
        capped = _read_capped(io.BytesIO(b"x" * MAX_HTTP_BODY_BYTES))
        self.assertEqual(len(capped), MAX_HTTP_BODY_BYTES)
        with self.assertRaises(OsintHTTPError) as ctx:
            _read_capped(io.BytesIO(b"x" * (MAX_HTTP_BODY_BYTES + 1)))
        self.assertIn("cap", ctx.exception.message)


# ---------------------------------------------------------------------------
# Provider normalisation
# ---------------------------------------------------------------------------


class TestShodanProvider(_ItemAssertions):
    def test_request_and_normalisation(self) -> None:
        recorder = _Recorder(_json_response(SHODAN_PAYLOAD))
        result = ShodanProvider().search("apache", {"page": 2}, "SHODANKEY", get=recorder)
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(recorder.last_call["url"]).query)
        self.assertEqual(recorder.last_call["url"].split("?", 1)[0],
                         "https://api.shodan.io/shodan/host/search")
        self.assertEqual(query["key"], ["SHODANKEY"])
        self.assertEqual(query["query"], ["apache"])
        self.assertEqual(query["page"], ["2"])
        self.assertEqual(result["provider"], "shodan")
        self.assertEqual(result["query"], "apache")
        self.assertEqual(result["page"], 2)
        self.assertEqual(result["total"], 2)
        self.assertEqual(len(result["items"]), 2)
        first, second = result["items"]
        self.assert_common_item(first, "shodan")
        self.assertEqual(first["value"], "203.0.113.10")
        self.assertEqual(first["port"], 80)
        self.assertEqual(first["title"], "Acme Portal")
        self.assertEqual(first["product"], "nginx")
        self.assertEqual(first["country"], "United States")
        self.assertEqual(first["url"], "http://203.0.113.10")
        self.assertEqual(first["extra"]["org"], "ACME Corp")
        self.assertEqual(first["extra"]["hostnames"], ["portal.example.com", "www.example.com"])
        self.assertIn("HTTP/1.1 200 OK", first["extra"]["banner"])
        self.assert_common_item(second, "shodan")
        self.assertEqual(second["country"], "DE")
        self.assertEqual(second["url"], "https://198.51.100.7")

    def test_items_are_capped_at_100(self) -> None:
        payload = {
            "total": 500,
            "matches": [
                {"ip_str": f"10.0.{index // 250}.{index % 250}", "port": 80}
                for index in range(150)
            ],
        }
        result = ShodanProvider().search("x", {}, "K", get=_Recorder(_json_response(payload)))
        self.assertEqual(len(result["items"]), MAX_ITEMS_PER_PROVIDER)
        self.assertEqual(result["total"], 500)

    def test_structured_error_payload_raises(self) -> None:
        payload = {"error": "Invalid API key"}
        with self.assertRaises(OsintProviderError) as ctx:
            ShodanProvider().search("x", {}, "K", get=_Recorder(_json_response(payload)))
        self.assertEqual(ctx.exception.code, "shodan_error")


class TestFofaProvider(_ItemAssertions):
    def test_request_and_normalisation(self) -> None:
        recorder = _Recorder(_json_response(FOFA_PAYLOAD))
        result = FofaProvider().search(
            'domain="example.com"', {"page": 1, "size": 10}, "FOFAKEY", get=recorder
        )
        parsed = urllib.parse.parse_qs(urllib.parse.urlsplit(recorder.last_call["url"]).query)
        self.assertEqual(
            recorder.last_call["url"].split("?", 1)[0],
            "https://fofa.info/api/v1/search/all",
        )
        self.assertEqual(parsed["key"], ["FOFAKEY"])
        self.assertEqual(
            base64.b64decode(parsed["qbase64"][0]).decode("utf-8"),
            'domain="example.com"',
        )
        self.assertEqual(parsed["page"], ["1"])
        self.assertEqual(parsed["size"], ["10"])
        self.assertEqual(
            parsed["fields"], ["host,ip,port,title,domain,server"]
        )
        self.assertEqual(result["total"], 42)
        self.assertEqual(len(result["items"]), 2)
        first, second = result["items"]
        self.assert_common_item(first, "fofa")
        self.assertEqual(first["value"], "203.0.113.10")
        self.assertEqual(first["port"], 443)
        self.assertEqual(first["title"], "Acme Portal")
        self.assertEqual(first["product"], "nginx")
        self.assertEqual(first["url"], "https://203.0.113.10:443")
        self.assertEqual(first["extra"]["domain"], "example.com")
        self.assert_common_item(second, "fofa")
        self.assertEqual(second["port"], 80)
        self.assertEqual(second["url"], "http://198.51.100.7")

    def test_error_payload_raises(self) -> None:
        payload = {"error": True, "errmsg": "invalid query syntax"}
        with self.assertRaises(OsintProviderError) as ctx:
            FofaProvider().search("bad", {}, "K", get=_Recorder(_json_response(payload)))
        self.assertEqual(ctx.exception.code, "fofa_error")
        self.assertIn("invalid query", ctx.exception.message)


class TestQuakeProvider(_ItemAssertions):
    def test_post_request_and_normalisation(self) -> None:
        recorder = _Recorder(_json_response(QUAKE_PAYLOAD))
        result = QuakeProvider().search(
            'domain:"example.com"', {"page": 2, "size": 2}, "QUAKETOKEN", get=recorder
        )
        call = recorder.last_call
        self.assertEqual(call["url"], "https://quake.360.net/api/v3/search/quake_service")
        self.assertEqual(call["method"], "POST")
        self.assertEqual(call["headers"]["X-QuakeToken"], "QUAKETOKEN")
        self.assertEqual(call["headers"]["Content-Type"], "application/json")
        body = json.loads(call["body"])
        self.assertEqual(body["query"], 'domain:"example.com"')
        self.assertEqual(body["start"], 2)
        self.assertEqual(body["size"], 2)
        self.assertTrue(body["ignore_cache"])
        self.assertIn("service", body["include"])
        self.assertEqual(result["total"], 77)
        self.assertEqual(result["page"], 2)
        first, second = result["items"]
        self.assert_common_item(first, "quake")
        self.assertEqual(first["value"], "203.0.113.20")
        self.assertEqual(first["port"], 8443)
        self.assertEqual(first["title"], "Acme DNS")
        self.assertEqual(first["product"], "Nginx")
        self.assertEqual(first["country"], "United States")
        self.assertEqual(first["url"], "https://dns.example.com:8443")
        self.assertEqual(first["extra"]["service"], "http")
        self.assertEqual(first["extra"]["asn"], 64500)
        self.assert_common_item(second, "quake")
        self.assertEqual(second["value"], "203.0.113.21")
        self.assertEqual(second["port"], 22)

    def test_http_200_with_error_code_raises(self) -> None:
        payload = {"code": 401, "message": "token invalid"}
        with self.assertRaises(OsintProviderError) as ctx:
            QuakeProvider().search("x", {}, "K", get=_Recorder(_json_response(payload)))
        self.assertEqual(ctx.exception.code, "quake_code_401")
        self.assertIn("token invalid", ctx.exception.message)

    def test_total_count_fallback(self) -> None:
        payload = {"code": 0, "message": "Successful.", "total_count": 9, "data": []}
        result = QuakeProvider().search("x", {}, "K", get=_Recorder(_json_response(payload)))
        self.assertEqual(result["total"], 9)
        self.assertEqual(result["items"], [])


class TestZoomEyeProvider(_ItemAssertions):
    def test_v2_post_request_and_normalisation(self) -> None:
        recorder = _Recorder(_json_response(ZOOMEYE_PAYLOAD))
        result = ZoomEyeProvider().search(
            'app="nginx"', {"page": 1, "size": 10}, "ZOOMKEY", get=recorder
        )
        call = recorder.last_call
        parsed_url = urllib.parse.urlsplit(call["url"])
        self.assertEqual(
            f"{parsed_url.scheme}://{parsed_url.netloc}/v2/search",
            "https://api.zoomeye.ai/v2/search",
        )
        url_query = urllib.parse.parse_qs(parsed_url.query)
        self.assertEqual(url_query["query"], ['app="nginx"'])
        self.assertEqual(url_query["page"], ["1"])
        self.assertEqual(call["method"], "POST")
        self.assertEqual(call["headers"]["API-KEY"], "ZOOMKEY")
        body = json.loads(call["body"])
        self.assertEqual(
            base64.b64decode(body["qbase64"]).decode("utf-8"), 'app="nginx"'
        )
        self.assertEqual(body["page"], 1)
        self.assertEqual(body["pagesize"], 10)
        self.assertEqual(body["sub_type"], "v4")
        self.assertIn("ip", body["fields"])
        self.assertEqual(result["total"], 5)
        self.assertEqual(len(result["items"]), 2)
        first, second = result["items"]
        self.assert_common_item(first, "zoomeye")
        self.assertEqual(first["value"], "203.0.113.30")
        self.assertEqual(first["title"], "Acme Portal / Login")
        self.assertEqual(first["country"], "United States")
        self.assertEqual(first["url"], "https://portal.example.com")
        self.assertEqual(first["extra"]["city"], "Ashburn")
        self.assert_common_item(second, "zoomeye")
        self.assertEqual(second["country"], "Germany")
        self.assertEqual(second["url"], "http://web2.example.com")

    def test_pagesize_and_page_are_clamped(self) -> None:
        recorder = _Recorder(_json_response({"code": 60000, "total": 0, "data": []}))
        ZoomEyeProvider().search("x", {"page": 0, "size": 5000}, "K", get=recorder)
        body = json.loads(recorder.last_call["body"])
        self.assertEqual(body["page"], 1)
        self.assertEqual(body["pagesize"], MAX_ITEMS_PER_PROVIDER)

    def test_error_code_raises(self) -> None:
        payload = {"code": 50000, "message": "server internal error"}
        with self.assertRaises(OsintProviderError) as ctx:
            ZoomEyeProvider().search("x", {}, "K", get=_Recorder(_json_response(payload)))
        self.assertEqual(ctx.exception.code, "zoomeye_code_50000")


class TestVirusTotalProvider(_ItemAssertions):
    def test_ip_lookup(self) -> None:
        recorder = _Recorder(_json_response(VT_IP_PAYLOAD))
        result = VirusTotalProvider().search("203.0.113.10", {"mode": "ip"}, "VTKEY", get=recorder)
        self.assertEqual(
            recorder.last_call["url"],
            "https://www.virustotal.com/api/v3/ip_addresses/203.0.113.10",
        )
        self.assertEqual(recorder.last_call["headers"]["x-apikey"], "VTKEY")
        self.assertEqual(recorder.last_call["method"], "GET")
        self.assertEqual(result["total"], 1)
        item = result["items"][0]
        self.assert_common_item(item, "virustotal")
        self.assertEqual(item["value"], "203.0.113.10")
        self.assertEqual(item["country"], "US")
        self.assertEqual(item["extra"]["asn"], 64500)
        self.assertEqual(item["extra"]["analysis_stats"]["malicious"], 2)
        self.assertEqual(
            item["url"],
            "https://www.virustotal.com/gui/ip-address/203.0.113.10",
        )

    def test_domain_lookup(self) -> None:
        recorder = _Recorder(_json_response(VT_DOMAIN_PAYLOAD))
        result = VirusTotalProvider().search("example.com", {"mode": "domain"}, "VTKEY", get=recorder)
        self.assertEqual(
            recorder.last_call["url"],
            "https://www.virustotal.com/api/v3/domains/example.com",
        )
        item = result["items"][0]
        self.assertEqual(item["value"], "example.com")
        self.assertEqual(item["extra"]["registrar"], "Acme Registrar")
        self.assertEqual(item["extra"]["categories"], {"Forcepoint": "informational"})

    def test_hash_lookup(self) -> None:
        recorder = _Recorder(_json_response(VT_FILE_PAYLOAD))
        result = VirusTotalProvider().search(SHA256, {"mode": "hash"}, "VTKEY", get=recorder)
        self.assertEqual(
            recorder.last_call["url"],
            f"https://www.virustotal.com/api/v3/files/{SHA256}",
        )
        item = result["items"][0]
        self.assertEqual(item["value"], SHA256)
        self.assertEqual(item["title"], "invoice.exe")
        self.assertEqual(item["product"], "Win32 EXE")
        self.assertEqual(item["extra"]["analysis_stats"]["malicious"], 55)
        self.assertEqual(item["extra"]["names"], ["invoice.exe", "invoice2.exe"])

    def test_url_lookup_uses_post_form(self) -> None:
        recorder = _Recorder(_json_response(VT_URL_PAYLOAD))
        result = VirusTotalProvider().search(
            "https://example.com/login?next=/admin", {"mode": "url"}, "VTKEY", get=recorder
        )
        call = recorder.last_call
        self.assertEqual(call["url"], "https://www.virustotal.com/api/v3/urls")
        self.assertEqual(call["method"], "POST")
        self.assertEqual(
            call["headers"]["Content-Type"], "application/x-www-form-urlencoded"
        )
        form = urllib.parse.parse_qs(call["body"].decode("utf-8"))
        self.assertEqual(form["url"], ["https://example.com/login?next=/admin"])
        item = result["items"][0]
        self.assertEqual(item["value"], "example.com")
        self.assertEqual(item["extra"]["analysis_id"], "u-abc123-1767225600")
        self.assertEqual(item["url"], "https://example.com/login?next=/admin")

    def test_mode_inference(self) -> None:
        self.assertEqual(VirusTotalProvider.infer_mode("203.0.113.10"), "ip")
        self.assertEqual(VirusTotalProvider.infer_mode("2001:db8::1"), "ip")
        self.assertEqual(VirusTotalProvider.infer_mode("example.com"), "domain")
        self.assertEqual(VirusTotalProvider.infer_mode(SHA256), "hash")
        self.assertEqual(VirusTotalProvider.infer_mode("d41d8cd98f00b204e9800998ecf8427e"), "hash")
        self.assertEqual(
            VirusTotalProvider.infer_mode("https://example.com/x"), "url"
        )
        self.assertEqual(VirusTotalProvider.infer_mode("not a target"), "")

    def test_auto_mode_without_explicit_mode(self) -> None:
        recorder = _Recorder(_json_response(VT_DOMAIN_PAYLOAD))
        result = VirusTotalProvider().search("example.com", {}, "VTKEY", get=recorder)
        self.assertEqual(result["mode"], "domain")
        self.assertEqual(result["total"], 1)

    def test_error_payload_raises(self) -> None:
        payload = {
            "error": {
                "code": "WrongCredentialsError",
                "message": "Wrong API key",
            }
        }
        with self.assertRaises(OsintProviderError) as ctx:
            VirusTotalProvider().search("example.com", {}, "K", get=_Recorder(_json_response(payload)))
        self.assertEqual(ctx.exception.code, "virustotal_WrongCredentialsError")


# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------


class TestRateLimiting(_StoreTestCase):
    def test_token_bucket_with_injected_clock(self) -> None:
        now = [1000.0]
        bucket = TokenBucket(rpm=1, clock=lambda: now[0])
        self.assertTrue(bucket.try_acquire())
        self.assertFalse(bucket.try_acquire())
        self.assertAlmostEqual(bucket.retry_after_seconds(), 60.0, places=3)
        now[0] += 30.0
        self.assertFalse(bucket.try_acquire())
        now[0] += 30.0
        self.assertTrue(bucket.try_acquire())

    def test_dispatch_rate_limit_uses_vault_rpm_and_injected_clock(self) -> None:
        set_api_key(self.store, "fofa", "FOFAKEY", rpm=2)
        now = [2000.0]
        clock = lambda: now[0]
        recorder = _Recorder(_json_response(FOFA_PAYLOAD))
        for _attempt in range(2):
            result = run_osint_tool(
                "fofa_search",
                {"query": "domain:example.com"},
                self.store,
                get=recorder,
                clock=clock,
            )
            self.assertTrue(result["ok"], result)
        limited = run_osint_tool(
            "fofa_search",
            {"query": "domain:example.com"},
            self.store,
            get=recorder,
            clock=clock,
        )
        self.assertFalse(limited["ok"])
        self.assertEqual(limited["error"], "rate_limited")
        self.assertEqual(limited["source"], "local")
        self.assertEqual(limited["rpm"], 2)
        self.assertEqual(limited["retry_after_ms"], 30000)
        self.assertEqual(limited["provider"], "fofa")
        self.assertEqual(recorder.call_count, 2, "rate-limited call must not hit the API")
        now[0] += 30.0
        allowed = run_osint_tool(
            "fofa_search",
            {"query": "domain:example.com"},
            self.store,
            get=recorder,
            clock=clock,
        )
        self.assertTrue(allowed["ok"], allowed)
        self.assertEqual(recorder.call_count, 3)

    def test_rate_limit_is_per_provider(self) -> None:
        set_api_key(self.store, "shodan", "SHODANKEY", rpm=1)
        set_api_key(self.store, "zoomeye", "ZOOMKEY", rpm=30)
        now = [3000.0]
        clock = lambda: now[0]
        shodan_recorder = _Recorder(_json_response(SHODAN_PAYLOAD))
        first = run_osint_tool(
            "shodan_search", {"query": "apache"}, self.store, get=shodan_recorder, clock=clock
        )
        self.assertTrue(first["ok"])
        second = run_osint_tool(
            "shodan_search", {"query": "apache"}, self.store, get=shodan_recorder, clock=clock
        )
        self.assertEqual(second["error"], "rate_limited")
        self.assertEqual(second["source"], "local")
        zoom_recorder = _Recorder(_json_response(ZOOMEYE_PAYLOAD))
        zoom = run_osint_tool(
            "zoomeye_search",
            {"query": 'app="nginx"'},
            self.store,
            get=zoom_recorder,
            clock=clock,
        )
        self.assertTrue(zoom["ok"], zoom)


# ---------------------------------------------------------------------------
# Passive-OSINT scope gate
# ---------------------------------------------------------------------------


class TestScopeIdentifiers(unittest.TestCase):
    def test_mixed_query_extracts_all_identifier_kinds(self) -> None:
        query = (
            'domain:example.com and ip:10.1.1.5 cidr:10.20.0.0/24 '
            "http://www.example.com:443/login"
        )
        identifiers = extract_scope_identifiers(query)
        self.assertEqual(
            identifiers,
            ["example.com", "10.1.1.5", "10.20.0.0/24", "http://www.example.com:443"],
        )

    def test_free_text_has_no_identifiers(self) -> None:
        self.assertEqual(extract_scope_identifiers('title:"admin login" port:8080'), [])
        self.assertEqual(extract_scope_identifiers("apache tomcat login page"), [])

    def test_identifiers_are_deduplicated(self) -> None:
        self.assertEqual(
            extract_scope_identifiers("example.com and example.com and EXAMPLE.COM"),
            ["example.com"],
        )

    def test_cidr_is_not_also_reported_as_bare_ip(self) -> None:
        self.assertEqual(extract_scope_identifiers("10.20.0.0/24"), ["10.20.0.0/24"])

    def test_email_addresses_and_filenames_are_not_identifiers(self) -> None:
        self.assertEqual(extract_scope_identifiers("admin@example.com setup.php"), [])

    def test_invalid_ip_like_tokens_are_ignored(self) -> None:
        self.assertEqual(extract_scope_identifiers("999.1.1.1 not-an-ip"), [])

    def test_ipv6_and_ipv6_cidr(self) -> None:
        self.assertEqual(
            extract_scope_identifiers("ip:2001:db8::1 cidr:2001:db8:1::/48"),
            ["2001:db8::1", "2001:db8:1::/48"],
        )

    def test_empty_query(self) -> None:
        self.assertEqual(extract_scope_identifiers(""), [])
        self.assertEqual(extract_scope_identifiers(None), [])


class TestPassiveScopeGate(unittest.TestCase):
    def test_in_scope_domain_allowed_without_passive_flag(self) -> None:
        allowed, reason = check_passive_scope(_scope(), "domain:example.com")
        self.assertTrue(allowed, reason)
        self.assertIn("in scope", reason)

    def test_in_scope_subdomain_allowed(self) -> None:
        allowed, _reason = check_passive_scope(
            _scope(), "portal.example.com and www.example.com"
        )
        self.assertTrue(allowed)

    def test_out_of_scope_domain_denied(self) -> None:
        allowed, reason = check_passive_scope(_scope(), "domain:evil.example")
        self.assertFalse(allowed)
        self.assertIn("out-of-scope", reason)
        self.assertIn("evil.example", reason)

    def test_free_text_denied_without_passive_flag(self) -> None:
        allowed, reason = check_passive_scope(_scope(), "apache tomcat login")
        self.assertFalse(allowed)
        self.assertIn("allow_passive_osint", reason)

    def test_free_text_allowed_with_passive_flag(self) -> None:
        allowed, reason = check_passive_scope(
            _scope(allow_passive_osint=True), "apache tomcat login"
        )
        self.assertTrue(allowed, reason)

    def test_forbidden_target_denied(self) -> None:
        scope = _scope(forbidden_targets=["admin.example.com"])
        allowed, reason = check_passive_scope(scope, "admin.example.com")
        self.assertFalse(allowed)
        self.assertIn("forbidden", reason)

    def test_in_scope_ip_allowed_and_out_of_scope_ip_denied(self) -> None:
        allowed, _reason = check_passive_scope(_scope(), "ip:10.1.1.5")
        self.assertTrue(allowed)
        allowed, _reason = check_passive_scope(_scope(), "ip:10.99.99.99")
        self.assertFalse(allowed)

    def test_cidr_requires_allow_cidr_targets(self) -> None:
        denied, reason = check_passive_scope(
            _scope(allow_cidr_targets=False), "10.20.0.0/24"
        )
        self.assertFalse(denied)
        self.assertIn("allow_cidr_targets", reason)
        allowed, _reason = check_passive_scope(_scope(), "10.20.0.0/24")
        self.assertTrue(allowed)

    def test_mixed_query_with_one_out_of_scope_identifier_is_denied(self) -> None:
        allowed, reason = check_passive_scope(
            _scope(), "example.com and evil.example"
        )
        self.assertFalse(allowed)
        self.assertIn("evil.example", reason)

    def test_in_scope_url_allowed(self) -> None:
        allowed, _reason = check_passive_scope(
            _scope(), "http://www.example.com:443/login"
        )
        self.assertTrue(allowed)

    def test_empty_query_and_missing_scope_denied(self) -> None:
        allowed, _reason = check_passive_scope(_scope(), "")
        self.assertFalse(allowed)
        allowed, _reason = check_passive_scope(None, "example.com")
        self.assertFalse(allowed)


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------


class TestDispatcher(_StoreTestCase):
    def test_success_result_shape(self) -> None:
        set_api_key(self.store, "shodan", "SHODANKEY")
        recorder = _Recorder(_json_response(SHODAN_PAYLOAD))
        result = run_osint_tool(
            "shodan_search", {"query": "apache"}, self.store, get=recorder
        )
        self.assertEqual(
            set(result),
            {
                "ok",
                "passive",
                "provider",
                "query",
                "page",
                "total",
                "items",
                "latency_ms",
            },
        )
        self.assertTrue(result["ok"])
        self.assertTrue(result["passive"])
        self.assertEqual(result["provider"], "shodan")
        self.assertEqual(result["query"], "apache")
        self.assertEqual(result["page"], 1)
        self.assertEqual(result["total"], 2)
        self.assertEqual(len(result["items"]), 2)
        self.assertIsInstance(result["latency_ms"], int)
        self.assertGreaterEqual(result["latency_ms"], 0)
        self.assert_common_item(result["items"][0], "shodan")
        json.dumps(result)  # must be JSON-serialisable for the broker/UI

    def test_tool_names_and_provider_map(self) -> None:
        self.assertIsInstance(OSINT_TOOL_NAMES, frozenset)
        self.assertEqual(
            OSINT_TOOL_NAMES,
            frozenset(
                {
                    "shodan_search",
                    "fofa_search",
                    "quake_search",
                    "zoomeye_search",
                    "virustotal_lookup",
                }
            ),
        )
        self.assertEqual(set(PROVIDER_BY_TOOL), set(OSINT_TOOL_NAMES))
        self.assertEqual(set(OSINT_PROVIDERS), set(PROVIDER_BY_TOOL.values()))

    def test_missing_api_key_returns_documented_error(self) -> None:
        result = run_osint_tool("shodan_search", {"query": "apache"}, self.store)
        self.assertEqual(
            result,
            {"ok": False, "error": "missing_api_key", "provider": "shodan"},
        )

    def test_unknown_tool(self) -> None:
        result = run_osint_tool("not_an_osint_tool", {}, self.store)
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "unknown_tool")
        self.assertEqual(result["available"], sorted(OSINT_TOOL_NAMES))

    def test_missing_query_is_invalid_request(self) -> None:
        set_api_key(self.store, "shodan", "SHODANKEY")
        result = run_osint_tool("shodan_search", {}, self.store)
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "invalid_request")
        self.assertEqual(result["provider"], "shodan")
        self.assertIn("query", result["message"])

    def test_virustotal_dispatch_with_mode_and_target(self) -> None:
        set_api_key(self.store, "virustotal", "VTKEY")
        recorder = _Recorder(_json_response(VT_FILE_PAYLOAD))
        result = run_osint_tool(
            "virustotal_lookup",
            {"mode": "hash", "target": SHA256},
            self.store,
            get=recorder,
        )
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["provider"], "virustotal")
        self.assertEqual(result["query"], SHA256)
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["items"][0]["title"], "invoice.exe")

    def test_virustotal_dispatch_infers_mode_and_requires_target(self) -> None:
        set_api_key(self.store, "virustotal", "VTKEY")
        recorder = _Recorder(_json_response(VT_DOMAIN_PAYLOAD))
        result = run_osint_tool(
            "virustotal_lookup", {"query": "example.com"}, self.store, get=recorder
        )
        self.assertTrue(result["ok"], result)
        missing = run_osint_tool(
            "virustotal_lookup", {"mode": "ip"}, self.store, get=recorder
        )
        self.assertEqual(missing["error"], "invalid_request")
        bad_mode = run_osint_tool(
            "virustotal_lookup",
            {"mode": "asn", "target": "AS15169"},
            self.store,
            get=recorder,
        )
        self.assertEqual(bad_mode["error"], "invalid_request")

    def test_http_401_maps_to_http_error(self) -> None:
        set_api_key(self.store, "shodan", "SHODANKEY")
        result = run_osint_tool(
            "shodan_search",
            {"query": "apache"},
            self.store,
            get=_Recorder((401, b'{"error": "Invalid API key"}')),
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "http_error")
        self.assertEqual(result["status"], 401)

    def test_http_429_maps_to_provider_rate_limited(self) -> None:
        set_api_key(self.store, "shodan", "SHODANKEY")
        result = run_osint_tool(
            "shodan_search",
            {"query": "apache"},
            self.store,
            get=_Recorder((429, b'{"error": "slow down"}')),
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "rate_limited")
        self.assertEqual(result["source"], "provider")
        self.assertEqual(result["provider"], "shodan")

    def test_http_500_maps_to_http_error(self) -> None:
        set_api_key(self.store, "shodan", "SHODANKEY")
        result = run_osint_tool(
            "shodan_search",
            {"query": "apache"},
            self.store,
            get=_Recorder((500, b"upstream exploded")),
        )
        self.assertEqual(result["error"], "http_error")
        self.assertEqual(result["status"], 500)

    def test_transport_failure_maps_to_network_error(self) -> None:
        set_api_key(self.store, "shodan", "SHODANKEY")
        result = run_osint_tool(
            "shodan_search",
            {"query": "apache"},
            self.store,
            get=_Recorder(TimeoutError("connection timed out")),
        )
        self.assertEqual(result["error"], "network_error")
        self.assertEqual(result["status"], 0)

    def test_provider_error_maps_to_provider_error(self) -> None:
        set_api_key(self.store, "quake", "QUAKETOKEN")
        result = run_osint_tool(
            "quake_search",
            {"query": 'domain:"example.com"'},
            self.store,
            get=_Recorder(_json_response({"code": 401, "message": "token invalid"})),
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "provider_error")
        self.assertEqual(result["code"], "quake_code_401")

    def test_scope_denied_blocks_before_http(self) -> None:
        set_api_key(self.store, "shodan", "SHODANKEY")
        recorder = _Recorder(_json_response(SHODAN_PAYLOAD))
        scope = _scope()
        denied = run_osint_tool(
            "shodan_search", {"query": "domain:evil.example"}, self.store, get=recorder, scope=scope
        )
        self.assertFalse(denied["ok"])
        self.assertEqual(denied["error"], "scope_denied")
        self.assertIn("evil.example", denied["message"])
        self.assertEqual(recorder.call_count, 0)
        allowed = run_osint_tool(
            "shodan_search",
            {"query": "domain:example.com"},
            self.store,
            get=recorder,
            scope=scope,
        )
        self.assertTrue(allowed["ok"], allowed)
        self.assertEqual(recorder.call_count, 1)

    def test_dispatch_items_are_bounded(self) -> None:
        set_api_key(self.store, "shodan", "SHODANKEY")
        payload = {
            "total": 500,
            "matches": [{"ip_str": f"10.0.0.{index % 250}", "port": 80} for index in range(150)],
        }
        result = run_osint_tool(
            "shodan_search",
            {"query": "apache"},
            self.store,
            get=_Recorder(_json_response(payload)),
        )
        self.assertEqual(len(result["items"]), MAX_ITEMS_PER_PROVIDER)


if __name__ == "__main__":
    unittest.main()
