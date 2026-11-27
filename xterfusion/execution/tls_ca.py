"""Local OpenSSL Root CA & Dynamic Leaf TLS Certificate Manager for HTTPS MITM Recording Proxy."""

from __future__ import annotations

import hashlib
import ipaddress
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import threading
from typing import Any


class LocalTLSCAManager:
    """
    Pure-stdlib + OpenSSL CLI certificate authority powering Scheme-B HTTPS MITM decryption.
    Generates a persistent 2048-bit local Root CA in `<cert_dir>/xterfusion_root_ca.pem` and
    dynamically issues & caches per-host/per-IP SAN leaf certificates for `TrafficRecordingProxy`.
    """

    def __init__(self, cert_dir: str | Path) -> None:
        self.cert_dir = Path(cert_dir).resolve()
        self.cert_dir.mkdir(parents=True, exist_ok=True)
        self.leaf_dir = self.cert_dir / "hosts"
        self.leaf_dir.mkdir(parents=True, exist_ok=True)
        self.ca_key_path = self.cert_dir / "xterfusion_root_ca.key"
        self.ca_cert_path = self.cert_dir / "xterfusion_root_ca.pem"
        self._openssl = shutil.which("openssl") or ""
        self._lock = threading.RLock()
        self._ctx_cache: dict[str, ssl.SSLContext] = {}
        self._ca_fingerprint = ""
        if self._openssl:
            self._ensure_root_ca()

    @property
    def available(self) -> bool:
        return bool(self._openssl) and self.ca_cert_path.is_file() and self.ca_key_path.is_file()

    @property
    def ca_fingerprint_sha256(self) -> str:
        if not self._ca_fingerprint and self.ca_cert_path.is_file():
            self._ca_fingerprint = hashlib.sha256(self.ca_cert_path.read_bytes()).hexdigest()
        return self._ca_fingerprint

    def _run_openssl(self, args: list[str]) -> tuple[int, str, str]:
        proc = subprocess.run(
            [self._openssl, *args],
            capture_output=True,
            text=True,
            timeout=15.0,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr

    def _ensure_root_ca(self) -> None:
        with self._lock:
            if self.ca_cert_path.is_file() and self.ca_key_path.is_file():
                self._ca_fingerprint = hashlib.sha256(self.ca_cert_path.read_bytes()).hexdigest()
                return
            with tempfile.NamedTemporaryFile("w", suffix=".cnf", delete=False) as tf:
                tf.write(
                    "[req]\n"
                    "distinguished_name = dn\n"
                    "x509_extensions = v3_ca\n"
                    "prompt = no\n"
                    "[dn]\n"
                    "CN = XterFusion Local Recording Proxy Root CA\n"
                    "O = XterFusion Security\n"
                    "[v3_ca]\n"
                    "basicConstraints = critical,CA:TRUE\n"
                    "keyUsage = critical,digitalSignature,cRLSign,keyCertSign\n"
                    "subjectKeyIdentifier = hash\n"
                )
                cfg_path = tf.name
            try:
                rc, _, err = self._run_openssl(
                    [
                        "req",
                        "-x509",
                        "-newkey",
                        "rsa:2048",
                        "-nodes",
                        "-keyout",
                        str(self.ca_key_path),
                        "-out",
                        str(self.ca_cert_path),
                        "-days",
                        "3650",
                        "-sha256",
                        "-config",
                        cfg_path,
                    ]
                )
                if rc != 0:
                    raise RuntimeError(f"Failed to generate XterFusion Root CA: {err}")
                try:
                    self.ca_key_path.chmod(0o600)
                except OSError:
                    pass
                self._ca_fingerprint = hashlib.sha256(self.ca_cert_path.read_bytes()).hexdigest()
            finally:
                Path(cfg_path).unlink(missing_ok=True)

    @staticmethod
    def _safe_host_filename(host: str) -> str:
        cleaned = "".join(ch if ch.isalnum() or ch in (".", "-", "_") else "_" for ch in host.lower())
        return cleaned[:80] or "unknown"

    def issue_host_cert(self, host: str) -> tuple[Path, Path]:
        """Issue (or reuse cached) leaf cert & key for a target hostname or IP with SAN."""
        norm_host = (host or "localhost").strip().lower().strip("[]")
        safe_name = self._safe_host_filename(norm_host)
        cert_file = self.leaf_dir / f"{safe_name}.pem"
        key_file = self.leaf_dir / f"{safe_name}.key"

        with self._lock:
            if cert_file.is_file() and key_file.is_file():
                return cert_file, key_file
            if not self.available:
                self._ensure_root_ca()

            is_ip = False
            try:
                ipaddress.ip_address(norm_host)
                is_ip = True
            except ValueError:
                is_ip = False

            san_entry = f"IP:{norm_host}" if is_ip else f"DNS:{norm_host}"
            if norm_host in ("localhost", "127.0.0.1"):
                san_entry = "DNS:localhost,IP:127.0.0.1"

            with tempfile.NamedTemporaryFile("w", suffix=".cnf", delete=False) as tf_ext:
                tf_ext.write(
                    "basicConstraints = CA:FALSE\n"
                    "keyUsage = digitalSignature, keyEncipherment\n"
                    "extendedKeyUsage = serverAuth\n"
                    f"subjectAltName = {san_entry}\n"
                )
                ext_path = tf_ext.name

            csr_path = self.leaf_dir / f"{safe_name}.csr"
            try:
                rc1, _, err1 = self._run_openssl(
                    [
                        "req",
                        "-newkey",
                        "rsa:2048",
                        "-nodes",
                        "-keyout",
                        str(key_file),
                        "-out",
                        str(csr_path),
                        "-subj",
                        f"/CN={norm_host[:60]}/O=XterFusion MITM Leaf",
                    ]
                )
                if rc1 != 0:
                    raise RuntimeError(f"Failed generating leaf CSR for {norm_host}: {err1}")

                rc2, _, err2 = self._run_openssl(
                    [
                        "x509",
                        "-req",
                        "-in",
                        str(csr_path),
                        "-CA",
                        str(self.ca_cert_path),
                        "-CAkey",
                        str(self.ca_key_path),
                        "-CAcreateserial",
                        "-out",
                        str(cert_file),
                        "-days",
                        "365",
                        "-sha256",
                        "-extfile",
                        ext_path,
                    ]
                )
                if rc2 != 0:
                    raise RuntimeError(f"Failed signing leaf cert for {norm_host}: {err2}")
            finally:
                Path(ext_path).unlink(missing_ok=True)
                csr_path.unlink(missing_ok=True)

            return cert_file, key_file

    def get_server_ssl_context(self, host: str) -> ssl.SSLContext:
        norm_host = (host or "localhost").strip().lower().strip("[]")
        with self._lock:
            if norm_host in self._ctx_cache:
                return self._ctx_cache[norm_host]
            cert_file, key_file = self.issue_host_cert(norm_host)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
            self._ctx_cache[norm_host] = ctx
            return ctx

    def get_ca_pem_text(self) -> str:
        if self.ca_cert_path.is_file():
            return self.ca_cert_path.read_text(encoding="utf-8")
        return ""

    def client_env_vars(self) -> dict[str, str]:
        """Standard CA bundle env vars injected into sandbox subprocesses & tools."""
        if not self.available:
            return {}
        ca_str = str(self.ca_cert_path)
        return {
            "SSL_CERT_FILE": ca_str,
            "REQUESTS_CA_BUNDLE": ca_str,
            "NODE_EXTRA_CA_CERTS": ca_str,
            "CURL_CA_BUNDLE": ca_str,
        }

    def info(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "ca_cert_path": str(self.ca_cert_path),
            "ca_fingerprint_sha256": self.ca_fingerprint_sha256,
            "cached_host_certs": len(self._ctx_cache),
        }
