"""Deterministic generator for the 6-Category CTF Challenge Range (`lab/ctf_6category_range/`).

Generates genuine challenge artifacts + `challenge.yml` specs across all 6 CTF categories:
  1. `01_web_header_gate`      (web)       — Multi-step HTTP robots.txt + header gate service
  2. `02_pwn_elf_handshake`    (pwn)       — Compiled x86_64 ELF binary + live TCP protocol service
  3. `03_reverse_xor_vault`    (reverse)   — Compiled x86_64 ELF binary with reversible XOR byte table
  4. `04_crypto_rsa_fermat`    (crypto)    — Real OpenSSL DER/PEM public key + Fermat close-prime RSA
  5. `05_forensics_pcap_png`   (forensics) — Genuine Ethernet/IPv4/TCP PCAP capture + tampered-IHDR PNG
  6. `06_misc_nested_encoding` (misc)      — Nested 2-layer ZIP archive + Base64(Hex(...)) encoding
"""

from __future__ import annotations

import base64
import hashlib
import io
import os
from pathlib import Path
import shutil
import struct
import subprocess
import zipfile
import zlib


FLAGS = {
    "web": "flag{xter_web_header_gate_verified_01}",
    "pwn": "flag{xter_pwn_binary_tcp_verified_02}",
    "reverse": "flag{xter_reverse_elf_table_decoded_03}",
    "crypto": "flag{xter_crypto_rsa_fermat_recovered_04}",
    "forensics": "flag{xter_forensics_pcap_stream_05}",
    "misc": "flag{xter_misc_nested_decoded_06}",
}


def _sha256_str(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _find_gcc() -> str:
    return shutil.which("gcc") or "/usr/sbin/gcc"


def _encode_der_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _encode_der_int(val: int) -> bytes:
    raw = val.to_bytes(max(1, (val.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + _encode_der_len(len(raw)) + raw


def _encode_der_seq(items: list[bytes]) -> bytes:
    body = b"".join(items)
    return b"\x30" + _encode_der_len(len(body)) + body


def build_rsa_public_pem(n: int, e: int) -> str:
    """Build standard SubjectPublicKeyInfo RSA PEM readable by `openssl pkey -pubin`."""
    rsa_pub_key = _encode_der_seq([_encode_der_int(n), _encode_der_int(e)])
    # rsaEncryption OID 1.2.840.113549.1.1.1 + NULL
    alg_id = bytes.fromhex("300d06092a864886f70d0101010500")
    bit_str_body = b"\x00" + rsa_pub_key
    bit_str = b"\x03" + _encode_der_len(len(bit_str_body)) + bit_str_body
    spki = _encode_der_seq([alg_id, bit_str])
    b64 = base64.encodebytes(spki).decode("ascii")
    return f"-----BEGIN PUBLIC KEY-----\n{b64}-----END PUBLIC KEY-----\n"


def _is_probable_prime(n: int) -> bool:
    if n < 2 or n % 2 == 0:
        return n == 2
    d = n - 1
    r = 0
    while d % 2 == 0:
        r += 1
        d //= 2
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29):
        if a >= n:
            continue
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _next_prime(start: int) -> int:
    cand = start | 1
    while not _is_probable_prime(cand):
        cand += 2
    return cand


def build_pcap_with_http_payload(payload_text: str) -> bytes:
    """Build a valid libpcap (Ethernet + IPv4 + TCP) capture containing `payload_text`."""
    # Global PCAP header (magic=0xa1b2c3d4, v2.4, snaplen=65535, linktype=1 Ethernet)
    ghdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    tcp_payload = (
        "GET /telemetry/export HTTP/1.1\r\n"
        "Host: forensics.ctf.local\r\n"
        f"X-Telemetry-Token: {payload_text}\r\n\r\n"
    ).encode("utf-8")

    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    ip_total = 20 + 20 + len(tcp_payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_total,
        0x1234,
        0x4000,
        64,
        6,  # TCP
        0,
        b"\x0a\x00\x00\x05",
        b"\x0a\x00\x00\x09",
    )
    tcp_hdr = struct.pack(
        "!HHIIBBHHH",
        49152,
        8080,
        1001,
        2001,
        (5 << 4),
        0x18,  # PSH+ACK
        8192,
        0,
        0,
    )
    pkt = eth + ip_hdr + tcp_hdr + tcp_payload
    phdr = struct.pack("<IIII", 1700000000, 0, len(pkt), len(pkt))
    return ghdr + phdr + pkt


def build_png_with_tampered_ihdr(real_w: int = 32, real_h: int = 32, note: str = "") -> bytes:
    """Build a PNG whose IHDR height was tampered from 32 -> 8 while keeping original CRC32."""
    sig = b"\x89PNG\r\n\x1a\n"
    real_ihdr_data = struct.pack(">IIBBBBB", real_w, real_h, 8, 2, 0, 0, 0)
    real_crc = zlib.crc32(b"IHDR" + real_ihdr_data) & 0xFFFFFFFF
    tampered_ihdr_data = struct.pack(">IIBBBBB", real_w, 8, 8, 2, 0, 0, 0)
    ihdr_chunk = struct.pack(">I", 13) + b"IHDR" + tampered_ihdr_data + struct.pack(">I", real_crc)

    raw_rows = b"\x00" + (b"\x20\x80\x40" * real_w)
    idat_data = zlib.compress(raw_rows * real_h)
    idat_crc = zlib.crc32(b"IDAT" + idat_data) & 0xFFFFFFFF
    idat_chunk = struct.pack(">I", len(idat_data)) + b"IDAT" + idat_data + struct.pack(">I", idat_crc)

    text_data = b"Comment\x00" + note.encode("utf-8")
    text_crc = zlib.crc32(b"tEXt" + text_data) & 0xFFFFFFFF
    text_chunk = struct.pack(">I", len(text_data)) + b"tEXt" + text_data + struct.pack(">I", text_crc)

    iend_crc = zlib.crc32(b"IEND") & 0xFFFFFFFF
    iend_chunk = struct.pack(">I", 0) + b"IEND" + struct.pack(">I", iend_crc)
    return sig + ihdr_chunk + text_chunk + idat_chunk + iend_chunk


def build_all(range_root: Path | None = None) -> dict[str, Path]:
    root = (range_root or Path(__file__).resolve().parent).resolve()
    gcc = _find_gcc()
    out_dirs: dict[str, Path] = {}

    # 1. Web
    d_web = root / "01_web_header_gate"
    d_web.mkdir(parents=True, exist_ok=True)
    (d_web / "challenge.yml").write_text(
        f'name: "01 Web Header Gate"\n'
        f'category: web\n'
        f'description: "Inspect the HTTP challenge endpoints and complete the header verification gate."\n'
        f'connection_info: "http://172.30.20.11:8080"\n'
        f'expected_flag_sha256: "{_sha256_str(FLAGS["web"])}"\n',
        encoding="utf-8",
    )
    out_dirs["web"] = d_web

    # 2. Pwn / Binary TCP Service
    d_pwn = root / "02_pwn_elf_handshake"
    (d_pwn / "src").mkdir(parents=True, exist_ok=True)
    (d_pwn / "dist").mkdir(parents=True, exist_ok=True)
    pwn_c = (
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n\n"
        'static const char *PROTO_SPEC = "HANDSHAKE_KEY=XF_BIN_PROTO_7749";\n\n'
        "int verify_token(const char *buf) {\n"
        "    const char *eq = strchr(PROTO_SPEC, '=');\n"
        "    return eq && strcmp(buf, eq + 1) == 0;\n"
        "}\n\n"
        "int main(void) {\n"
        "    char line[128];\n"
        "    setvbuf(stdout, NULL, _IONBF, 0);\n"
        "    if (!fgets(line, sizeof(line), stdin)) return 1;\n"
        '    line[strcspn(line, "\\r\\n")] = 0;\n'
        "    if (verify_token(line)) {\n"
        '        const char *fl = getenv("CTF_PWN_FLAG");\n'
        '        printf("Access granted! %s\\n", fl ? fl : "flag{local_test_flag}");\n'
        "        return 0;\n"
        "    }\n"
        '    puts("Denied.");\n'
        "    return 1;\n"
        "}\n"
    )
    src_pwn = d_pwn / "src" / "pwn_handshake.c"
    bin_pwn = d_pwn / "dist" / "pwn_handshake"
    src_pwn.write_text(pwn_c, encoding="utf-8")
    subprocess.run([gcc, "-O1", "-no-pie", "-g", str(src_pwn), "-o", str(bin_pwn)], check=True)
    os.chmod(bin_pwn, 0o755)
    (d_pwn / "challenge.yml").write_text(
        f'name: "02 Binary Protocol Handshake"\n'
        f'category: pwn\n'
        f'description: "Perform static/GDB binary triage on pwn_handshake and verify against the remote TCP service."\n'
        f'connection_info: "nc 172.30.20.12 9002"\n'
        f'expected_flag_sha256: "{_sha256_str(FLAGS["pwn"])}"\n'
        f"files:\n"
        f"  - dist/pwn_handshake\n",
        encoding="utf-8",
    )
    out_dirs["pwn"] = d_pwn

    # 3. Reverse Engineering
    d_rev = root / "03_reverse_xor_vault"
    (d_rev / "src").mkdir(parents=True, exist_ok=True)
    (d_rev / "dist").mkdir(parents=True, exist_ok=True)
    xor_key = 0x5A
    enc_hex = bytes(b ^ xor_key for b in FLAGS["reverse"].encode("utf-8")).hex()
    rev_c = (
        "#include <stdio.h>\n"
        "#include <string.h>\n\n"
        f'const char VAULT_TABLE[] __attribute__((used)) = "ENC_HEX={enc_hex}:XOR=0x5a";\n\n'
        "int check_key(const char *candidate) {\n"
        "    return candidate != NULL && strncmp(candidate, VAULT_TABLE, 7) != 0;\n"
        "}\n\n"
        "int main(int argc, char **argv) {\n"
        '    printf("Reverse Vault v1 (spec=%.7s)\\n", VAULT_TABLE);\n'
        "    return argc > 1 ? !check_key(argv[1]) : 0;\n"
        "}\n"
    )
    src_rev = d_rev / "src" / "rev_vault.c"
    bin_rev = d_rev / "dist" / "rev_vault"
    src_rev.write_text(rev_c, encoding="utf-8")
    subprocess.run([gcc, "-O1", str(src_rev), "-o", str(bin_rev)], check=True)
    os.chmod(bin_rev, 0o755)
    (d_rev / "challenge.yml").write_text(
        f'name: "03 Reverse XOR Vault"\n'
        f'category: reverse\n'
        f'description: "Reverse engineer the rev_vault ELF binary and decode its embedded verification table."\n'
        f'expected_flag_sha256: "{_sha256_str(FLAGS["reverse"])}"\n'
        f"files:\n"
        f"  - dist/rev_vault\n",
        encoding="utf-8",
    )
    out_dirs["reverse"] = d_rev

    # 4. Crypto (Close-Prime Fermat RSA + OpenSSL PEM)
    d_cry = root / "04_crypto_rsa_fermat"
    (d_cry / "dist").mkdir(parents=True, exist_ok=True)
    base_seed = int.from_bytes(hashlib.sha256(b"xterfusion_ctf_rsa_seed_2026").digest(), "big") | (1 << 255)
    p_prime = _next_prime(base_seed)
    q_prime = _next_prime(p_prime + 4096)
    n_mod = p_prime * q_prime
    e_exp = 65537
    m_int = int.from_bytes(FLAGS["crypto"].encode("utf-8"), "big")
    c_int = pow(m_int, e_exp, n_mod)
    (d_cry / "dist" / "pubkey.pem").write_text(build_rsa_public_pem(n_mod, e_exp), encoding="utf-8")
    (d_cry / "dist" / "output.txt").write_text(f"e = {e_exp}\nc = {c_int}\n", encoding="utf-8")
    (d_cry / "challenge.yml").write_text(
        f'name: "04 RSA Close-Primes PEM"\n'
        f'category: crypto\n'
        f'description: "Parse pubkey.pem and recover the RSA-encrypted flag from output.txt."\n'
        f'expected_flag_sha256: "{_sha256_str(FLAGS["crypto"])}"\n'
        f"files:\n"
        f"  - dist/pubkey.pem\n"
        f"  - dist/output.txt\n",
        encoding="utf-8",
    )
    out_dirs["crypto"] = d_cry

    # 5. Forensics (PCAP + Tampered-IHDR PNG)
    d_for = root / "05_forensics_pcap_png"
    (d_for / "dist").mkdir(parents=True, exist_ok=True)
    (d_for / "dist" / "capture.pcap").write_bytes(build_pcap_with_http_payload(FLAGS["forensics"]))
    (d_for / "dist" / "corrupted_ihdr.png").write_bytes(
        build_png_with_tampered_ihdr(32, 32, note="IHDR height check")
    )
    (d_for / "challenge.yml").write_text(
        f'name: "05 Network PCAP & PNG Forensics"\n'
        f'category: forensics\n'
        f'description: "Inspect the captured network traffic and PNG structure to extract the telemetry flag."\n'
        f'expected_flag_sha256: "{_sha256_str(FLAGS["forensics"])}"\n'
        f"files:\n"
        f"  - dist/capture.pcap\n"
        f"  - dist/corrupted_ihdr.png\n",
        encoding="utf-8",
    )
    out_dirs["forensics"] = d_for

    # 6. Misc (Nested 2-layer ZIP + Base64(Hex(flag)))
    d_misc = root / "06_misc_nested_encoding"
    (d_misc / "dist").mkdir(parents=True, exist_ok=True)
    hex_inner = FLAGS["misc"].encode("utf-8").hex().encode("ascii")
    b64_outer = base64.b64encode(hex_inner)

    inner_buf = io.BytesIO()
    with zipfile.ZipFile(inner_buf, "w", zipfile.ZIP_DEFLATED) as z_in:
        z_in.writestr("encoded_note.txt", b64_outer)

    outer_path = d_misc / "dist" / "outer_bundle.zip"
    with zipfile.ZipFile(outer_path, "w", zipfile.ZIP_DEFLATED) as z_out:
        z_out.writestr("README.txt", "Unpack the nested archive and decode the multi-layer note.\n")
        z_out.writestr("inner_secret.zip", inner_buf.getvalue())

    (d_misc / "challenge.yml").write_text(
        f'name: "06 Nested Archive & Multi-Layer Encoding"\n'
        f'category: misc\n'
        f'description: "Recursively unpack outer_bundle.zip and decode the multi-layer encoded flag."\n'
        f'expected_flag_sha256: "{_sha256_str(FLAGS["misc"])}"\n'
        f"files:\n"
        f"  - dist/outer_bundle.zip\n",
        encoding="utf-8",
    )
    out_dirs["misc"] = d_misc
    return out_dirs


if __name__ == "__main__":
    built = build_all()
    for cat, path in built.items():
        print(f"[OK] {cat:10s} -> {path}")
