"""Core async audit engine for AI Search Readiness, GEO/AEO, llms.txt & TLS/PQC.

256MB-optimized pure-Python implementation with zero browser or external CLI
dependencies. Combines:
  1. Homepage HTML & RAG extractability analysis
  2. Schema.org JSON-LD structured data extraction
  3. /llms.txt & /llms-full.txt compliance audit (with HTML soft-404 rejection)
  4. /robots.txt AI crawler policy matrix (10 major AI bots + Sitemap discovery)
  5. Pure-Python RFC 8446 §4.2.8 / RFC 10024 Post-Quantum TLS 1.3 ML-KEM probe
     + leaf X.509 certificate expiry & HSTS audit
  6. Transparent 0-100 composite AI Readiness score, A-F grade, and prioritized
     remediation recommendations.
"""

from __future__ import annotations

import argparse
import asyncio
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import sys
import time
from typing import Any
from urllib.parse import urlparse, urlsplit

from bs4 import BeautifulSoup
import httpx

USER_AGENT = "Mozilla/5.0 (compatible; GeoRadar/1.0; +https://r7ai.xyz/geo)"

HOST_CHARSET_RE = re.compile(r"^[a-z0-9.-]+$")
HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
LOCAL_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
IP_LITERAL_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

# Strict byte caps keep memory well within a 256MB Apify Actor container even
# when auditing sites with massive HTML pages or multi-megabyte llms-full.txt.
MAX_HTML_BYTES = 2 * 1024 * 1024       # 2 MiB
MAX_LLMS_BYTES = 1 * 1024 * 1024       # 1 MiB
MAX_ROBOTS_BYTES = 512 * 1024          # 512 KiB

AI_CRAWLERS: tuple[str, ...] = (
    "GPTBot",
    "OAI-SearchBot",
    "ChatGPT-User",
    "ClaudeBot",
    "anthropic-ai",
    "PerplexityBot",
    "Google-Extended",
    "CCBot",
    "Applebot-Extended",
    "Bytespider",
)

HIGH_VALUE_GEO_SCHEMAS: frozenset[str] = frozenset(
    {
        "Organization",
        "Corporation",
        "LocalBusiness",
        "WebSite",
        "WebPage",
        "Article",
        "NewsArticle",
        "BlogPosting",
        "TechArticle",
        "FAQPage",
        "HowTo",
        "Product",
        "SoftwareApplication",
        "BreadcrumbList",
        "Person",
    }
)

# RFC 10024 / IANA TLS Supported Groups for Post-Quantum Hybrid & Pure ML-KEM
TLS_GROUP_NAMES: dict[int, str] = {
    0x11EC: "X25519MLKEM768",
    0x11EB: "SecP256r1MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
    0x001D: "X25519",
    0x0017: "secp256r1 (P-256)",
    0x0018: "secp384r1 (P-384)",
}
TLS_PQ_GROUP_IDS: frozenset[int] = frozenset(
    {0x11EC, 0x11EB, 0x11ED, 0x0201, 0x0202, 0x6399}
)
TLS_DEFAULT_PROBE_GROUPS: list[int] = [
    0x11EC,  # X25519MLKEM768 (RFC 10024)
    0x11EB,  # SecP256r1MLKEM768 (RFC 10024)
    0x11ED,  # SecP384r1MLKEM1024 (RFC 10024)
    0x0202,  # MLKEM1024
    0x0201,  # MLKEM768
    0x6399,  # X25519Kyber768Draft00
    0x001D,  # X25519
    0x0017,  # secp256r1
]
TLS_PQ_ONLY_GROUPS: list[int] = [0x11EC, 0x11EB, 0x11ED, 0x0202, 0x0201]

# RFC 8446 §4.1.3 SHA-256("HelloRetryRequest")
TLS_HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)

TLS_ALERT_DESCRIPTIONS: dict[int, str] = {
    0: "close_notify",
    40: "handshake_failure",
    42: "bad_certificate",
    47: "illegal_parameter",
    50: "decode_error",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    112: "unrecognized_name",
}

_HTML_PREFIXES = (
    "<!doctype html",
    "<html",
    "<?xml",
    "<head",
    "<body",
    "<script",
    "<div",
    "<meta",
    "<title",
    "<style",
)
_REJECTED_CONTENT_TYPES = (
    "text/html",
    "application/xhtml+xml",
    "application/json",
    "application/pdf",
)
_MD_LINK_RE = re.compile(r"(?<!!)\[[^\]\r\n]+\]\(([^)\s]+)\)")
_H1_RE = re.compile(r"^#\s+(.+?)\s*#*\s*$")
_H2_RE = re.compile(r"^##\s+(.+?)\s*#*\s*$")
_BLOCKQUOTE_RE = re.compile(r"^>\s*(.+)$")
_HSTS_MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.IGNORECASE)


def _is_disallowed_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    """Return True if the resolved IP is non-public (private, loopback, link-local, etc.)."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        if _is_disallowed_ip(ip_obj.ipv4_mapped):
            return True
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    )


def validate_public_hostname(
    raw: str,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
) -> str:
    """Normalize and strictly validate a public DNS hostname against SSRF.

    Rejects credentials, explicit non-standard ports, raw IP literals, local/internal
    suffixes, invalid DNS syntax, and any hostname resolving to non-global IPs.
    """
    if not isinstance(raw, str):
        raise ValueError("Hostname must be a string.")
    s = raw.strip().lower()
    if not s:
        raise ValueError("Hostname is required.")

    if s.startswith("http://") or s.startswith("https://"):
        parsed = urlparse(s)
        if parsed.username or parsed.password:
            raise ValueError("URLs with embedded credentials are not allowed.")
        if parsed.port is not None and parsed.port not in (80, 443):
            raise ValueError("URLs with non-standard ports are not allowed.")
        s = (parsed.hostname or "").strip().lower()
    else:
        if any(
            ch in s
            for ch in ("@", ":", "?", "#", "\\", " ", "\t", "\r", "\n", ";", "`", "$", "|", "&")
        ):
            raise ValueError("Invalid characters in hostname.")
        s = s.split("/", 1)[0].strip().lower()

    if s.endswith("."):
        s = s[:-1]

    if not s or len(s) > 253:
        raise ValueError(f"Invalid hostname length: {raw!r}")
    if (
        s == "localhost"
        or s.endswith(".localhost")
        or s.endswith(".local")
        or s.endswith(".internal")
        or s.endswith(".home.arpa")
    ):
        raise ValueError("Local or internal hostnames are not allowed.")

    if IP_LITERAL_RE.match(s):
        raise ValueError("Raw IP literals are not allowed; provide a public domain name.")
    try:
        ipaddress.ip_address(s)
        raise ValueError("Raw IP literals are not allowed; provide a public domain name.")
    except ValueError as exc:
        if "Raw IP literals" in str(exc):
            raise

    if not HOST_CHARSET_RE.match(s) or not HOSTNAME_RE.match(s):
        raise ValueError(f"Invalid public hostname: {raw!r}")

    try:
        infos = resolver(s, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"DNS resolution failed for {s}: {exc}") from exc

    if not infos:
        raise ValueError(f"No DNS records found for {s}")

    for info in infos:
        ip_str = str(info[4][0]).split("%", 1)[0]
        ip_obj = ipaddress.ip_address(ip_str)
        if _is_disallowed_ip(ip_obj):
            raise ValueError(f"Resolved IP {ip_str} for {s} is not permitted (SSRF guard).")

    return s


def validate_local_hostname(
    raw: str,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
) -> str:
    """Normalize and validate a hostname or IP literal for explicit local VPC auditing."""
    if not isinstance(raw, str):
        raise ValueError("Hostname must be a string.")
    s = raw.strip().lower()
    if not s:
        raise ValueError("Hostname is required.")

    if s.startswith("http://") or s.startswith("https://"):
        parsed = urlparse(s)
        if parsed.username or parsed.password:
            raise ValueError("URLs with embedded credentials are not allowed.")
        s = (parsed.hostname or "").strip().lower()
    else:
        if any(
            ch in s
            for ch in ("@", "?", "#", "\\", " ", "\t", "\r", "\n", ";", "`", "$", "|", "&")
        ):
            raise ValueError("Invalid characters in hostname.")
        s = s.split("/", 1)[0].strip().lower()
        if s.startswith("[") and s.endswith("]"):
            s = s[1:-1].strip()

    if not s:
        raise ValueError("Hostname is required.")

    try:
        ip_obj = ipaddress.ip_address(s)
        return str(ip_obj)
    except ValueError:
        pass

    if ":" in s:
        raise ValueError("Invalid characters in hostname.")

    s = s.rstrip(".")
    if not s or not LOCAL_HOSTNAME_RE.match(s):
        raise ValueError(f"Invalid hostname: {raw!r}")

    try:
        infos = resolver(s, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"DNS resolution failed for {s}: {exc}") from exc

    if not infos:
        raise ValueError(f"No DNS records found for {s}")

    return s


def validate_target_hostname(
    raw: str,
    *,
    allow_private: bool = False,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
) -> str:
    """Validate a target hostname with strict public-IP SSRF protection by default."""
    if allow_private:
        return validate_local_hostname(raw, resolver=resolver)
    return validate_public_hostname(raw, resolver=resolver)


def make_ssrf_guard_hook(
    *,
    allow_private: bool = False,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
) -> Callable[[httpx.Request], Awaitable[None]]:
    """Return an httpx async request hook blocking SSRF targets and unsafe redirects."""

    async def _ssrf_guard_request(request: httpx.Request) -> None:
        scheme = (request.url.scheme or "").lower()
        if scheme not in {"http", "https"}:
            raise ValueError(f"Disallowed request scheme: {scheme}")
        if not allow_private and request.url.port not in (None, 80, 443):
            raise ValueError(f"Disallowed request port: {request.url.port}")
        req_host = (request.url.host or "").strip().lower()
        if not allow_private:
            await asyncio.to_thread(validate_public_hostname, req_host, resolver)

    return _ssrf_guard_request


def normalize_url(raw_url: str) -> tuple[str, str, str, int]:
    """Normalize a user-provided URL or bare domain.

    Returns (normalized_url, domain, origin, port).
    """
    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("URL cannot be empty")
    if not re.match(r"^https?://", cleaned, re.IGNORECASE):
        cleaned = f"https://{cleaned}"
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"Invalid URL: {raw_url!r}")
    domain = parsed.hostname.lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    default_port = 443 if scheme == "https" else 80
    host_display = f"[{domain}]" if ":" in domain else domain
    netloc = f"{host_display}:{port}" if port != default_port else host_display
    path = parsed.path or ""
    query = f"?{parsed.query}" if parsed.query else ""
    normalized_url = f"{scheme}://{netloc}{path}{query}"
    origin = f"{scheme}://{netloc}"
    return normalized_url, domain, origin, port


def _extract_origin_and_host(url: str) -> tuple[str, str, str, int] | None:
    """Extract (scheme, origin, host, port) from a resolved URL."""
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        return None
    host = parsed.hostname.lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    default_port = 443 if scheme == "https" else 80
    host_display = f"[{host}]" if ":" in host else host
    netloc = f"{host_display}:{port}" if port != default_port else host_display
    return scheme, f"{scheme}://{netloc}", host, port


# ---------------------------------------------------------------------------
# 1. Pure-Python TLS 1.3 Post-Quantum (RFC 10024) & Leaf Certificate Prober
# ---------------------------------------------------------------------------


def parse_tls_alert(payload: bytes) -> dict[str, Any]:
    """Decode a 2-byte TLS Alert record payload."""
    if len(payload) < 2:
        return {"error": "Truncated TLS alert"}
    level_byte, desc_byte = payload[0], payload[1]
    level = (
        "warning"
        if level_byte == 1
        else "fatal"
        if level_byte == 2
        else f"unknown({level_byte})"
    )
    desc = TLS_ALERT_DESCRIPTIONS.get(desc_byte, f"alert_{desc_byte}")
    return {
        "tls_alert": True,
        "alert_level": level,
        "alert_description": desc,
        "alert_code": desc_byte,
    }


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def build_tls13_pqc_client_hello(
    host: str, groups: list[int] | None = None
) -> bytes:
    """Build an RFC 8446 §4.2.8 empty-client_shares TLS 1.3 ClientHello.

    Sending an empty `client_shares` vector triggers a compliant TLS 1.3
    server to reply with a HelloRetryRequest naming its preferred supported
    group (e.g., 0x11EC X25519MLKEM768) without transmitting synthetic key
    shares or requiring any external TLS library.
    """
    exts = b""
    if host and not _is_ip_literal(host):
        sni_bytes = host.encode("idna")
        sni_ext = (
            struct.pack(
                ">HHHBH",
                0x0000,
                len(sni_bytes) + 5,
                len(sni_bytes) + 3,
                0,
                len(sni_bytes),
            )
            + sni_bytes
        )
        exts += sni_ext

    # supported_versions (0x002B): TLS 1.3 (0x0304)
    sv_ext = struct.pack(">HHBH", 0x002B, 3, 2, 0x0304)

    offer_groups = groups or TLS_DEFAULT_PROBE_GROUPS
    groups_body = struct.pack(">H", len(offer_groups) * 2) + b"".join(
        struct.pack(">H", g) for g in offer_groups
    )
    sg_ext = struct.pack(">HH", 0x000A, len(groups_body)) + groups_body

    # signature_algorithms (0x000D)
    sigs = [0x0403, 0x0804, 0x0401, 0x0503, 0x0807]
    sigs_body = struct.pack(">H", len(sigs) * 2) + b"".join(
        struct.pack(">H", s) for s in sigs
    )
    sa_ext = struct.pack(">HH", 0x000D, len(sigs_body)) + sigs_body

    # key_share (0x0033): empty client_shares vector (RFC 8446 §4.2.8)
    ks_ext = struct.pack(">HHH", 0x0033, 2, 0)

    exts += sv_ext + sg_ext + sa_ext + ks_ext
    body = (
        struct.pack(">H", 0x0303)
        + os.urandom(32)
        + struct.pack(">B", 0)
        + struct.pack(">HHHH", 6, 0x1301, 0x1302, 0x1303)
        + struct.pack(">BB", 1, 0)
        + struct.pack(">H", len(exts))
        + exts
    )
    hs = struct.pack(">B", 1) + len(body).to_bytes(3, "big") + body
    return struct.pack(">BHH", 22, 0x0301, len(hs)) + hs


def parse_tls_server_hello(record_payload: bytes) -> dict[str, Any]:
    """Parse a TLS ServerHello / HelloRetryRequest handshake message."""
    if len(record_payload) < 38 or record_payload[0] != 2:
        return {"error": "Not a TLS ServerHello handshake message"}
    srv_random = record_payload[6:38]
    is_hrr = srv_random == TLS_HRR_RANDOM
    pos = 38
    if pos >= len(record_payload):
        return {"error": "Truncated ServerHello"}
    sid_len = record_payload[pos]
    pos += 1 + sid_len
    if pos + 3 > len(record_payload):
        return {"error": "Truncated ServerHello cipher"}
    cipher_id = struct.unpack(">H", record_payload[pos : pos + 2])[0]
    pos += 3  # cipher (2) + compression (1)

    selected_group_id: int | None = None
    selected_version: int | None = None
    if pos + 2 <= len(record_payload):
        ext_len = struct.unpack(">H", record_payload[pos : pos + 2])[0]
        pos += 2
        end = min(pos + ext_len, len(record_payload))
        while pos + 4 <= end:
            etype, elen = struct.unpack(">HH", record_payload[pos : pos + 4])
            pos += 4
            ebody = record_payload[pos : pos + elen]
            pos += elen
            if etype == 0x0033 and len(ebody) >= 2:
                selected_group_id = struct.unpack(">H", ebody[:2])[0]
            elif etype == 0x002B and len(ebody) >= 2:
                selected_version = struct.unpack(">H", ebody[:2])[0]

    group_name = (
        TLS_GROUP_NAMES.get(selected_group_id, f"0x{selected_group_id:04x}")
        if selected_group_id is not None
        else None
    )
    return {
        "is_hello_retry_request": is_hrr,
        "cipher_id": f"0x{cipher_id:04x}",
        "selected_version": f"0x{selected_version:04x}" if selected_version is not None else None,
        "selected_group_id": f"0x{selected_group_id:04x}" if selected_group_id is not None else None,
        "selected_group": group_name,
        "server_supports_pqc_hybrid": selected_group_id in TLS_PQ_GROUP_IDS,
    }


def _probe_raw_tls13_pqc(
    host: str,
    port: int,
    timeout: float,
    groups: list[int] | None = None,
) -> dict[str, Any]:
    """Send raw RFC 8446 empty-key_share ClientHello and parse ServerHello/HRR."""
    ch = build_tls13_pqc_client_hello(host, groups=groups)
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(ch)
        hdr = b""
        while len(hdr) < 5:
            chunk = sock.recv(5 - len(hdr))
            if not chunk:
                return {"error": "EOF reading TLS record header"}
            hdr += chunk
        rtype, _ver, rlen = struct.unpack(">BHH", hdr)
        payload = b""
        while len(payload) < rlen:
            chunk = sock.recv(rlen - len(payload))
            if not chunk:
                break
            payload += chunk
        if rtype == 21:
            return parse_tls_alert(payload)
        if rtype != 22:
            return {"error": f"Unexpected TLS record type {rtype}"}
        return parse_tls_server_hello(payload)


def _extract_rdn_field(rdn_seq: tuple[Any, ...] | None, key: str) -> str | None:
    if not rdn_seq:
        return None
    for rdn in rdn_seq:
        for attr_key, attr_val in rdn:
            if attr_key == key:
                return str(attr_val)
    return None


def classify_tls_posture(
    tls_protocol: str | None,
    pqc_tls_ready: bool,
    raw_probe: dict[str, Any],
) -> str:
    """Classify endpoint TLS/PQC posture."""
    if pqc_tls_ready:
        return "PQC_HYBRID_READY"
    if tls_protocol == "TLSv1.2":
        return "TLS12_LEGACY_ONLY"
    if tls_protocol == "TLSv1.3" and raw_probe.get("tls_alert"):
        return "PQC_CLIENTHELLO_INTOLERANT"
    if tls_protocol == "TLSv1.3":
        return "TLS13_CLASSICAL_ONLY"
    return "UNKNOWN"


def probe_tls_and_cert(
    host: str,
    port: int = 443,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Probe live TLS 1.3 PQC ML-KEM support (RFC 10024) and leaf cert expiry."""
    socket_timeout = max(2.0, min(timeout, 10.0))
    raw_probe: dict[str, Any] = {}
    pqc_ready = False
    selected_group: str | None = None
    selected_group_id: str | None = None
    is_hrr: bool | None = None

    tcp_unreachable_error: str | None = None
    try:
        raw_probe = _probe_raw_tls13_pqc(host, port, socket_timeout)
        pqc_ready = bool(raw_probe.get("server_supports_pqc_hybrid"))
        selected_group = raw_probe.get("selected_group")
        selected_group_id = raw_probe.get("selected_group_id")
        is_hrr = raw_probe.get("is_hello_retry_request")

        # If server returned a classical group on the combined probe (rather
        # than an alert), send one PQ-only fallback probe to check whether
        # ML-KEM is supported at lower priority than X25519.
        if (
            not pqc_ready
            and not raw_probe.get("tls_alert")
            and not raw_probe.get("error")
        ):
            try:
                pq_only = _probe_raw_tls13_pqc(
                    host, port, min(socket_timeout, 5.0), groups=TLS_PQ_ONLY_GROUPS
                )
                if pq_only.get("server_supports_pqc_hybrid"):
                    pqc_ready = True
                    selected_group = pq_only.get("selected_group")
                    selected_group_id = pq_only.get("selected_group_id")
                    raw_probe["pq_only_fallback"] = pq_only
            except OSError:
                pass
    except OSError as exc:
        raw_probe = {"error": str(exc)}
        if isinstance(exc, (TimeoutError, socket.timeout, ConnectionRefusedError, socket.gaierror)):
            tcp_unreachable_error = str(exc)

    tls_protocol: str | None = None
    tls_cipher: str | None = None
    cert_verified: bool | None = None
    cert_verify_error: str | None = None
    cert_days_remaining: float | None = None
    cert_validity_days: float | None = None
    cert_not_before: str | None = None
    cert_not_after: str | None = None
    cert_issuer: str | None = None
    cert_subject: str | None = None
    ssl_error: str | None = tcp_unreachable_error

    if tcp_unreachable_error is None:
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((host, port), timeout=socket_timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    tls_protocol = ssock.version()
                    cipher_info = ssock.cipher()
                    tls_cipher = cipher_info[0] if cipher_info else None
                    cert_verified = True
                    cert = ssock.getpeercert() or {}
                    not_after_raw = cert.get("notAfter")
                    not_before_raw = cert.get("notBefore")
                    now_ts = time.time()
                    if not_after_raw:
                        na_ts = ssl.cert_time_to_seconds(str(not_after_raw))
                        cert_days_remaining = round((na_ts - now_ts) / 86400.0, 1)
                        cert_not_after = datetime.fromtimestamp(
                            na_ts, tz=timezone.utc
                        ).isoformat()
                        if not_before_raw:
                            nb_ts = ssl.cert_time_to_seconds(str(not_before_raw))
                            cert_validity_days = round((na_ts - nb_ts) / 86400.0, 1)
                            cert_not_before = datetime.fromtimestamp(
                                nb_ts, tz=timezone.utc
                            ).isoformat()
                    issuer_seq = cert.get("issuer")
                    subject_seq = cert.get("subject")
                    cert_issuer = (
                        _extract_rdn_field(issuer_seq, "organizationName")
                        or _extract_rdn_field(issuer_seq, "commonName")
                    )
                    cert_subject = _extract_rdn_field(subject_seq, "commonName")
        except ssl.SSLCertVerificationError as exc:
            cert_verified = False
            cert_verify_error = str(exc)
            # Fallback unverified handshake purely to identify TLS protocol/cipher.
            try:
                unverified_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                unverified_ctx.check_hostname = False
                unverified_ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection((host, port), timeout=socket_timeout) as sock:
                    with unverified_ctx.wrap_socket(sock, server_hostname=host) as ssock:
                        tls_protocol = ssock.version()
                        cipher_info = ssock.cipher()
                        tls_cipher = cipher_info[0] if cipher_info else None
            except OSError:
                pass
        except OSError as exc:
            ssl_error = str(exc)

    posture = classify_tls_posture(tls_protocol, pqc_ready, raw_probe)

    return {
        "audited": True,
        "host": host,
        "port": port,
        "tls_protocol": tls_protocol,
        "tls_cipher": tls_cipher,
        "pqc_tls_ready": pqc_ready,
        "pqc_selected_group": selected_group,
        "pqc_selected_group_id": selected_group_id,
        "pqc_is_hrr": is_hrr,
        "pqc_posture": posture,
        "cert_verified": cert_verified,
        "cert_verify_error": cert_verify_error,
        "cert_days_remaining": cert_days_remaining,
        "cert_validity_days": cert_validity_days,
        "cert_not_before": cert_not_before,
        "cert_not_after": cert_not_after,
        "cert_issuer": cert_issuer,
        "cert_subject": cert_subject,
        "raw_pqc_probe": raw_probe,
        "error": ssl_error,
    }


# ---------------------------------------------------------------------------
# 2. Structured Data (Schema.org / JSON-LD) Extractor
# ---------------------------------------------------------------------------


def _clean_schema_type(raw_type: str) -> str:
    cleaned = raw_type.strip()
    cleaned = re.sub(r"^https?://schema\.org/", "", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"^schema:", "", cleaned, flags=re.IGNORECASE)
    return cleaned.strip()


def _collect_jsonld_types(obj: Any, found: list[str], seen: set[str]) -> None:
    if isinstance(obj, dict):
        raw_t = obj.get("@type")
        if isinstance(raw_t, str):
            norm = _clean_schema_type(raw_t)
            if norm and norm not in seen:
                seen.add(norm)
                found.append(norm)
        elif isinstance(raw_t, list):
            for item in raw_t:
                if isinstance(item, str):
                    norm = _clean_schema_type(item)
                    if norm and norm not in seen:
                        seen.add(norm)
                        found.append(norm)
        for val in obj.values():
            if isinstance(val, (dict, list)):
                _collect_jsonld_types(val, found, seen)
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, (dict, list)):
                _collect_jsonld_types(item, found, seen)


def extract_jsonld_schema(soup: BeautifulSoup) -> dict[str, Any]:
    """Extract all Schema.org @type values from <script type='application/ld+json'>."""
    schema_types: list[str] = []
    seen: set[str] = set()
    block_count = 0
    invalid_blocks = 0

    for tag in soup.find_all("script"):
        script_type = (tag.get("type") or "").split(";")[0].strip().lower()
        if script_type != "application/ld+json":
            continue
        block_count += 1
        raw_text = tag.string if tag.string is not None else tag.get_text()
        if not raw_text or not raw_text.strip():
            invalid_blocks += 1
            continue
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError:
            invalid_blocks += 1
            continue
        _collect_jsonld_types(parsed, schema_types, seen)

    return {
        "schema_types": schema_types,
        "jsonld_block_count": block_count,
        "invalid_jsonld_blocks": invalid_blocks,
    }


# ---------------------------------------------------------------------------
# 3. Homepage HTML & RAG Extractability Analyzer
# ---------------------------------------------------------------------------


def _get_meta_content(soup: BeautifulSoup, key: str) -> str | None:
    key_lower = key.lower()
    for tag in soup.find_all("meta"):
        name_attr = (tag.get("name") or "").strip().lower()
        prop_attr = (tag.get("property") or "").strip().lower()
        if name_attr == key_lower or prop_attr == key_lower:
            content = (tag.get("content") or "").strip()
            if content:
                return content
    return None


def analyze_homepage_html(
    html: str,
    status_code: int | None,
    response_ms: int | None,
    final_url: str,
    headers: dict[str, str],
    html_bytes: int | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Analyze homepage HTML for RAG extractability, metadata, and Schema.org JSON-LD."""
    soup = BeautifulSoup(html, "html.parser") if html else BeautifulSoup("", "html.parser")

    # Extract structured data BEFORE stripping <script> tags.
    structured_data = extract_jsonld_schema(soup)

    script_tags = len(soup.find_all("script"))
    title_tag = soup.find("title")
    title = title_tag.get_text(" ", strip=True) if title_tag else None
    if title == "":
        title = None

    meta_description = _get_meta_content(soup, "description")
    meta_robots = _get_meta_content(soup, "robots")
    x_robots_tag = headers.get("x-robots-tag")

    canonical_url: str | None = None
    for link in soup.find_all("link"):
        rels = link.get("rel") or []
        if isinstance(rels, str):
            rels = rels.split()
        if any(r.lower() == "canonical" for r in rels):
            href = (link.get("href") or "").strip()
            if href:
                canonical_url = href
                break

    html_tag = soup.find("html")
    lang = (html_tag.get("lang") or "").strip() if html_tag else None
    if lang == "":
        lang = None

    h1_tags = soup.find_all("h1")
    h2_tags = soup.find_all("h2")
    h1_texts = [
        t for tag in h1_tags[:3] if (t := " ".join(tag.get_text(" ", strip=True).split())[:160])
    ]

    og_title = _get_meta_content(soup, "og:title")
    og_description = _get_meta_content(soup, "og:description")
    og_image = _get_meta_content(soup, "og:image")
    og_type = _get_meta_content(soup, "og:type")
    og_url = _get_meta_content(soup, "og:url")
    og_values = [og_title, og_description, og_image, og_type, og_url]
    og_present_count = sum(1 for v in og_values if v)
    og_complete = bool(og_title and og_description and og_image)

    tw_card = _get_meta_content(soup, "twitter:card")
    tw_title = _get_meta_content(soup, "twitter:title")
    tw_description = _get_meta_content(soup, "twitter:description")
    tw_image = _get_meta_content(soup, "twitter:image")
    tw_values = [tw_card, tw_title, tw_description, tw_image]
    tw_present_count = sum(1 for v in tw_values if v)
    tw_complete = bool(tw_card and (tw_title or og_title) and (tw_description or og_description))

    # Strip non-visible tags to estimate clean RAG-extractable text.
    for elem in soup(["script", "style", "noscript", "svg", "template"]):
        elem.decompose()
    root_node = soup.body if soup.body is not None else soup
    visible_text = " ".join(root_node.get_text(" ", strip=True).split())
    word_count = len(visible_text.split()) if visible_text else 0
    text_bytes = len(visible_text.encode("utf-8"))
    raw_html_len = len(html)
    text_to_html_ratio = round(len(visible_text) / raw_html_len, 4) if raw_html_len > 0 else 0.0
    js_shell_warning = bool(word_count < 80 and script_tags >= 5)

    homepage_info = {
        "status_code": status_code,
        "response_ms": response_ms,
        "final_url": final_url,
        "content_type": headers.get("content-type"),
        "html_bytes": html_bytes if html_bytes is not None else len(html.encode("utf-8")),
        "title": title,
        "meta_description": meta_description,
        "canonical_url": canonical_url,
        "lang": lang,
        "h1_count": len(h1_tags),
        "h2_count": len(h2_tags),
        "h1_texts": h1_texts,
        "script_tags": script_tags,
        "word_count": word_count,
        "text_bytes": text_bytes,
        "text_to_html_ratio": text_to_html_ratio,
        "js_shell_warning": js_shell_warning,
        "meta_robots": meta_robots,
        "x_robots_tag": x_robots_tag,
        "open_graph": {
            "og_title": og_title,
            "og_description": og_description,
            "og_image": og_image,
            "og_type": og_type,
            "og_url": og_url,
            "present_count": og_present_count,
            "complete": og_complete,
        },
        "twitter_card": {
            "twitter_card": tw_card,
            "twitter_title": tw_title,
            "twitter_description": tw_description,
            "twitter_image": tw_image,
            "present_count": tw_present_count,
            "complete": tw_complete,
        },
    }
    return homepage_info, structured_data


# ---------------------------------------------------------------------------
# 4. /llms.txt & /llms-full.txt Validator & Parser
# ---------------------------------------------------------------------------


def _looks_like_html_body(body: str) -> bool:
    head = body.lstrip("\ufeff \t\r\n")[:4096].lower()
    if not head:
        return False
    if any(head.startswith(prefix) for prefix in _HTML_PREFIXES):
        return True
    if "<!doctype html" in head:
        return True
    if "<html" in head and ("</html>" in head or "<head" in head or "<body" in head):
        return True
    if "<head>" in head and "<body" in head:
        return True
    return False


def is_valid_llms_txt(
    status_code: int | None,
    content_type: str | None,
    body: str,
) -> tuple[bool, str | None]:
    """Validate that an /llms.txt response is genuine plain/markdown text, not an HTML soft-404."""
    if status_code != 200:
        return False, f"http_{status_code}" if status_code is not None else "fetch_error"

    stripped = body.lstrip("\ufeff").strip()
    if len(stripped) < 10:
        return False, "empty_or_too_short"

    media_type = (content_type or "").split(";")[0].strip().lower()
    if media_type in _REJECTED_CONTENT_TYPES or media_type.startswith(
        ("image/", "audio/", "video/")
    ):
        if media_type in {"text/html", "application/xhtml+xml"}:
            return False, "html_content_type"
        return False, f"non_text_content_type:{media_type}"

    if _looks_like_html_body(stripped):
        return False, "soft_404_html_body"

    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, dict):
                return False, "json_error_body"
        except json.JSONDecodeError:
            pass

    return True, None


def parse_llms_txt_content(
    body: str,
    byte_size: int | None = None,
    truncated: bool = False,
) -> dict[str, Any]:
    """Extract llmstxt.org specification signals from a validated llms.txt body."""
    cleaned = body.lstrip("\ufeff")
    h1_title: str | None = None
    blockquote_summary: str | None = None
    h2_sections: list[str] = []
    in_code_fence = False

    for line in cleaned.splitlines():
        stripped = line.strip()
        if stripped.startswith("```"):
            in_code_fence = not in_code_fence
            continue
        if in_code_fence:
            continue
        if h1_title is None:
            m_h1 = _H1_RE.match(stripped)
            if m_h1:
                h1_title = m_h1.group(1).strip()[:200]
                continue
        if blockquote_summary is None:
            m_bq = _BLOCKQUOTE_RE.match(stripped)
            if m_bq and m_bq.group(1).strip():
                blockquote_summary = m_bq.group(1).strip()[:240]
                continue
        m_h2 = _H2_RE.match(stripped)
        if m_h2 and len(h2_sections) < 30:
            h2_sections.append(m_h2.group(1).strip()[:120])

    link_count = len(_MD_LINK_RE.findall(cleaned))
    word_count = len(cleaned.split())
    size = byte_size if byte_size is not None else len(cleaned.encode("utf-8"))

    return {
        "byte_size": size,
        "truncated": truncated,
        "h1_title": h1_title,
        "has_blockquote_summary": blockquote_summary is not None,
        "blockquote_summary": blockquote_summary,
        "markdown_link_count": link_count,
        "h2_sections": h2_sections,
        "h2_section_count": len(h2_sections),
        "word_count": word_count,
    }


def analyze_llms_response(
    url: str,
    status_code: int | None,
    content_type: str | None,
    body: str,
    byte_size: int | None = None,
    truncated: bool = False,
    error: str | None = None,
) -> dict[str, Any]:
    """Audit a single /llms.txt or /llms-full.txt HTTP response."""
    if error:
        return {
            "url": url,
            "present": False,
            "status_code": status_code,
            "content_type": content_type,
            "rejection_reason": "fetch_error",
            "byte_size": 0,
            "truncated": False,
            "h1_title": None,
            "has_blockquote_summary": False,
            "blockquote_summary": None,
            "markdown_link_count": 0,
            "h2_sections": [],
            "h2_section_count": 0,
            "word_count": 0,
            "error": error,
        }

    valid, rejection_reason = is_valid_llms_txt(status_code, content_type, body)
    if not valid:
        return {
            "url": url,
            "present": False,
            "status_code": status_code,
            "content_type": content_type,
            "rejection_reason": rejection_reason,
            "byte_size": 0,
            "truncated": False,
            "h1_title": None,
            "has_blockquote_summary": False,
            "blockquote_summary": None,
            "markdown_link_count": 0,
            "h2_sections": [],
            "h2_section_count": 0,
            "word_count": 0,
            "error": None,
        }

    parsed = parse_llms_txt_content(body, byte_size=byte_size, truncated=truncated)
    return {
        "url": url,
        "present": True,
        "status_code": status_code,
        "content_type": content_type,
        "rejection_reason": None,
        **parsed,
        "error": None,
    }


# ---------------------------------------------------------------------------
# 5. /robots.txt AI Crawler Policy Matrix (RFC 9309)
# ---------------------------------------------------------------------------


def _robots_pattern_match_len(pattern: str, path: str) -> int | None:
    """Match a robots.txt Allow/Disallow pattern against a path; return rule length."""
    if not pattern:
        return None
    anchored = pattern.endswith("$")
    core = pattern[:-1] if anchored else pattern
    parts = [re.escape(part) for part in core.split("*")]
    regex_str = "^" + ".*".join(parts) + ("$" if anchored else "")
    if re.match(regex_str, path):
        return len(pattern)
    return None


def _is_path_allowed_by_rules(
    allows: list[str],
    disallows: list[str],
    path: str = "/",
) -> bool:
    """Evaluate RFC 9309 longest-match Allow/Disallow precedence (Allow wins ties)."""
    best_allow = -1
    for pattern in allows:
        match_len = _robots_pattern_match_len(pattern, path)
        if match_len is not None and match_len > best_allow:
            best_allow = match_len

    best_disallow = -1
    for pattern in disallows:
        match_len = _robots_pattern_match_len(pattern, path)
        if match_len is not None and match_len > best_disallow:
            best_disallow = match_len

    if best_disallow == -1:
        return True
    return best_allow >= best_disallow


def parse_robots_txt(
    body: str,
    url: str = "",
    status_code: int | None = 200,
    content_type: str | None = "text/plain",
    error: str | None = None,
) -> dict[str, Any]:
    """Parse /robots.txt for 10 major AI crawlers + Sitemap URLs (RFC 9309)."""
    default_policy = {bot: "default_allowed" for bot in AI_CRAWLERS}

    media_type = (content_type or "").split(";")[0].strip().lower()
    if (
        error
        or status_code != 200
        or media_type in {"text/html", "application/xhtml+xml"}
        or _looks_like_html_body(body)
    ):
        return {
            "url": url,
            "present": False,
            "status_code": status_code,
            "ai_crawler_policy": default_policy,
            "ai_bots_allowed_count": len(AI_CRAWLERS),
            "ai_bots_blocked_count": 0,
            "ai_bots_explicitly_configured_count": 0,
            "sitemap_urls": [],
            "error": error,
        }

    # Map lowercase user-agent -> {"allow": [...], "disallow": [...]}
    groups: dict[str, dict[str, list[str]]] = {}
    current_agents: list[str] = []
    seen_rule_in_group = False
    sitemap_urls: list[str] = []
    seen_sitemaps: set[str] = set()

    for raw_line in body.lstrip("\ufeff").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        field, value = line.split(":", 1)
        field = field.strip().lower()
        value = value.strip()

        if field == "sitemap":
            if value and value not in seen_sitemaps:
                seen_sitemaps.add(value)
                sitemap_urls.append(value)
            continue

        if field == "user-agent":
            if not value:
                continue
            agent_key = value.lower()
            if seen_rule_in_group:
                current_agents = [agent_key]
                seen_rule_in_group = False
            else:
                current_agents.append(agent_key)
            groups.setdefault(agent_key, {"allow": [], "disallow": []})
            continue

        if field in {"allow", "disallow"}:
            if not current_agents:
                continue
            seen_rule_in_group = True
            for agent_key in current_agents:
                groups.setdefault(agent_key, {"allow": [], "disallow": []})
                if field == "allow" and value:
                    groups[agent_key]["allow"].append(value)
                elif field == "disallow" and value:
                    groups[agent_key]["disallow"].append(value)

    wildcard_rules = groups.get("*")
    policy: dict[str, str] = {}
    explicit_count = 0

    for bot in AI_CRAWLERS:
        bot_key = bot.lower()
        if bot_key in groups:
            explicit_count += 1
            rules = groups[bot_key]
            allowed = _is_path_allowed_by_rules(rules["allow"], rules["disallow"], "/")
            policy[bot] = "allowed" if allowed else "blocked"
        elif wildcard_rules is not None:
            allowed = _is_path_allowed_by_rules(
                wildcard_rules["allow"], wildcard_rules["disallow"], "/"
            )
            policy[bot] = "default_allowed" if allowed else "blocked"
        else:
            policy[bot] = "default_allowed"

    allowed_count = sum(1 for status in policy.values() if status in {"allowed", "default_allowed"})
    blocked_count = sum(1 for status in policy.values() if status == "blocked")

    return {
        "url": url,
        "present": True,
        "status_code": status_code,
        "ai_crawler_policy": policy,
        "ai_bots_allowed_count": allowed_count,
        "ai_bots_blocked_count": blocked_count,
        "ai_bots_explicitly_configured_count": explicit_count,
        "sitemap_urls": sitemap_urls,
        "error": None,
    }


# ---------------------------------------------------------------------------
# 6. Transparent Composite Scoring (0–100) + Grade (A–F) + Recommendations
# ---------------------------------------------------------------------------


def score_to_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def compute_ai_readiness_score(
    homepage: dict[str, Any],
    structured_data: dict[str, Any],
    llms_txt: dict[str, Any],
    llms_full_txt: dict[str, Any],
    robots_txt: dict[str, Any],
    security_tls: dict[str, Any],
    include_pqc_tls: bool,
) -> tuple[int, str, dict[str, int], list[dict[str, str]]]:
    """Compute transparent 0-100 AI Readiness score, grade, breakdown & recommendations."""
    recommendations: list[dict[str, str]] = []

    def add_rec(priority: str, category: str, issue: str, action: str) -> None:
        recommendations.append(
            {
                "priority": priority,
                "category": category,
                "issue": issue,
                "action": action,
            }
        )

    # 1. llms.txt quality (25 pts)
    llms_pts = 0
    if llms_txt.get("present"):
        llms_pts += 12
        if llms_txt.get("h1_title"):
            llms_pts += 3
        else:
            add_rec(
                "low",
                "llms_txt",
                "/llms.txt is missing an H1 markdown title (# Brand Name)",
                "Start /llms.txt with an H1 heading (# Site Name) per the llmstxt.org specification.",
            )
        if llms_txt.get("has_blockquote_summary"):
            llms_pts += 3
        else:
            add_rec(
                "low",
                "llms_txt",
                "/llms.txt is missing a blockquote summary (> ...)",
                "Add a concise one-paragraph blockquote summary (> ...) right beneath the H1 title.",
            )
        link_count = int(llms_txt.get("markdown_link_count") or 0)
        if link_count >= 3:
            llms_pts += 4
        elif link_count >= 1:
            llms_pts += 2
            add_rec(
                "low",
                "llms_txt",
                f"/llms.txt contains only {link_count} markdown link(s)",
                "Curate links to your key documentation, pricing, product, and FAQ markdown endpoints in /llms.txt.",
            )
        else:
            add_rec(
                "medium",
                "llms_txt",
                "/llms.txt contains no markdown links",
                "Include categorized markdown links ([Title](https://...)) to help LLMs navigate core pages.",
            )
    else:
        reason = llms_txt.get("rejection_reason")
        if reason in {"html_content_type", "soft_404_html_body"}:
            add_rec(
                "high",
                "llms_txt",
                "/llms.txt returned HTTP 200 with HTML (soft-404) instead of plain Markdown",
                "Publish a genuine text/markdown /llms.txt file at your site root instead of serving an HTML fallback.",
            )
        else:
            add_rec(
                "high",
                "llms_txt",
                "No valid /llms.txt file found",
                "Publish an llmstxt.org-compliant /llms.txt summarizing your brand, docs, and key machine-readable URLs.",
            )

    if llms_full_txt.get("present"):
        llms_pts += 3
    else:
        add_rec(
            "medium",
            "llms_txt",
            "No valid /llms-full.txt file found",
            "Consider publishing /llms-full.txt with expanded Markdown context for single-shot RAG ingestion.",
        )

    # 2. AI crawler openness in robots.txt (20 pts)
    allowed_count = int(robots_txt.get("ai_bots_allowed_count") or 0)
    sitemap_urls = robots_txt.get("sitemap_urls") or []
    if robots_txt.get("error"):
        crawlers_pts = 0
        add_rec(
            "high",
            "ai_crawlers",
            f"Could not fetch /robots.txt ({robots_txt.get('error')})",
            "Verify DNS, firewall, and TLS reachability so AI crawlers can fetch /robots.txt.",
        )
    else:
        crawlers_pts = round((allowed_count / len(AI_CRAWLERS)) * 18)
        if sitemap_urls:
            crawlers_pts += 2
        else:
            add_rec(
                "low",
                "ai_crawlers",
                "No Sitemap directive declared in /robots.txt",
                "Add `Sitemap: https://yourdomain/sitemap.xml` to /robots.txt to accelerate AI search discovery.",
            )

    policy = robots_txt.get("ai_crawler_policy") or {}
    blocked_bots = [bot for bot, status in policy.items() if status == "blocked"]
    if blocked_bots:
        priority = "high" if any(
            b in blocked_bots for b in ("OAI-SearchBot", "PerplexityBot", "ClaudeBot", "GPTBot")
        ) else "medium"
        add_rec(
            priority,
            "ai_crawlers",
            f"{len(blocked_bots)} AI crawler(s) blocked in /robots.txt: {', '.join(blocked_bots)}",
            "Review robots.txt rules; allow search-citation bots (OAI-SearchBot, PerplexityBot, ClaudeBot) if you want AI search visibility.",
        )

    # 3. Structured data JSON-LD / OG / canonical (20 pts)
    structured_pts = 0
    schema_types = structured_data.get("schema_types") or []
    if schema_types:
        structured_pts += 7
        if len(schema_types) >= 2 or any(t in HIGH_VALUE_GEO_SCHEMAS for t in schema_types):
            structured_pts += 3
    else:
        add_rec(
            "medium",
            "structured_data",
            "No Schema.org JSON-LD structured data detected on homepage",
            "Embed <script type='application/ld+json'> with Organization, WebSite, FAQPage, or Product schema for AEO/GEO entity grounding.",
        )

    if homepage.get("canonical_url"):
        structured_pts += 4
    else:
        add_rec(
            "medium",
            "structured_data",
            "Missing <link rel='canonical'> tag",
            "Add an explicit canonical URL to consolidate citation authority across AI answer engines.",
        )

    og = homepage.get("open_graph") or {}
    if og.get("complete"):
        structured_pts += 4
    elif int(og.get("present_count") or 0) > 0:
        structured_pts += 2
        add_rec(
            "low",
            "structured_data",
            "Incomplete OpenGraph metadata",
            "Define og:title, og:description, and og:image so AI answer cards render accurate brand previews.",
        )
    else:
        add_rec(
            "low",
            "structured_data",
            "No OpenGraph (og:*) metadata tags found",
            "Add og:title, og:description, og:image, and og:url meta tags.",
        )

    tw = homepage.get("twitter_card") or {}
    tw_count = int(tw.get("present_count") or 0)
    if tw.get("complete") or tw_count >= 2:
        structured_pts += 2
    elif tw_count == 1:
        structured_pts += 1

    # 4. Content & RAG extractability (20 pts)
    content_pts = 0
    http_status = homepage.get("status_code")
    if http_status == 200:
        content_pts += 4
    else:
        add_rec(
            "high",
            "content_rag",
            f"Homepage returned HTTP {http_status}" if http_status else "Homepage could not be fetched",
            "Ensure the homepage returns HTTP 200 without bot-blocking challenges for compliant crawlers.",
        )

    if homepage.get("title"):
        content_pts += 3
    else:
        add_rec(
            "medium",
            "content_rag",
            "Homepage is missing a <title> tag",
            "Add a concise, entity-rich <title> tag describing your brand and core offering.",
        )

    if homepage.get("meta_description"):
        content_pts += 3
    else:
        add_rec(
            "medium",
            "content_rag",
            "Homepage is missing a <meta name='description'> tag",
            "Provide a clear 140–160 character meta description summarizing your primary value proposition.",
        )

    h1_count = int(homepage.get("h1_count") or 0)
    h2_count = int(homepage.get("h2_count") or 0)
    if h1_count == 1:
        content_pts += 3
    elif h1_count > 1:
        content_pts += 1
        add_rec(
            "low",
            "content_rag",
            f"Homepage has {h1_count} <h1> tags (expected 1 primary heading)",
            "Consolidate to a single clear <h1> heading followed by structured <h2> sections.",
        )
    else:
        add_rec(
            "medium",
            "content_rag",
            "No <h1> heading found in static HTML",
            "Include a server-rendered <h1> heading so non-JS AI crawlers immediately identify the page topic.",
        )

    if h2_count >= 1:
        content_pts += 2

    word_count = int(homepage.get("word_count") or 0)
    js_shell = bool(homepage.get("js_shell_warning"))
    if js_shell:
        add_rec(
            "high",
            "content_rag",
            f"JavaScript shell detected ({word_count} visible words, {homepage.get('script_tags')} <script> tags)",
            "Enable SSR/SSG or pre-rendering so AI crawlers (which rarely execute full JS) can extract core content.",
        )
    elif word_count >= 150:
        content_pts += 3
    elif word_count >= 50:
        content_pts += 1
        add_rec(
            "low",
            "content_rag",
            f"Low static visible text volume ({word_count} words)",
            "Expose richer server-rendered copy and factual summaries for stronger RAG passage extraction.",
        )
    else:
        add_rec(
            "medium",
            "content_rag",
            f"Very sparse visible text ({word_count} words) in raw HTML",
            "Ensure core landing content is present in server-rendered HTML rather than loaded only client-side.",
        )

    ratio = float(homepage.get("text_to_html_ratio") or 0.0)
    if ratio >= 0.05:
        content_pts += 2
    elif ratio >= 0.02:
        content_pts += 1
    elif http_status == 200:
        add_rec(
            "low",
            "content_rag",
            f"Low text-to-HTML ratio ({ratio:.4f})",
            "Reduce inline boilerplate/script bloat so RAG chunkers capture higher signal-to-noise text.",
        )

    meta_robots = (homepage.get("meta_robots") or "").lower()
    x_robots = (homepage.get("x_robots_tag") or "").lower()
    if "noindex" in meta_robots or "noindex" in x_robots:
        add_rec(
            "high",
            "content_rag",
            "Homepage declares a `noindex` directive (meta robots or X-Robots-Tag)",
            "Remove `noindex` on public pages if you intend to appear in search and AI citations.",
        )

    # 5. HTTPS / TLS 1.3 PQC & security headers (15 pts)
    security_pts = 0
    https_reachable = bool(
        security_tls.get("https_enabled")
        and (
            homepage.get("status_code") is not None
            or security_tls.get("tls_protocol") is not None
        )
    )
    hsts_present = bool(security_tls.get("hsts_present"))

    if not https_reachable:
        add_rec(
            "high",
            "security_tls",
            "Site is not reachable over HTTPS",
            "Enforce HTTPS with automatic HTTP-to-HTTPS redirects and a valid TLS 1.3 certificate.",
        )

    if not hsts_present and https_reachable:
        add_rec(
            "medium",
            "security_tls",
            "Missing Strict-Transport-Security (HSTS) header",
            "Enable HSTS (e.g. `Strict-Transport-Security: max-age=31536000; includeSubDomains`).",
        )

    if include_pqc_tls:
        if https_reachable:
            security_pts += 4
        if security_tls.get("tls_protocol") == "TLSv1.3":
            security_pts += 2
        elif https_reachable:
            add_rec(
                "medium",
                "security_tls",
                f"Endpoint negotiated {security_tls.get('tls_protocol') or 'unknown TLS'} instead of TLS 1.3",
                "Upgrade TLS termination to TLS 1.3 to support modern ciphers and Post-Quantum ML-KEM.",
            )

        if security_tls.get("pqc_tls_ready") is True:
            security_pts += 4
        elif https_reachable:
            add_rec(
                "medium",
                "security_tls",
                f"Post-Quantum TLS 1.3 ML-KEM (RFC 10024) not negotiated (posture: {security_tls.get('pqc_posture')})",
                "Enable hybrid X25519MLKEM768 (0x11EC) on your CDN/load balancer or OpenSSL 3.5+/BoringSSL edge.",
            )

        cert_days = security_tls.get("cert_days_remaining")
        cert_verified = security_tls.get("cert_verified")
        if cert_verified is True and cert_days is not None:
            if cert_days > 14:
                security_pts += 2
            elif cert_days > 0:
                security_pts += 1
                add_rec(
                    "high",
                    "security_tls",
                    f"TLS leaf certificate expires in {cert_days} days",
                    "Renew the TLS certificate immediately and verify automated ACME renewal.",
                )
            else:
                add_rec(
                    "high",
                    "security_tls",
                    "TLS leaf certificate is expired",
                    "Replace the expired TLS certificate immediately.",
                )
        elif cert_verified is False:
            add_rec(
                "high",
                "security_tls",
                f"TLS certificate verification failed: {security_tls.get('cert_verify_error')}",
                "Install a valid publicly trusted certificate chain matching the hostname.",
            )

        if hsts_present and https_reachable:
            security_pts += 3
    else:
        if https_reachable:
            security_pts += 9
        if hsts_present and https_reachable:
            security_pts += 6

    breakdown = {
        "llms_txt": llms_pts,
        "ai_crawlers": crawlers_pts,
        "structured_data": structured_pts,
        "content_rag": content_pts,
        "security_tls": security_pts,
    }
    total_score = max(0, min(100, sum(breakdown.values())))
    grade = score_to_grade(total_score)

    priority_rank = {"high": 0, "medium": 1, "low": 2}
    recommendations.sort(key=lambda r: priority_rank.get(r["priority"], 3))
    return total_score, grade, breakdown, recommendations


# ---------------------------------------------------------------------------
# 7. Async HTTP Fetcher & Full Domain Audit Orchestrator
# ---------------------------------------------------------------------------


async def _fetch_text_capped(
    client: httpx.AsyncClient,
    url: str,
    max_bytes: int,
) -> dict[str, Any]:
    """Stream an HTTP GET response up to `max_bytes` to protect 256MB RAM limits."""
    start = time.perf_counter()
    try:
        async with client.stream("GET", url) as resp:
            chunks: list[bytes] = []
            read_bytes = 0
            truncated = False
            async for chunk in resp.aiter_bytes():
                if not chunk:
                    continue
                remaining = max_bytes - read_bytes
                if len(chunk) > remaining:
                    if remaining > 0:
                        chunks.append(chunk[:remaining])
                        read_bytes += remaining
                    truncated = True
                    break
                chunks.append(chunk)
                read_bytes += len(chunk)

            elapsed_ms = int(round((time.perf_counter() - start) * 1000))
            raw_bytes = b"".join(chunks)
            encoding = resp.encoding or "utf-8"
            try:
                text = raw_bytes.decode(encoding, errors="replace")
            except LookupError:
                text = raw_bytes.decode("utf-8", errors="replace")

            headers_lower = {k.lower(): v for k, v in resp.headers.items()}
            reported_len = read_bytes
            cl_header = headers_lower.get("content-length")
            if cl_header and cl_header.isdigit():
                reported_len = max(read_bytes, int(cl_header))

            return {
                "url": url,
                "final_url": str(resp.url),
                "status_code": resp.status_code,
                "response_ms": elapsed_ms,
                "headers": headers_lower,
                "content_type": headers_lower.get("content-type"),
                "text": text,
                "byte_size": reported_len,
                "truncated": truncated,
                "error": None,
            }
    except Exception as exc:
        elapsed_ms = int(round((time.perf_counter() - start) * 1000))
        return {
            "url": url,
            "final_url": url,
            "status_code": None,
            "response_ms": elapsed_ms,
            "headers": {},
            "content_type": None,
            "text": "",
            "byte_size": 0,
            "truncated": False,
            "error": f"{type(exc).__name__}: {exc}",
        }


async def audit_url(
    raw_url: str,
    client: httpx.AsyncClient,
    include_pqc_tls: bool = True,
    timeout_seconds: float = 15.0,
    allow_private: bool = False,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
) -> dict[str, Any]:
    """Run a complete GEO/AEO, llms.txt, robots.txt & TLS/PQC audit for one URL."""
    audited_at = datetime.now(tz=timezone.utc).isoformat()
    errors: list[str] = []

    try:
        normalized_url, domain, origin, port = normalize_url(raw_url)
        if not allow_private:
            await asyncio.to_thread(validate_public_hostname, normalized_url, resolver)
    except ValueError as exc:
        return {
            "url": raw_url,
            "final_url": raw_url,
            "domain": "",
            "audited_at": audited_at,
            "ai_readiness_score": 0,
            "grade": "F",
            "score_breakdown": {
                "llms_txt": 0,
                "ai_crawlers": 0,
                "structured_data": 0,
                "content_rag": 0,
                "security_tls": 0,
            },
            "has_llms_txt": False,
            "has_llms_full_txt": False,
            "ai_bots_allowed_count": 0,
            "ai_bots_blocked_count": 0,
            "schema_types": [],
            "pqc_tls_ready": False if include_pqc_tls else None,
            "cert_days_remaining": None,
            "http_status": None,
            "response_ms": None,
            "js_shell_warning": False,
            "homepage": {"error": str(exc)},
            "structured_data": {"schema_types": [], "jsonld_block_count": 0, "invalid_jsonld_blocks": 0},
            "llms_txt": {"present": False, "error": str(exc)},
            "llms_full_txt": {"present": False, "error": str(exc)},
            "robots_txt": {"present": False, "error": str(exc)},
            "security_tls": {"audited": False, "error": str(exc)},
            "recommendations": [],
            "errors": [str(exc)],
        }

    # 1. Fetch homepage first to capture redirects, headers, HTML, and final origin.
    home_resp = await _fetch_text_capped(client, normalized_url, MAX_HTML_BYTES)
    if home_resp["error"]:
        errors.append(f"homepage: {home_resp['error']}")

    final_url = home_resp["final_url"] or normalized_url
    resolved_origin_info = _extract_origin_and_host(final_url)
    if resolved_origin_info and not home_resp["error"]:
        final_scheme, final_origin, final_host, final_port = resolved_origin_info
    else:
        final_scheme = "https" if normalized_url.startswith("https://") else "http"
        final_origin = origin
        final_host = domain
        final_port = port

    homepage_info, structured_data = analyze_homepage_html(
        html=home_resp["text"],
        status_code=home_resp["status_code"],
        response_ms=home_resp["response_ms"],
        final_url=final_url,
        headers=home_resp["headers"],
        html_bytes=home_resp["byte_size"],
    )
    homepage_info["error"] = home_resp["error"]

    # 2. Fetch /llms.txt, /llms-full.txt, /robots.txt, and TLS/PQC probe concurrently.
    llms_url = f"{final_origin}/llms.txt"
    llms_full_url = f"{final_origin}/llms-full.txt"
    robots_url = f"{final_origin}/robots.txt"

    https_enabled = final_scheme == "https"

    tasks: list[Awaitable[Any]] = [
        _fetch_text_capped(client, llms_url, MAX_LLMS_BYTES),
        _fetch_text_capped(client, llms_full_url, MAX_LLMS_BYTES),
        _fetch_text_capped(client, robots_url, MAX_ROBOTS_BYTES),
    ]
    if include_pqc_tls and https_enabled:
        if not allow_private:
            try:
                await asyncio.to_thread(validate_public_hostname, final_host, resolver)
            except ValueError as exc:
                errors.append(f"tls_ssrf_blocked: {exc}")
                include_pqc_tls_effective = False
            else:
                include_pqc_tls_effective = True
        else:
            include_pqc_tls_effective = True
        if include_pqc_tls_effective:
            tasks.append(
                asyncio.to_thread(
                    probe_tls_and_cert,
                    final_host,
                    final_port,
                    min(float(timeout_seconds), 10.0),
                )
            )
    else:
        include_pqc_tls_effective = False

    gathered = await asyncio.gather(*tasks, return_exceptions=True)
    llms_raw, llms_full_raw, robots_raw = gathered[0], gathered[1], gathered[2]

    if isinstance(llms_raw, Exception):
        llms_raw = {"status_code": None, "content_type": None, "text": "", "byte_size": 0, "truncated": False, "error": str(llms_raw)}
    if isinstance(llms_full_raw, Exception):
        llms_full_raw = {"status_code": None, "content_type": None, "text": "", "byte_size": 0, "truncated": False, "error": str(llms_full_raw)}
    if isinstance(robots_raw, Exception):
        robots_raw = {"status_code": None, "content_type": None, "text": "", "byte_size": 0, "truncated": False, "error": str(robots_raw)}

    llms_txt = analyze_llms_response(
        url=llms_url,
        status_code=llms_raw["status_code"],
        content_type=llms_raw["content_type"],
        body=llms_raw["text"],
        byte_size=llms_raw["byte_size"],
        truncated=llms_raw["truncated"],
        error=llms_raw["error"],
    )
    llms_full_txt = analyze_llms_response(
        url=llms_full_url,
        status_code=llms_full_raw["status_code"],
        content_type=llms_full_raw["content_type"],
        body=llms_full_raw["text"],
        byte_size=llms_full_raw["byte_size"],
        truncated=llms_full_raw["truncated"],
        error=llms_full_raw["error"],
    )
    robots_txt = parse_robots_txt(
        body=robots_raw["text"],
        url=robots_url,
        status_code=robots_raw["status_code"],
        content_type=robots_raw["content_type"],
        error=robots_raw["error"],
    )

    hsts_header = home_resp["headers"].get("strict-transport-security")
    hsts_max_age: int | None = None
    if hsts_header:
        m_age = _HSTS_MAX_AGE_RE.search(hsts_header)
        if m_age:
            hsts_max_age = int(m_age.group(1))

    if include_pqc_tls_effective and https_enabled:
        tls_probe_res = gathered[3]
        if isinstance(tls_probe_res, Exception):
            errors.append(f"tls_probe: {tls_probe_res}")
            security_tls = {
                "audited": True,
                "https_enabled": True,
                "hsts_present": bool(hsts_header),
                "hsts_header": hsts_header,
                "hsts_max_age": hsts_max_age,
                "tls_protocol": None,
                "tls_cipher": None,
                "pqc_tls_ready": False,
                "pqc_selected_group": None,
                "pqc_posture": "UNKNOWN",
                "cert_verified": None,
                "cert_days_remaining": None,
                "error": str(tls_probe_res),
            }
        else:
            security_tls = {
                **tls_probe_res,
                "https_enabled": True,
                "hsts_present": bool(hsts_header),
                "hsts_header": hsts_header,
                "hsts_max_age": hsts_max_age,
            }
            if tls_probe_res.get("error"):
                errors.append(f"tls_probe: {tls_probe_res['error']}")
    else:
        security_tls = {
            "audited": False,
            "https_enabled": https_enabled,
            "hsts_present": bool(hsts_header),
            "hsts_header": hsts_header,
            "hsts_max_age": hsts_max_age,
            "tls_protocol": None,
            "tls_cipher": None,
            "pqc_tls_ready": False if (include_pqc_tls and not https_enabled) else None,
            "pqc_selected_group": None,
            "pqc_posture": "NO_HTTPS" if (include_pqc_tls and not https_enabled) else "SKIPPED",
            "cert_verified": None,
            "cert_days_remaining": None,
            "error": None,
        }

    score, grade, breakdown, recommendations = compute_ai_readiness_score(
        homepage=homepage_info,
        structured_data=structured_data,
        llms_txt=llms_txt,
        llms_full_txt=llms_full_txt,
        robots_txt=robots_txt,
        security_tls=security_tls,
        include_pqc_tls=include_pqc_tls,
    )

    return {
        "url": normalized_url,
        "final_url": final_url,
        "domain": final_host,
        "audited_at": audited_at,
        "ai_readiness_score": score,
        "grade": grade,
        "score_breakdown": breakdown,
        "has_llms_txt": bool(llms_txt["present"]),
        "has_llms_full_txt": bool(llms_full_txt["present"]),
        "ai_bots_allowed_count": int(robots_txt["ai_bots_allowed_count"]),
        "ai_bots_blocked_count": int(robots_txt["ai_bots_blocked_count"]),
        "schema_types": structured_data["schema_types"],
        "pqc_tls_ready": security_tls.get("pqc_tls_ready"),
        "cert_days_remaining": security_tls.get("cert_days_remaining"),
        "http_status": homepage_info["status_code"],
        "response_ms": homepage_info["response_ms"],
        "js_shell_warning": homepage_info["js_shell_warning"],
        "homepage": homepage_info,
        "structured_data": structured_data,
        "llms_txt": llms_txt,
        "llms_full_txt": llms_full_txt,
        "robots_txt": robots_txt,
        "security_tls": security_tls,
        "recommendations": recommendations,
        "errors": errors,
    }


async def audit_host_async(
    raw_host: str,
    *,
    include_pqc_tls: bool = True,
    timeout_seconds: float = 15.0,
    allow_private: bool = False,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
) -> dict[str, Any]:
    """Validate and audit a single hostname or URL with strict SSRF protection."""
    clean_host = await asyncio.to_thread(
        validate_target_hostname,
        raw_host,
        allow_private=allow_private,
        resolver=resolver,
    )
    target_url = raw_host.strip() if re.match(r"^https?://", raw_host.strip(), re.IGNORECASE) else f"https://{clean_host}"
    timeout = httpx.Timeout(timeout_seconds, connect=min(timeout_seconds, 8.0))
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,text/plain,text/markdown;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }
    ssrf_hook = make_ssrf_guard_hook(allow_private=allow_private, resolver=resolver)
    async with httpx.AsyncClient(
        follow_redirects=True,
        max_redirects=5,
        timeout=timeout,
        headers=headers,
        event_hooks={"request": [ssrf_hook]},
    ) as client:
        record = await audit_url(
            raw_url=target_url,
            client=client,
            include_pqc_tls=include_pqc_tls,
            timeout_seconds=timeout_seconds,
            allow_private=allow_private,
            resolver=resolver,
        )
    record["requested_host"] = clean_host
    return record


async def audit_urls(
    urls: list[str],
    include_pqc_tls: bool = True,
    concurrency: int = 5,
    timeout_seconds: float = 15.0,
    on_result: Callable[[dict[str, Any]], Awaitable[bool | None]] | None = None,
    allow_private: bool = False,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
) -> list[dict[str, Any]]:
    """Audit a batch of URLs concurrently with bounded memory, SSRF guard & pooling.

    If `on_result` is supplied, it is awaited for each completed audit record.
    Returning `False` from `on_result` cleanly stops dispatching remaining URLs.
    """
    max_conc = max(1, min(20, int(concurrency)))
    timeout = httpx.Timeout(timeout_seconds, connect=min(timeout_seconds, 10.0))
    limits = httpx.Limits(
        max_connections=max_conc * 4,
        max_keepalive_connections=max_conc * 2,
    )
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,text/plain,text/markdown;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }
    ssrf_hook = make_ssrf_guard_hook(allow_private=allow_private, resolver=resolver)

    results: list[dict[str, Any]] = []
    stop_event = asyncio.Event()
    queue: asyncio.Queue[tuple[int, str]] = asyncio.Queue()
    for idx, u in enumerate(urls):
        queue.put_nowait((idx, u))

    indexed_results: dict[int, dict[str, Any]] = {}

    async with httpx.AsyncClient(
        follow_redirects=True,
        max_redirects=6,
        timeout=timeout,
        limits=limits,
        headers=headers,
        event_hooks={"request": [ssrf_hook]},
    ) as client:

        async def worker() -> None:
            while not stop_event.is_set():
                try:
                    idx, target_url = queue.get_nowait()
                except asyncio.QueueEmpty:
                    return
                try:
                    record = await audit_url(
                        raw_url=target_url,
                        client=client,
                        include_pqc_tls=include_pqc_tls,
                        timeout_seconds=timeout_seconds,
                        allow_private=allow_private,
                        resolver=resolver,
                    )
                    if on_result is not None:
                        keep_going = await on_result(record)
                        if keep_going is False:
                            stop_event.set()
                    else:
                        indexed_results[idx] = record
                finally:
                    queue.task_done()

        workers = [asyncio.create_task(worker()) for _ in range(min(max_conc, max(1, len(urls))))]
        await asyncio.gather(*workers)

    if on_result is None:
        results = [indexed_results[i] for i in sorted(indexed_results)]
    return results


def _cli_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 auditor.py",
        description="AI Search Readiness, GEO/AEO, llms.txt & TLS/PQC Bulk Auditor CLI",
    )
    parser.add_argument("urls", nargs="+", help="One or more URLs or domains to audit")
    parser.add_argument(
        "--no-pqc-tls",
        action="store_true",
        help="Disable TLS 1.3 Post-Quantum ML-KEM & leaf certificate probing",
    )
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow private/RFC1918/loopback targets for local VPC auditing",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=5,
        help="Concurrent domain audits (1-20, default: 5)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Per-request timeout in seconds (5-30, default: 15)",
    )
    parser.add_argument(
        "--compact",
        action="store_true",
        help="Output compact single-line JSON instead of pretty-printed JSON",
    )
    args = parser.parse_args(argv)

    results = asyncio.run(
        audit_urls(
            urls=args.urls,
            include_pqc_tls=not args.no_pqc_tls,
            concurrency=args.concurrency,
            timeout_seconds=args.timeout,
            allow_private=args.allow_private,
        )
    )
    indent = None if args.compact else 2
    print(json.dumps(results, indent=indent, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(_cli_main())
