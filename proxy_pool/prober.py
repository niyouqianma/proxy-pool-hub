from __future__ import annotations

import asyncio
import base64
import gzip
import ipaddress
import json
import re
import socket
import ssl
import struct
import time
import urllib.request
from typing import Any, Callable, Optional
from urllib.parse import urljoin, urlparse

from .models import ENCRYPTED_PROTOCOLS, AppSettings, ProbeResult, compute_sent_cn_status, normalize_region_code

_GOOGLE_GL_RE = re.compile(r'(?:\\?"GL\\?")\s*:\s*(?:\\?"([A-Z]{2})\\?")')
_META_CC_RE = re.compile(r'(?:\\?"country_code\\?")\s*:\s*(?:\\?"([A-Z]{2})\\?")')

_YOUTUBE_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
_YOUTUBE_COOKIE = (
    "CONSENT=YES+cb.20230531-07-p0.en+FX+000; "
    "SOCS=CAISHAgBEhJnd3NfMjAyMzA4MTAtMF9SQzIaAmVuIAEaBgiA_LyaBg"
)
_INSTAGRAM_UA = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1"
)


def parse_google_gl(html_text: str) -> Optional[str]:
    if not html_text:
        return None
    m = _GOOGLE_GL_RE.search(html_text)
    return normalize_region_code(m.group(1)) if m else None


_META_JSON_SCRIPT_RE = re.compile(
    r'<script[^>]*type=["\']application/json["\'][^>]*>(.*?)</script>',
    re.IGNORECASE | re.DOTALL,
)
_META_SCOPE_HINTS = (
    "PolarisViewer", "XIGSharedData", "RelayPrefetchedStreamCache",
    "language_code", "locale", "viewer",
)


def parse_meta_country_code(html_text: str) -> Optional[str]:
    if not html_text:
        return None
    # Prefer embedded JSON scripts containing viewer/locale hints to avoid stray matches
    for m_script in _META_JSON_SCRIPT_RE.finditer(html_text):
        chunk = m_script.group(1)
        if any(h in chunk for h in _META_SCOPE_HINTS):
            m = _META_CC_RE.search(chunk)
            if m:
                code = normalize_region_code(m.group(1))
                if code:
                    return code
    # Secondary: look inside any embedded JSON script block
    for m_script in _META_JSON_SCRIPT_RE.finditer(html_text):
        m = _META_CC_RE.search(m_script.group(1))
        if m:
            code = normalize_region_code(m.group(1))
            if code:
                return code
    # Fallback: full HTML scan
    m = _META_CC_RE.search(html_text)
    return normalize_region_code(m.group(1)) if m else None


def _is_transient_error(err: Any) -> bool:
    if isinstance(err, (asyncio.TimeoutError, TimeoutError, ssl.SSLError, ConnectionResetError, asyncio.IncompleteReadError, BrokenPipeError)):
        return True
    s = str(err or "").lower()
    return any(tok in s for tok in ("timeout", "unexpected eof", "connection reset", "broken pipe", "eof occurred", "sslerror", "incomplete"))

_DATACENTER_KEYWORDS = (
    "amazon", "aws", "google cloud", "google llc", "microsoft", "azure",
    "digitalocean", "linode", "akamai connected", "vultr", "hetzner",
    "ovh", "oracle", "alibaba", "aliyun", "tencent", "huawei cloud",
    "choopa", "contabo", "scaleway", "hostinger", "leaseweb", "datacamp",
    "m247", "packethub", "clouvider", "cloudflare", "fastly", "upcloud",
    "kamatera", "ionos", "godaddy", "rackspace", "server", "hosting",
    "datacenter", "data center", "vps", "cloud",
)

_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def _is_valid_ip(value: str) -> bool:
    """Accept any IPv4 or IPv6 literal (dual-check may observe an IPv6 exit)."""
    try:
        ipaddress.ip_address((value or "").strip())
        return True
    except ValueError:
        return False


def fetch_local_public_ip(timeout: float = 4.0) -> Optional[str]:
    """Race multiple endpoints concurrently and return the first valid public IPv4."""
    from concurrent.futures import ThreadPoolExecutor, as_completed

    urls = (
        "https://myip.ipip.net/ip",
        "http://ip-api.com/json/?fields=query",
        "https://api.ipify.org?format=json",
    )

    def _fetch_one(url: str) -> Optional[str]:
        req = urllib.request.Request(url, headers={"User-Agent": "ResidentialProxyPool/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            text = resp.read().decode("utf-8", "replace").strip()
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                ip = data.get("ip") or data.get("query")
                if isinstance(ip, str) and _IP_RE.fullmatch(ip.strip()):
                    return ip.strip()
        except Exception:
            pass
        m = _IP_RE.search(text)
        return m.group(1) if m else None

    ex = ThreadPoolExecutor(max_workers=len(urls))
    try:
        futs = [ex.submit(_fetch_one, u) for u in urls]
        for fut in as_completed(futs, timeout=timeout + 0.5):
            try:
                ip = fut.result()
                if ip:
                    return ip
            except Exception:
                continue
    except Exception:
        pass
    finally:
        ex.shutdown(wait=False, cancel_futures=True)
    return None


def classify_residential_type(
    is_hosting: Optional[bool],
    is_mobile: Optional[bool],
    org: str = "",
    isp: str = "",
) -> str:
    if is_mobile:
        return "mobile"
    if is_hosting:
        return "datacenter"
    combined = f"{org} {isp}".lower()
    if any(kw in combined for kw in _DATACENTER_KEYWORDS):
        return "datacenter"
    if is_hosting is False and (org or isp):
        return "isp"
    return "unknown"


def _decode_chunked(body: bytes) -> bytes:
    out = bytearray()
    pos = 0
    length = len(body)
    while pos < length:
        end = body.find(b"\r\n", pos)
        if end == -1:
            break
        size_line = body[pos:end].split(b";", 1)[0].strip()
        if not size_line:
            break
        try:
            size = int(size_line, 16)
        except ValueError:
            break
        if size == 0:
            break
        pos = end + 2
        out.extend(body[pos : pos + size])
        pos += size + 2
    return bytes(out)


async def _safe_close_writer(writer: Optional[asyncio.StreamWriter], timeout: float = 1.0) -> None:
    """Close a StreamWriter without hanging forever on stalled TLS close_notify handshakes."""
    if writer is None:
        return
    try:
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), timeout=timeout)
    except Exception:
        try:
            transport = writer.transport
            if transport is not None:
                transport.abort()
        except Exception:
            pass


async def _read_http_response(
    reader: asyncio.StreamReader, timeout: float
) -> tuple[int, dict[str, str], bytes]:
    deadline = time.monotonic() + max(0.5, float(timeout))

    def _rem() -> float:
        r = deadline - time.monotonic()
        if r <= 0:
            raise asyncio.TimeoutError("response deadline exceeded")
        return r

    raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=_rem())
    head_text = raw_head.decode("iso-8859-1", errors="replace")
    lines = head_text.split("\r\n")
    if not lines:
        raise ValueError("empty HTTP response")
    parts = lines[0].split(" ", 2)
    status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    headers: dict[str, str] = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    body = bytearray()
    if "content-length" in headers and headers["content-length"].isdigit():
        target_len = min(int(headers["content-length"]), 65536)
        if target_len > 0:
            body.extend(await asyncio.wait_for(reader.readexactly(target_len), timeout=_rem()))
    else:
        while len(body) < 65536:
            try:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=_rem())
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            body.extend(chunk)
    raw_body = bytes(body)
    if "chunked" in headers.get("transfer-encoding", "").lower():
        raw_body = _decode_chunked(raw_body)
    return status, headers, raw_body


def _parse_probe_json(
    body: bytes, local_ip: Optional[str]
) -> tuple[Optional[str], str, Optional[dict[str, Any]]]:
    text = body.decode("utf-8", errors="replace").strip()
    if not text:
        return None, "unknown", None

    # Cloudflare /cdn-cgi/trace key=value format
    if "ip=" in text and ("\nfl=" in text or text.startswith("fl=") or "\nh=" in text):
        kv: dict[str, str] = {}
        for line in text.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                kv[k.strip()] = v.strip()
        ip_val = kv.get("ip", "").strip()
        if _is_valid_ip(ip_val):
            return ip_val, "unknown", None

    try:
        data = json.loads(text)
    except Exception:
        m = _IP_RE.search(text)
        return (m.group(1) if m else None), "unknown", None

    if not isinstance(data, dict):
        return None, "unknown", None

    # ip-api.com format
    if data.get("status") == "success" and data.get("query"):
        exit_ip = str(data["query"]).strip()
        is_hosting = bool(data.get("hosting")) if "hosting" in data else None
        is_mobile = bool(data.get("mobile")) if "mobile" in data else None
        is_proxy_flag = bool(data.get("proxy")) if "proxy" in data else None
        org = str(data.get("org") or "").strip() or None
        isp = str(data.get("isp") or "").strip() or None
        rtype = classify_residential_type(is_hosting, is_mobile, org or "", isp or "")
        geo = {
            "country_code": str(data.get("countryCode") or "").upper() or None,
            "country_name": str(data.get("country") or "").strip() or None,
            "region": str(data.get("regionName") or "").strip() or None,
            "city": str(data.get("city") or "").strip() or None,
            "asn": str(data.get("as") or "").strip() or None,
            "org": org,
            "isp": isp,
            "is_hosting": int(is_hosting) if is_hosting is not None else None,
            "is_mobile": int(is_mobile) if is_mobile is not None else None,
            "is_proxy_flag": int(is_proxy_flag) if is_proxy_flag is not None else None,
            "residential_type": rtype,
        }
        return exit_ip, "unknown", geo

    # httpbin /get format
    origin = str(data.get("origin") or "").strip()
    headers_raw = data.get("headers") or {}
    headers_l = {str(k).lower(): str(v) for k, v in headers_raw.items()} if isinstance(headers_raw, dict) else {}

    exit_ip = None
    if origin:
        for cand in origin.split(","):
            cand = cand.strip()
            if cand and _is_valid_ip(cand):
                exit_ip = cand
                break
    elif data.get("ip"):
        cand = str(data["ip"]).strip()
        if _is_valid_ip(cand):
            exit_ip = cand

    anonymity = "unknown"
    if exit_ip:
        xff = headers_l.get("x-forwarded-for", "")
        via = headers_l.get("via", "")
        proxy_conn = headers_l.get("proxy-connection", "")
        client_ip = headers_l.get("x-real-ip", "")
        has_local = bool(local_ip) and (
            local_ip in origin or local_ip in xff or local_ip in client_ip
        )
        if has_local:
            anonymity = "transparent"
        elif via or proxy_conn or ("," in origin):
            anonymity = "anonymous"
        else:
            anonymity = "elite"

    return exit_ip, anonymity, None


async def _socks5_handshake(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    target_host: str,
    target_port: int,
    username: Optional[str],
    password: Optional[str],
    timeout: float,
) -> None:
    if username and password:
        writer.write(b"\x05\x02\x00\x02")
    else:
        writer.write(b"\x05\x01\x00")
    await writer.drain()
    resp = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
    if resp[0] != 0x05:
        raise ConnectionError("SOCKS5 invalid greeting")
    method = resp[1]
    if method == 0x02:
        u = (username or "").encode("utf-8")
        p = (password or "").encode("utf-8")
        writer.write(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
        await writer.drain()
        auth_resp = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
        if auth_resp[1] != 0x00:
            raise ConnectionError("SOCKS5 auth failed")
    elif method != 0x00:
        raise ConnectionError(f"SOCKS5 unsupported auth method: {method}")

    host_b = target_host.encode("ascii")
    req = b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + struct.pack("!H", target_port)
    writer.write(req)
    await writer.drain()
    rep = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
    if rep[0] != 0x05 or rep[1] != 0x00:
        raise ConnectionError(f"SOCKS5 connect rejected: {rep[1]}")
    atyp = rep[3]
    if atyp == 0x01:
        await asyncio.wait_for(reader.readexactly(4 + 2), timeout=timeout)
    elif atyp == 0x03:
        ln = (await asyncio.wait_for(reader.readexactly(1), timeout=timeout))[0]
        await asyncio.wait_for(reader.readexactly(ln + 2), timeout=timeout)
    elif atyp == 0x04:
        await asyncio.wait_for(reader.readexactly(16 + 2), timeout=timeout)


async def _socks4_handshake(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    target_ip: str,
    target_port: int,
    timeout: float,
) -> None:
    req = b"\x04\x01" + struct.pack("!H", target_port) + socket.inet_aton(target_ip) + b"\x00"
    writer.write(req)
    await writer.drain()
    rep = await asyncio.wait_for(reader.readexactly(8), timeout=timeout)
    if rep[0] != 0x00 or rep[1] != 0x5A:
        raise ConnectionError(f"SOCKS4 connect rejected: {rep[1]}")


async def _probe_via_url(
    proxy: dict[str, Any],
    url: str,
    target_ip_cache: dict[str, str],
    settings: AppSettings,
    local_ip: Optional[str],
) -> ProbeResult:
    parsed = urlparse(url)
    target_host = parsed.hostname or "httpbin.org"
    target_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    proto = proxy["protocol"]
    pid = int(proxy["id"])
    if proto in ENCRYPTED_PROTOCOLS:
        bport = int(proxy.get("bridge_port") or 0)
        if bport <= 0:
            return ProbeResult(proxy_id=pid, ok=False, error="mihomo bridge not ready")
        proto = "http"
        host = "127.0.0.1"
        port = bport
        username = None
        password = None
    else:
        host = proxy["host"]
        port = int(proxy["port"])
        username = proxy.get("username")
        password = proxy.get("password")

    writer: Optional[asyncio.StreamWriter] = None
    t0 = time.perf_counter()
    try:
        ssl_ctx = None
        if proto == "https":
            ssl_ctx = ssl.create_default_context()
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE

        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ssl_ctx),
            timeout=settings.connect_timeout_seconds,
        )

        if proto in ("http", "https"):
            auth_hdr = ""
            if username and password:
                tok = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
                auth_hdr = f"Proxy-Authorization: Basic {tok}\r\n"
            req = (
                f"GET {url} HTTP/1.1\r\n"
                f"Host: {target_host}\r\n"
                f"User-Agent: ResidentialProxyPool/1.0\r\n"
                f"Accept: application/json\r\n"
                f"{auth_hdr}"
                f"Connection: close\r\n\r\n"
            )
            writer.write(req.encode("latin-1"))
            await asyncio.wait_for(writer.drain(), timeout=settings.connect_timeout_seconds)
        elif proto == "socks5":
            await _socks5_handshake(
                reader, writer, target_host, target_port, username, password, settings.connect_timeout_seconds
            )
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {target_host}\r\n"
                f"User-Agent: ResidentialProxyPool/1.0\r\n"
                f"Accept: application/json\r\n"
                f"Connection: close\r\n\r\n"
            )
            writer.write(req.encode("latin-1"))
            await asyncio.wait_for(writer.drain(), timeout=settings.connect_timeout_seconds)
        elif proto == "socks4":
            tip = target_ip_cache.get(target_host)
            if not tip:
                tip = await asyncio.get_running_loop().run_in_executor(
                    None, socket.gethostbyname, target_host
                )
                target_ip_cache[target_host] = tip
            await _socks4_handshake(reader, writer, tip, target_port, settings.connect_timeout_seconds)
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {target_host}\r\n"
                f"User-Agent: ResidentialProxyPool/1.0\r\n"
                f"Accept: application/json\r\n"
                f"Connection: close\r\n\r\n"
            )
            writer.write(req.encode("latin-1"))
            await asyncio.wait_for(writer.drain(), timeout=settings.connect_timeout_seconds)
        else:
            return ProbeResult(proxy_id=pid, ok=False, error=f"unsupported protocol: {proto}")

        status, _hdrs, body = await _read_http_response(reader, settings.timeout_seconds)
        latency_ms = max(1, int((time.perf_counter() - t0) * 1000))
        if status != 200:
            return ProbeResult(proxy_id=pid, ok=False, latency_ms=latency_ms, error=f"HTTP {status}")

        exit_ip, anonymity, geo = _parse_probe_json(body, local_ip)
        if not exit_ip:
            return ProbeResult(proxy_id=pid, ok=False, latency_ms=latency_ms, error="no exit ip in response")
        return ProbeResult(
            proxy_id=pid,
            ok=True,
            latency_ms=latency_ms,
            exit_ip=exit_ip,
            anonymity=anonymity,
            geo=geo,
        )
    except asyncio.TimeoutError:
        return ProbeResult(proxy_id=pid, ok=False, error="timeout")
    except Exception as exc:
        return ProbeResult(proxy_id=pid, ok=False, error=f"{type(exc).__name__}: {str(exc)[:100]}")
    finally:
        await _safe_close_writer(writer)


async def _probe_https_tunnel(
    proxy: dict[str, Any],
    url: str,
    target_ip_cache: dict[str, str],
    settings: AppSettings,
    local_ip: Optional[str],
) -> ProbeResult:
    """Stage 2: Open a real CONNECT/SOCKS tunnel and perform strict TLS verification against target HTTPS URL."""
    parsed = urlparse(url)
    target_host = parsed.hostname or "www.cloudflare.com"
    target_port = parsed.port or 443
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    proto = proxy["protocol"]
    pid = int(proxy["id"])
    if proto in ENCRYPTED_PROTOCOLS:
        bport = int(proxy.get("bridge_port") or 0)
        if bport <= 0:
            return ProbeResult(proxy_id=pid, ok=False, error="mihomo bridge not ready")
        proto, host, port, username, password = "http", "127.0.0.1", bport, None, None
    else:
        host = proxy["host"]
        port = int(proxy["port"])
        username = proxy.get("username")
        password = proxy.get("password")

    writer: Optional[asyncio.StreamWriter] = None
    t0 = time.perf_counter()
    try:
        proxy_ssl_ctx = None
        if proto == "https":
            proxy_ssl_ctx = ssl.create_default_context()
            proxy_ssl_ctx.check_hostname = False
            proxy_ssl_ctx.verify_mode = ssl.CERT_NONE

        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=proxy_ssl_ctx),
            timeout=settings.connect_timeout_seconds,
        )

        if proto in ("http", "https"):
            auth_hdr = ""
            if username and password:
                tok = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
                auth_hdr = f"Proxy-Authorization: Basic {tok}\r\n"
            req = (
                f"CONNECT {target_host}:{target_port} HTTP/1.1\r\n"
                f"Host: {target_host}:{target_port}\r\n"
                f"{auth_hdr}"
                f"Proxy-Connection: keep-alive\r\n\r\n"
            )
            writer.write(req.encode("latin-1"))
            await asyncio.wait_for(writer.drain(), timeout=settings.connect_timeout_seconds)
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=settings.connect_timeout_seconds)
            status_line = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
            parts = status_line.split(" ", 2)
            if len(parts) < 2 or not parts[1].startswith("2"):
                return ProbeResult(proxy_id=pid, ok=False, error=f"CONNECT rejected: {status_line[:50]}")
        elif proto == "socks5":
            await _socks5_handshake(
                reader, writer, target_host, target_port, username, password, settings.connect_timeout_seconds
            )
        elif proto == "socks4":
            tip = target_ip_cache.get(target_host)
            if not tip:
                tip = await asyncio.get_running_loop().run_in_executor(
                    None, socket.gethostbyname, target_host
                )
                target_ip_cache[target_host] = tip
            await _socks4_handshake(reader, writer, tip, target_port, settings.connect_timeout_seconds)
        else:
            return ProbeResult(proxy_id=pid, ok=False, error=f"unsupported protocol: {proto}")

        # Strict TLS verification on the tunneled target (blocks MITM/SSL-spoofing honeypots!)
        strict_ssl = ssl.create_default_context()
        await asyncio.wait_for(
            writer.start_tls(strict_ssl, server_hostname=target_host),
            timeout=settings.connect_timeout_seconds,
        )

        http_req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {target_host}\r\n"
            f"User-Agent: ResidentialProxyPool/1.0\r\n"
            f"Accept: */*\r\n"
            f"Connection: close\r\n\r\n"
        )
        writer.write(http_req.encode("latin-1"))
        await asyncio.wait_for(writer.drain(), timeout=settings.connect_timeout_seconds)

        status, _hdrs, body = await _read_http_response(reader, settings.timeout_seconds)
        latency_ms = max(1, int((time.perf_counter() - t0) * 1000))
        if status != 200:
            return ProbeResult(proxy_id=pid, ok=False, latency_ms=latency_ms, error=f"HTTPS {status}")

        exit_ip, _anon, _geo = _parse_probe_json(body, local_ip)
        if not exit_ip:
            return ProbeResult(proxy_id=pid, ok=False, latency_ms=latency_ms, error="HTTPS no exit ip")
        return ProbeResult(proxy_id=pid, ok=True, latency_ms=latency_ms, exit_ip=exit_ip)
    except ssl.SSLError as exc:
        return ProbeResult(proxy_id=pid, ok=False, error=f"TLS/MITM error: {str(exc)[:80]}")
    except asyncio.TimeoutError:
        return ProbeResult(proxy_id=pid, ok=False, error="HTTPS timeout")
    except Exception as exc:
        return ProbeResult(proxy_id=pid, ok=False, error=f"HTTPS {type(exc).__name__}: {str(exc)[:80]}")
    finally:
        await _safe_close_writer(writer)


async def _read_http_body_streaming(
    reader: asyncio.StreamReader,
    headers: dict[str, str],
    timeout: float,
    max_bytes: int = 524288,
    early_regex: Optional[re.Pattern[str]] = None,
) -> bytes:
    """Read HTTP response body (supporting Content-Length & chunked) with optional early regex stop."""
    deadline = time.monotonic() + max(0.5, float(timeout))
    is_chunked = "chunked" in headers.get("transfer-encoding", "").lower()
    is_gzip = "gzip" in headers.get("content-encoding", "").lower()
    cl_raw = headers.get("content-length", "")
    content_length = int(cl_raw) if cl_raw.isdigit() else None

    def _rem() -> float:
        r = deadline - time.monotonic()
        if r <= 0:
            raise asyncio.TimeoutError("response deadline exceeded")
        return r

    def _hit(buf: bytes) -> bool:
        if early_regex is None or is_gzip or not buf:
            return False
        # Only inspect a sliding tail + prefix window cheaply
        return early_regex.search(buf.decode("utf-8", errors="ignore")) is not None

    out = bytearray()
    if is_chunked:
        while len(out) < max_bytes:
            try:
                size_line = await asyncio.wait_for(reader.readline(), timeout=_rem())
            except asyncio.TimeoutError:
                break
            if not size_line:
                break
            sz_tok = size_line.split(b";", 1)[0].strip()
            if not sz_tok:
                continue
            try:
                chunk_len = int(sz_tok, 16)
            except ValueError:
                break
            if chunk_len <= 0:
                break
            read_left = min(chunk_len, max_bytes - len(out))
            while read_left > 0:
                step = min(16384, read_left)
                try:
                    data = await asyncio.wait_for(reader.readexactly(step), timeout=_rem())
                except asyncio.IncompleteReadError as exc:
                    if exc.partial:
                        out.extend(exc.partial)
                    return bytes(out)
                except asyncio.TimeoutError:
                    return bytes(out)
                out.extend(data)
                read_left -= len(data)
                if _hit(out):
                    return bytes(out)
            if chunk_len > max_bytes:
                break
            try:
                await asyncio.wait_for(reader.readexactly(2), timeout=_rem())
            except Exception:
                break
    else:
        target_max = min(content_length, max_bytes) if content_length is not None else max_bytes
        while len(out) < target_max:
            step = min(16384, target_max - len(out))
            try:
                chunk = await asyncio.wait_for(reader.read(step), timeout=_rem())
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            out.extend(chunk)
            if _hit(out):
                break

    raw_bytes = bytes(out)
    if is_gzip and raw_bytes:
        try:
            raw_bytes = gzip.decompress(raw_bytes)
        except Exception:
            pass
    return raw_bytes


async def _https_get_via_proxy(
    proxy: dict[str, Any],
    url: str,
    headers: dict[str, str],
    target_ip_cache: dict[str, str],
    connect_timeout: float = 6.0,
    read_timeout: float = 10.0,
    max_bytes: int = 524288,
    early_regex: Optional[re.Pattern[str]] = None,
    max_redirects: int = 2,
) -> tuple[int, dict[str, str], bytes]:
    """Perform a strict-TLS HTTPS GET through any pool proxy without forcing IPv4."""
    cur_url = url
    last_status = 0
    last_hdrs: dict[str, str] = {}
    last_body = b""

    for _hop in range(max_redirects + 1):
        parsed = urlparse(cur_url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError(f"unsupported redirect url: {cur_url[:80]}")
        target_host = parsed.hostname
        target_port = parsed.port or 443
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        proto = str(proxy["protocol"]).lower()
        if proto in ENCRYPTED_PROTOCOLS:
            bport = int(proxy.get("bridge_port") or 0)
            if bport <= 0:
                raise ConnectionError("mihomo bridge not ready")
            proto, host, port, username, password = "http", "127.0.0.1", bport, None, None
        else:
            host = str(proxy["host"])
            port = int(proxy["port"])
            username = proxy.get("username")
            password = proxy.get("password")

        writer: Optional[asyncio.StreamWriter] = None
        try:
            proxy_ssl_ctx = None
            if proto == "https":
                proxy_ssl_ctx = ssl.create_default_context()
                proxy_ssl_ctx.check_hostname = False
                proxy_ssl_ctx.verify_mode = ssl.CERT_NONE

            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=proxy_ssl_ctx),
                timeout=connect_timeout,
            )

            if proto in ("http", "https"):
                auth_hdr = ""
                if username and password:
                    tok = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
                    auth_hdr = f"Proxy-Authorization: Basic {tok}\r\n"
                req = (
                    f"CONNECT {target_host}:{target_port} HTTP/1.1\r\n"
                    f"Host: {target_host}:{target_port}\r\n"
                    f"{auth_hdr}"
                    f"Proxy-Connection: keep-alive\r\n\r\n"
                )
                writer.write(req.encode("latin-1"))
                await asyncio.wait_for(writer.drain(), timeout=connect_timeout)
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=connect_timeout)
                status_line = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
                parts = status_line.split(" ", 2)
                if len(parts) < 2 or not parts[1].startswith("2"):
                    raise ConnectionError(f"CONNECT rejected: {status_line[:50]}")
            elif proto == "socks5":
                # ATYP=0x03 passes domain name directly so IPv6-capable nodes exit natively
                await _socks5_handshake(
                    reader, writer, target_host, target_port, username, password, connect_timeout
                )
            elif proto == "socks4":
                tip = target_ip_cache.get(target_host)
                if not tip:
                    tip = await asyncio.get_running_loop().run_in_executor(
                        None, socket.gethostbyname, target_host
                    )
                    target_ip_cache[target_host] = tip
                await _socks4_handshake(reader, writer, tip, target_port, connect_timeout)
            else:
                raise ConnectionError(f"unsupported protocol: {proto}")

            strict_ssl = ssl.create_default_context()
            await asyncio.wait_for(
                writer.start_tls(strict_ssl, server_hostname=target_host),
                timeout=connect_timeout,
            )

            hdr_lines = [
                f"GET {path} HTTP/1.1\r\n",
                f"Host: {target_host}\r\n",
            ]
            has_enc = False
            for k, v in headers.items():
                if k.lower() == "accept-encoding":
                    has_enc = True
                hdr_lines.append(f"{k}: {v}\r\n")
            if not has_enc:
                hdr_lines.append("Accept-Encoding: identity\r\n")
            hdr_lines.append("Connection: close\r\n\r\n")
            writer.write("".join(hdr_lines).encode("latin-1", errors="ignore"))
            await asyncio.wait_for(writer.drain(), timeout=connect_timeout)

            raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=read_timeout)
            lines = raw_head.decode("iso-8859-1", errors="replace").split("\r\n")
            parts = lines[0].split(" ", 2) if lines else []
            last_status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
            last_hdrs = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    last_hdrs[k.strip().lower()] = v.strip()

            if last_status in (301, 302, 303, 307, 308) and last_hdrs.get("location"):
                nxt = urljoin(cur_url, last_hdrs["location"])
                if urlparse(nxt).scheme == "https" and _hop < max_redirects:
                    cur_url = nxt
                    continue

            last_body = await _read_http_body_streaming(
                reader,
                last_hdrs,
                timeout=read_timeout,
                max_bytes=max_bytes,
                early_regex=early_regex,
            )
            return last_status, last_hdrs, last_body
        finally:
            await _safe_close_writer(writer)

    return last_status, last_hdrs, last_body


async def _check_google_region(
    proxy: dict[str, Any],
    settings: AppSettings,
    target_ip_cache: dict[str, str],
    cancel_event: asyncio.Event,
) -> tuple[Optional[str], Optional[str]]:
    hdrs = {
        "User-Agent": _YOUTUBE_UA,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Cookie": _YOUTUBE_COOKIE,
    }
    conn_to = max(5.0, float(settings.connect_timeout_seconds))
    read_to = max(9.0, float(settings.timeout_seconds) + 3.0)
    last_err: Optional[str] = None
    attempts = (
        ("https://www.youtube.com/premium", True),
        ("https://www.youtube.com/", False),
    )
    for url, retry_transient in attempts:
        max_tries = 2 if retry_transient else 1
        for attempt_idx in range(max_tries):
            if cancel_event.is_set():
                return None, "cancelled"
            if attempt_idx > 0:
                await asyncio.sleep(1.0)
            try:
                status, _rh, body = await _https_get_via_proxy(
                    proxy, url, hdrs, target_ip_cache,
                    connect_timeout=conn_to,
                    read_timeout=read_to,
                    max_bytes=655360,
                    early_regex=_GOOGLE_GL_RE,
                )
                if status == 200 and body:
                    code = parse_google_gl(body.decode("utf-8", errors="ignore"))
                    if code:
                        return code, None
                    last_err = "GL field missing"
                    break
                last_err = f"HTTP {status}"
                if status not in (429, 502, 503, 504):
                    break
            except asyncio.TimeoutError:
                last_err = "timeout"
            except Exception as exc:
                last_err = f"{type(exc).__name__}: {str(exc)[:60]}"
                if not _is_transient_error(exc):
                    break
    return None, last_err


async def _check_meta_region(
    proxy: dict[str, Any],
    settings: AppSettings,
    target_ip_cache: dict[str, str],
    cancel_event: asyncio.Event,
) -> tuple[Optional[str], Optional[str]]:
    hdrs = {
        "User-Agent": _INSTAGRAM_UA,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }
    conn_to = max(5.0, float(settings.connect_timeout_seconds))
    read_to = max(9.0, float(settings.timeout_seconds) + 3.0)
    last_err: Optional[str] = None
    attempts = (
        ("https://www.instagram.com/accounts/signup/phone/", True),
        ("https://www.instagram.com/", False),
    )
    for url_idx, (url, retry_transient) in enumerate(attempts):
        if url_idx > 0 and not cancel_event.is_set():
            await asyncio.sleep(0.6)
        max_tries = 2 if retry_transient else 1
        for attempt_idx in range(max_tries):
            if cancel_event.is_set():
                return None, "cancelled"
            if attempt_idx > 0:
                await asyncio.sleep(1.0)
            try:
                status, _rh, body = await _https_get_via_proxy(
                    proxy, url, hdrs, target_ip_cache,
                    connect_timeout=conn_to,
                    read_timeout=read_to,
                    max_bytes=262144,
                    early_regex=_META_CC_RE,
                )
                if status == 200 and body:
                    code = parse_meta_country_code(body.decode("utf-8", errors="ignore"))
                    if code:
                        return code, None
                    last_err = "country_code missing"
                    break
                last_err = f"HTTP {status}"
                if status not in (429, 502, 503, 504):
                    break
            except asyncio.TimeoutError:
                last_err = "timeout"
            except Exception as exc:
                last_err = f"{type(exc).__name__}: {str(exc)[:60]}"
                if not _is_transient_error(exc):
                    break
    return None, last_err


async def check_sent_cn_for_proxy(
    proxy: dict[str, Any],
    settings: AppSettings,
    target_ip_cache: Optional[dict[str, str]] = None,
    cancel_event: Optional[asyncio.Event] = None,
    check_google: bool = True,
    check_meta: bool = True,
    existing_google: Optional[str] = None,
    existing_meta: Optional[str] = None,
) -> dict[str, Any]:
    cache = target_ip_cache if target_ip_cache is not None else {}
    cev = cancel_event if cancel_event is not None else asyncio.Event()
    pid = int(proxy["id"])

    async def _skip(val: Optional[str]) -> tuple[Optional[str], Optional[str]]:
        return normalize_region_code(val), None

    g_coro = _check_google_region(proxy, settings, cache, cev) if check_google else _skip(existing_google)
    m_coro = _check_meta_region(proxy, settings, cache, cev) if check_meta else _skip(existing_meta)
    (g_code, g_err), (m_code, m_err) = await asyncio.gather(g_coro, m_coro)
    return {
        "proxy_id": pid,
        "exit_ip": str(proxy.get("exit_ip") or "").strip() or None,
        "google_region": g_code,
        "meta_region": m_code,
        "google_error": g_err if not g_code else None,
        "meta_error": m_err if not m_code else None,
        "sent_cn": compute_sent_cn_status(g_code, m_code),
    }


def _pick_group_rep(members: list[dict[str, Any]], skip_id: Optional[int] = None) -> dict[str, Any]:
    pool = [m for m in members if int(m["id"]) != skip_id] if (skip_id is not None and len(members) > 1) else members
    return sorted(
        pool,
        key=lambda p: (
            0 if p.get("status") == "valid" else 1,
            0 if (p.get("bridge_port") or p.get("protocol") not in ENCRYPTED_PROTOCOLS) else 1,
            int(p.get("latency_ms") if p.get("latency_ms") is not None else 999999),
            int(p["id"]),
        ),
    )[0]


async def check_sent_cn_batch(
    proxies: list[dict[str, Any]],
    settings: AppSettings,
    cancel_event: asyncio.Event,
    concurrency: int = 8,
    on_batch_done: Optional[Callable[[list[dict[str, Any]], int, int], None]] = None,
    cached_by_ip: Optional[dict[str, dict[str, Any]]] = None,
    retry_unknown_pass: bool = True,
) -> list[dict[str, Any]]:
    total = len(proxies)
    if total == 0:
        return []
    eff_conc = min(max(1, int(concurrency)), max(1, int(settings.concurrency)))
    target_ip_cache: dict[str, str] = {}
    cached = cached_by_ip or {}

    # Group proxies sharing the same non-empty exit_ip so each unique IP is probed once
    groups: list[tuple[str, list[dict[str, Any]]]] = []
    by_ip: dict[str, list[dict[str, Any]]] = {}
    for p in proxies:
        ip = str(p.get("exit_ip") or "").strip()
        if ip:
            if ip not in by_ip:
                by_ip[ip] = []
                groups.append((ip, by_ip[ip]))
            by_ip[ip].append(p)
        else:
            groups.append(("", [p]))

    all_results: list[dict[str, Any]] = []
    pending_flush: list[dict[str, Any]] = []
    done = 0
    last_flush_ts = time.monotonic()
    flush_lock = asyncio.Lock()
    to_probe_groups: list[tuple[str, list[dict[str, Any]]]] = []

    def _expand_group_result(
        ip: str,
        members: list[dict[str, Any]],
        base_res: dict[str, Any],
        rep_id: Optional[int],
        from_cache: bool = False,
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for m in members:
            mid = int(m["id"])
            out.append({
                "proxy_id": mid,
                "exit_ip": ip or str(m.get("exit_ip") or "").strip() or None,
                "google_region": base_res.get("google_region"),
                "meta_region": base_res.get("meta_region"),
                "google_error": base_res.get("google_error"),
                "meta_error": base_res.get("meta_error"),
                "sent_cn": compute_sent_cn_status(base_res.get("google_region"), base_res.get("meta_region")),
                "from_cache": from_cache,
                "deduped": (not from_cache) and (rep_id is not None) and (mid != rep_id),
            })
        return out

    async def _flush_items(items: list[dict[str, Any]], force: bool = False) -> None:
        nonlocal done, last_flush_ts
        if not items:
            return
        async with flush_lock:
            done += len(items)
            all_results.extend(items)
            pending_flush.extend(items)
            now_m = time.monotonic()
            if on_batch_done and (
                force
                or done == len(items)
                or len(pending_flush) >= 5
                or (now_m - last_flush_ts) >= 0.5
                or done >= total
            ):
                chunk = list(pending_flush)
                pending_flush.clear()
                last_flush_ts = now_m
                on_batch_done(chunk, min(done, total), total)

    # Emit cached IP hits immediately with zero network requests
    cached_items: list[dict[str, Any]] = []
    for ip, members in groups:
        if ip and ip in cached:
            cached_items.extend(_expand_group_result(ip, members, cached[ip], rep_id=None, from_cache=True))
        else:
            to_probe_groups.append((ip, members))
    if cached_items:
        await _flush_items(cached_items, force=True)

    if not to_probe_groups or cancel_event.is_set():
        return all_results

    sem = asyncio.Semaphore(eff_conc)
    retry_candidates: list[tuple[str, list[dict[str, Any]], dict[str, Any], int]] = []
    retry_lock = asyncio.Lock()

    async def _probe_group(
        idx: int,
        ip: str,
        members: list[dict[str, Any]],
        use_sem: asyncio.Semaphore,
        skip_id: Optional[int] = None,
        prev_res: Optional[dict[str, Any]] = None,
        emit: bool = True,
    ) -> tuple[dict[str, Any], int]:
        rep = _pick_group_rep(members, skip_id=skip_id)
        rep_id = int(rep["id"])
        async with use_sem:
            if cancel_event.is_set():
                return (prev_res or {"google_region": None, "meta_region": None, "google_error": "cancelled", "meta_error": "cancelled", "sent_cn": "unknown"}), rep_id
            if idx > 0 and idx % eff_conc != 0:
                await asyncio.sleep(0.08 * (idx % eff_conc))
            ex_g = prev_res.get("google_region") if prev_res else None
            ex_m = prev_res.get("meta_region") if prev_res else None
            need_g = ex_g is None
            need_m = ex_m is None
            try:
                res = await asyncio.wait_for(
                    check_sent_cn_for_proxy(
                        rep,
                        settings,
                        target_ip_cache,
                        cancel_event,
                        check_google=need_g,
                        check_meta=need_m,
                        existing_google=ex_g,
                        existing_meta=ex_m,
                    ),
                    timeout=32.0,
                )
            except asyncio.TimeoutError:
                res = {
                    "proxy_id": rep_id,
                    "exit_ip": ip or None,
                    "google_region": ex_g,
                    "meta_region": ex_m,
                    "google_error": "total timeout" if need_g else None,
                    "meta_error": "total timeout" if need_m else None,
                    "sent_cn": compute_sent_cn_status(ex_g, ex_m),
                }
            except asyncio.CancelledError:
                raise

        if emit:
            expanded = _expand_group_result(ip, members, res, rep_id=rep_id, from_cache=False)
            await _flush_items(expanded)
            if retry_unknown_pass and res.get("sent_cn") == "unknown" and not cancel_event.is_set():
                async with retry_lock:
                    retry_candidates.append((ip, members, res, rep_id))
        return res, rep_id

    tasks = [
        asyncio.create_task(_probe_group(i, ip, members, sem, emit=True))
        for i, (ip, members) in enumerate(to_probe_groups)
    ]

    async def _watch_cancel() -> None:
        await cancel_event.wait()
        for t in tasks:
            if not t.done():
                t.cancel()

    watcher = asyncio.create_task(_watch_cancel())
    try:
        await asyncio.gather(*tasks, return_exceptions=True)
    finally:
        watcher.cancel()
        try:
            await watcher
        except (asyncio.CancelledError, Exception):
            pass

    if pending_flush and on_batch_done:
        chunk = list(pending_flush)
        pending_flush.clear()
        on_batch_done(chunk, min(done, total), total)

    # Pass 2: gently retry only the missing side(s) of unknown groups once after 1.5s
    if retry_unknown_pass and retry_candidates and not cancel_event.is_set():
        await asyncio.sleep(1.5)
        retry_sem = asyncio.Semaphore(min(4, eff_conc))

        async def _retry_one(i: int, ip: str, members: list[dict[str, Any]], prev_res: dict[str, Any], prev_rep_id: int) -> None:
            if cancel_event.is_set():
                return
            res2, rep2_id = await _probe_group(i, ip, members, retry_sem, skip_id=prev_rep_id, prev_res=prev_res, emit=False)
            if (res2.get("google_region") and not prev_res.get("google_region")) or (
                res2.get("meta_region") and not prev_res.get("meta_region")
            ):
                expanded = _expand_group_result(ip, members, res2, rep_id=rep2_id, from_cache=False)
                # Update all_results entries in place and emit fresh flush without double-counting done
                by_pid = {it["proxy_id"]: it for it in expanded}
                async with flush_lock:
                    for idx_r, old in enumerate(all_results):
                        if old["proxy_id"] in by_pid:
                            all_results[idx_r] = by_pid[old["proxy_id"]]
                    if on_batch_done:
                        on_batch_done(expanded, min(done, total), total)

        r_tasks = [
            asyncio.create_task(_retry_one(i, ip, members, prev_res, prev_rep_id))
            for i, (ip, members, prev_res, prev_rep_id) in enumerate(retry_candidates)
        ]
        r_watcher = asyncio.create_task(_watch_cancel())
        try:
            await asyncio.gather(*r_tasks, return_exceptions=True)
        finally:
            r_watcher.cancel()
            try:
                await r_watcher
            except (asyncio.CancelledError, Exception):
                pass

    return all_results


async def probe_batch(
    proxies: list[dict[str, Any]],
    settings: AppSettings,
    local_ip: Optional[str],
    cancel_event: asyncio.Event,
    on_batch_done: Optional[Callable[[list[ProbeResult], int, int], None]] = None,
    check_sent_cn: bool = False,
) -> list[ProbeResult]:
    total = len(proxies)
    if total == 0:
        return []
    sem = asyncio.Semaphore(settings.concurrency)
    target_ip_cache: dict[str, str] = {}
    all_results: list[ProbeResult] = []
    pending_flush: list[ProbeResult] = []
    done = 0
    last_flush_ts = time.monotonic()
    flush_lock = asyncio.Lock()

    per_proxy_cap = max(12.0, float(settings.timeout_seconds) * 2.5 + float(settings.connect_timeout_seconds))
    if check_sent_cn:
        per_proxy_cap = max(per_proxy_cap, 36.0)

    async def _probe_one(p: dict[str, Any]) -> ProbeResult:
        # Stage 1: anti-honeypot primary HTTP check (ip-api.com gives geo/ISP/hosting immediately!)
        res = await _probe_via_url(p, settings.probe_url, target_ip_cache, settings, local_ip)
        if (
            not res.ok
            and not cancel_event.is_set()
            and settings.fallback_probe_url
            and res.error
            and res.error in ("HTTP 429", "HTTP 503", "no exit ip in response")
        ):
            # Only fall back on rate-limit/503 — DO NOT mask 501 Gateway error from honeypots!
            res = await _probe_via_url(
                p, settings.fallback_probe_url, target_ip_cache, settings, local_ip
            )

        # Stage 2: strict-TLS HTTPS CONNECT verification (blocks MITM/fake HTTP-only honeypots!)
        if res.ok and settings.dual_check_enabled and settings.https_check_url and not cancel_event.is_set():
            res2 = await _probe_https_tunnel(
                p, settings.https_check_url, target_ip_cache, settings, local_ip
            )
            if not res2.ok:
                res = ProbeResult(
                    proxy_id=res.proxy_id,
                    ok=False,
                    latency_ms=res.latency_ms,
                    exit_ip=res.exit_ip,
                    error=f"dual-check {res2.error}",
                )
            else:
                # Prefer Stage 2 real HTTPS tunnel RTT & keep Stage 1 geo metadata
                res = ProbeResult(
                    proxy_id=res.proxy_id,
                    ok=True,
                    latency_ms=res2.latency_ms or res.latency_ms,
                    exit_ip=res2.exit_ip or res.exit_ip,
                    anonymity=res.anonymity,
                    geo=res.geo,
                )

        # Stage 3 (optional, non-fatal): anonymity header check via httpbin.org
        if (
            res.ok
            and settings.check_anonymity
            and settings.anonymity_check_url
            and res.anonymity == "unknown"
            and not cancel_event.is_set()
        ):
            res_anon = await _probe_via_url(
                p, settings.anonymity_check_url, target_ip_cache, settings, local_ip
            )
            if res_anon.ok and res_anon.anonymity != "unknown":
                res.anonymity = res_anon.anonymity

        # Stage 4 (optional, non-fatal): Google GL & Meta country_code "sent-to-CN" check
        if res.ok and check_sent_cn and not cancel_event.is_set():
            try:
                cn = await asyncio.wait_for(
                    check_sent_cn_for_proxy(p, settings, target_ip_cache, cancel_event),
                    timeout=20.0,
                )
                res.google_region = cn.get("google_region")
                res.meta_region = cn.get("meta_region")
                res.google_error = cn.get("google_error")
                res.meta_error = cn.get("meta_error")
                res.sent_cn_checked = True
            except Exception as exc:
                res.google_region = None
                res.meta_region = None
                res.google_error = str(exc)[:80] or "timeout"
                res.meta_error = str(exc)[:80] or "timeout"
                res.sent_cn_checked = True
        return res

    async def worker(p: dict[str, Any]) -> None:
        nonlocal done
        if cancel_event.is_set():
            return
        async with sem:
            if cancel_event.is_set():
                return
            try:
                res = await asyncio.wait_for(_probe_one(p), timeout=per_proxy_cap)
            except asyncio.TimeoutError:
                res = ProbeResult(proxy_id=int(p["id"]), ok=False, error="probe total timeout")
            except asyncio.CancelledError:
                raise

            async with flush_lock:
                nonlocal last_flush_ts
                done += 1
                all_results.append(res)
                pending_flush.append(res)
                now_m = time.monotonic()
                if on_batch_done and (
                    done == 1
                    or len(pending_flush) >= 10
                    or (now_m - last_flush_ts) >= 0.4
                    or done == total
                ):
                    chunk = list(pending_flush)
                    pending_flush.clear()
                    last_flush_ts = now_m
                    on_batch_done(chunk, done, total)

    tasks = [asyncio.create_task(worker(p)) for p in proxies]

    async def _watch_cancel() -> None:
        await cancel_event.wait()
        for t in tasks:
            if not t.done():
                t.cancel()

    watcher = asyncio.create_task(_watch_cancel())
    try:
        await asyncio.gather(*tasks, return_exceptions=True)
    finally:
        watcher.cancel()
        try:
            await watcher
        except (asyncio.CancelledError, Exception):
            pass

    if pending_flush and on_batch_done:
        on_batch_done(list(pending_flush), done, total)
        pending_flush.clear()

    return all_results


def enrich_ips_via_ip_api(ips: list[str], timeout: float = 10.0) -> dict[str, dict[str, Any]]:
    """Batch-query ip-api.com (up to 100 IPs per POST) for ASN/ISP/hosting/mobile metadata."""
    unique = [ip.strip() for ip in dict.fromkeys(ips) if ip and _IP_RE.fullmatch(ip.strip())]
    if not unique:
        return {}
    out: dict[str, dict[str, Any]] = {}
    fields = "status,query,countryCode,country,regionName,city,isp,org,as,mobile,proxy,hosting"
    url = f"http://ip-api.com/batch?fields={fields}"
    for i in range(0, len(unique), 100):
        chunk = unique[i : i + 100]
        payload = json.dumps([{"query": ip} for ip in chunk]).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=payload,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "User-Agent": "ResidentialProxyPool/1.0",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                rows = json.loads(resp.read().decode("utf-8", "replace"))
            if not isinstance(rows, list):
                continue
            for d in rows:
                if not isinstance(d, dict) or d.get("status") != "success":
                    continue
                ip = str(d.get("query") or "").strip()
                if not ip:
                    continue
                is_hosting = bool(d.get("hosting")) if "hosting" in d else None
                is_mobile = bool(d.get("mobile")) if "mobile" in d else None
                is_proxy_flag = bool(d.get("proxy")) if "proxy" in d else None
                org = str(d.get("org") or "").strip() or None
                isp = str(d.get("isp") or "").strip() or None
                rtype = classify_residential_type(is_hosting, is_mobile, org or "", isp or "")
                out[ip] = {
                    "ip": ip,
                    "country_code": str(d.get("countryCode") or "").upper() or None,
                    "country_name": str(d.get("country") or "").strip() or None,
                    "region": str(d.get("regionName") or "").strip() or None,
                    "city": str(d.get("city") or "").strip() or None,
                    "asn": str(d.get("as") or "").strip() or None,
                    "org": org,
                    "isp": isp,
                    "is_hosting": int(is_hosting) if is_hosting is not None else None,
                    "is_mobile": int(is_mobile) if is_mobile is not None else None,
                    "is_proxy_flag": int(is_proxy_flag) if is_proxy_flag is not None else None,
                    "residential_type": rtype,
                }
        except Exception:
            break
    return out
