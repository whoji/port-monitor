"""Lightweight concurrent HTTP prober to extract <title> and status from local ports."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import html
import re
import socket
from typing import Any

MAX_READ_BYTES = 32768
DEFAULT_TIMEOUT = 0.75

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_CHARSET_HDR_RE = re.compile(r"charset=([^\s;\"']+)", re.IGNORECASE)
_CHARSET_META_RE = re.compile(
    rb'<meta[^>]+charset=["\']?([a-zA-Z0-9_\-]+)', re.IGNORECASE
)


def _target_hosts(bind_ips: list[str]) -> list[tuple[int, str]]:
    """Return ordered list of (socket_family, connect_host) to try for a port."""
    targets: list[tuple[int, str]] = []
    seen: set[tuple[int, str]] = set()

    def _add(fam: int, host: str) -> None:
        if (fam, host) not in seen:
            seen.add((fam, host))
            targets.append((fam, host))

    for ip in bind_ips:
        if ip in ("::1", "::"):
            _add(socket.AF_INET6, "::1")
        elif ip in ("127.0.0.1", "0.0.0.0"):
            _add(socket.AF_INET, "127.0.0.1")
        elif ":" in ip:
            _add(socket.AF_INET6, ip)
        else:
            _add(socket.AF_INET, ip)

    # Fallback order if wildcard or unusual binding
    if "::" in bind_ips:
        _add(socket.AF_INET, "127.0.0.1")
    if "0.0.0.0" in bind_ips:
        _add(socket.AF_INET6, "::1")
    if not targets:
        _add(socket.AF_INET, "127.0.0.1")
        _add(socket.AF_INET6, "::1")
    return targets


def _raw_http_get(
    family: int, host: str, port: int, path: str = "/", timeout: float = DEFAULT_TIMEOUT
) -> tuple[int, dict[str, str], bytes] | None:
    """Perform a minimal raw HTTP/1.1 GET reading at most MAX_READ_BYTES."""
    sock: socket.socket | None = None
    try:
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        addr = (host, port, 0, 0) if family == socket.AF_INET6 else (host, port)
        sock.connect(addr)

        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: localhost:{port}\r\n"
            f"User-Agent: PortMonitor/1.0\r\n"
            f"Accept: text/html,application/xhtml+xml,*/*;q=0.8\r\n"
            f"Accept-Encoding: identity\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii", errors="ignore")
        sock.sendall(req)

        chunks: list[bytes] = []
        total = 0
        # Read first chunk quickly to verify HTTP response
        while total < MAX_READ_BYTES:
            try:
                chunk = sock.recv(min(8192, MAX_READ_BYTES - total))
            except socket.timeout:
                break
            if not chunk:
                break
            if not chunks and not chunk.startswith(b"HTTP/"):
                # Non-HTTP binary server
                return None
            chunks.append(chunk)
            total += len(chunk)
            # Stop early once we already have </title> or </head>
            joined_tail = b"".join(chunks)
            lower_tail = joined_tail.lower()
            if b"</title>" in lower_tail or b"</head>" in lower_tail:
                break
    except OSError:
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    raw = b"".join(chunks)
    if not raw.startswith(b"HTTP/"):
        return None

    sep = raw.find(b"\r\n\r\n")
    if sep == -1:
        sep = raw.find(b"\n\n")
        header_bytes = raw[:sep] if sep != -1 else raw
        body = raw[sep + 2 :] if sep != -1 else b""
    else:
        header_bytes = raw[:sep]
        body = raw[sep + 4 :]

    header_lines = header_bytes.decode("iso-8859-1", errors="replace").splitlines()
    if not header_lines:
        return None
    parts = header_lines[0].split(" ", 2)
    try:
        status = int(parts[1]) if len(parts) >= 2 else 0
    except ValueError:
        return None

    headers: dict[str, str] = {}
    for line in header_lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    # Decode chunked transfer encoding lightly if needed
    if "chunked" in headers.get("transfer-encoding", "").lower():
        body = _dechunk_partial(body)

    return status, headers, body


def _dechunk_partial(data: bytes) -> bytes:
    out = bytearray()
    pos = 0
    n = len(data)
    while pos < n:
        crlf = data.find(b"\r\n", pos)
        if crlf == -1:
            break
        size_line = data[pos:crlf].split(b";", 1)[0].strip()
        try:
            chunk_len = int(size_line, 16)
        except ValueError:
            # Not valid chunked framing; return raw
            return data
        if chunk_len == 0:
            break
        start = crlf + 2
        end = min(start + chunk_len, n)
        out.extend(data[start:end])
        pos = end + 2
    return bytes(out) if out else data


def _extract_title(headers: dict[str, str], body: bytes) -> str:
    if not body:
        return ""
    ctype = headers.get("content-type", "")
    encoding = "utf-8"
    m = _CHARSET_HDR_RE.search(ctype)
    if m:
        encoding = m.group(1)
    else:
        m2 = _CHARSET_META_RE.search(body[:2048])
        if m2:
            encoding = m2.group(1).decode("ascii", errors="ignore") or "utf-8"

    try:
        text = body.decode(encoding, errors="replace")
    except LookupError:
        text = body.decode("utf-8", errors="replace")

    tm = _TITLE_RE.search(text)
    if not tm:
        return ""
    title = html.unescape(tm.group(1))
    title = re.sub(r"\s+", " ", title).strip()
    return title[:160]


def probe_port(
    port: int, bind_ips: list[str], timeout: float = DEFAULT_TIMEOUT
) -> dict[str, Any]:
    """Probe a single listening port for HTTP status and <title>."""
    for family, host in _target_hosts(bind_ips):
        res = _raw_http_get(family, host, port, "/", timeout=timeout)
        if res is None:
            continue
        status, headers, body = res

        # Follow 1 local relative redirect (e.g. / -> /index.html or /app)
        if status in (301, 302, 303, 307, 308):
            loc = headers.get("location", "")
            if loc.startswith("/") and loc != "/":
                res2 = _raw_http_get(family, host, port, loc, timeout=timeout)
                if res2 is not None:
                    status, headers, body = res2

        title = _extract_title(headers, body)
        content_type = headers.get("content-type", "").split(";", 1)[0].strip().lower()
        return {
            "is_http": True,
            "http_status": status,
            "title": title,
            "content_type": content_type,
        }

    return {
        "is_http": False,
        "http_status": None,
        "title": "",
        "content_type": "",
    }


def probe_ports_concurrent(
    targets: list[tuple[int, list[str]]], timeout: float = DEFAULT_TIMEOUT
) -> dict[int, dict[str, Any]]:
    """Probe multiple (port, bind_ips) targets concurrently."""
    if not targets:
        return {}
    max_workers = min(12, len(targets))
    results: dict[int, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {
            pool.submit(probe_port, port, ips, timeout): port for port, ips in targets
        }
        for fut, port in futures.items():
            try:
                results[port] = fut.result(timeout=timeout + 1.0)
            except Exception:
                results[port] = {
                    "is_http": False,
                    "http_status": None,
                    "title": "",
                    "content_type": "",
                }
    return results
