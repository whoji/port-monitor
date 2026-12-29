"""Local Port Monitor — ultra-lightweight web dashboard for tracking and
terminating local dev servers (npm run dev / Vite / Node / Python / etc.).

Zero external dependencies; runs silently via pythonw.exe with 0% idle CPU.
"""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import sys
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

import autostart
import http_probe
import win_scanner

APP_DIR = Path(__file__).resolve().parent
STATIC_INDEX = APP_DIR / "static" / "index.html"
STATIC_FAVICON = APP_DIR / "static" / "favicon.svg"
DEFAULT_PORT = int(os.environ.get("PORT_MONITOR_PORT", "9999"))
SERVER_PORT = DEFAULT_PORT
SERVER_START_TIME = time.time()


def scan_instances(include_all: bool = False) -> dict[str, Any]:
    """Scan all listening TCP ports and return structured instance records."""
    t0 = time.perf_counter()
    now = time.time()
    self_pid = os.getpid()

    sockets = win_scanner.get_listening_sockets()
    snapshot = win_scanner.get_process_snapshot()

    # Group sockets by (port, pid) so IPv4 + IPv6 dual-stack listeners show as 1 row
    grouped: dict[tuple[int, int], list[str]] = {}
    for s in sockets:
        key = (s["port"], s["pid"])
        ips = grouped.setdefault(key, [])
        if s["ip"] not in ips:
            ips.append(s["ip"])

    details_cache: dict[int, dict[str, Any]] = {}

    def _get_detail(pid: int) -> dict[str, Any]:
        if pid not in details_cache:
            details_cache[pid] = win_scanner.get_process_details(pid)
        return details_cache[pid]

    raw_rows: list[dict[str, Any]] = []
    probe_targets: list[tuple[int, list[str]]] = []

    for (port, pid), bind_ips in sorted(grouped.items(), key=lambda x: (x[0][0], x[0][1])):
        is_self = pid == self_pid
        p_entry = snapshot.get(pid, {})
        exe_name = p_entry.get("name", "System" if pid in (0, 4) else "Unknown")
        detail = _get_detail(pid)
        cmdline = detail.get("cmdline", "")
        cwd = detail.get("cwd", "")
        protected = win_scanner.is_protected_process(pid, exe_name)

        # Preliminary dev classification (before HTTP probe)
        prelim_dev = (not is_self) and win_scanner.is_dev_process(
            pid, port, exe_name, cmdline, is_http=False
        )

        # Decide whether to probe HTTP for this port:
        # Always probe dev processes; skip known desktop non-dev apps in default view
        exe_lower = exe_name.lower()
        is_non_dev_app = exe_lower in win_scanner.NON_DEV_APPS
        should_probe = (
            (not is_self)
            and (not protected)
            and (port not in win_scanner.SYSTEM_PORTS)
            and (
                prelim_dev
                or (include_all and port < 49152)
                or (not is_non_dev_app and port < 49152 and detail.get("accessible"))
            )
        )
        if should_probe:
            probe_targets.append((port, bind_ips))

        raw_rows.append(
            {
                "port": port,
                "pid": pid,
                "bind_ips": bind_ips,
                "is_self": is_self,
                "exe_name": exe_name,
                "detail": detail,
                "protected": protected,
                "prelim_dev": prelim_dev,
            }
        )

    # Deduplicate probe targets by port
    unique_probe_targets: dict[int, list[str]] = {}
    for port, ips in probe_targets:
        merged = unique_probe_targets.setdefault(port, [])
        for ip in ips:
            if ip not in merged:
                merged.append(ip)

    probe_results = http_probe.probe_ports_concurrent(
        list(unique_probe_targets.items()), timeout=0.45
    )

    instances: list[dict[str, Any]] = []
    dev_count = 0
    all_count = 0
    dev_memory_bytes = 0
    seen_tree_roots_for_mem: set[int] = set()

    for row in raw_rows:
        port = row["port"]
        pid = row["pid"]
        is_self = row["is_self"]
        exe_name = row["exe_name"]
        detail = row["detail"]
        cmdline = detail.get("cmdline", "")
        cwd = detail.get("cwd", "")
        bind_ips = row["bind_ips"]

        probe = probe_results.get(
            port,
            {"is_http": False, "http_status": None, "title": "", "content_type": ""},
        )
        is_http = bool(probe.get("is_http"))
        http_status = probe.get("http_status")
        is_dev = (not is_self) and (
            row["prelim_dev"]
            or win_scanner.is_dev_process(
                pid, port, exe_name, cmdline, is_http=is_http, http_status=http_status
            )
        )

        all_count += 1
        if is_dev:
            dev_count += 1

        if not include_all and not is_dev:
            continue

        proj = win_scanner.infer_project_info(exe_name, cmdline, cwd)
        if is_self:
            proj["name"] = "Local Port Monitor"
            proj["framework"] = "Monitor"
            probe = {
                "is_http": True,
                "http_status": 200,
                "title": "Local Port Monitor (This Dashboard)",
                "content_type": "text/html",
            }

        tree = win_scanner.resolve_process_tree(pid, snapshot, details_cache)
        if is_dev and tree["kill_root_pid"] not in seen_tree_roots_for_mem:
            seen_tree_roots_for_mem.add(tree["kill_root_pid"])
            dev_memory_bytes += tree["tree_memory_bytes"]

        create_time = detail.get("create_time")
        uptime_seconds = max(0, int(now - create_time)) if create_time else None

        instances.append(
            {
                "port": port,
                "url": f"http://localhost:{port}",
                "bind_ips": bind_ips,
                "pid": pid,
                "kill_root_pid": tree["kill_root_pid"],
                "has_wrapper": tree["has_wrapper"],
                "tree_pids": tree["tree_pids"],
                "tree_nodes": tree["tree_nodes"],
                "exe_name": exe_name,
                "exe_path": detail.get("exe_path", ""),
                "name": proj["name"],
                "package_name": proj["package_name"],
                "project_dir": proj["project_dir"],
                "framework": proj["framework"],
                "title": probe.get("title", ""),
                "is_http": bool(probe.get("is_http")),
                "http_status": probe.get("http_status"),
                "content_type": probe.get("content_type", ""),
                "cmdline": cmdline,
                "cwd": cwd,
                "create_time": create_time,
                "uptime_seconds": uptime_seconds,
                "memory_bytes": detail.get("memory_bytes", 0),
                "tree_memory_bytes": tree["tree_memory_bytes"],
                "is_dev": is_dev,
                "is_self": is_self,
                "protected": row["protected"],
            }
        )

    # Sort dev servers first, then by port
    instances.sort(key=lambda x: (not x["is_dev"], x["is_self"], x["port"]))

    scan_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    self_mem = win_scanner.get_self_memory_bytes()

    return {
        "ok": True,
        "timestamp": now,
        "scan_ms": scan_ms,
        "instances": instances,
        "summary": {
            "dev_count": dev_count,
            "all_count": all_count,
            "shown_count": len(instances),
            "dev_memory_bytes": dev_memory_bytes,
            "self_memory_bytes": self_mem,
            "monitor_port": SERVER_PORT,
            "monitor_pid": self_pid,
            "monitor_uptime_seconds": int(now - SERVER_START_TIME),
        },
        "autostart": {
            "enabled": autostart.is_autostart_enabled(),
            "path": str(autostart.get_startup_script_path()),
        },
    }


def _is_local_origin(handler: BaseHTTPRequestHandler) -> bool:
    """Protect mutating POST endpoints from cross-origin browser requests."""
    origin = handler.headers.get("Origin", "")
    if origin:
        parsed = urlparse(origin)
        if parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
            return False
    host = handler.headers.get("Host", "")
    if host:
        host_name = host.split(":", 1)[0].strip("[]").lower()
        if host_name not in ("localhost", "127.0.0.1", "::1"):
            return False
    return True


class MonitorHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        # Silent by default (avoid console/IO overhead in background pythonw)
        if os.environ.get("PORT_MONITOR_DEBUG"):
            super().log_message(format, *args)

    def _send_json(self, payload: dict[str, Any], status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0 or length > 1024 * 64:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path in ("/", "/index.html"):
            if not STATIC_INDEX.is_file():
                self._send_json({"ok": False, "error": "index.html missing"}, 500)
                return
            content = STATIC_INDEX.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(content)
            return

        if path in ("/favicon.svg", "/favicon.ico"):
            if not STATIC_FAVICON.is_file():
                self._send_json({"ok": False, "error": "favicon missing"}, 404)
                return
            content = STATIC_FAVICON.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "image/svg+xml; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "public, max-age=3600")
            self.end_headers()
            self.wfile.write(content)
            return

        if path == "/api/health":
            self._send_json(
                {
                    "ok": True,
                    "app": "local-port-monitor",
                    "pid": os.getpid(),
                    "port": SERVER_PORT,
                }
            )
            return

        if path == "/api/instances":
            qs = parse_qs(parsed.query)
            include_all = qs.get("all", ["0"])[0] in ("1", "true", "yes")
            data = scan_instances(include_all=include_all)
            self._send_json(data)
            return

        self._send_json({"ok": False, "error": "Not found"}, 404)

    def do_POST(self) -> None:
        if not _is_local_origin(self):
            self._send_json({"ok": False, "error": "Forbidden origin"}, 403)
            return

        parsed = urlparse(self.path)
        path = parsed.path
        body = self._read_json_body()

        if path == "/api/kill":
            kill_tree = bool(body.get("kill_tree", True))
            if "pids" in body and isinstance(body["pids"], list):
                results = []
                for raw_pid in body["pids"]:
                    try:
                        p = int(raw_pid)
                    except (TypeError, ValueError):
                        continue
                    results.append(win_scanner.kill_process_tree(p, kill_tree=kill_tree))
                ok_any = any(r.get("ok") for r in results)
                self._send_json({"ok": ok_any, "results": results})
                return

            try:
                pid = int(body.get("pid"))
            except (TypeError, ValueError):
                self._send_json({"ok": False, "error": "Missing or invalid pid"}, 400)
                return

            result = win_scanner.kill_process_tree(pid, kill_tree=kill_tree)
            self._send_json(result, status=200 if result.get("ok") else 400)
            return

        if path == "/api/autostart":
            enabled = bool(body.get("enabled", True))
            if enabled:
                res = autostart.enable_autostart(port=SERVER_PORT)
            else:
                res = autostart.disable_autostart()
            self._send_json(res, status=200 if res.get("ok") else 500)
            return

        self._send_json({"ok": False, "error": "Not found"}, 404)


class LocalThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False


class LocalIPv6ThreadingHTTPServer(LocalThreadingHTTPServer):
    address_family = socket.AF_INET6


def is_port_in_use(port: int) -> bool:
    for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        try:
            with socket.socket(family, socket.SOCK_STREAM) as s:
                s.settimeout(0.25)
                addr = (host, port, 0, 0) if family == socket.AF_INET6 else (host, port)
                if s.connect_ex(addr) == 0:
                    return True
        except OSError:
            continue
    return False


def main() -> int:
    global SERVER_PORT
    parser = argparse.ArgumentParser(description="Local Port Monitor web server")
    parser.add_argument(
        "--port", type=int, default=DEFAULT_PORT, help=f"Port to listen on (default: {DEFAULT_PORT})"
    )
    args = parser.parse_args()
    SERVER_PORT = args.port

    # Prevent duplicate instances if already running on this port
    if is_port_in_use(SERVER_PORT):
        if os.environ.get("PORT_MONITOR_DEBUG"):
            print(f"Port Monitor is already running on http://localhost:{SERVER_PORT}")
        return 0

    try:
        httpd_v4 = LocalThreadingHTTPServer(("127.0.0.1", SERVER_PORT), MonitorHandler)
    except OSError as exc:
        if os.environ.get("PORT_MONITOR_DEBUG"):
            print(f"Failed to bind 127.0.0.1:{SERVER_PORT}: {exc}", file=sys.stderr)
        return 1

    # Also bind IPv6 ::1 so http://localhost:<port> responds instantaneously on Windows
    httpd_v6: LocalIPv6ThreadingHTTPServer | None = None
    v6_thread: threading.Thread | None = None
    try:
        httpd_v6 = LocalIPv6ThreadingHTTPServer(("::1", SERVER_PORT), MonitorHandler)
        v6_thread = threading.Thread(
            target=httpd_v6.serve_forever,
            kwargs={"poll_interval": 0.5},
            daemon=True,
        )
        v6_thread.start()
    except OSError:
        httpd_v6 = None

    if os.environ.get("PORT_MONITOR_DEBUG"):
        print(f"Local Port Monitor listening on http://localhost:{SERVER_PORT}")

    try:
        httpd_v4.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        httpd_v4.server_close()
        if httpd_v6 is not None:
            httpd_v6.shutdown()
            httpd_v6.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
