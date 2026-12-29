"""Native Win32 port and process scanner using Python stdlib ctypes only.

Zero external dependencies and zero subprocess spawning during scans, keeping
idle CPU at 0% and scan latency to a few milliseconds.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import json
import os
import re
import socket
import subprocess
import time
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Win32 constants & structs
# ---------------------------------------------------------------------------

AF_INET = 2
AF_INET6 = 23
TCP_TABLE_OWNER_PID_LISTENER = 3
ERROR_INSUFFICIENT_BUFFER = 122
NO_ERROR = 0

TH32CS_SNAPPROCESS = 0x00000002
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_VM_READ = 0x0010
PROCESS_TERMINATE = 0x0001
INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
ProcessBasicInformation = 0

# Windows FILETIME epoch difference from Unix epoch (1601-01-01 to 1970-01-01)
_EPOCH_DIFF_100NS = 116444736000000000


class MIB_TCPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwState", wintypes.DWORD),
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwRemoteAddr", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


class MIB_TCP6ROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("ucLocalAddr", ctypes.c_ubyte * 16),
        ("dwLocalScopeId", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("ucRemoteAddr", ctypes.c_ubyte * 16),
        ("dwRemoteScopeId", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwState", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


class FILETIME(ctypes.Structure):
    _fields_ = [
        ("dwLowDateTime", wintypes.DWORD),
        ("dwHighDateTime", wintypes.DWORD),
    ]


class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


class PROCESS_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Reserved1", ctypes.c_void_p),
        ("PebBaseAddress", ctypes.c_void_p),
        ("Reserved2", ctypes.c_void_p * 2),
        ("UniqueProcessId", ctypes.c_size_t),
        ("Reserved3", ctypes.c_void_p),
    ]


class UNICODE_STRING(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.USHORT),
        ("MaximumLength", wintypes.USHORT),
        ("Buffer", ctypes.c_void_p),
    ]


# DLL bindings
_iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_psapi = ctypes.WinDLL("psapi", use_last_error=True)
_ntdll = ctypes.WinDLL("ntdll", use_last_error=True)

_iphlpapi.GetExtendedTcpTable.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(wintypes.DWORD),
    wintypes.BOOL,
    wintypes.ULONG,
    wintypes.DWORD,
    wintypes.ULONG,
]
_iphlpapi.GetExtendedTcpTable.restype = wintypes.DWORD

_kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
_kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE

_kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
_kernel32.Process32FirstW.restype = wintypes.BOOL

_kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
_kernel32.Process32NextW.restype = wintypes.BOOL

_kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_kernel32.OpenProcess.restype = wintypes.HANDLE

_kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
_kernel32.CloseHandle.restype = wintypes.BOOL

_kernel32.GetProcessTimes.argtypes = [
    wintypes.HANDLE,
    ctypes.POINTER(FILETIME),
    ctypes.POINTER(FILETIME),
    ctypes.POINTER(FILETIME),
    ctypes.POINTER(FILETIME),
]
_kernel32.GetProcessTimes.restype = wintypes.BOOL

_kernel32.QueryFullProcessImageNameW.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    wintypes.LPWSTR,
    ctypes.POINTER(wintypes.DWORD),
]
_kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL

_kernel32.ReadProcessMemory.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
_kernel32.ReadProcessMemory.restype = wintypes.BOOL

_kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
_kernel32.TerminateProcess.restype = wintypes.BOOL

_psapi.GetProcessMemoryInfo.argtypes = [
    wintypes.HANDLE,
    ctypes.POINTER(PROCESS_MEMORY_COUNTERS),
    wintypes.DWORD,
]
_psapi.GetProcessMemoryInfo.restype = wintypes.BOOL

_ntdll.NtQueryInformationProcess.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    ctypes.c_void_p,
    wintypes.ULONG,
    ctypes.POINTER(wintypes.ULONG),
]
_ntdll.NtQueryInformationProcess.restype = ctypes.c_long


# ---------------------------------------------------------------------------
# Protected & dev-server heuristics
# ---------------------------------------------------------------------------

PROTECTED_EXES = {
    "system",
    "idle",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "winlogon.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "explorer.exe",
    "spoolsv.exe",
    "taskhostw.exe",
    "searchindexer.exe",
    "msmpeng.exe",
    "securityhealthservice.exe",
}

DEV_RUNTIMES = {
    "node.exe",
    "bun.exe",
    "deno.exe",
    "python.exe",
    "pythonw.exe",
    "py.exe",
    "ruby.exe",
    "php.exe",
    "java.exe",
    "javaw.exe",
    "go.exe",
    "dotnet.exe",
    "uvicorn.exe",
    "esbuild.exe",
    "hugo.exe",
    "caddy.exe",
    "nginx.exe",
    "httpd.exe",
    "air.exe",
    "trunk.exe",
    "vite.exe",
    "cargo.exe",
    "elixir.exe",
    "erl.exe",
    "beam.smp.exe",
}

# Parent executables that should NEVER be killed when walking up wrapper chains
INTERACTIVE_PARENTS = {
    "powershell.exe",
    "pwsh.exe",
    "wt.exe",
    "windowsterminal.exe",
    "explorer.exe",
    "code.exe",
    "cursor.exe",
    "antigravity.exe",
    "windsurf.exe",
    "claude.exe",
    "conhost.exe",
    "openconsole.exe",
    "bash.exe",
    "sh.exe",
    "zsh.exe",
    "mintty.exe",
    "wezterm-gui.exe",
    "alacritty.exe",
    "services.exe",
    "svchost.exe",
    "wininit.exe",
}

SYSTEM_PORTS = {135, 137, 138, 139, 445, 5040, 7680}

# Desktop / launcher / IDE / agent apps that listen on internal HTTP/RPC ports
# (shown under "All Ports", excluded from default "Dev Servers" view so users
# don't clutter their dev list or accidentally kill their IDE/agent/Steam).
NON_DEV_APPS = {
    "steam.exe",
    "steamwebhelper.exe",
    "dropbox.exe",
    "onedrive.exe",
    "discord.exe",
    "spotify.exe",
    "agy.exe",
    "antigravity.exe",
    "claude.exe",
    "cursor.exe",
    "code.exe",
    "windsurf.exe",
    "epicgameslauncher.exe",
    "battle.net.exe",
    "ea desktop.exe",
    "galaxyclient.exe",
    "nvcontainer.exe",
    "nvidia share.exe",
    "obs64.exe",
    "vivaldi.exe",
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "slack.exe",
    "teams.exe",
    "ms-teams.exe",
    "wechat.exe",
    "qq.exe",
    "telegram.exe",
}


# ---------------------------------------------------------------------------
# Low-level Win32 helpers
# ---------------------------------------------------------------------------


def _ntohs_port(raw_port: int) -> int:
    return socket.ntohs(raw_port & 0xFFFF)


def _query_tcp_table(family: int) -> list[dict[str, Any]]:
    size = wintypes.DWORD(0)
    res = _iphlpapi.GetExtendedTcpTable(
        None, ctypes.byref(size), False, family, TCP_TABLE_OWNER_PID_LISTENER, 0
    )
    if res not in (NO_ERROR, ERROR_INSUFFICIENT_BUFFER) or size.value == 0:
        return []

    # Allocate slightly extra buffer in case table grows between calls
    buf_size = size.value + 4096
    buf = ctypes.create_string_buffer(buf_size)
    size.value = buf_size
    res = _iphlpapi.GetExtendedTcpTable(
        buf, ctypes.byref(size), False, family, TCP_TABLE_OWNER_PID_LISTENER, 0
    )
    if res != NO_ERROR:
        return []

    num_entries = wintypes.DWORD.from_buffer(buf, 0).value
    results: list[dict[str, Any]] = []
    offset = ctypes.sizeof(wintypes.DWORD)

    if family == AF_INET:
        row_size = ctypes.sizeof(MIB_TCPROW_OWNER_PID)
        for i in range(num_entries):
            if offset + row_size > size.value:
                break
            row = MIB_TCPROW_OWNER_PID.from_buffer(buf, offset)
            offset += row_size
            ip_bytes = row.dwLocalAddr.to_bytes(4, byteorder="little")
            ip_str = socket.inet_ntop(socket.AF_INET, ip_bytes)
            results.append(
                {
                    "ip": ip_str,
                    "port": _ntohs_port(row.dwLocalPort),
                    "pid": int(row.dwOwningPid),
                    "family": "ipv4",
                }
            )
    else:
        row_size = ctypes.sizeof(MIB_TCP6ROW_OWNER_PID)
        for i in range(num_entries):
            if offset + row_size > size.value:
                break
            row = MIB_TCP6ROW_OWNER_PID.from_buffer(buf, offset)
            offset += row_size
            ip_bytes = bytes(row.ucLocalAddr)
            ip_str = socket.inet_ntop(socket.AF_INET6, ip_bytes)
            results.append(
                {
                    "ip": ip_str,
                    "port": _ntohs_port(row.dwLocalPort),
                    "pid": int(row.dwOwningPid),
                    "family": "ipv6",
                }
            )

    return results


def get_listening_sockets() -> list[dict[str, Any]]:
    """Return all TCP listening sockets across IPv4 and IPv6."""
    sockets = _query_tcp_table(AF_INET) + _query_tcp_table(AF_INET6)
    return sockets


def get_process_snapshot() -> dict[int, dict[str, Any]]:
    """Return a dict mapping pid -> {pid, ppid, name} via Toolhelp32."""
    snap = _kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == INVALID_HANDLE_VALUE or not snap:
        return {}

    procs: dict[int, dict[str, Any]] = {}
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = _kernel32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            pid = int(entry.th32ProcessID)
            procs[pid] = {
                "pid": pid,
                "ppid": int(entry.th32ParentProcessID),
                "name": entry.szExeFile,
            }
            ok = _kernel32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        _kernel32.CloseHandle(snap)
    return procs


def _read_remote_unicode_string(handle: int, us: UNICODE_STRING) -> str:
    if not us.Buffer or us.Length == 0 or us.Length > 65534:
        return ""
    buf = ctypes.create_string_buffer(us.Length)
    read = ctypes.c_size_t(0)
    ok = _kernel32.ReadProcessMemory(
        handle, ctypes.c_void_p(us.Buffer), buf, us.Length, ctypes.byref(read)
    )
    if not ok or read.value == 0:
        return ""
    try:
        return buf.raw[: read.value].decode("utf-16-le", errors="replace").rstrip("\x00")
    except Exception:
        return ""


def _read_peb_strings(handle: int) -> tuple[str, str]:
    """Read (cmdline, cwd) from a 64-bit process PEB. Returns ('', '') on failure."""
    if ctypes.sizeof(ctypes.c_void_p) != 8:
        return "", ""

    pbi = PROCESS_BASIC_INFORMATION()
    ret_len = wintypes.ULONG(0)
    status = _ntdll.NtQueryInformationProcess(
        handle,
        ProcessBasicInformation,
        ctypes.byref(pbi),
        ctypes.sizeof(pbi),
        ctypes.byref(ret_len),
    )
    if status != 0 or not pbi.PebBaseAddress:
        return "", ""

    # On 64-bit Windows:
    # PEB + 0x20 -> ProcessParameters (PRTL_USER_PROCESS_PARAMETERS)
    proc_params_ptr = ctypes.c_uint64(0)
    read = ctypes.c_size_t(0)
    ok = _kernel32.ReadProcessMemory(
        handle,
        ctypes.c_void_p(pbi.PebBaseAddress + 0x20),
        ctypes.byref(proc_params_ptr),
        ctypes.sizeof(proc_params_ptr),
        ctypes.byref(read),
    )
    if not ok or not proc_params_ptr.value:
        return "", ""

    # On 64-bit Windows RTL_USER_PROCESS_PARAMETERS:
    # +0x38 -> CurrentDirectory.DosPath (UNICODE_STRING)
    # +0x70 -> CommandLine (UNICODE_STRING)
    base = proc_params_ptr.value
    cwd_us = UNICODE_STRING()
    cmd_us = UNICODE_STRING()

    cwd = ""
    if _kernel32.ReadProcessMemory(
        handle,
        ctypes.c_void_p(base + 0x38),
        ctypes.byref(cwd_us),
        ctypes.sizeof(cwd_us),
        ctypes.byref(read),
    ):
        cwd = _read_remote_unicode_string(handle, cwd_us).rstrip("\\")

    cmdline = ""
    if _kernel32.ReadProcessMemory(
        handle,
        ctypes.c_void_p(base + 0x70),
        ctypes.byref(cmd_us),
        ctypes.sizeof(cmd_us),
        ctypes.byref(read),
    ):
        cmdline = _read_remote_unicode_string(handle, cmd_us)

    return cmdline, cwd


def _filetime_to_unix(ft: FILETIME) -> float | None:
    ticks = (ft.dwHighDateTime << 32) | ft.dwLowDateTime
    if ticks <= _EPOCH_DIFF_100NS:
        return None
    return (ticks - _EPOCH_DIFF_100NS) / 10_000_000.0


def get_process_details(pid: int) -> dict[str, Any]:
    """Read creation time, memory, exe path, cmdline, cwd for a PID."""
    info: dict[str, Any] = {
        "pid": pid,
        "exe_path": "",
        "cmdline": "",
        "cwd": "",
        "create_time": None,
        "memory_bytes": 0,
        "accessible": False,
    }
    if pid in (0, 4):
        return info

    # Try full query + VM read first (works for same-user processes)
    handle = _kernel32.OpenProcess(
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid
    )
    can_read_vm = True
    if not handle:
        can_read_vm = False
        handle = _kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return info

    info["accessible"] = True
    try:
        # Creation time
        c_ft, e_ft, k_ft, u_ft = FILETIME(), FILETIME(), FILETIME(), FILETIME()
        if _kernel32.GetProcessTimes(
            handle,
            ctypes.byref(c_ft),
            ctypes.byref(e_ft),
            ctypes.byref(k_ft),
            ctypes.byref(u_ft),
        ):
            info["create_time"] = _filetime_to_unix(c_ft)

        # Executable path
        path_buf = ctypes.create_unicode_buffer(1024)
        path_len = wintypes.DWORD(1024)
        if _kernel32.QueryFullProcessImageNameW(
            handle, 0, path_buf, ctypes.byref(path_len)
        ):
            info["exe_path"] = path_buf.value

        # Memory usage
        pmc = PROCESS_MEMORY_COUNTERS()
        pmc.cb = ctypes.sizeof(pmc)
        if _psapi.GetProcessMemoryInfo(handle, ctypes.byref(pmc), pmc.cb):
            info["memory_bytes"] = int(pmc.WorkingSetSize)

        # Command line & CWD from PEB
        if can_read_vm:
            cmdline, cwd = _read_peb_strings(handle)
            info["cmdline"] = cmdline
            info["cwd"] = cwd
    finally:
        _kernel32.CloseHandle(handle)

    return info


def get_self_memory_bytes() -> int:
    """Return WorkingSetSize in bytes for the current Python process."""
    return get_process_details(os.getpid()).get("memory_bytes", 0)


# ---------------------------------------------------------------------------
# Heuristics: framework detection, project name, process tree, safety
# ---------------------------------------------------------------------------

_PKG_CACHE: dict[str, tuple[float, str]] = {}


def _read_package_json_name(directory: str) -> str:
    if not directory:
        return ""
    pkg_path = os.path.join(directory, "package.json")
    now = time.time()
    cached = _PKG_CACHE.get(pkg_path)
    if cached and now - cached[0] < 30.0:
        return cached[1]
    name = ""
    try:
        if os.path.isfile(pkg_path):
            with open(pkg_path, "r", encoding="utf-8", errors="replace") as f:
                data = json.load(f)
                if isinstance(data, dict) and isinstance(data.get("name"), str):
                    name = data["name"].strip()
    except Exception:
        pass
    _PKG_CACHE[pkg_path] = (now, name)
    return name


def infer_project_info(exe_name: str, cmdline: str, cwd: str) -> dict[str, str]:
    """Infer human-friendly project name, directory, and framework/tool badge."""
    cmd_lower = (cmdline or "").lower()
    exe_lower = (exe_name or "").lower()

    # 1. Detect framework / tool
    framework = ""
    if "vite" in cmd_lower:
        framework = "Vite"
    elif "next" in cmd_lower and ("next-server" in cmd_lower or "next\\dist" in cmd_lower or "next/dist" in cmd_lower or " next " in cmd_lower):
        framework = "Next.js"
    elif "nuxt" in cmd_lower:
        framework = "Nuxt"
    elif "astro" in cmd_lower:
        framework = "Astro"
    elif "svelte" in cmd_lower:
        framework = "SvelteKit"
    elif "webpack" in cmd_lower:
        framework = "Webpack"
    elif "parcel" in cmd_lower:
        framework = "Parcel"
    elif "react-scripts" in cmd_lower:
        framework = "CRA"
    elif "esbuild" in cmd_lower:
        framework = "esbuild"
    elif "storybook" in cmd_lower:
        framework = "Storybook"
    elif "http-server" in cmd_lower or "http.server" in cmd_lower:
        framework = "HTTP Server"
    elif "live-server" in cmd_lower:
        framework = "Live Server"
    elif "serve" in cmd_lower and "node" in exe_lower:
        framework = "Serve"
    elif "uvicorn" in cmd_lower:
        framework = "Uvicorn"
    elif "flask" in cmd_lower:
        framework = "Flask"
    elif "django" in cmd_lower or "manage.py" in cmd_lower:
        framework = "Django"
    elif "streamlit" in cmd_lower:
        framework = "Streamlit"
    elif "gradio" in cmd_lower:
        framework = "Gradio"
    elif "bun" in exe_lower:
        framework = "Bun"
    elif "deno" in exe_lower:
        framework = "Deno"
    elif "node" in exe_lower:
        framework = "Node.js"
    elif "python" in exe_lower:
        framework = "Python"
    elif "dotnet" in exe_lower:
        framework = ".NET"
    elif "go" == Path(exe_lower).stem:
        framework = "Go"
    else:
        framework = Path(exe_name).stem if exe_name else "Process"

    # 2. Infer project directory (prefer node_modules parent from cmdline, else cwd)
    project_dir = cwd or ""
    nm_match = re.search(
        r'([A-Za-z]:\\[^"\r\n]+?)\\node_modules\\', cmdline or "", re.IGNORECASE
    )
    if nm_match:
        candidate = nm_match.group(1).rstrip("\\")
        if os.path.isdir(candidate):
            project_dir = candidate

    # If still no project_dir, look for a script path in cmdline
    if not project_dir and cmdline:
        script_match = re.search(
            r'([A-Za-z]:\\[^"\r\n]+?\.(?:js|mjs|cjs|ts|py|rb|php))', cmdline, re.IGNORECASE
        )
        if script_match:
            parent = os.path.dirname(script_match.group(1))
            if os.path.isdir(parent):
                project_dir = parent

    folder_name = os.path.basename(project_dir.rstrip("\\/")) if project_dir else ""
    pkg_name = _read_package_json_name(project_dir) if project_dir else ""

    # Prefer folder_name when it's descriptive, and include pkg_name if different
    display_name = folder_name or pkg_name or Path(exe_name).stem or "Unknown"
    if pkg_name and folder_name and pkg_name.lower() != folder_name.lower():
        # Keep folder_name as primary because vibe-coded game folders like p52_world_sites
        # often all have generic package.json names like "game" or "vite-project"
        pass

    return {
        "name": display_name,
        "package_name": pkg_name,
        "project_dir": project_dir,
        "framework": framework,
    }


def _is_runner_wrapper(proc_name: str, cmdline: str) -> bool:
    """Return True if a parent process is a script/package runner wrapper that
    should be terminated along with its child dev server."""
    name = (proc_name or "").lower()
    cmd = (cmdline or "").lower()

    if name in INTERACTIVE_PARENTS:
        return False

    # cmd.exe /d /s /c vite (spawned by npm / yarn / pnpm)
    if name == "cmd.exe":
        return " /c " in cmd or "/d /s /c" in cmd

    # node running npm-cli.js / pnpm / yarn / npx / nodemon (single-command wrappers)
    if name in ("node.exe", "bun.exe", "deno.exe"):
        wrapper_markers = (
            "npm-cli.js",
            "npm.js",
            "npx-cli.js",
            "pnpm",
            "yarn",
            "nodemon",
        )
        return any(m in cmd for m in wrapper_markers)

    if name in ("npm.exe", "pnpm.exe", "yarn.exe", "npx.exe", "nodemon.exe"):
        return True

    return False


def is_protected_process(pid: int, exe_name: str) -> bool:
    if pid in (0, 4, os.getpid()):
        return True
    return (exe_name or "").lower() in PROTECTED_EXES


def is_dev_process(
    pid: int,
    port: int,
    exe_name: str,
    cmdline: str,
    is_http: bool = False,
    http_status: int | None = None,
) -> bool:
    """Classify whether a listening port looks like a local dev/web server."""
    if pid in (0, 4):
        return False
    exe_lower = (exe_name or "").lower()
    if exe_lower in PROTECTED_EXES or exe_lower in NON_DEV_APPS:
        return False
    if port in SYSTEM_PORTS:
        return False
    if exe_lower in DEV_RUNTIMES:
        return True
    cmd_lower = (cmdline or "").lower()
    dev_keywords = (
        "vite",
        "next",
        "webpack",
        "parcel",
        "astro",
        "nuxt",
        "svelte",
        "storybook",
        "npm run",
        "http.server",
        "http-server",
        "live-server",
        "uvicorn",
        "flask",
        "django",
        "streamlit",
        "gradio",
        "node_modules",
    )
    if any(k in cmd_lower for k in dev_keywords):
        return True
    # Unknown binary responding with a real web page on `/` (exclude bare 404 RPC endpoints)
    if is_http and port < 49152 and http_status in (200, 204, 301, 302, 304, 307, 308, 401, 403):
        return True
    return False


def resolve_process_tree(
    pid: int,
    snapshot: dict[int, dict[str, Any]],
    details_cache: dict[int, dict[str, Any]],
) -> dict[str, Any]:
    """Find safe kill_root_pid (walking up runner wrappers) and compute full
    descendant tree PIDs and combined memory usage."""

    def _get_detail(p: int) -> dict[str, Any]:
        if p not in details_cache:
            details_cache[p] = get_process_details(p)
        return details_cache[p]

    # Walk UP while parent is a runner wrapper (max depth 6)
    kill_root = pid
    ancestors: list[dict[str, Any]] = []
    cur = pid
    seen = {pid}
    for _ in range(6):
        entry = snapshot.get(cur)
        if not entry:
            break
        ppid = entry["ppid"]
        if not ppid or ppid in seen or ppid not in snapshot:
            break
        seen.add(ppid)
        p_entry = snapshot[ppid]
        p_detail = _get_detail(ppid)
        if _is_runner_wrapper(p_entry["name"], p_detail.get("cmdline", "")):
            kill_root = ppid
            ancestors.append(
                {
                    "pid": ppid,
                    "name": p_entry["name"],
                    "cmdline": p_detail.get("cmdline", ""),
                    "memory_bytes": p_detail.get("memory_bytes", 0),
                }
            )
            cur = ppid
        else:
            break

    # Build children map for snapshot
    children_map: dict[int, list[int]] = {}
    for p_id, p_entry in snapshot.items():
        children_map.setdefault(p_entry["ppid"], []).append(p_id)

    # BFS down from kill_root to collect full tree
    tree_pids: list[int] = []
    queue = [kill_root]
    visited = {kill_root}
    while queue:
        node = queue.pop(0)
        tree_pids.append(node)
        for child in children_map.get(node, []):
            if child not in visited:
                visited.add(child)
                queue.append(child)

    total_mem = 0
    tree_nodes: list[dict[str, Any]] = []
    for p in tree_pids:
        d = _get_detail(p)
        mem = d.get("memory_bytes", 0)
        total_mem += mem
        tree_nodes.append(
            {
                "pid": p,
                "name": snapshot.get(p, {}).get("name", ""),
                "memory_bytes": mem,
                "cmdline": d.get("cmdline", ""),
                "is_listener": p == pid,
                "is_kill_root": p == kill_root,
            }
        )

    return {
        "kill_root_pid": kill_root,
        "tree_pids": tree_pids,
        "tree_memory_bytes": total_mem,
        "tree_nodes": tree_nodes,
        "has_wrapper": kill_root != pid,
    }


def kill_process_tree(pid: int, kill_tree: bool = True) -> dict[str, Any]:
    """Forcefully terminate a dev server (and its runner wrapper/child tree)."""
    self_pid = os.getpid()
    if pid == self_pid:
        return {"ok": False, "error": "Cannot kill the Port Monitor itself."}

    snapshot = get_process_snapshot()
    if pid not in snapshot:
        return {"ok": False, "error": f"Process {pid} is no longer running."}

    exe_name = snapshot[pid]["name"]
    if is_protected_process(pid, exe_name):
        return {
            "ok": False,
            "error": f"Refused to kill protected system process: {exe_name} (PID {pid}).",
        }

    details_cache: dict[int, dict[str, Any]] = {}
    if kill_tree:
        tree_info = resolve_process_tree(pid, snapshot, details_cache)
        target_root = tree_info["kill_root_pid"]
        target_pids = tree_info["tree_pids"]
        # Safety check: never kill self or protected process in resolved tree
        if self_pid in target_pids or is_protected_process(
            target_root, snapshot.get(target_root, {}).get("name", "")
        ):
            target_root = pid
            target_pids = [pid]
    else:
        target_root = pid
        target_pids = [pid]

    # Use Windows taskkill /PID <root> /T /F for clean process-tree termination
    args = ["taskkill", "/PID", str(target_root), "/F"]
    if kill_tree:
        args.insert(3, "/T")

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=6,
            creationflags=creationflags,
        )
        stdout = (proc.stdout or "").strip()
        stderr = (proc.stderr or "").strip()
    except Exception as exc:
        stdout = ""
        stderr = str(exc)

    # Fallback: directly terminate any surviving PIDs in the target list
    time.sleep(0.15)
    after_snap = get_process_snapshot()
    survivors = [p for p in target_pids if p in after_snap and p != self_pid]
    for sp in survivors:
        h = _kernel32.OpenProcess(PROCESS_TERMINATE, False, sp)
        if h:
            try:
                _kernel32.TerminateProcess(h, 1)
            finally:
                _kernel32.CloseHandle(h)

    if survivors:
        time.sleep(0.15)
        after_snap = get_process_snapshot()

    still_alive = pid in after_snap
    if still_alive:
        return {
            "ok": False,
            "error": stderr or stdout or f"Failed to terminate PID {pid} (may require elevated privileges).",
            "pid": pid,
            "target_root_pid": target_root,
        }

    return {
        "ok": True,
        "pid": pid,
        "target_root_pid": target_root,
        "killed_pids": target_pids,
        "message": f"Terminated {exe_name} (PID {pid}" + (f", wrapper root {target_root}" if target_root != pid else "") + ")",
    }
