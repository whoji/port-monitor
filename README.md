# Local Port Monitor

An ultra-lightweight, zero-dependency web dashboard for Windows that tracks and terminates background `localhost` dev servers (`npm run dev`, Vite, Next.js, Node.js, Python, etc.).

Built for **vibe coders** working with AI coding agents (Antigravity, Claude Code, Cursor, etc.) who end up with dozens of forgotten `localhost:5173` servers quietly burning RAM in the background.

## Why?

When AI agents spin up dev servers in background shells, it is easy to lose track of what is running on which port—and days later you discover 10+ Vite processes eating gigabytes of memory. **Local Port Monitor** gives you a single bookmarkable page at `http://localhost:9999` to see every running dev server, its live webpage `<title>`, how long it has been running, how much RAM its process tree uses, and kill it in one click.

## Features

- **Zero external dependencies**: Pure Python 3 standard library + native Win32 APIs (`ctypes` via `iphlpapi.dll`, `kernel32.dll`, `psapi.dll`, `ntdll.dll`). No `pip install`, no Node runtime required, no `netstat`/`powershell` subprocess spawning during scans (~30 ms full scan).
- **Minimal resource footprint**: Runs silently via `pythonw.exe` (no console window) using ~15–26 MB RAM and **0% idle CPU**. Scanning is strictly on-demand—closing the browser tab stops all polling.
- **Full visibility per port**:
  - **URL & Port**: Clickable `localhost:<port>` link + one-click copy, supporting both IPv4 (`127.0.0.1` / `0.0.0.0`) and IPv6 (`::1` / `::`, Vite's default).
  - **Project Name & Stack**: Automatically infers the project directory, `package.json` name, and framework (`Vite`, `Next.js`, `Nuxt`, `Astro`, `Node.js`, `Python`, `Flask`, `Django`, `Uvicorn`, etc.).
  - **Web App `<title>`**: Concurrently probes running local HTTP servers to display each app's actual HTML `<title>` and status code.
  - **Live Uptime**: Highlights stale servers (`> 24h` in amber, `> 7d` in red) with one-click **Select > 24h** batch cleanup.
  - **Process-Tree RAM**: Sums memory across the entire dev server tree (`npm run dev` → `cmd.exe /c` → `vite` → child workers).
- **Safe Force Kill**:
  - Traces upward through single-command script wrappers (`npm-cli.js`, `cmd.exe /c`, `pnpm`, `yarn`, `nodemon`) and terminates the full process tree so no zombie wrappers remain.
  - **Never** touches your outer shell (`powershell.exe`, Windows Terminal), IDE/agent (`VS Code`, `Cursor`, `Antigravity`, `Claude`), or protected Windows system processes.
  - Supports single kill, batch kill, and an optional **Instant Kill** toggle.
- **Bilingual UI (English / 中文)**: Defaults to English with a one-click `EN / 中文` switcher saved in `localStorage`.
- **Windows Boot Auto-Start**: Toggle silent login auto-start right from the web UI (or via `.bat` script)—writes a tiny `.vbs` launcher to your user `Startup` folder with no Administrator privileges required.
- **Classic Win95 "My Computer" Icon**: Custom crisp pixel-art SVG favicon & header icon.

## Requirements

- **Windows 10 / 11 (64-bit)**
- **Python 3.10+** (standard library only; no third-party packages)

## Quick Start

1. Clone the repository:
   ```powershell
   git clone https://github.com/<your-username>/local-port-monitor.git
   cd local-port-monitor
   ```
2. Launch silently and open the dashboard:
   - Double-click **`open_dashboard.bat`**, or run:
     ```powershell
     python server.py
     ```
3. Open **http://localhost:9999** in your browser.
4. *(Optional)* Enable auto-start on Windows boot by clicking the **Auto-start** switch in the top-right corner of the web UI, or double-click **`install_autostart.bat`**.

## Helper Scripts

| Script | Description |
|---|---|
| `open_dashboard.bat` | Starts the background monitor if not already running, then opens `http://localhost:9999` |
| `start.vbs` | Launches the monitor silently in the background via `pythonw.exe` (no console window) |
| `stop.bat` | Stops the background monitor listening on port `9999` |
| `install_autostart.bat` | Enables Windows login auto-start and starts the monitor immediately |
| `uninstall_autostart.bat` | Removes the Windows login auto-start entry |

## Configuration

By default, Local Port Monitor listens on port **`9999`** (dual-stack `127.0.0.1` + `::1`). You can change the port via CLI flag or environment variable:

```powershell
python server.py --port 19999
# or
$env:PORT_MONITOR_PORT = "19999"; python server.py
```

Set `PORT_MONITOR_DEBUG=1` to print HTTP request logs when running from a terminal.

## Security

- **Localhost only**: Binds strictly to `127.0.0.1` and `::1`—never exposed to your local network.
- **CSRF / DNS rebinding protection**: All mutating `POST` endpoints (`/api/kill`, `/api/autostart`) validate `Host` and `Origin` headers to ensure requests originate from localhost.
- **Protected processes**: Critical Windows system processes and the Port Monitor process itself cannot be killed via the API.

## Project Structure

```text
├── server.py                # Dual-stack ThreadingHTTPServer & REST API
├── win_scanner.py           # Native Win32 ctypes TCP/process/PEB scanner & safe tree killer
├── http_probe.py            # Fast concurrent HTTP <title> prober
├── autostart.py             # Windows Startup folder VBS auto-start manager
├── static/
│   ├── index.html           # Self-contained Web UI (EN / 中文, dark & light themes)
│   └── favicon.svg          # Classic Win95 "My Computer" pixel-art icon
├── start.vbs                # Silent background launcher
├── open_dashboard.bat       # Launch + open in browser
├── stop.bat                 # Stop background server
├── install_autostart.bat    # Enable boot auto-start
└── uninstall_autostart.bat  # Disable boot auto-start
```

## License

MIT
