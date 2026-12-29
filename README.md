# Local Port Monitor

极轻量级本地开发端口监控面板（专为 `npm run dev` / Vite / Next.js / Node / Python 等 vibe coding 后台开发服务设计）。

## 访问地址

启动后随时打开浏览器访问：

**http://localhost:9999**

## 核心特性

- **零外部依赖、极低资源占用**：纯 Python 3 标准库 + 原生 Win32 API (`ctypes`)，后台由 `pythonw.exe` 无窗口静默运行，闲置时 **0% CPU**、仅占用约 **15–25 MB** 内存。
- **按需扫描**：关闭浏览器标签页后，后台完全休眠，不做任何轮询。
- **自动提取关键信息**：
  - **URL / 端口**：一键点击打开或复制，支持 IPv4 (`127.0.0.1` / `0.0.0.0`) 与 IPv6 (`::1` / `::`)。
  - **项目名与框架**：自动从工作目录 / `node_modules` 路径识别项目名与框架（Vite、Next.js、Node、Python 等）。
  - **Web App Title**：并发探测本地 HTTP 页面，直接显示页面 `<title>`。
  - **运行了多久**：精确显示运行时长（超过 24 小时 / 7 天高亮提醒，支持一键勾选清理）。
  - **总内存占用**：统计包含 `npm run dev` / `cmd.exe /c` 包装器在内的整棵进程树内存。
- **安全强行关闭**：
  - 强杀按钮会递归结束 `npm` / `cmd /c` 包装器与 dev server 子进程树，彻底释放内存，同时**绝不会误杀**外层终端（PowerShell/Terminal）或 IDE/Agent（Antigravity / Claude Code / VS Code）。
  - 支持单个关闭、免确认快速强杀模式、以及批量勾选关闭（如一键清理超过 24 小时的旧游戏开发服务）。
- **开机自启动**：支持在网页右上角直接开关，或运行 `install_autostart.bat` / `uninstall_autostart.bat`（写入用户 `Startup` 目录，无需管理员权限）。

## 快捷脚本

| 脚本 | 作用 |
|---|---|
| `open_dashboard.bat` | 若未启动则静默启动后台服务，并在浏览器打开面板 |
| `start.vbs` | 仅静默启动后台服务（无弹窗） |
| `stop.bat` | 停止后台监控服务 |
| `install_autostart.bat` | 开启开机自启动并立即启动 |
| `uninstall_autostart.bat` | 取消开机自启动 |
