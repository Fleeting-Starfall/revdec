# 桌面应用打包（macOS .app / Windows .exe）

## 架构：Tauri 壳 + Python 引擎，不用 Electron

```
revdec.app / revdec.exe（Tauri 2，Rust 壳，系统 WebView：macOS WKWebView / Windows WebView2）
   │  启动时拉起两个内置 sidecar，等端口就绪后加载本地页面
   ├─ revdec-server（PyInstaller，约 20MB）——本地 HTTP 服务 + 前端静态资源
   └─ revdec-cli    （PyInstaller，约 97MB）——真正的分析引擎（revdec analyze）
```

- 壳本身很小（Rust + 系统 WebView，几 MB 到十几 MB），没有 Electron 的 Chromium 运行时；
- **完整分析工具链随应用分发**：内置 radare2、Ghidra（含 JDK25）、jadx、apktool、UPX、7-Zip、
  GoReSym、.NET/ILSpy 等（约 1.9GB），安装后即可反编译、反汇编、脱壳，不需要用户另装工具；
- 体积构成：Rust 壳 < 15MB + Python 引擎 117MB + 完整工具链 1.9GB；
- 桌面版工作区（任务/报告/上传）写入 `~/Library/Application Support/revdec`（Windows 为 `%APPDATA%\revdec`），
  不写安装目录；
- 桌面版内置纯 Python 分析能力；`radare2`/`Ghidra`/`jadx` 等外部重型工具按需检测（装了就自动用，没装自动降级）。

## 本机实测产物（Apple Silicon、macOS 27）

| 产物 | 体积 |
|---|---:|
| `revdec.app`（应用本体 + 引擎 + 完整工具链） | 约 2.0 GB |
| `revdec_1.5.0_aarch64.dmg`（安装镜像） | 1.2 GB |
| 其中：Rust 壳 + 系统 WebView | < 15 MB |
| 其中：Python 分析引擎（两个 sidecar） | 117 MB |
| 其中：完整分析工具链（radare2/Ghidra+JDK25/jadx/apktool/UPX/7z/.NET） | 1.9 GB |

实测：双击启动后应用自动拉起内置引擎（监听本机 18765），窗口加载界面；
`/api/health` 显示 radare2 / Ghidra / jadx / ILSpy / Java 全部可用；对 PE 样本分析
4 秒完成、恢复 52 个函数并输出 8 段 radare2 伪 C；自定义输出目录中的产物完整（report/artifacts/日志）。关闭窗口时引擎随之退出。

## macOS：一条命令构建

```bash
./scripts/build_desktop.sh
# 产物：
# revdec/gui/frontend/src-tauri/target/release/bundle/macos/revdec.app
# revdec/gui/frontend/src-tauri/target/release/bundle/dmg/revdec_1.5.0_*.dmg
```

脚本依次：构建 React 前端 → PyInstaller 打包两个 sidecar → 布置资源 → `tauri build`。
首次构建会下载并编译 Rust 依赖（约 5-15 分钟），之后增量构建几十秒。

## Windows：在 Windows 上构建（PyInstaller 不支持交叉编译）

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build_windows.ps1
# 产物：
# src-tauri\target\release\bundle\nsis\revdec_1.5.0_x64-setup.exe
# src-tauri\target\release\bundle\msi\revdec_1.5.0_x64_en-US.msi
```

依赖：Python 3.12、Node.js 20+、Rust stable、WebView2 运行时（Win10/11 一般自带）。

## 用 GitHub Actions 出 Windows 安装包（没有 Windows 机器时）

仓库自带 `.github/workflows/build-desktop.yml`：在 GitHub 上推送 tag（`v*`）或手动触发
workflow_dispatch，macOS 与 Windows 两个平台各自构建并上传安装包产物
（macOS：`.app`/`.dmg`；Windows：`-setup.exe`/`.msi`）。这是给 Windows 生成可执行文件的标准做法。

## 已知限制

- Windows 安装包需要在 Windows（或 CI 的 windows-latest）上构建一次；macOS 上无法直接产出可用 exe；
- 桌面版对超大样本仍受本机内存与磁盘限制；
- 未做代码签名/公证：macOS 首次打开可能需要在「系统设置 → 隐私与安全性」里允许，
  Windows 可能触发 SmartScreen 提示。正式分发需要 Apple Developer 证书与 Windows 代码签名证书。
