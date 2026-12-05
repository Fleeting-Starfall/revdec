# revdec 图形界面（本地网页版）

一条命令启动，浏览器自动打开，像桌面应用一样使用：

```bash
./scripts/gui.sh              # 或 .venv/bin/python -m revdec gui
# 默认 http://127.0.0.1:8765 ；可 --port 8799 --no-browser
```

## 设计来源（合规声明）

界面设计**参照 balenaEtcher 的开源源码**（仓库 `balena-io/etcher`，Apache-2.0）：
我们把它克隆到 `tools/reference/etcher`，逐文件研读了
`lib/gui/app/theme.ts`（颜色/字号/按钮/间距 token）、
`lib/gui/app/components/source-selector`（文件选择与拖拽）、
`progress-button`（进度与取消）、`flash-results` / `finish`（完成页）以及
`lib/gui/app/styled-components.tsx`（styled-components 写法约定）。

实现方式：与 Etcher 同栈 **React 17 + styled-components 5.3.6**，在
`revdec/gui/frontend/` 里按上述设计语言重写了 revdec 自己的组件（不是复制 Etcher 代码/素材）：
Etcher 的「选择镜像 → 选择磁盘 → 烧录」被替换为
「选择二进制 → 分析配置 → 强制解码」，配色、按钮尺寸、三步指示、进度与完成页布局保持一致。
构建产物输出到 `revdec/gui/static/`（Vite 构建，`base=/static/`）。
界面素材（图标/Logo）均为本项目自绘 SVG。

## 功能

| 步骤 | 能做什么 |
|---|---|
| 1. 选择目标 | 拖入文件（上传，≤512MB）、「浏览文件」调用 macOS 原生文件对话框、「选择目录」分析整个目录/应用包/安装包 |
| 2. 分析配置 | 快速 / 均衡 / 深度三档预算；强制脱壳开关；商业虚拟机壳追踪开关 |
| 3. 强制解码 | 实时阶段进度、滚动日志、取消；完成后展示格式/架构/文件大小/函数数/导入/字符串/风险分/耗时，脱壳入口与可加载性评分，可下载网页报告/JSON、打开输出目录 |

界面状态截图：`docs/images/gui-step1.png`、`gui-step2.png`、`gui-running.png`、`gui-result.png`、`gui-failed.png`。

## 后端接口（本地，仅监听 127.0.0.1）

`GET /api/health`、`POST /api/choose-file|choose-dir`（osascript 原生对话框）、
`POST /api/upload`、`POST /api/jobs`、`GET /api/jobs/<id>`（700ms 轮询进度/日志/摘要）、
`POST /api/jobs/<id>/cancel`、`GET /api/jobs/<id>/report.html|json`、`POST /api/open`。
任务由子进程执行真实分析（`revdec analyze`），最多 2 个并发，任务目录在 `out/gui-jobs/`。

## 开发（重新构建前端）

```bash
cd revdec/gui/frontend
PATH=/Users/m/Documents/fxby/tools/node/bin:$PATH npm install
PATH=/Users/m/Documents/fxby/tools/node/bin:$PATH npm run build   # 输出到 ../static
```

预览各状态（无需真实分析）：`http://127.0.0.1:8765/?demo=config|running|result|fail`。

## 桌面应用版本（不用 Electron）

Tauri 2 壳 + 内置 Python 引擎 sidecar，打包成原生 `.app`（Windows 为 `.exe` 安装包）：

```bash
./scripts/build_desktop.sh          # macOS → revdec.app / .dmg
powershell -File scripts\build_windows.ps1   # Windows → NSIS 安装包 / MSI
```

桌面版启动后自动拉起内置引擎，窗口直接显示本界面，不依赖浏览器；工作区在
`~/Library/Application Support/revdec`（Windows：`%APPDATA%\revdec`）。
构建细节与 Windows 交叉编译说明见 [PACKAGING.md](PACKAGING.md)。
