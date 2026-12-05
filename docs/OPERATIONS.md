# revdec 生产运维手册（v1.0）

面向"真实世界、几百 MB、上千文件"的目标：微信/Chrome 这类应用、Windows 安装包、
大型 Mach-O/PE。核心原则：**预算可控、失败隔离、结果可复现、可缓存可并行**。

## 1. 安装与自检

```bash
./scripts/bootstrap.sh        # 首次：brew Python 3.12 venv + 全部开源工具链
./scripts/install.sh          # 装成 revdec 命令（editable），并跑自检
export PATH="$PWD/bin:$PATH"  # 或写进 ~/.zshrc
revdec doctor                 # 28 个工具状态 / Python 3.12 / 磁盘 / 缓存；--strict 缺必需工具时退出码 3
revdec doctor --json          # 给监控/CI 用
```

`REVDEC_*` 环境变量可覆盖任意工具路径（`REVDEC_R2/UPX/7Z/JAVA_HOME/DOTNET/ILSPYCMD/GHIDRA...`），
显式覆盖是权威的：指向不存在的路径 = 该工具不可用，不做回退（便于 CI 模拟降级）。

## 2. 三种预算 profile

| profile | 反编译 | 函数上限 | 单后端超时 | 适用 |
|---|---|---|---|---|
| `fast` | r2 pdc（最便宜） | 8 | 60s | 大批量扫描、初次摸底、CI 门禁 |
| `balanced`（默认） | auto（小文件 Ghidra，大文件 r2） | 25 | 240s | 日常分析 |
| `deep` | ghidra 优先 | 80 | 900s | 单目标深挖 |

```bash
revdec analyze app.exe --profile fast     -o out/x
revdec analyze lib.dll --profile deep -o out/deep
revdec scan /Applications/WeChat.app --profile balanced --jobs 8
```

大文件自适应（自动，无需手写参数）：>150MB 只做符号/导入/字符串级分析；40–150MB
走 r2 轻量分析；Ghirda 只在"文件不太大 + 函数不太多 + profile 允许"时才跑，跳过原因
会写进 `report.json → tool_results.*.skipped`，**不会**报 error。

## 3. 扫描模式（生产主力）

```bash
# 扫一个目录 / .app / 安装包解包目录：递归发现 → 优先级排序 → 并行分析 → 缓存
revdec scan /tmp/wechatwin --profile fast --jobs 8 -o out/wechatwin
revdec scan /Applications/Google\ Chrome.app --profile fast --jobs 4 --max-files 50

# 产物
out/wechatwin/
├── scan.jsonl        # 逐文件一行结果（流式，可被 jq/ELK 消费）
├── summary.json      # 汇总：发现/分析/缓存命中/跳过/失败/格式分布/top findings/耗时
├── index.md          # 人读的汇总表
├── items/<n>-<name>/ # 每个对象的完整 report.json + artifacts
└── .cache/           # sha256 + 工具指纹 内容寻址缓存
```

- **并行**：`--jobs N`（0=自动），每个 worker 独立进程/目录，互不影响；
- **缓存**：key = 文件 sha256 + 已安装工具版本指纹 + Options(profile/decompile/...)。
  二次扫描同一目标会命中缓存，通常快一个数量级；改了工具或参数自动失效；
- **失败隔离**：单文件超时/崩溃只记录在 `failed`，不影响整体；
- **确定性**：候选按路径/优先级排序，输出可 diff。

## 3.5 实测性能（本机 macOS arm64，真实目标）

| 目标 | profile | 发现 | 分析 | 首次耗时 | 二次（缓存） | 加速 |
|---|---|---|---|---|---|---|
| wechatwebdevtools.app（Electron，~1GB） | fast, jobs 4 | 1557 | 60 | 139s | **7.9s** | **~18×** |
| Google Chrome.app（705MB） | fast, jobs 4 | 49 | 26 | 112s | **5.3s** | **~21×** |
| 微信 Windows 安装包解包目录（824MB） | fast, jobs 8 | 48 | 36 | 180s | — | — |
| 微信 Windows 安装包（283MB NSIS，直连 analyze） | fast | — | 4 子对象 | 15-160s* | — | — |

并行扩展（同一目标、冷缓存、max-files 16）：jobs 1 = 101s → jobs 4 = 55s（1.8×）→
jobs auto(8) = 49s；再受单个 37s 大对象制约，属正常关键路径。

大二进制函数边界：微信 `WeChatWin.dll`（97MB）用 `.pdata` 在 **0.16s** 内恢复
**184,296** 个函数边界，不需要 r2/Ghidra 先跑几分钟。

单目标实测（fast profile，最终代码）：

| 目标 | 大小 | 耗时 | 错误 | 策略 |
|---|---|---|---|---|
| WeChatWin.dll（微信主逻辑 DLL） | 97MB | **20.8s** | 0 | large → symbols（0.16s funcbounds + rabin2 导入/导出） |
| wcprobe.dll | 6.2MB | **19.9s** | 0 | medium → symbols |
| ilink2.dll | 8.9MB | **5.3s** | 0 | medium → symbols |
| Chrome Framework | 537MB | **7.5s** | 0 | huge → symbols，ghidra off |
| Electron Framework | 160MB | 13.4s | 0 | huge → symbols |
| wechat.dylib | 325MB | 36s | 0 | huge → symbols，RSS 峰值 2.6GB |
| 微信.app（整包） | 1.4GB | **4.2-6s** | 0 | bundle 清单 + 主程序（fast 只深挖主 exe） |

`--profile balanced` 在微信开发者工具上：15 个子对象（主 exe + app.asar + 4 helpers +
框架 + 归档）、6.2s；微信.app 会继续深挖 frameworks/helpers（fast 只列清单）。

`tests/bench.py` 官方基准（serial，`--cached-scan`，本机 2026-11-21）：

| 目标 | profile | wall | 峰值 RSS | 产物 | 函数 | 子对象 |
|---|---|---|---|---|---|---|
| 微信开发者工具 | fast | 3.3s | 368MB | 12MB | 1 | 2 |
| 微信开发者工具 | balanced | 7.3s | 374MB | 29MB | 334 | 16 |
| Chrome.app | fast | 2.4s | 92MB | 0.2MB | 0 | 3 |
| Chrome.app | balanced | 37.9s | 243MB | 4.8MB | 10,208 | 45 |
| 微信.app | fast | 2.4s | 93MB | 0.3MB | 0 | 3 |
| 微信.app | balanced | 47.3s | 671MB | 11MB | 32,506 | 45 |
| 微信安装包（283MB） | fast | **20.5s** | **511MB** | 18MB | 18,510 | 3+ |

`revdec scan`（微信开发者工具，fast，jobs 4）：冷跑 1557 发现 / 70 分析 / 80.2s（0.87 files/s），
热缓存 **3.8s（21×）**。

## 4. 大目标实战套路

```bash
# A. macOS 应用：先看 bundle 清单（框架/helpers/asar/签名），再挑重点二进制深挖
revdec analyze /path/App.app --profile fast -o out/app        # bundle 元数据 + 主要子对象
revdec scan    /path/App.app --profile fast --jobs 8 -o out/app-scan
jq '.children[] | {path,format,functions:(.functions|length)}' out/app/report.json

# B. Windows 安装包：先拆包，再扫内容
revdec analyze WeChatSetup.exe --profile fast -o out/setup     # archive=nsis, 解包+子分析
revdec scan /tmp/wechatwin --profile fast --jobs 8 -o out/win

# C. 重点大 DLL（几十 MB）：fast 摸底 → 对目标函数 deep
revdec analyze  WeChatWin.dll --profile fast -o out/winfast
revdec decompile WeChatWin.dll --decompiler ghidra -f 0x180001000 -o out/windeep

# D. 加壳/VM 壳：先识别再做硬化脱壳尝试（失败也留 dump）
revdec analyze sample.exe --vm-trace --force --profile balanced -o out/vm
```

## 4.5 版本对比与 HTML 报告（v1.1）

```bash
# 版本升级分析：旧版本 vs 新版本
revdec analyze app_v1.bin -o out/v1 --profile fast
revdec analyze app_v2.bin -o out/v2 --profile fast
revdec diff out/v1/report.json out/v2/report.json -o diff.md
revdec diff out/v1/report.json out/v2/report.json --json diff.json

# 单目标报告：自包含 HTML（无外网依赖，可直接发给人/归档）
revdec report out/v2/report.json -o out/v2/report.html
revdec report out/v2/report.json --format md -o out/v2/report.md

# CI 风险门禁（risk 分数 0-100）
revdec analyze "$TARGET" --profile fast -o out/ci --json
jq -e '.tool_results.risk.score < 60' out/ci/report.json
jq -r '.tool_results.risk.band, (.tool_results.risk.reasons[]?)' out/ci/report.json

# SBOM 风格组件清单
jq -r '.tool_results.components.components[] | "\(.name)\t\(.version)\t\(.confidence)"' \
   out/ci/report.json
```

diff 输出：identity/section/imports/exports/functions（新增/删除/改名/大小变化）/
strings/findings/risk/components/children 的结构化差异 + 中文结论行；同文件对比恒为 0。

## 5. CI / 自动化

```bash
set -e
revdec doctor --strict || { echo "toolchain incomplete"; exit 1; }
revdec scan "$TARGET" --profile fast --jobs 4 --jsonl scan.jsonl -o out/ci
jq -e '.failed == 0' out/ci/summary.json

# 风险门禁示例：出现高危 finding 就让流水线失败
jq -e '[inputs | select(.findings >= 1)] | length == 0' out/ci/scan.jsonl
```

报告格式稳定：`report.json`（单对象，含 `tool_results`）、`scan.jsonl`（每行一个对象）、
`summary.json`（一次扫描）。字段只增不改；跨版本可比对。

## 6. 已知边界（生产预期管理）

- **性能**：Ghidra 单文件分钟级；>150MB 二进制自动降级为符号级；VM 壳分析按样本复杂度
  可能只有 partial（见 [VM_SHELL.md](VM_SHELL.md)）。
- **正确性**：字符串/符号/反编译是"尽力而为"，无符号大二进制函数名多为 `sub_xxx`。
- **安全**：分析全程不执行样本 native 代码（Unicorn 指令仿真），但**revdec 本身仍建议
  在一次性虚拟机/容器里处理来源不明的样本**（仿真层不是系统级隔离）。
- **合规**：仅用于安全审计、恶意样本分析、互操作与逆向学习；遵守目标软件许可与当地法律。
