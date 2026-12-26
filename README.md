# revdec — 强制解码 / force-decode toolkit

[![Release](https://img.shields.io/github/v/release/Fleeting-Starfall/revdec?display_name=tag&sort=semver)](https://github.com/Fleeting-Starfall/revdec/releases)
[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-red.svg)](LICENSE)
[![build-release](https://github.com/Fleeting-Starfall/revdec/actions/workflows/build-desktop.yml/badge.svg)](https://github.com/Fleeting-Starfall/revdec/actions/workflows/build-desktop.yml)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-blue)](#)

把一个 EXE / APP / APK / Mach-O / ELF / .NET / JAR / PyInstaller 包 / Electron asar /
安装包 / 加壳文件丢进来，revdec 自动完成 **识别 → 脱壳 → 拆解 → 解析 → 反汇编 →
反编译源码 → 提取资源 → 生成报告**，输出 Markdown 报告 + 结构化 JSON + 全部落盘产物。

v0.2 新增的「强制」能力：**模拟执行强制脱壳**（不依赖 packer 工具，Unicorn 模拟
stub → 找 OEP → dump 内存 → 重建 PE + 修复 IAT）、**安装包拆解**（NSIS/Inno/MSI/CAB/
7z-SFX 等，递归分析里面每个 exe/dll）、**XOR/压缩流强制解码**、**嵌入载荷雕刻**、
**.NET → C# 真反编译**、**raw/shellcode 分析模式**。

不重复造轮子：底层全部复用成熟开源工具（radare2、Ghidra、LIEF、capstone、jadx、
apktool、UPX、GoReSym、pycdc、androguard、pefile、pyelftools、macholib、dnfile），
revdec 负责把它们编排成一条**能自动降级**的流水线。

```
$ ./revdec.sh analyze some.exe -o out/some
# revdec report: `some.exe`
* sha256: `...`
* size: 1.2MB (1258496 bytes)

## Triage
| format | pe / dotnet |  arch | x86_64 64-bit | packed | UPX |
...
## Functions (312, 25 decompiled)
### `entry` @ 0x401000 (ghidra)
int entry(void) { ... }        ← Ghidra 反编译出的 C 伪代码
```

---

## 快速开始

```bash
cd /Users/m/Documents/fxby

# 1. 一键部署（brew Python 3.12 venv + 全部开源工具，无需 sudo）
./scripts/bootstrap.sh

# 2. 查看工具链状态
./revdec.sh tools

# 3. 用起来
./revdec.sh triage  some.bin            # 只识别格式（毫秒级）
./revdec.sh analyze some.exe -o out/x   # 全量分析，输出报告
./revdec.sh decompile some.exe -o out/x # 只要反编译源码
./revdec.sh extract  some.apk  -o out/x # 拆容器 + 递归分析内部 so/dex
./revdec.sh unpack   packed.exe -o out/x# 强制脱壳（UPX 工具不可用时也走模拟执行脱壳）
./revdec.sh analyze  packed.exe --force -o out/x   # 加壳文件全量分析（自动尝试强制脱壳）
./revdec.sh analyze  shellcode.bin --raw --arch x86_64 -o out/x  # 裸代码/shellcode
./revdec.sh batch    samples/  -o out/x # 批量
./revdec.sh scan     /Applications/WeChat.app --profile fast --jobs 8 -o out/scan  # 生产扫描
./revdec.sh doctor                                               # 工具链/环境自检
./revdec.sh report out/x/report.json -o out/x/report.html        # 自包含 HTML 报告
./revdec.sh diff   old/report.json new/report.json -o diff.md    # 版本差异对比
```

`./revdec.sh` 等价于 `.venv/bin/python -m revdec`（强制使用 brew Python 3.12，
**不会**碰系统 python3）。

## 支持的输入

| 输入 | 处理方式 |
|---|---|
| **PE / EXE / DLL** | LIEF+pefile 解析（段/导入/导出/资源/PDB/TLS/Rich header/.NET CLR），UPX 自动脱壳，r2+Ghidra 反编译 |
| **.NET 程序集** | dnfile 恢复 CLR 元数据（命名空间/类/方法/UserString），混淆特征检测；额外产出 class-dump 风格 `dotnet-types.txt`（类/基类/**带参数名与返回类型的完整方法签名**/字段类型/属性/事件 + 程序集/runtime 信息） |
| **Mach-O / macOS .app** | macholib 解析（dylib/rpath/entitlements/代码签名/PIE），fat 二进制逐架构，`.app` 自动遍历 `Contents/MacOS` 与 Frameworks |
| **ELF** | pyelftools + LIEF（build-id、DT_NEEDED、RPATH、GNU_STACK/NX/PIE/RELRO） |
| **APK / JAR / DEX** | jadx → Java 源码，apktool → 资源+smali+可读 AndroidManifest，androguard 兜底；提取 native `.so` 并递归反编译；额外产出 `java-classes.txt` 类清单（包/类/继承实现/**字段类型**/方法签名）；jadx 不可用时自动用 **apktool smali 兜底**（`java.lang.String[]` 这类描述符会翻译成可读类型） |
| **Electron asar** | 解析 asar 头，原样提取全部文件，识别 app 名称/版本/main 入口 |
| **PyInstaller 单文件** | 解析 CArchive cookie+TOC，提取 `.pyc`/PYZ/二进制，pycdc 反编译回 `.py` |
| **加壳文件（UPX）** | UPX 识别 + `upx -d` 脱壳后递归分析，报告里保留脱壳产物 |
| **加壳文件（非 UPX）** | **模拟执行强制脱壳**：Unicorn 跑 packer stub、桩掉 WinAPI、追踪内存写入、识别 OEP、dump 内存、重建 PE 并修复 IAT；失败也保留 memory dump 供手工分析 |
| **Windows 安装包** | 7-Zip 拆 NSIS / Inno Setup / MSI / CAB / 7z-SFX 安装器，递归分析解出的 exe/dll |
| **加密/混淆载荷** | XOR 单字节/重复键暴力恢复（按 PE/PK/ELF/MEI 标记验证）、zlib/gzip/bz2/xz 压缩流雕刻解压、嵌入 PE/ELF/ZIP/PyInstaller 载荷雕刻并递归 |
| **.NET 程序集** | dnfile 元数据 + **ILSpy 反编译出 C# 源码**（`ilspycmd`），大程序集实测 294 类型/1.17MB C# |
| **裸代码 / shellcode** | `--raw --arch` 对未知 blob 线性反汇编、函数边界识别、PEB/syscall/GetPC 等 shellcode 特征 |
| **版本对比 diff** | 两个 report.json 对比：函数/导入/导出/字符串/section/finding/风险分/组件增删与改名，输出 Markdown/JSON |
| **HTML 报告** | 单个 report.json → 自包含单文件 HTML（3 万函数 0.05s/0.9MB，内嵌搜索/排序/分页/反编译折叠） |
| **组件/SBOM** | 从字符串/符号识别第三方库与版本（OpenSSL/FFmpeg/Qt/Electron/Go/Python…） |
| **风险评分** | findings 聚合为 0-100 分 + low/medium/high/critical，可直接做 CI 门禁 |
| **VM 壳（VMProtect/Themida）** | 产品指纹识别 + 反调试硬化模拟脱外层壳（多阶段 dump）+ VM dispatcher/handler/字节码追踪与 handler 语义探测；**VM 段完整反虚拟化**目前对自实现/老式 VM 可行，VMProtect 3.x/Themida 给 partial + 产物，详见 [docs/VM_SHELL.md](docs/VM_SHELL.md) |
| **Go 二进制** | GoReSym 恢复函数名/构建信息（含 `-s -w` 去符号的） |
| **Swift / Objective-C 运行时元数据** | 从 `__swift5_types`/`__swift5_protos`/`__swift5_fieldmd` 恢复 Swift 类型/字段/协议并自动 demangle，解析 `__swift5_proto` 得到**协议遵循关系**（自定义协议直接解析；`Swift.Equatable/Hashable/RawRepresentable` 等外部协议经 chained-fixup bind 表还原），并从 demangle 后的符号恢复**类型成员**（方法/属性 getter/setter）；`otool -ov` 解析 ObjC 类/超类/方法(IMP)/属性(类型编码→可读声明)/ivar/协议/分类（含嵌套在类里的协议/分类方法表）；方法类型编码翻译成 `- (void)foo:(id)arg0` 形式；额外产出 class-dump 风格 `.txt`；r2/Ghidra 函数再按 IMP 地址回填真实 selector |
| **反编译名字注入** | 把 `apple_meta` 恢复的类/Swift/ObjC 名字回填给反编译器：r2 用 `afn` 改名，Ghidra 在反编译前导入 `symbols.txt`（`0xADDR<TAB>name`），伪代码里的调用/函数名不再是 `FUN_xxxxxxxx` |
| **C++ / Rust(legacy) 二进制** | `c++filt` 批量 demangle Itanium 符号（`_ZN3Foo3barEi` → `Foo::bar(int)`），符号名与同地址函数一起去马赛克（ELF/PE/Mach-O 通用） |
| **DWARF 调试信息（语言无关）** | `llvm-dwarfdump` 解析 ELF / PE(MinGW) / Mach-O（`.o` 内嵌、`.dSYM` 自动查找）：子程序签名、`struct`/`union`/`enum` 成员类型与偏移、typedef、源文件/行号；按 `low_pc` 回填函数名；Go 的 `~rN` 返回值还原为 `(T, error)` 形式，跳过无地址的抽象声明；产物 `dwarf-types.txt`（C/C++/Rust/Go/Swift/Zig 通用） |
| **PDB 调试信息（Windows）** | 从 PE 的 CodeView 记录定位 `.pdb`，`llvm-pdbutil dump` 解析 TPI 类型流与 S_* 符号流：子程序名+完整签名+**参数名（S_LOCAL）**+**源文件/行号（DEBUG_S_LINES）**、`struct`/`class`/`union` 成员与偏移、`enum`/`typedef`、public 符号；`section:offset` → RVA → VA 回填函数名；MSVC 装饰名用 `llvm-undname` 还原；产物 `pdb-types.txt` |
| **Rust 符号** | `rustfilt` demangle v0（`_RNv...`）与 legacy（`_ZN...17h<hash>E`，去掉 hash），符号与同地址函数一起去马赛克 |
| **任意文件** | 字符串分类（URL/路径/注册表/IPC/API…）、熵分析、加固特征、嵌入载荷定位 |

## 桌面应用（v0.1，macOS .app / Windows .exe，Tauri 打包，不用 Electron）

```bash
./scripts/build_desktop.sh        # macOS → bundle/macos/revdec.app + .dmg
powershell -File scripts\build_windows.ps1   # Windows → NSIS 安装包 + MSI
```

桌面版 = Tauri 2 壳（系统 WebView，体积小）+ 内置 Python 引擎 sidecar（PyInstaller 打包）；
详见 [docs/PACKAGING.md](docs/PACKAGING.md)。Windows 安装包需在 Windows 或 GitHub Actions
（自带 workflow）上构建——PyInstaller 不支持交叉编译。

## 图形界面（v1.4）

```bash
./scripts/gui.sh        # 浏览器自动打开 http://127.0.0.1:8765
```

三步流程：**选择二进制（拖入/浏览/目录）→ 分析配置（快速/均衡/深度、强制脱壳、虚拟机壳追踪）→ 强制解码**，
实时进度与日志、完成后统计卡片与报告下载。界面设计参照 balenaEtcher 开源源码
（Apache-2.0，React 17 + styled-components 同栈重写，非复制），详见 [docs/GUI.md](docs/GUI.md)。

![图形界面](docs/images/gui-step1.png)

## 工业级生产用法

面向真实大目标（微信 1.4GB .app、Chrome 705MB、283MB 安装包、百 MB DLL）：

```bash
revdec doctor                                    # 28 工具自检 + Python/磁盘/缓存，--strict 给 CI
revdec scan <目录或.app> --profile fast --jobs 8  # 递归发现+并行+缓存+JSONL+汇总
revdec analyze <目标> --profile balanced --vm-trace
```

- **profile 预算**：`fast`（r2 pocs/符号级，≤60s）、`balanced`（默认）、`deep`（Ghidra 深挖）；
  按文件大小自动降级（>150MB 只做符号/导入/字符串），跳过原因写入 `tool_results.budget`；
- **逐对象硬超时**：scan 的每个对象跑在独立 worker 进程（进程组）里，按 profile 有硬墙钟预算；超预算直接 SIGKILL 整个进程组（连 r2/ghidra 子进程一起），记为 `timeout` 跳过而不是失败，单个卡死文件不会拖死整轮扫描；
- **scan**：优先级排序、`--jobs` 并行、sha256+工具指纹缓存（二次扫描快一个量级）、
  `scan.jsonl` 流式结果、`summary.json` + `index.md` 汇总、单文件失败隔离；
- **大二进制函数边界**：PE `.pdata` / Mach-O `LC_FUNCTION_STARTS` 直接恢复函数边界
  （实测微信 97MB DLL 0.16 秒恢复 18.4 万个函数），再按预算挑函数反编译；
- 完整运维手册（安装、CI、风险门禁、边界）见 [docs/OPERATIONS.md](docs/OPERATIONS.md)。

## 输出

```
out/<sample>/
  report.json                # 结构化全量结果（triage/sections/imports/functions/strings/findings/children/artifacts）
  artifacts/                 # 脱壳文件、dex、so、pyc、反编译 java/C 源码等
  children/<n>-<name>/       # 递归分析的嵌套对象
  intermediate/              # 工具中间产物（Ghidra project 等）
```

JSON 里每个字段都可以被其他工具消费；`--json -` 直接打印到 stdout。

## 命令行

```
revdec tools                 # 工具链健康检查
revdec triage FILE...        # 快速格式识别
revdec analyze FILE...       # 全量分析（推荐）
    -o/--out DIR             # 输出目录
    --json [PATH]            # 写 JSON（默认 <out>/report.json）
    --decompile auto|ghidra|r2|none
    --max-functions N        # 反编译/展示的函数上限（默认 25）
    --timeout SECONDS        # 单个后端时间预算（默认 240）
    --strings N              # 收集字符串上限
    --deep                   # 更激进的启发式
    --force                  # 强制模拟执行脱壳（非 UPX 壳）
    --raw / --arch ARCH      # 裸代码/shellcode 模式（x86/x86_64/arm64/arm/mips）
    --all-functions          # 反编译全部函数（默认 Top-N）
    --no-extract/--no-unpack # 关闭容器提取/脱壳
revdec decompile FILE [-f NAME|0xADDR] [--decompiler auto|ghidra|r2]
revdec extract FILE          # 只要容器内容
revdec unpack FILE           # 强制脱壳专用（打印 OEP/dump/子报告）
revdec batch DIR [--recursive]
```

## 工具链

全部开源，`scripts/bootstrap.sh` 自动下载/编译到 `tools/`（macOS arm64 已验证）：

| 工具 | 版本 | 用途 |
|---|---|---|
| radare2 | 6.2.6 | 函数发现、反汇编、`pdc` 伪 C、xrefs |
| Ghidra | 12.2 | 真·反编译器（C 伪代码），headless；macOS 原生组件由 `buildNatives` 现场编译 |
| LIEF / capstone | 1.0 / 5.0.7 | 二进制格式解析 / 指令解码 |
| pefile / pyelftools / macholib / dnfile | latest | 各格式深度解析 |
| jadx / apktool / androguard | 1.5.7 / 3.0.3 / 4.1.4 | APK/JAR/DEX 反编译与资源解码 |
| UPX | 5.3.0（源码编译） | 脱壳 |
| GoReSym | latest（Go 编译） | Go 符号恢复（Go 1.27 由内置 pclntab 解析兜底） |
| llvm-dwarfdump | Apple LLVM 21 / LLVM | DWARF 调试信息解析（ELF/PE/Mach-O） |
| rustfilt | 0.2.2（cargo install） | Rust v0/legacy 符号 demangle |
| llvm-pdbutil | llvm-mingw / Homebrew LLVM | PDB 类型/符号解析（Windows debug info） |
| llvm-undname | Homebrew LLVM | MSVC C++ 装饰名还原 |
| pycdc / pycdas | latest（C++ 编译） | Python 字节码反编译 |
| Temurin JDK | 25 | Ghidra 12.2 / jadx / apktool 运行时 |
| Unicorn Engine | 2.1.4 | 强制脱壳的 CPU 模拟执行（x86/x86_64） |
| 7-Zip | 25.01 | NSIS/Inno/MSI/CAB/7z-SFX 安装包与归档拆解 |
| .NET SDK + ILSpy CLI | 8.0 / 9.0 | .NET 程序集 → C# 源码 |
| llvm-mingw | 2026-11 | Windows PE 交叉编译（构建脱壳测试样本） |

`revdec tools` 会列出每个工具的可用状态与版本。缺工具不会导致失败——流水线会
记录跳过原因并继续用剩下的后端。

## 架构

详见 [docs/DESIGN.md](docs/DESIGN.md)。一句话：**四阶段流水线 + 可插拔后端**。

```
triage → format → unpack → container → analysis → report
                    ↓          ↓
               递归分析脱壳产物  递归分析内部可执行对象
```

新增一个后端 = 一个文件、一个 `Backend` 子类、`BACKENDS = [...]`，自动被发现。

## 验证结果

本地端到端验收（45 项检查，**含真实应用**）：

```bash
.venv/bin/python tests/fixtures/make_fixtures.py   # 生成 26 个样本（PE/ELF/Mach-O/APK/asar/
                                                   # PyInstaller/UPX/自解密PE/XOR/zlib/NSIS/MSI/…）
.venv/bin/python tests/run_tests.py                # PASS=45 FAIL=0 SKIP=0 WARN=0（约 6 分钟）
                                                   # 含 v4 真实应用: 微信开发者工具/Chrome/微信安装包/微信.app
```

> 注意：测试会把 `tests/out/` 清空，**不要并发跑两个 `run_tests.py`**。

实测能力（详细样例见 [docs/EXAMPLES.md](docs/EXAMPLES.md)）：

| 场景 | 实测结果 |
|---|---|
| Mach-O arm64 (clang) | Ghidra 恢复 4/4 函数真 C 代码（栈变量/栈保护/字符串/分支），~10–15s |
| PyInstaller 单文件 | 57 条目 / PYZ 106 模块 / 30 个 .pyc 反编译回源码（业务代码可读） |
| APK | 134 Java 类（jadx）+ 340 smali + 清单解码 + 风险结论 |
| UPX ELF | 自动脱壳 5.0MB→8.7MB 并递归分析（子报告 3577 函数） |
| Go 去符号 ELF | pclntab 恢复 3588 个函数名（Go 1.27 也支持） |
| .NET | CLR 元数据：程序集/类/方法/UserString（大程序集 496 类 4185 方法） |
| /bin/ls (fat) | 3 架构切片、180 导入、51 函数、25 段伪 C、代码签名信息 |
| asar | 210MB 真实 app.asar 解析、4000 文件上限提取、Electron 包名/版本 |
| **强制脱壳（UPX 工具禁用）** | Unicorn 模拟 83 万条指令/46 次 API 调用，OEP=原入口 0x13b0，`.text` 逐字节还原，重建 38 个导入，子报告 51 函数 |
| **自解密 stub** | OEP 在 VirtualAlloc 区（conf 0.93），解密出的 62B payload 逐字节还原 |
| **NSIS 安装包** | 256 条目/253 文件，递归分析 notepad++.exe（6905 函数）等 5 个 PE |
| **XOR / zlib 强制解码** | 恢复 key 0x5A / 偏移 0xc 的 zlib 流，解码出的 PE 与原始 sha256 一致并继续分析 |
| **.NET → C#** | ILSpy 反编译 HelloWorld.cs；Newtonsoft 实测 268 文件/294 类型/1.17MB C#，2.8s |
| **raw/shellcode** | 73B shellcode → 26 指令/3 函数 + PEB/syscall 证据；整个 PE `--raw` 116k 指令/200 函数 |
| **VM 壳识别** | VMProtect-like conf 0.95（.vmp0/.vmp1 熵 7.97+字符串）、Themida-like conf 0.95；正常 PE 零假阳性 |
| **VM 反虚拟化（玩具 VM）** | 12/12 handler 语义、44B 字节码解密后逐字节一致、147/147 动态 ops 还原（push/add/mul/print…），推出正确输出 36/55，0.32s |
| **VM 壳硬化脱壳** | 反调试硬化模拟 + 多阶段 dump，rebuilt PE 子分析 48 函数，partial 如实标注 |
| **真实微信 DLL（97MB）** | 0.16s 从 `.pdata` 恢复 **184,296** 个函数边界；`--profile fast` 全程 20.8s、0 错误 |
| **微信.app（1.4GB）** | 4.2s 完成 439 文件/1.5GB 清单：com.tencent.xinWeChat 4.2.0、9 个内嵌 .app、40 frameworks、Tencent 签名/沙箱/JIT/相机权限 |
| **微信开发者工具（Electron）** | `--profile balanced` 15 个子对象/6.2s，app.asar 224MB 解出 3082 个 JS，package.json/main 正确 |
| **Chrome.app（705MB）** | fast 扫描 26 个 Mach-O 0 失败；537MB Framework fast 7.5s、0 错误（自动降级 symbols 模式） |
| **微信 Windows 安装包（283MB）** | 7z 选择性拆 NSIS → WeChatInstallDll.dll(7062 函数)/WeChat.exe 等子对象递归分析 |
| **反编译名字注入（ObjC 样本）** | Ghidra 反编译 8/8 函数，函数名直接是 `doThing:with:` / `setTitle:` / `make` 等真实 selector，不再是 `FUN_...`；r2 侧注入 7 个方法名 |
| **扫描硬超时** | 每个对象独立 worker 进程 + 进程组 SIGKILL；实测卡死的 120s 级对象被准时清掉，整轮扫描仍能出 `summary.json`；曾出现的 943s 单文件卡死不再复现 |
| **扫描缓存** | 微信开发者工具 139s → 二次 **7.9s（18×）**；Chrome 112s → **5.3s（21×）** |
| **安装包预算优化** | 微信 283MB NSIS 安装包 fast 分析 **62s/905MB → 20.5s/511MB**，仍递归分析 3 个关键子对象 |
| **ELF 函数边界** | `.eh_frame` 解析：zig 交叉编译的 stripped ELF 4004 函数 **12.6ms**（r2 -A 需 0.97s，约 77×），x86/aarch64/ppc/s390x 全覆盖 |
| **组件/SBOM** | 微信 DLL fast 0.92s 识别 12 个组件（OpenSSL 1.1.1k/zlib/FFmpeg/Boost/…）；Electron Framework 识别 Chrome/Electron/Node.js 版本 |
| **风险评分** | 0-100 + low/medium/high/critical；真实 debug APK 56 HIGH，签名 Chrome 8 low，可直接做 CI 门禁 |
| **diff/HTML** | 版本对比 3 千-1 万函数报告 15-55ms；3 万函数 HTML 报告 0.05s/0.9MB（内嵌搜索/排序） |
| **一键强壳流程（v1.3）** | `revdec hardcase` 一条命令：识别/解包→硬化模拟→快照差分→转储导入→可加载性修复；自解密壳 3.86 秒全通（可加载性 100、partial=False），商业壳 194 秒部分成功（可加载性 98、明文串 5.4 万、导入 26/26） |
| **x64 异常分发 + 可加载性修复（v1.3）** | 补齐全套 `.pdata` 表驱动展开与向量异常处理器识别（实测 15,714 条运行时函数、旧致死违例被处理并继续）；重建镜像可加载性 30→100（三层验证全过、导入 26/26、15/16 段字节不变） |
| **强壳深层解析（v1.2）** | 模拟硬化后 Bandicam 跑 1.248 亿指令（×4.16）、API 调用 0→15、异常分发 10 次、`.themida` 整段 7.58MB 解密；快照差分+重建出 13.82MB 可解析镜像（6,489 函数）；新增转储导入 `ingest-dump` 与 `snapshot` 命令 |
| **Swift/ObjC 运行时元数据（腾讯柠檬清理）** | 主二进制实测：305 个 ObjC 类 / 4,795 个方法（含超类、可读属性声明、ivar）/ 9 个分类 / 47 个协议（350 个协议方法），4,795 个函数按 IMP 回填 selector（`sub_*` → `AppDelegate -[applicationDidFinishLaunching:]`）；另产出 class-dump 风格 `apple-classes.txt`；整包 fast 分析 115MB .app 9.9s；Swift 侧同机样本恢复 struct/enum/class 字段、协议名、109 个符号 demangle、5 条协议遵循关系（Person:Animal、Color:Equatable/Hashable/RawRepresentable）与 27 个类型成员；C++ 样本 `_ZN4demo6Widget3runEi` → `demo::Widget::run(int)` |
| **DWARF 调试信息（多语言）** | Go ELF：190 编译单元 / 5,752 个有地址子程序 / 4,000 类型（抽象声明已过滤，签名带 `(T, error)` 返回值与 `./pkg/file.go:line`）；MinGW PE：27 编译单元 / 87 子程序 / 216 类型（18 个函数按 low_pc 改名）；Mach-O `.o`：`struct Point`（成员+偏移）、`enum Color` 与 2 条完整签名；产物 `dwarf-types.txt` |
| **Rust 符号 demangle** | Rust 实测样本：610 个符号 / 560 个函数从 `_RNv...` 还原成 `std::...`、`main::main` |
| **PDB 调试信息（Windows PE）** | clang/lld-link 生成 PDB 实测：2 个类型（`struct Point` 成员偏移 0/4、`enum Color` 枚举值）、`int helper(int a, int b)`（参数名来自 S_LOCAL）、源文件行号（`t3.c:3`）、`main` 签名与地址、1 个函数按 PDB 改名、public 符号补全；Markdown/HTML 新增章节 |
| **.NET 元数据清单** | hello_dotnet 实测：`dotnet-types.txt` 输出 `class HelloWorld : System.Object` 与 `public static void Main(string[] args)`（ECMA-335 签名 blob 解析），报告/HTML 新增「托管元数据 (.NET)」章节 |
| **Java 类清单** | hello.apk 实测：134 个 jadx Java 文件 → `java-classes.txt` 126 个类，含包名、继承/实现、字段类型、方法签名（如 `onCreate(Bundle)`）；禁用 jadx 时 apktool smali 兜底产出 340 个类（`long[] test_`、`void main(java.lang.String[])`），报告/HTML 新增「Java 类清单」章节 |
| **强保护商业软件实测** | Themida 商业软件（Bandicam）：壳识别 conf 0.9 + 8 份内存快照 + 风险结论（partial，无 OEP）；腾讯柠檬/迅雷：13,001/10,000 函数边界、ObjC/Swift 伪 C、内置 SDK 指纹，详见 [docs/CASE_STUDY.md](docs/CASE_STUDY.md) |

## 边界与声明

- 强壳（Themida / VMProtect / Enigma / .NET Reactor 等）只能**识别**，静态脱壳需要
  动态 dump，本工具报告特征并给出提示，不做破解。
- Ghidra 对超大目标较慢，可用 `--max-functions` / `--timeout` 控制预算。
- Mach-O 可执行文件的 DWARF 通常位于独立 `.dSYM`（自动查找 `Foo.app.dSYM`/`Foo.dylib.dSYM`/`Foo.framework.dSYM`；`foo.o` 内嵌 DWARF 直接可用）；MSVC 构建的 PE 走 PDB 管线，MinGW/clang 构建则用内嵌 DWARF；DWARF 需要 `llvm-dwarfdump`，Rust v0 需要 `rustfilt`，缺工具时保留 mangled 名。
- PDB 需要 `llvm-pdbutil`（llvm-mingw 自带、Homebrew LLVM 也有）且 `.pdb` 文件在 CodeView 路径或 PE 同目录；.NET 的 portable PDB 不是 MSF 格式，不走这条管线；MSVC C++ 装饰名需要 `llvm-undname`，缺失时保留原名。
- 仅用于**互操作、安全审计、逆向工程学习**等合法用途；使用者需自行确保对目标
  文件拥有合法分析权限。不执行样本、不联网、不注入。

## License

Licensed under the MIT + No Capture License (MITNC-1.1), a source-available
license. See [LICENSE](LICENSE) for the full text.

This project orchestrates third-party open-source tools (radare2, Ghidra, LIEF,
jadx, apktool, UPX, GoReSym, pycdc, ...); each tool keeps its own license.
