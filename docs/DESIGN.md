# revdec 设计文档

**revdec = reverse decode / 强制解码**：把任意 EXE、APP、APK、Mach-O、ELF、.NET、JAR、
PyInstaller 包、Electron asar 等输入，经过「识别 → 脱壳 → 解析 → 反汇编/反编译 →
提取 → 报告」流水线，统一输出为可读的 Markdown 报告和结构化 JSON。

设计原则：**不重复造轮子**。反汇编器、反编译器、解包器、资源解码器全部复用成熟的
开源实现（radare2 / Ghidra / LIEF / capstone / jadx / apktool / UPX / GoReSym /
pycdc / androguard / pefile / pyelftools / macholib / dnfile），revdec 只做三件事：

1. **识别与路由**（triage）：判断输入是什么、该交给哪个后端；
2. **编排与兜底**（pipeline）：按依赖顺序调用后端、失败降级、递归处理嵌套对象；
3. **统一模型与输出**（model/report）：把各工具的异构输出归一为同一个 Report。

---

## 1. 总体架构

```
                     ┌────────────────────────────────────────────┐
   input file/dir ──▶│ revdec.cli  (analyze / decompile / extract / │
                     │              triage / batch / tools)        │
                     └───────────────┬────────────────────────────┘
                                     ▼
                     ┌────────────────────────────────────────────┐
                     │ revdec.pipeline.analyze()                  │
                     │   Triage ─▶ format ─▶ unpack ─▶ container   │
                     │                └────▶ analysis             │
                     └───────────────┬────────────────────────────┘
              ┌──────────────────────┼───────────────────────────┐
              ▼                      ▼                           ▼
     ┌────────────────┐   ┌──────────────────┐        ┌──────────────────┐
     │ format backend │   │ unpack backend   │        │ container backend│
     │ lief/pefile/   │   │ upx -d           │        │ apk/asar/pyinst/ │
     │ elftools/      │   │ (递归 unpacked)   │        │ bundle (.app)    │
     │ macholib/      │   └──────────────────┘        │ (递归 child)      │
     │ dnfile         │                               └──────────────────┘
     └────────────────┘            │
                                   ▼
                        ┌────────────────────┐
                        │ analysis backend   │
                        │ r2 / ghidra / gore │
                        │ / strings+entropy  │
                        └─────────┬──────────┘
                                  ▼
                     ┌────────────────────────────────┐
                     │ Report (dataclasses) ─▶ JSON /  │
                     │ Markdown / artifacts on disk    │
                     └────────────────────────────────┘
```

## 2. 流水线阶段

阶段顺序固定，由 `revdec/backends/base.py: STAGE_ORDER` 定义：

| 阶段 | 目的 | 典型后端 |
|---|---|---|
| `format` | 解析可执行文件/容器头，填 sections/imports/exports/symbols | LIEF(core)、pefile、pyelftools、macholib、dnfile |
| `unpack` | 去掉加壳/保护，**递归**分析脱壳后的文件 | UPX（`upx -d`）、**Unicorn 模拟执行强制脱壳** |
| `container` | 拆开复合容器，**递归**分析内部可执行对象 | APK/JAR、asar、PyInstaller、.app bundle、**NSIS/Inno/MSI/CAB/7z-SFX 安装包** |
| `analysis` | 反汇编、反编译、字符串/熵/保护特征、提取 | radare2、Ghidra、GoReSym、strings、**Swift/ObjC 运行时元数据（`apple_meta`：类型/字段/协议/类/方法/分类/IMP 改名 + class-dump）、C++ 符号 demangle（`cxx_names`）、Rust 符号 demangle（`rust_names`）、DWARF 调试信息（`debug_info`：签名（含 Go 多返回值）/结构体布局/源行号）、PDB 调试信息（`pdb_info`：Windows 类型/带参数名签名/源文件行号/public 符号）、托管元数据清单（`.NET dotnet-types.txt` / `Java java-classes.txt`，jadx 缺失时 apktool smali 兜底）、**元数据名字回填反编译器（r2 `afn` / Ghidra symbols.txt）**、嵌入载荷雕刻、XOR/压缩流解码、.NET→C#、raw/shellcode |

同一阶段内按 `Backend.priority` 升序执行；每个后端独立 try/except，失败只记录到
`report.errors`，不会中断整体分析（一个工具坏了不能拖死整条链）。

嵌套对象通过 `Context.analyze_child(path)` 递归进入同一条流水线，深度由
`Options.max_depth`（默认 2）限制，防止容器套娃导致无限递归。

## 3. 数据模型（`revdec/model.py`）

| 结构 | 含义 |
|---|---|
| `Report` | 一次分析的完整结果（身份信息、triage、sections、imports/exports、functions、strings、findings、children、artifacts、errors） |
| `Section` | 段：名称、VA、虚拟/原始大小、熵、权限、md5 |
| `Import` / `Export` / `Symbol` | 导入（模块+函数名/序号）、导出、符号 |
| `Function` | 函数：名称、VA、大小、指令数、调用目标、**反编译源码**、反编译器名 |
| `Resource` | 资源条目 |
| `Finding` | 结论/风险：level(info/notice/warn/risk)、标题、细节、来源后端 |
| `Artifact` | 落盘产物（脱壳文件、dex、so、pyc、java 源码、反编译 C 等） |

`Report.to_dict()` 即 JSON 输出格式；`report.render()` 渲染 Markdown。

## 3.5 强制脱壳（v0.2）

`revdec/unpack/` 实现了一条不依赖 packer 工具的脱壳链（x86 / x86_64 PE）：

1. **装载**：按 PE 头把镜像映射到 guest 内存（ImageBase 处放 headers+sections），
   再分配栈、堆、API 页；PEB/TEB 用 WRMSR 设置 fs/gs base，避免 stub 反调试崩溃。
2. **桩 API**：解析导入表，把每个 thunk 指向 API 页中一个假地址；Unicorn 代码钩子
   用 Python 实现 VirtualAlloc/VirtualProtect/GetProcAddress/LoadLibrary/memcpy/
   UCRT 启动等（x86 stdcall 与 x64 fastcall 分别处理），记录每次调用。
3. **追踪**：内存写钩子记录「哪些页被写过」，代码钩子记录控制流与指令数；
   自修改代码由 Unicorn 自动失效翻译缓存。
4. **找 OEP**：综合（a）跳进「被写过且不在原 stub 段」的页、（b）VirtualProtect
   标记可执行后进入、（c）新分配堆区中出现函数序言、（d）段熵从高变低 等信号的
   加权置信度；达到阈值即停。
5. **重建**：把 dump 覆盖回原段；若 OEP 在新区域则追加 `.unp` 段并改入口；
   遍历原导入表，把假地址还原为 API 名，**重建 `.idat` 导入表**（Hint/Name +
   IMAGE_IMPORT_DESCRIPTOR + IAT）；`pefile` 解析验证后才算成功。
6. **兜底**：任何阶段失败都会落盘 `memory_dump.bin` / `memory_map.json` /
   `api_calls.json` / `unpack_stats.json`，并记录失败原因，供 Ghidra/r2 手工分析。

实测：UPX-packed PE 在 **禁用 upx 工具**的情况下，模拟 83 万条指令、46 次 API 调用
后 OEP 与原程序入口一致，`.text` 逐字节还原，重建 38 个导入，子分析得到 51 个函数。

## 4. 后端契约

新增一个后端只需一个文件、约 30 行：

```python
from .base import STAGE_ANALYSIS, Backend

class MyBackend(Backend):
    name = "mybackend"
    stage = STAGE_ANALYSIS
    priority = 50

    def available(self) -> bool:          # 工具是否可用
        return self.tc.has("mytool")

    def supports(self, rep) -> bool:      # 该格式是否需要我
        return rep.format in ("pe", "elf")

    def apply(self, rep, ctx) -> None:    # 干活，直接改 rep
        tool = ctx.tc.get("mytool")
        res = tool.run(rep.path, timeout=ctx.opts.timeout)
        ...
        rep.functions.extend(...)
        rep.add_finding("notice", "...", "...", self.name)

BACKENDS = [MyBackend]
```

`revdec/backends/__init__.py` 会自动发现所有可导入模块里的 `Backend` 子类；
模块导入失败（依赖缺失/工具未装）会被静默跳过，工具链因此可以渐进增强。

约定：
- **绝不向调用者抛异常**，问题写 `rep.error(name, ...)`；
- 大块中间产物用 `ctx.save_bytes/save_text` 落到 `out/<name>/artifacts/`；
- 嵌套可执行对象用 `ctx.analyze_child()`，不要自己再调 `analyze()`；
- 时间预算 `ctx.opts.timeout` 必须尊重，超时保留已完成的部分结果。

## 5. 工具矩阵（全部为开源/可再分发）

| 工具 | 版本 | 作用 | 获取方式 |
|---|---|---|---|
| radare2 | 6.2.6 | 反汇编、函数发现、pdc 伪 C、xrefs | 官方 .pkg 解包复用（免 sudo） |
| Ghidra | 12.2 | **真正的反编译器**（C 伪代码） | 官方 zip + Temurin JDK25 + `gradlew buildNatives`（官方包不含 macOS 原生反编译组件） |
| LIEF | 1.0.0 | PE/ELF/Mach-O/DEX 统一解析 | pip |
| capstone | 5.0.7 | 指令级反汇编（备用/校验） | pip |
| pefile / pyelftools / macholib / dnfile | latest | 各格式深挖（资源/PDB/符号/CLR） | pip |
| jadx | 1.5.7 | DEX → Java 源码 | 官方 zip |
| apktool | 3.0.3 | APK 资源 + smali + 清单解码 | 官方 jar |
| androguard | 4.1.4 | APK/AXML/DEX 纯 Python 兜底 | pip |
| UPX | 5.3.0 | 脱 UPX 壳（官方无 macOS 包，源码编译） | 源码 + CMake |
| GoReSym | latest | 从 Go 二进制恢复函数名/构建信息 | Go 源码编译 |
| pycdc / pycdas | latest | Python 字节码反编译（C++ 实现） | 源码 + CMake |
| pyinstaller | 6.22 | （测试用）生成 PyInstaller 样本 | pip |
| **Unicorn Engine** | 2.1.4 | 强制脱壳的 CPU 模拟执行 | pip |
| **7-Zip** | 25.01 | NSIS/Inno/MSI/CAB/7z-SFX 安装包、归档、DMG | 官方 mac 二进制 |
| **.NET SDK + ILSpy CLI** | 8.0 + 9.0 | .NET → C# 源码反编译 | dotnet-install + `dotnet tool` |
| **llvm-mingw** | 2026-11 | Windows PE 交叉编译（生成脱壳/加壳测试样本） | 官方 prebuilt |

## 6. 输出布局

```
out/<sample>/
  report.json           # 结构化全量结果
  artifacts/            # 脱壳文件、dex、so、pyc、java、反编译 C ...
  children/<n>-<name>/  # 递归分析结果（每个嵌套对象一个目录）
  intermediate/         # 工具工作目录（Ghidra project 等）
```

## 7. 与「动态分析」的关系

revdec 全部为**静态 + 指令级模拟**分析：样本的机器码**从不在宿主机作为进程执行**
（不 fork/exec、不注入、不联网）。强制脱壳用 Unicorn 在本进程内逐条模拟 CPU 指令，
并把导入 API 替换成 Python 桩函数——这是**指令级仿真（emulation）**，不是系统级
沙箱隔离：仿真器本身就是 revdec 进程的一部分，安全性取决于 Unicorn 与各家解析器的
健壮性。因此对真正不可信的样本，建议把 **revdec 本身**放在一次性虚拟机/容器里跑，
而不是只依赖模拟层。后续方向（未实现）：ARM64 Windows PE 模拟、异常/SEH 驱动型
stub、API hash 解析、Frida/LLDB 真机动态 dump。

## 8. v1.0 生产化（真实大目标）

| 关注点 | 实现 |
|---|---|
| 规模扫描 | `revdec scan`：递归发现、优先级排序、`--jobs` 进程池、sha256+工具指纹缓存（二次 18–21×）、JSONL 流式、summary/index、SIGINT 部分结果 |
| 预算 | `revdec/budget.py`：按大小分 small/medium/large/huge × profile(fast/balanced/deep) 决定 r2 模式（full/fast/symbols/off）、是否 Ghidra、超时与列表上限；跳过原因写入 `tool_results.budget`，不报 error |
| 大二进制函数清单 | PE `.pdata` / Mach-O `LC_FUNCTION_STARTS` 直接恢复边界（微信 97MB DLL：18.4 万函数 / 0.16s），mmap 读取、FAT 切片支持 |
| 大型 .app | 全量 inventory（万级文件毫秒级）、嵌套 .app/helpers/frameworks/plugins、asar/Electron、签名/entitlements/notarization/dylib 图、按 profile 调度子对象、超预算只做元数据 |
| 生产接口 | `revdec doctor`（工具链/环境/CI 自检）、`scripts/install.sh`（editable 安装 + `revdec` 命令）、`REVDEC_*` 工具覆盖、`tests/bench.py` 基准、45 项 e2e（含真实微信/Chrome） |

## 9. 已知限制

- 强壳（Themida/VMProtect/Enigma 等）只能**识别**；模拟脱壳对它们通常失败（可落盘
  memory dump 供进一步分析），需要真机/模拟器动态 dump。
- 强制脱壳目前只支持 **x86 / x86_64 Windows PE**；ARM64 PE、ELF/Mach-O 的 upx
  以外的 packer 暂未模拟。stub 使用 SEH/异常流、多阶段同页自修改、超大分配区
  （>32MB）时可能错过 OEP。
- Ghidra 反编译对超大二进制较慢：auto 模式下对 >6MB 或 >3000 函数的 Go 程序
  自动跳过（r2 的 pdc 兜底），`--deep` / `--decompile ghidra` 可强制。
- 官方 Ghidra 12.2 发布包**不含 macOS 原生反编译组件**，需 `gradlew buildNatives`
  现场编译（bootstrap 已自动化）；Ghidra 12.2 要求 JDK 25+。
- scan 的每个对象跑在独立 worker 进程（进程组）中，父进程按 profile 的硬墙钟预算 SIGKILL 整个进程组；超时记为 skipped/timeout，不阻塞其余对象。r2 会话在 `open()` 之前就启动看门狗，`open()` 卡死时按 `ps` 祖先链杀掉 radare2 子进程。
- Swift 非 `@objc` 方法名在**完全 strip 的 release 二进制**里不落地（`strip -x -S` 后 `__TEXT`/`__DATA` 无方法 mangled 名），只能靠符号表恢复；类型/字段/协议遵循关系（`__swift5_proto` + chained-fixup bind）不受影响。
- GoReSym 不支持 Go 1.27，revdec 内置 Go 1.18+ pclntab 解析兜底（去符号 ELF/PE/
  Mach-O 均可恢复函数名）。
- .NET 只做元数据/方法名/UserString 恢复，未接 ILSpy 级别 IL 反编译（需 dotnet SDK）。
- UPX 官方 5.x 不再发布 macOS 二进制（源码编译），且无法压缩 Mach-O/PE 混合样本；
  测试以 ELF 为主，PE/Mach-O 脱壳取决于 UPX 是否识别该变体。
- 反编译输出仅供互操作、安全审计、逆向学习等合法用途；请勿用于侵犯版权或恶意目的。
