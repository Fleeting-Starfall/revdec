# revdec 实测示例

以下全部是**真实运行输出**（`tests/fixtures/bin/` 里的可复现样本），不是示意。

运行环境：macOS 27.3 arm64 / brew Python 3.12.16 / radare2 6.2.6 / Ghidra 12.2
（现场编译 macOS 原生反编译组件）/ jadx 1.5.7 / apktool 3.0.3 / UPX 5.3.0 /
GoReSym / pycdc / LIEF 1.0。

快速复现：

```bash
./revdec.sh decompile tests/fixtures/bin/hello_c_macho --decompiler ghidra --max-functions 3
./revdec.sh analyze   tests/fixtures/bin/hello_pyinstaller -o out/pyi
./revdec.sh analyze   tests/fixtures/bin/hello.apk          -o out/apk
```

---

## 1. Mach-O (arm64, clang -O1) → Ghidra 真反编译

命令：`revdec decompile tests/fixtures/bin/hello_c_macho --decompiler ghidra --max-functions 3`

```c
/* sym._add @ 0x100000448 (ghidra) */
int _add(int param_1,int param_2)
{
  return param_2 + param_1;
}

/* sym._greet @ 0x100000458 (ghidra) */
void _greet(char *param_1)
{
  int iVar1;
  char acStack_78 [96];
  long local_18;

  local_18 = *(long *)PTR____stack_chk_guard_100004008;
  _snprintf(acStack_78,0x60,"%s: hello %s","revdec clang fixture",param_1);
  iVar1 = _puts(acStack_78);
  if (*(long *)PTR____stack_chk_guard_100004008 != local_18) {
                    /* WARNING: Subroutine does not return */
    ___stack_chk_fail(iVar1);
  }
  return;
}

/* main @ 0x1000004c4 (ghidra) */
undefined8 entry(int param_1,long param_2)
{
  ...
  if (param_1 < 2) { param4 = "world"; }
  else             { param4 = *(char **)(param_2 + 8); }
  _snprintf(acStack_88,0x60,"%s: hello %s","revdec clang fixture",param4);
  _puts(acStack_88);
  iVar1 = _printf("sum=%d product=%d magic=0x%x\n",5,0x14,0x52455644);
  if (2 < param_1) {
    iVar1 = _strcmp(*(char **)(param_2 + 0x10),"--dump");
    if (iVar1 == 0) { iVar1 = _puts("dump mode"); }
  }
  ...
}
```

要点：函数签名、栈变量（`acStack_78[96]`）、字符串常量、栈保护
（`__stack_chk_guard` / `__stack_chk_fail`）、参数分支全部恢复；耗时 ≈ 10–15s。

---

## 2. PyInstaller 单文件 → 恢复 Python 源码

命令：`revdec analyze tests/fixtures/bin/hello_pyinstaller -o out/pyi --json`

解析结果：CArchive cookie（Python 3.12）、57 个 TOC 条目、PYZ 106 模块、
42 个二进制/依赖、30 个 `.pyc` 被 pycdc 反编译回 `.py`。

`out/pyi/pyinstaller/decompiled/pyc__module__hello_py.py`：

```python
# Source Generated with Decompyle++
# File: pyc__module__hello_py.pyc (Python 3.12)

'''hello_py.py - revdec PyInstaller fixture (frozen with --onefile).'''
import hashlib
import json
import sys

def payload():
    return {
        'fixture': 'revdec-pyinstaller',
        'ok': True,
        'values': list(range(8)),
        'python': sys.version.split()[0] }

def digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys = True).encode()).hexdigest()

def main():
    data = payload()
    print(json.dumps({
        'payload': data,
        'sha256': digest(data) }, indent = 2))
```

即：**冻结进去的业务代码被还原成可读源码**，不只是提取 .pyc。

---

## 3. APK → 清单 + Java 源码 + smali + 资源

命令：`revdec analyze tests/fixtures/bin/hello.apk -o out/apk --json`
（样本：androguard `TestActivity.apk`，Apache-2.0）

```
format: apk
AndroidManifest: package=tests.androguard versionName=1.0 minSdk=9 targetSdk=16
                 debuggable=true, components=1
jadx   : 134 Java classes   -> out/apk/jadx/sources/**
apktool: 340 smali files    -> out/apk/apktool/**
artifacts: AndroidManifest.xml(二进制), AndroidManifest.xml(解码), classes.dex,
           apk_res.txt, apk_signatures.txt, jadx_java_files.txt
findings: APK v1 signature present / 134 Java classes decompiled /
          Android package tests.androguard / debuggable application(risk)
```

`out/apk/jadx/sources/tests/androguard/TestInvoke.java`：

```java
package tests.androguard;

/* JADX INFO: loaded from: classes.dex */
public class TestInvoke {
    public TestInvoke() {
        TestInvoke1(42);
    }
    public int TestInvoke1(int i) {
        return TestInvoke2(i, 42);
    }
    ...
}
```

APK 里的 `lib/<abi>/*.so` 会被提取并**递归**进同一条流水线做 ELF 分析。

---

## 4. UPX 加壳 ELF → 自动脱壳 + 递归分析

命令：`revdec analyze tests/fixtures/bin/hello_linux_upx -o out/upx --json`

```
packed        : ['UPX']
upx.unpacked  : intermediate/01-upx/unpacked.bin
size          : 5,061,776  ->  8,689,774 bytes (脱壳后)
children[0]   : elf, 25 sections, 3577 functions
```

父文件只做脱壳，反汇编/符号恢复都在**子报告**里进行（不分析壳的 stub）。

---

## 5. Go 二进制（`-ldflags="-s -w"` 去符号）→ 函数名恢复

命令：`revdec analyze tests/fixtures/bin/hello_linux_stripped -o out/go --json`

```
format: elf / arch x86_64 / compiler go (go1.27.4)
functions: 3588  recovered_by=pclntab
finding: "Go binary: 5 user functions, module fixture/hello, go1.27.4"
```

说明：供应商的 GoReSym 不支持 Go 1.27，因此 revdec 内置 Go 1.18+ pclntab 解析
兜底（gore 路径在 Go ≤1.22 上验证 5067/5067 函数一致）。去符号的 Go 程序依然
能恢复完整函数名表。

---

## 6. .NET 程序集 → CLR 元数据

命令：`revdec analyze tests/fixtures/bin/hello_dotnet.exe -o out/dotnet --json`

```
format: pe / dotnet
assembly: 1-hello-world 0.0.0.0   runtime 2.5   metadata v4.0.30319
classes=2  methods=2  user_strings=1  refs=[mscorlib]  MVID...
```

真实大程序集（Newtonsoft.Json.dll，团队回归测试）：
496 classes / 4185 methods / 745 user strings / 11 namespaces / TFM
NETStandard2.0，并给出混淆启发式提示。

---

## 7. 真实系统二进制：`/bin/ls`（fat Mach-O，3 架构）

命令：`revdec analyze /bin/ls -o out/ls --json --decompile r2`

```
format: macho / fat  (slices: x86_64, arm64e, arm64e.x1)
sections=11  imports=180  libraries=3  functions=51  pdc-decompiled=25
code signature: present (CodeDirectory v0x20400), hardened_runtime=false
timings: lief 3ms / macho 17ms / strings 27ms / gosym 9ms / radare2 0.44s
```

`revdec triage` 对任意文件毫秒级识别；`--decompile none` 可只做解析不做反编译。

---

## 8. 验收测试（可复跑）

```bash
.venv/bin/python tests/fixtures/make_fixtures.py   # 生成/校验 15 个样本
.venv/bin/python tests/run_tests.py                # 28 项端到端检查
```

当前结果：

```
PASS=28  FAIL=0  SKIP=0  WARN=0  total=28  elapsed=54.47s
```

覆盖：PE/ELF/Mach-O(thin+fat)/.NET/Go(含去符号)/UPX/APK/JAR/.class/asar/
PyInstaller/.app bundle 的识别、解析、反编译、脱壳、容器提取与递归分析。

---

## 附：输出目录长什么样

```
out/demo/apk/
├── artifacts/                     # 落盘产物（manifest/dex/资源清单/签名）
├── apktool/                       # 解码后的 AndroidManifest + smali + res
├── jadx/sources/tests/androguard  # Java 源码
├── intermediate/                  # 工具工作目录
└── report.json                    # 结构化全量结果
```

---

# v0.2 强制能力实测

以下同样是真实运行输出（`tests/fixtures/bin/` 可复现样本）。

## 9. 强制脱壳：UPX 工具不可用时靠模拟执行脱壳

```bash
REVDEC_UPX=/nonexistent ./revdec.sh analyze tests/fixtures/bin/hello_mingw_upx.exe --force -o out/force
```

```
packed        : ['UPX']
unpack_force  : reason=written-page+function-prologue
                oep=0x1400013b0  confidence=0.85  rebuild_mode=in-place
                insns=831117     api_calls=46    dumped_regions=2
unpacked      : artifacts/02-unpacked.exe
validation    : ok=True  entrypoint=0x13b0  imports_rebuilt=38
children      : pe, 51 functions (r2 pdc 8 段反编译)
```

关键点：没有调用 `upx -d`，而是 **Unicorn 模拟执行 UPX stub**，桩掉
`GetProcAddress/LoadLibrary/VirtualProtect` 等 46 次 API 调用，追踪内存写入，
识别 OEP = 原程序入口 0x13b0，dump 内存并**原地重建 PE + 重建 38 个导入**；
`.text` 段与原始未加壳文件 **逐字节一致**（4,278 字节）。

自解密 stub（VirtualAlloc + 解密 + 跳转）样本：

```bash
./revdec.sh unpack tests/fixtures/bin/packed_selfdecrypt.exe -o out/selfdec
```
```
force unpack  : reason=written-page+heap-alloc-region+virtualprotect-exec+function-prologue
                oep=0x10001000 confidence=0.93
stats         : insns=755 api_calls=25
unpacked file : artifacts/02-unpacked.exe
child         : pe functions=41
```
解密出的 62 字节 payload 与 `selfdecrypt_payload.bin` 逐字节一致。
脱壳失败也不会白跑：会落盘 `memory_dump.bin` / `memory_map.json` / `api_calls.json`。

## 10. 安装包强制拆解（NSIS / MSI / 7z-SFX）

```bash
./revdec.sh analyze tests/fixtures/bin/npp_8.9.9.1_Installer.exe -o out/nsis
```
```
archive : type=nsis  entries=256  extracted_files=253  executables=12
children: notepad++.exe (6905 函数), GUP.exe, NppShell.dll, nppPluginList.dll,
          NppConverter.dll —— 全部递归解析
```
MSI：`type=msi entries=107 product="7-Zip 25.01"`；7z-SFX：`type=7z entries=106`。
支持递归：SFX 里再套安装器也能继续拆。

## 11. XOR / 压缩流强制解码

```bash
./revdec.sh analyze tests/fixtures/bin/xor_blob.bin -o out/xor
```
```
crypto: xor_keys=[{method:xor, key:0x5a, payload:pe, bytes:64512,
                  artifact:artifacts/02-decoded-xor-00000000.bin}]
        decoded sha256 == 原始 PE
children: pe (41+ 函数) —— 解码后的程序继续反编译
```

zlib 流（偏移 0xc）同样自动识别解压成 PE 并递归；另外还支持 gzip/bz2/xz、
PE/ELF/ZIP/PyInstaller 嵌入载荷雕刻（`carve`），实测从 4KB 随机前缀里准确切出 PE。

## 12. .NET → C# 真反编译（ILSpy）

```bash
./revdec.sh analyze tests/fixtures/bin/hello_dotnet.exe -o out/cs
```
`out/cs/artifacts/ilspy-csharp/HelloWorld.cs`：

```csharp
using System;

public class HelloWorld
{
	public static void Main(string[] args)
	{
		Console.WriteLine("Hello World!");
	}
}
```

真实大程序集：ILSpy 9.0 反编译 Newtonsoft.Json 13.0.3 → **268 个 .cs / 294 个类型
/ 2,197 个方法 / 1.17MB C# 源码，2.8 秒**。

## 13. raw / shellcode 模式

```bash
./revdec.sh analyze tests/fixtures/bin/shellcode_x64.bin --raw --arch x86_64 -o out/raw
```
```
raw: arch=x86_64 instructions=26 functions=3 engine=capstone
shellcode evidence: PEB/TEB access: mov rax, qword ptr gs:[0x60]
                    direct syscall
functions: entry, sub_4, sub_30（每段都带反汇编文本）
```
把整个 PE 用 `--raw` 分析也可以（入口 VA→文件偏移，116,096 条指令/200 个函数）。

## 14. 验收

```
PASS=37  FAIL=0  SKIP=0  WARN=0
```
覆盖 v0.1 的 28 项 + v0.2：强制脱壳（UPX 工具禁用路径 + 自解密样本）、
安装包（NSIS/MSI/SFX）、XOR/zlib 解码、raw shellcode、.NET→C#。

---

# v0.3 VM 壳：检测 + 硬化脱壳 + 反虚拟化（玩具 VM 实测）

## 15. VM 壳识别（合成指纹样本）

```bash
./revdec.sh analyze tests/fixtures/bin/vmprotect_like.exe --vm-trace
```
```
vm_shell: detected=true score=9
  VMProtect conf=0.95 evidence=[section .vmp0 (entropy 7.97, r-x),
    section .vmp1 (entropy 7.94, rw-), strings: VMProtect, .vmp0, .vmp1]
  attempts: harden-emulation(partial) + best-snapshot-rebuild -> vm_stage_rebuilt.exe
  child: pe 48 functions
```
`themida_like.exe` → Themida conf=0.95（附带 WinLicense 0.55 关联证据）；
`hello_mingw.exe` 等正常文件 → detected=false（无假阳性）。

## 16. 玩具 VM 的完整反虚拟化（真·脱 VM）

```bash
./revdec.sh analyze tests/fixtures/bin/vm_toy_protected.exe --vm-trace
```
```
vm_devirt:
  dispatcher     = 0x140001503   (147 次派发 / 10 个目标)
  handlers       = 12
  bytecode       = 44 B（运行时解密后与 ground truth 明文逐字节一致）
  recovered_ops  = push 7 | push 5 | add | push 3 | mul | print | push 0 | store 0
                   | push 1 | store 1 | load 1 | push 11 | ... (147 条动态 ops)
  static_match   = 26/26 (100%)   dynamic_match = 147/147 (100%)
  print_values   = [36, 55]       partial = false
```
产物：`vm-handlers.json`、`vm-bytecode.bin`、`vm-trace.jsonl`、`vm-recovered_ops.txt`。

## 17. 真实 VMProtect/Themida 的边界

对真实 VM 壳，L2 只能拿到**外层解包镜像 + 解密后的 VM 数据**（`partial=true`），
L3 的 handler 语义还原率取决于该版本 handler 变异程度；完整反虚拟化需要
NoVmp（VMProtect→VTIL）这类专用工具接力。原理、原因与路线见
[docs/VM_SHELL.md](docs/VM_SHELL.md)。

---

# v1.1 生产化增强实测

## 18. 版本对比 diff（同一二进制，v1.0 报告 vs v1.1 报告）

```bash
revdec diff out/v1/report.json out/v2/report.json -o diff.md
```
```
# revdec diff: `WeChatWin.dll` → `WeChatWin.dll`
**版本升级：+0 函数 / +0 导入 / 新增 3 个组件 / 新增 2 个发现项 / 风险 12 → 12**

## 组件变化 (components)   +2
| + | OpenSSL 1.1.1k (high) |
| + | zlib 1.2.7 (high)     |
```
同一文件 diff 恒为 0（55ms/5000 函数报告）；真实跨版本/跨 profile 对比 15-55ms。

## 19. 自包含 HTML 报告

```bash
revdec report out/wechat/report.json -o out/wechat/report.html
```
- 3 万函数/3 万字符串/3 万导入的合成报告：**0.05s / 0.9MB**；
- 真实微信 DLL（5000 函数）：**15ms / 306KB**；
- 内嵌搜索/排序/分页/反编译折叠，无任何外网依赖，可直接归档或发给人。

## 20. 组件 / SBOM 指纹

```
WeChatWin.dll (--profile fast, 0.92s)：
  OpenSSL 1.1.1k [high] / zlib 1.2.7 [high] / FFmpeg / Boost / protobuf /
  SQLite / libpng / libjpeg-turbo / libwebp / expat / harfbuzz / brotli
Electron Framework (--profile balanced, 1.28s)：
  Chrome 136.0.7103.177 / Electron 36.6.0 / Node.js 22.16.0 / V8 / libuv / ...
Chrome Framework (--profile balanced, 2.55s)：16 个组件（Chromium 158 + BoringSSL/Boost/...）
hello_linux_amd64：Go 1.27.4 [high]（0.20s）
```

## 21. 风险评分（CI 门禁直接可用）

| 样本 | 分数 | band | 主要理由 |
|---|---:|---|---|
| 真实 debug APK（v1 签名/旧 targetSdk/debuggable） | **56** | HIGH | debuggable、旧 SDK、v1-only 签名 |
| 微信 Windows 安装包 | 16 | low | EOL OpenSSL 1.1.1x |
| 签名 Chrome Framework | 8 | low | 未启用 hardened runtime |
| 无 findings 报告 | 0 | low | — |

```bash
jq -e '.tool_results.risk.score < 60' out/ci/report.json   # CI 门禁
```

## 22. ELF 函数边界（`.eh_frame`，无需 r2）

zig 交叉编译的 stripped ELF：`.eh_frame` 解析 **12.6ms 恢复 4004/4004 函数**
（r2 `-A` 需 0.97s 且只出 4001 个）；x86_64/aarch64/x86/ppc/ppc64/s390x 全支持；
x64 PE `.pdata`、Mach-O `LC_FUNCTION_STARTS` 保持原有能力。

## 23. 大安装包预算优化

微信 283MB NSIS 安装包 `analyze --profile fast`：**62s / 905MB → 20.5s / 511MB**，
仍递归分析 WeChatInstallDll.dll（7107 函数）、WeChat.exe（693）、WechatAppLauncher.exe（981）；
超预算子对象只做 triage 元数据并写进 `tool_results.archive.oversized_children`。
