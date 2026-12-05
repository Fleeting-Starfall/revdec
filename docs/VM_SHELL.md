# VM 壳（VMProtect / Themida）能脱到哪一步，为什么

先回答两个被问到的问题。

## 0. 「沙箱内执行」这个说法是我写错了

revdec **没有**任何系统级沙箱（没有虚拟机、没有容器、没有 seccomp/App Sandbox）。
强制脱壳用的是 **Unicorn Engine：一个用户态的 CPU 指令模拟器**（C 库）。
实际发生的是：revdec 进程把样本的 PE 映射成一块内存，然后让 Unicorn **逐条解释执行
x86/x86_64 指令**，把导入的 Windows API 换成 Python 函数。

- 样本的机器码**不会**被内核加载、不会 fork/exec、不会产生真实系统调用；
- 但 Unicorn 和 revdec 本身运行在你的用户态进程里，这不是隔离边界：
  如果反编译/模拟层有漏洞，理论上仍可能影响运行 revdec 的机器；
- 所以对真正不可信的样本，正确做法是**把 revdec 放进一次性虚拟机/容器**里跑，
  而不是依赖「模拟层」当沙箱。

文档里已改成「指令级仿真（emulation）」，不再使用「安全沙箱」措辞。

## 1. 普通加壳 vs VM 壳：本质不同

```
普通壳（UPX/ASPack/自解密 stub）
  磁盘:   [stub][加密的原程序]
  运行:   stub 解密 → 内存里出现“原程序的完整机器码” → 跳 OEP
  脱壳:   找到 OEP，dump 内存 = 原程序  ✅ 一定能“还原”

VM 壳（VMProtect / Themida / Code Virtualizer）
  保护时: 原机器码 → 编译成自定义字节码（VM bytecode）
  磁盘:   [外层壳][解释器(dispatcher+handlers)][加密字节码]
  运行:   解释器循环取指、解密、由 handler 模拟原指令的语义
  内存里: 只有解释器机器码 + VM 字节码 —— “原程序的机器码”从未出现
  脱壳:   dump 内存只能得到 VM 字节码和 handler，不是原程序  ❌ 不能简单还原
```

所以「把 VM 脱了」的准确说法是 **反虚拟化（devirtualization）**：
恢复每个 handler 的语义 → 还原 VM 程序的控制流/数据流 → 重新生成 IL 或机器码。

## 2. 为什么工业级 VM 壳很难脱

1. **Handler 语义混淆**：一个 `add` 可能被拆成十几条指令、混入垃圾指令、用互不相同的
   寄存器/内存单元实现；VMProtect 3.x 还会**为每个受保护程序重新变异一套 handler**
   （mutation），所以没有固定 handler 特征库。
2. **Dispatcher 多态**：handler 表被加密、间接跳转层层套娃、控制流平坦化，
   静态识别 dispatcher 边界都很难。
3. **字节码加密/重编码**：字节码在磁盘上加密，运行时按块解密甚至动态重编码，
   dump 出来的也可能只是中间态。
4. **反调试/反虚拟化**：RDTSC、CPUID hypervisor bit、PEB 字段、异常（SEH）驱动流程、
   TLS callback、检测调试器/模拟器；一旦识别到分析环境就走进假分支或直接崩溃。
5. **虚拟机逃逸/自校验**：校验自身代码段、检测内存断点、线程/时间一致性检查。

这决定了：**公开工具也没有“通用一键全脱”**。现在能做到接近工业级的是专用项目：
[NoVmp](https://github.com/can1357/NoVmp)（VMProtect x64 3.0–3.5 → VTIL IR → 再编译回 x64，
需要 Windows/VTIL，且依赖具体 VMP 版本与样本适配）、
[magicmida-rs](https://github.com/guoxing2024/magicmida-rs)（Themida 静态脱壳研究）、
[unthemidator](https://github.com/x86rc/unthemidator)（Themida/WinLicense 动态 dump）。

## 3. revdec v0.3 实际做到的三层

| 层 | 做什么 | 对真实 VM 壳的效果 |
|---|---|---|
| **L1 识别/指纹** | 产品判定（VMProtect/Themida/WinLicense/CodeVirtualizer/Enigma）、版本线索、VM section、VM entry 候选、反调试 API 清单、TLS callback、熵/overlay | ✅ 直接可用 |
| **L2 外层脱壳尝试** | 反-反调试硬化的 Unicorn 模拟：CPUID/RDTSC/NtQuery* 桩、PEB 清理、TLS callback 执行、多阶段内存快照；能脱**外层 packer**（Themida/WinLicense 的外壳、VMP 的 packer 段）就 dump 重建 PE。实测合成的 VMProtect-like 样本：2 次尝试、1 份 stage dump、重建 PE 后子分析 48 函数，`partial=true` | ⚠️ 部分壳可以；VM 段仍是字节码 |
| **L3 VM 层提取** | dispatcher 追踪、handler 表、字节码 dump（运行时解密后）、handler 语义差分探测、恢复 VM 程序的 ops 序列 | ⚠️ 简单/复古 VM：可完整恢复；VMProtect 3.x/Themida：通常 partial（拿到 handler 轨迹/字节码，语义不全） |

L3 对**自实现 VM / 老式 VMP 2.x 风格**是真正能"脱"的。实测（合成玩具 VM
`vm_toy_protected.exe`：12 个 handler、XOR 0x5A 加密的 44 字节字节码、运行时解密）：

```
vm_shell : VMProtect-like 指纹 conf=0.95（.vmp0/.vmp1 熵 7.97 + 产品字符串）
vm_devirt: dispatcher=0x140001503（147 次派发 / 10 个目标）
           handlers=12   bytecode=44B（解密后与明文逐字节一致）
           recovered_ops: push 7 | push 5 | add | push 3 | mul | print | ...
           静态 op 序列 26/26 匹配，动态 147/147 匹配，print 值 [36, 55]
           partial=false —— 这次是完整脱出来了
```

对 VMProtect 3.x / Themida 这类**变异 handler + 加密字节码**的真实壳，revdec 会给出
`partial` 结论 + 落盘 bytecode/handlers/trace，语义还原率取决于具体样本，
完整反虚拟化交给 NoVmp 一类专用工具接力。

## 4. 要「完整脱 VMProtect 3.x」还缺什么

路线（未在本机实现，因为都需要 Windows 侧工具链）：

1. 把 revdec 的 **trace/handlers 产物导出为 VTIL 可消费格式**；
2. 接 NoVmp（Windows 编译，或 Wine 运行）做 handler 语义 → VTIL IR → 重新生成 x64；
3. 对 Themida/WinLicense：动态 dump（unthemidator 路线）+ IAT 修复 + VM section 映射；
4. 需要**具体版本的样本**做回归：VMProtect 每个大版本 handler 家族不同。

revdec 已经预留 `REVDEC_*` 外部工具环境变量与 artifacts 接口，接这类工具只差一个小
adapter（不修改核心）。

## 5. 你有真实样本时的用法

```bash
# 先看是什么壳、VM entry 在哪、有哪些反调试
./revdec.sh analyze sample.exe --vm-trace -o out/vm

# 强制尝试外层脱壳（反调试硬化 + 多阶段 dump）
./revdec.sh analyze sample.exe --force --vm-trace -o out/vm

# 看 VM 层产物
ls out/vm/artifacts | grep -E 'vm-|handlers|bytecode|trace'
```

报告里会明确标注 `partial` 与失败原因，不会把"拿到字节码"说成"还原了原程序"。

## 6. 合规

这些能力用于安全审计、恶意样本分析、互操作与逆向学习。请确保你对目标样本拥有
合法分析授权；不用于绕过商业软件许可、破解或分发受保护软件。
