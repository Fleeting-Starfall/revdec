"""Raw code / shellcode analysis backend (capstone).

For blobs that are not a recognised container (or for any file when the user
forces ``--raw``), there is no header to lean on: no sections, no entry point,
no symbols.  This backend therefore does a linear-sweep disassembly of the
region, recovers candidate functions from the linear listing, and runs
shellcode/loader heuristics over the decoded instructions:

* architecture from ``--arch`` when given, else from triage / headers, else a
  documented x86_64 guess;
* candidate functions: entry, direct call/jmp targets, common prologues
  (``push rbp``/``mov rbp, rsp``/``sub rsp``/``endbr64``/``stp x29, x30``),
  and instruction boundaries after ``ret``/``jmp`` (padding skipped);
* one ``Function`` per candidate with the disassembly as its "decompilation"
  (``decompiler="capstone"``) plus call references;
* heuristics: PEB/TEB access (``fs:[0x30]`` / ``gs:[0x60]``), direct
  ``syscall``/``int 0x80``/``svc``, ``call $+5`` GetPC delta trick, indirect
  ``jmp reg``, embedded API names, stack strings, null-free code and embedded
  high-entropy (encrypted) chunks;
* the full linear listing is saved as an artifact and a summary is stored under
  ``tool_results["raw"]``.

The capstone path has no external process dependency, so raw mode works even
when radare2/Ghidra are missing or refuse to load the blob.
"""
from __future__ import annotations

import bisect
import os
import re
import struct
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..model import Function, Report
from ..util import entropy, human_size, safe_name, truncate
from .base import STAGE_ANALYSIS, Backend, Context

try:  # pragma: no cover - import guard
    import capstone
    from capstone import (CS_ARCH_ARM, CS_ARCH_ARM64, CS_ARCH_MIPS,
                          CS_ARCH_X86, CS_MODE_32, CS_MODE_64, CS_MODE_ARM,
                          CS_MODE_BIG_ENDIAN, CS_MODE_MIPS32, CS_MODE_MIPS64)

    _CAPSTONE_OK = True
    _CAPSTONE_ERROR = ""
except Exception as exc:  # pragma: no cover
    capstone = None  # type: ignore
    _CAPSTONE_OK = False
    _CAPSTONE_ERROR = f"{type(exc).__name__}: {exc}"

NAME = "raw"

#: Never sweep more than this much data: a raw blob larger than that is
#: almost always a container we should have detected, and a linear sweep of
#: many megabytes only burns time.
MAX_REGION = 512 * 1024
MAX_INSTRUCTIONS = 250_000
MAX_FUNCTIONS = 200
MAX_FUNC_TEXT = 6000
MAX_LISTING_BYTES = 4 * 1024 * 1024
MAX_STRINGS = 40

#: Auto mode only engages for small, unknown, non-text blobs (``--raw``
#: bypasses every check).
AUTO_MAX_BYTES = 2 * 1024 * 1024
AUTO_MIN_BYTES = 16
AUTO_MAX_PRINTABLE = 0.85

TERMINAL_MNEMONICS = {
    "ret", "retf", "iret", "iretd", "iretq", "jmp", "ljmp", "b", "br", "bx",
    "blr", "eret", "ud2", "hlt", "int3",
}
PAD_MNEMONICS = {"nop", "int3", "hlt", "ud2"}
ENDbr_MNEMONICS = {"endbr64", "endbr32", "bti"}

#: x86 prologue byte patterns (strict: only canonical function starts).
X86_PROLOGUES: Tuple[bytes, ...] = (
    b"\x55\x8b\xec",          # push ebp; mov ebp, esp
    b"\x55\x48\x89\xe5",      # push rbp; mov rbp, rsp
    b"\x55\x48\x8b\xec",      # push rbp; mov rbp, rsp (alt encoding)
    b"\x53\x48\x83\xec",      # push rbx; sub rsp, imm
    b"\x55\x53",              # push rbp; push rbx
    b"\x41\x55",              # push r13 (common in optimized code)
    b"\x41\x57",              # push r15
    b"\x48\x83\xec",          # sub rsp, imm8 (leaf-ish, no frame pointer)
    b"\x48\x81\xec",          # sub rsp, imm32
)
JMP_REG_RE = re.compile(
    r"^(?:r(?:1[0-5]|[89]|[abcd]x|[sd]i|[sb]p)|e(?:[abcd]x|[sd]i|[sb]p)|r8d|"
    r"(?:x|w|b)[0-9]{1,2}|sp|lr|ip|pc)$")
HEX_TARGET_RE = re.compile(r"^0x([0-9a-fA-F]+)$")
PEB_RE = re.compile(r"\b(?:fs|gs):\[0x(?:0|18|30|60)\]")
PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{5,}")
SUSPICIOUS_APIS: Tuple[bytes, ...] = (
    b"VirtualAlloc", b"VirtualAllocEx", b"VirtualProtect", b"VirtualProtectEx",
    b"LoadLibraryA", b"LoadLibraryW", b"GetProcAddress", b"CreateThread",
    b"CreateRemoteThread", b"WriteProcessMemory", b"NtCreateThreadEx",
    b"NtWriteVirtualMemory", b"RtlCreateUserThread", b"QueueUserAPC",
    b"WinExec", b"ShellExecuteA", b"ShellExecuteW", b"URLDownloadToFileA",
    b"URLDownloadToFileW", b"InternetOpenA", b"InternetOpenW",
    b"GetModuleHandleA", b"GetModuleHandleW", b"SetWindowsHookExA",
    b"SetWindowsHookExW", b"IsDebuggerPresent", b"CheckRemoteDebuggerPresent",
    b"kernel32.dll", b"ntdll.dll", b"WinHttpOpen", b"CryptDecrypt",
)
#: Known shellcode/loader library strings that are meaningful even alone.
STRONG_API_MARKERS = {
    b"VirtualAlloc", b"VirtualAllocEx", b"VirtualProtect", b"GetProcAddress",
    b"LoadLibraryA", b"LoadLibraryW", b"CreateRemoteThread", b"WinExec",
    b"URLDownloadToFileA", b"URLDownloadToFileW", b"NtCreateThreadEx",
    b"RtlCreateUserThread", b"QueueUserAPC",
}

_ARCH_TABLE: Dict[str, Tuple[int, int, int]] = {}


def _build_arch_table() -> None:
    """Map user/triage arch names to (capstone arch, capstone mode, bits)."""
    if not _CAPSTONE_OK:
        return
    x86 = (CS_ARCH_X86, CS_MODE_32, 32)
    x64 = (CS_ARCH_X86, CS_MODE_64, 64)
    arm = (CS_ARCH_ARM, CS_MODE_ARM, 32)
    arm64 = (CS_ARCH_ARM64, CS_MODE_ARM, 64)
    mips32 = (CS_ARCH_MIPS, CS_MODE_MIPS32, 32)
    mips64 = (CS_ARCH_MIPS, CS_MODE_MIPS64, 64)
    for name in ("x86", "i386", "i486", "i586", "i686", "x86_32", "x32",
                 "x86-32", "80386"):
        _ARCH_TABLE[name] = x86
    for name in ("x86_64", "x64", "amd64", "x86-64", "em64t", "x86_64h"):
        _ARCH_TABLE[name] = x64
    for name in ("arm", "armv6", "armv7", "armv7l", "armhf", "arm32",
                 "thumb", "armv8", "armv8a"):
        _ARCH_TABLE[name] = arm
    for name in ("arm64", "aarch64", "arm64e", "arm64_32", "armv8.3"):
        _ARCH_TABLE[name] = arm64
    for name in ("mips", "mipsel", "mips32", "mips32el"):
        _ARCH_TABLE[name] = mips32
    for name in ("mips64", "mips64el"):
        _ARCH_TABLE[name] = mips64


_build_arch_table()


@dataclass
class _Insn:
    __slots__ = ("addr", "size", "mnemonic", "op_str", "raw")
    addr: int
    size: int
    mnemonic: str
    op_str: str
    raw: bytes


@dataclass
class _Plan:
    """Where to sweep and which address base to report."""
    start: int = 0
    base: int = 0
    length: int = 0
    source: str = "offset 0"
    note: str = ""


class RawBackend(Backend):
    """capstone: linear-sweep disassembly + shellcode heuristics for raw blobs."""

    name = NAME
    stage = STAGE_ANALYSIS
    priority = 15  # before r2/ghidra: gives them a function map if they can load
    description = "raw code / shellcode: capstone disassembly, functions, C2 heuristics"

    # ------------------------------------------------------------- capability
    def available(self) -> bool:
        return _CAPSTONE_OK

    def unavailable_reason(self) -> str:
        return "" if _CAPSTONE_OK else f"capstone is not importable: {_CAPSTONE_ERROR}"

    def supports(self, rep: Report) -> bool:
        # `supports()` does not receive the Context, so it only filters by
        # format/file shape here; forced-vs-auto raw mode is decided in
        # `apply()` once `ctx.opts.raw` is visible.
        if getattr(rep, "format", "") not in ("unknown", "pe", "elf", "macho",
                                              "dex", "executable"):
            return False
        if os.path.isdir(rep.path) or not os.path.isfile(rep.path):
            return False
        try:
            return os.path.getsize(rep.path) > 0
        except OSError:
            return False

    # ------------------------------------------------------------------ work
    def apply(self, rep: Report, ctx: Context) -> None:
        try:
            self._run(rep, ctx)
        except Exception as exc:  # never raise out of a backend
            rep.error(self.name, f"{type(exc).__name__}: {exc}")

    # ------------------------------------------------------------------ run
    def _run(self, rep: Report, ctx: Context) -> None:
        forced = bool(getattr(ctx.opts, "raw", False))
        if not forced and not self._auto_candidate(rep):
            return
        if NAME in rep.tool_results:
            return
        try:
            size = os.path.getsize(rep.path)
        except OSError as exc:
            rep.error(self.name, f"cannot stat input: {exc}")
            return

        started = time.time()
        arch_info = _resolve_arch(rep, ctx)
        arch, bits, cs_arch, cs_mode, guessed, requested_note = arch_info
        plan = _plan_region(rep, size, forced)
        data = _read_region(rep.path, plan)
        if not data:
            rep.error(self.name, "could not read the analysis region")
            return

        md = capstone.Cs(cs_arch, cs_mode)  # type: ignore[union-attr]
        md.detail = False
        md.skipdata = False
        deadline = time.time() + max(10.0, min(_num(ctx.opts.timeout, 240.0), 120.0))
        insns, halted_at, capped = _decode(md, data, plan.base, deadline)
        if not insns:
            rep.tool_results[NAME] = {
                "mode": "forced" if forced else "auto",
                "arch": arch, "bits": bits, "engine": "capstone",
                "instructions": 0, "functions": 0, "candidates": 0,
                "entry_offset": plan.base,
                "note": "no instruction could be decoded",
                "elapsed": round(time.time() - started, 2),
            }
            if forced:
                rep.add_finding(
                    "notice", "raw mode: no instructions decoded",
                    f"capstone could not decode the first bytes as {arch}/{bits}; "
                    f"try a different --arch", self.name)
            return

        region_end = insns[-1].addr + insns[-1].size
        candidates = _candidates(insns, plan.base, region_end, cs_arch)
        truncated_candidates = max(0, len(candidates) - MAX_FUNCTIONS)
        candidates = candidates[:MAX_FUNCTIONS]

        functions = self._functions(rep, insns, candidates, region_end, plan,
                                    cs_arch)
        # auto mode is only worth reporting when it found real code
        if not forced and len(insns) < 6:
            if getattr(rep, "format", "") in ("unknown", "executable"):
                # keep r2/ghidra from re-parsing an undecodable junk blob
                rep.format = "raw"
                rep.arch = arch
                rep.bits = bits
            rep.tool_results[NAME] = {
                "mode": "auto", "arch": arch, "bits": bits,
                "engine": "capstone", "instructions": len(insns),
                "functions": 0, "candidates": 0, "entry_offset": plan.base,
                "skipped": True,
                "note": "too few decodable instructions for auto raw mode",
                "elapsed": round(time.time() - started, 2),
            }
            return

        rep.functions.extend(functions)
        # Shellcode/loader heuristics only make sense for an otherwise
        # unstructured blob.  On a real PE/ELF/Mach-O (user forced --raw to
        # glance at the entry region) PEB/TEB access and indirect jumps are
        # ordinary runtime code, so only the disassembly is reported.
        if rep.format in ("raw", "unknown"):
            evidence, strong, weak = _shellcode_heuristics(
                rep, ctx, data, insns, plan, forced)
        else:
            evidence, strong, weak = [], 0, 0
        extra_indicators = _object_heuristics(data) \
            if rep.format in ("raw", "unknown") else []

        listing = _listing(rep, insns, functions, plan, arch, bits, cs_arch,
                           forced)
        listing = truncate(listing, MAX_LISTING_BYTES)
        artifact = ctx.save_text(f"raw-disassembly-{safe_name(os.path.basename(rep.path), 40)}.asm",
                                 listing)
        rep.add_artifact("disassembly", artifact, self.name,
                         f"{len(insns)} instructions, {arch}/{bits}")
        if plan.start or plan.length < size:
            region_path = ctx.save_bytes("raw-region.bin", data)
            rep.add_artifact("raw-region", region_path, self.name,
                             f"file offset 0x{plan.start:x}, "
                             f"{human_size(len(data))} of {human_size(size)}")

        indicators = list(evidence)
        if extra_indicators:
            indicators.extend(extra_indicators)
        score = strong * 2 + min(3, weak + len(extra_indicators))
        elapsed = round(time.time() - started, 2)
        rep.tool_results[NAME] = {
            "mode": "forced" if forced else "auto",
            "engine": "capstone",
            "arch": arch,
            "bits": bits,
            "base": plan.base,
            "entry_offset": plan.base,
            "region_offset": plan.start,
            "region_size": len(data),
            "instructions": len(insns),
            "functions": len(functions),
            "candidates": len(candidates) + truncated_candidates,
            "candidates_truncated": truncated_candidates,
            "shellcode_evidence": indicators,
            "shellcode_score": score,
            "halted_at": halted_at,
            "capped": capped,
            "elapsed": elapsed,
        }

        # ---- patch report-level identity --------------------------------
        # A blob that triage could not identify (or that the user forced into
        # raw mode) is now analysed *as raw code*: reflect that in the report
        # and keep later native backends (r2/ghidra) from re-parsing garbage
        # and logging spurious "no functions" errors on a shellcode blob.
        if getattr(rep, "format", "") in ("unknown", "executable"):
            rep.format = "raw"
            rep.subformat = (rep.subformat + "+raw").lstrip("+")
            rep.arch = arch
            rep.bits = bits
        elif not rep.arch:
            rep.arch = arch

        # ---- findings ----------------------------------------------------
        region = f"0x{plan.start:x}+0x{len(data):x} ({plan.source})"
        rep.add_finding(
            "info", "raw code analysis (capstone)",
            f"{arch}/{bits}-bit, {len(insns)} instructions, "
            f"{len(functions)} candidate functions, region {region}"
            + (", forced --raw" if forced else ", auto-detected")
            + f" ({elapsed}s)", self.name)
        if guessed:
            rep.add_finding(
                "notice", "raw architecture guessed",
                f"no usable architecture hint; defaulted to {arch}/{bits}. "
                f"Pass --arch (x86|x86_64|arm|arm64|mips) if this is wrong.",
                self.name)
        if requested_note:
            rep.add_finding("notice", "raw architecture override", requested_note,
                            self.name)
        if not forced:
            rep.add_finding(
                "info", "raw mode auto-detected",
                f"unknown format, {human_size(size)} non-text blob; "
                f"linear-sweep disassembly attempted as {arch}/{bits}", self.name)
        if halted_at is not None:
            rep.add_finding(
                "notice", "raw disassembly stopped early",
                f"invalid instruction at 0x{halted_at:x} after "
                f"{len(insns)} instructions; the rest is data/encrypted",
                self.name)
        if capped:
            rep.add_finding("notice", "raw disassembly capped",
                            f"stopped at {MAX_INSTRUCTIONS} instructions "
                            f"({MAX_REGION // 1024} KiB region limit)", self.name)
        if truncated_candidates:
            rep.add_finding("notice", "raw function candidates truncated",
                            f"{truncated_candidates} candidates beyond the "
                            f"{MAX_FUNCTIONS} limit were merged into their "
                            f"predecessor", self.name)
        if score >= 4:
            rep.add_finding("warn", "shellcode-like code", "; ".join(indicators),
                            self.name)
        elif score >= 2:
            rep.add_finding("notice", "shellcode indicators",
                            "; ".join(indicators), self.name)
        elif indicators:
            rep.add_finding("info", "weak shellcode indicators",
                            "; ".join(indicators), self.name)
        ctx.emit(f"raw: {arch}/{bits}, {len(insns)} instructions, "
                 f"{len(functions)} functions, shellcode_score={score} "
                 f"in {elapsed}s")

    # ------------------------------------------------------------- functions
    def _functions(self, rep: Report, insns: Sequence[_Insn],
                   candidates: Sequence[int], region_end: int, plan: _Plan,
                   cs_arch: int) -> List[Function]:
        addrs = [ins.addr for ins in insns]
        out: List[Function] = []
        for idx, start in enumerate(candidates):
            end = candidates[idx + 1] if idx + 1 < len(candidates) else region_end
            i0 = bisect.bisect_left(addrs, start)
            i1 = bisect.bisect_left(addrs, end)
            chunk = insns[i0:i1]
            if not chunk:
                continue
            calls: List[int] = []
            lines: List[str] = []
            width = 16 if plan.base > 0xFFFFFFFF else 8
            for ins in chunk:
                lines.append(f"0x{ins.addr:0{width}x}  {ins.raw.hex():<20} "
                             f"{ins.mnemonic} {ins.op_str}".rstrip())
                if ins.mnemonic in ("call", "bl", "blx", "jal"):
                    target = _direct_target(ins)
                    if target is not None:
                        if target not in calls:
                            calls.append(target)
            name = "entry" if start == plan.base else f"sub_{start:x}"
            fn = Function(name=name, va=start, n_instr=len(chunk),
                          size=max(0, chunk[-1].addr + chunk[-1].size - start),
                          calls=calls[:64],
                          decompiled=truncate("\n".join(lines), MAX_FUNC_TEXT),
                          decompiler="capstone")
            out.append(fn)
        return out

    # ---------------------------------------------------------------- auto
    def _auto_candidate(self, rep: Report) -> bool:
        """Cheap, conservative gate for automatic raw analysis."""
        if getattr(rep, "format", "") != "unknown":
            return False
        try:
            size = os.path.getsize(rep.path)
        except OSError:
            return False
        if not (AUTO_MIN_BYTES <= size <= AUTO_MAX_BYTES):
            return False
        head = _read_head(rep.path, min(4096, size))
        if not head:
            return False
        if head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"7z\xbc\xaf",
                        b"Rar!", b"\x1f\x8b", b"BZh", b"\xfd7zXZ",
                        b"\x28\xb5\x2f\xfd", b"MSCF", b"\xd0\xcf\x11\xe0"):
            return False
        if head.count(0) == len(head):
            return False
        printable = sum(1 for b in head if 0x20 <= b <= 0x7E or b in b"\r\n\t")
        if printable / len(head) > AUTO_MAX_PRINTABLE:
            return False
        return True


# ---------------------------------------------------------------- planning
def _num(value: Any, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _resolve_arch(rep: Report, ctx: Context) -> Tuple[str, int, int, int, bool, str]:
    """Return (arch_name, bits, cs_arch, cs_mode, guessed, override_note)."""
    requested = str(getattr(ctx.opts, "arch", "") or "").strip().lower()
    note = ""
    if requested:
        entry = _ARCH_TABLE.get(requested)
        if entry:
            cs_arch, cs_mode, bits = entry
            arch = _canonical(requested)
            cs_mode = _apply_endian(rep, arch, cs_mode)
            return arch, bits, cs_arch, cs_mode, False, note
        note = (f"--arch {requested!r} is not a supported raw architecture "
                f"(x86, x86_64, arm, arm64, mips); using heuristics")
    for hint in (getattr(rep, "arch", ""), getattr(rep, "machine", "")):
        key = str(hint or "").strip().lower()
        if not key:
            continue
        matched = key
        entry = _ARCH_TABLE.get(key)
        if entry is None:
            # triage emits e.g. "machine-0x1c4" / "cpu-..." for odd machines
            for token in key.replace(",", " ").split():
                entry = _ARCH_TABLE.get(token)
                if entry:
                    matched = token
                    break
        if entry:
            cs_arch, cs_mode, bits = entry
            arch = _canonical(matched)
            cs_mode = _apply_endian(rep, arch, cs_mode)
            return arch, bits, cs_arch, cs_mode, False, note
    bits = int(getattr(rep, "bits", 0) or 0)
    default = "x86" if bits == 32 else "x86_64"
    cs_arch, cs_mode, bits = _ARCH_TABLE[default]
    return default, bits, cs_arch, cs_mode, True, note


def _apply_endian(rep: Report, arch: str, mode: int) -> int:
    if getattr(rep, "endian", "") != "big":
        return mode
    if arch.startswith(("mips", "arm")):
        return mode | CS_MODE_BIG_ENDIAN
    return mode


def _canonical(name: str) -> str:
    for names, value in (
        (("x86_64", "x64", "amd64", "x86-64", "em64t", "x86_64h"), "x86_64"),
        (("arm64", "aarch64", "arm64e", "arm64_32", "armv8.3"), "arm64"),
        (("mips", "mipsel", "mips32", "mips32el"), "mips"),
        (("mips64", "mips64el"), "mips64"),
        (("arm", "armv6", "armv7", "armv7l", "armhf", "arm32", "thumb",
          "armv8", "armv8a"), "arm"),
    ):
        if name in names:
            return value
    return "x86"


def _plan_region(rep: Report, size: int, forced: bool) -> _Plan:
    """Pick the file range to sweep: the entry point's code, else offset 0."""
    plan = _Plan()
    if getattr(rep, "format", "") in ("pe", "elf", "macho") \
            and getattr(rep, "entrypoint", None):
        try:
            entry = int(rep.entrypoint)
        except (TypeError, ValueError):
            entry = 0
        offset = _va_to_offset(rep, entry, size)
        if offset is not None:
            plan.start = offset
            plan.base = entry
            plan.source = "entrypoint"
        else:
            plan.note = "entrypoint could not be mapped to a file offset"
    if plan.source == "offset 0":
        plan.start = 0
        plan.base = 0
        plan.source = "file offset 0"
    plan.length = max(0, min(size - plan.start, MAX_REGION))
    return plan


def _va_to_offset(rep: Report, va: int, size: int) -> Optional[int]:
    """Map a virtual address to a file offset using the format backend's sections."""
    candidates = []
    for sec in getattr(rep, "sections", []) or []:
        try:
            sec_va = int(sec.va)
            raw_off = int(sec.raw_offset)
            span = max(int(sec.vsize or 0), int(sec.raw_size or 0))
        except (TypeError, ValueError):
            continue
        if span <= 0:
            continue
        if sec_va <= va < sec_va + span:
            off = raw_off + (va - sec_va)
            if 0 <= off < size:
                candidates.append(off)
            break
    if candidates:
        return candidates[0]
    # Fallback: some formats keep raw section offsets only; parse PE directly.
    if getattr(rep, "format", "") == "pe":
        return _pe_entry_offset(rep.path, va, size)
    return None


def _pe_entry_offset(path: str, va: int, size: int) -> Optional[int]:
    """Minimal PE header parse: entrypoint RVA -> file offset (no LIEF needed)."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
    except OSError:
        return None
    try:
        pe = struct.unpack_from("<I", head, 0x3C)[0]
        if head[pe:pe + 4] != b"PE\x00\x00":
            return None
        coff = pe + 4
        nsect = struct.unpack_from("<H", head, coff + 2)[0]
        opt_size = struct.unpack_from("<H", head, coff + 16)[0]
        opt = coff + 20
        magic = struct.unpack_from("<H", head, opt)[0]
        base = struct.unpack_from("<Q" if magic == 0x20B else "<I",
                                  head, opt + (24 if magic == 0x20B else 28))[0]
        rva = va - base if va >= base else va
        sect = opt + opt_size
        for i in range(min(nsect, 96)):
            off = sect + i * 40
            if off + 40 > len(head):
                break
            vaddr, vsize, raw_size, raw_ptr = struct.unpack_from(
                "<IIII", head, off + 8)
            if vaddr <= rva < vaddr + max(vsize, raw_size):
                file_off = raw_ptr + (rva - vaddr)
                return file_off if 0 <= file_off < size else None
    except (struct.error, IndexError):
        return None
    return None


def _read_head(path: str, n: int) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(n)
    except OSError:
        return b""


def _read_region(path: str, plan: _Plan) -> bytes:
    try:
        with open(path, "rb") as fh:
            fh.seek(plan.start)
            return fh.read(plan.length)
    except OSError:
        return b""


# ------------------------------------------------------------- disassembly
def _decode(md: Any, data: bytes, base: int,
            deadline: float) -> Tuple[List[_Insn], Optional[int], bool]:
    """Linear sweep; returns (instructions, halted_at, hit_cap)."""
    insns: List[_Insn] = []
    capped = False
    for ins in md.disasm(data, base):
        insns.append(_Insn(ins.address, ins.size, ins.mnemonic, ins.op_str,
                           bytes(ins.bytes)))
        if len(insns) >= MAX_INSTRUCTIONS:
            capped = True
            break
        if len(insns) % 8192 == 0 and time.time() > deadline:
            capped = True
            break
    halted_at: Optional[int] = None
    if not capped:
        consumed = (insns[-1].addr + insns[-1].size - base) if insns else 0
        if consumed < len(data):
            halted_at = base + consumed
    return insns, halted_at, capped


def _is_prologue(ins: _Insn, cs_arch: int) -> bool:
    raw = ins.raw
    if cs_arch == CS_ARCH_X86:
        if ins.mnemonic in ("endbr64", "endbr32"):
            return True
        return any(raw.startswith(pat) for pat in X86_PROLOGUES)
    if cs_arch == CS_ARCH_ARM64:
        if len(raw) < 4:
            return False
        word = int.from_bytes(raw[:4], "little")
        # stp x29, x30, [sp, #-N]! / sub sp, sp, #N / paciasp / bti c
        if word & 0xFFC07FFF == 0xA9807BFD:
            return True
        if word & 0xFFC003FF == 0xD10003FF:
            return True
        return word in (0xD503233F, 0xD503245F, 0xD503249F)
    if cs_arch == CS_ARCH_ARM:
        if len(raw) < 4:
            return False
        word = int.from_bytes(raw[:4], "little")
        return (word & 0xFFFF0000) in (0xE92D0000, 0xE52D0000) or \
            (word & 0xFFFFFF00) == 0xE1A0B000
    return False


def _direct_target(ins: _Insn) -> Optional[int]:
    match = HEX_TARGET_RE.match(ins.op_str.strip())
    if not match:
        return None
    try:
        return int(match.group(1), 16)
    except ValueError:
        return None


def _candidates(insns: Sequence[_Insn], base: int, region_end: int,
                cs_arch: int) -> List[int]:
    """Candidate function starts, sorted; entry first by address = base."""
    found = {base}
    for idx, ins in enumerate(insns):
        if _is_prologue(ins, cs_arch):
            found.add(ins.addr)
        target = _direct_target(ins) if ins.mnemonic in ("call", "jmp", "bl",
                                                         "b", "blx") else None
        if target is not None and base <= target < region_end:
            found.add(target)
        if idx > 0:
            prev = insns[idx - 1]
            if prev.mnemonic in TERMINAL_MNEMONICS and \
                    ins.mnemonic not in PAD_MNEMONICS:
                found.add(ins.addr)
    valid = {ins.addr for ins in insns}
    ordered = sorted(found & valid)
    if not ordered or ordered[0] != base:
        ordered = sorted(found & valid)
    return ordered


# ----------------------------------------------------------------- listing
def _listing(rep: Report, insns: Sequence[_Insn], functions: Sequence[Function],
             plan: _Plan, arch: str, bits: int, cs_arch: int,
             forced: bool) -> str:
    width = 16 if plan.base > 0xFFFFFFFF else 8
    header = [
        "; revdec raw disassembly listing",
        f"; input   : {rep.path}",
        f"; arch    : {arch}/{bits} (capstone)",
        f"; region  : file offset 0x{plan.start:x} + 0x{len(insns) and (insns[-1].addr + insns[-1].size - plan.base):x} "
        f"({plan.source})",
        f"; mode    : {'forced --raw' if forced else 'auto-detected'}",
        f"; functions: {len(functions)}",
        "",
    ]
    lines: List[str] = []
    index = {ins.addr: idx for idx, ins in enumerate(insns)}
    for fn in functions:
        lines.append(f"; ---- {fn.name} @ 0x{fn.va:0{width}x} "
                     f"({fn.n_instr} instructions) ----")
        start = index.get(fn.va)
        if start is None:
            lines.append("; (start offset does not align with the decode stream)")
            lines.append("")
            continue
        end = start
        while end < len(insns) and end < start + fn.n_instr:
            ins = insns[end]
            lines.append(f"0x{ins.addr:0{width}x}  {ins.raw.hex():<20} "
                         f"{ins.mnemonic} {ins.op_str}".rstrip())
            end += 1
        lines.append("")
    return "\n".join(header + lines) + "\n"


# -------------------------------------------------------------- heuristics
def _shellcode_heuristics(rep: Report, ctx: Context, data: bytes,
                          insns: Sequence[_Insn], plan: _Plan,
                          forced: bool) -> Tuple[List[str], int, int]:
    """Return (evidence, strong_count, weak_count)."""
    evidence: List[str] = []
    strong = 0
    weak = 0

    # -- PEB / TEB access (segment-relative offset) ------------------------
    peb_hits: List[str] = []
    for ins in insns:
        match = PEB_RE.search(ins.op_str or "")
        if match:
            hit = f"{ins.mnemonic} {ins.op_str}".strip()
            if hit not in peb_hits:
                peb_hits.append(hit)
    if peb_hits:
        evidence.append("PEB/TEB access: " + "; ".join(peb_hits[:3]))
        strong += 1

    # -- direct syscall / int 0x80 / svc #0 --------------------------------
    syscalls: List[str] = []
    for ins in insns:
        if ins.mnemonic in ("syscall", "sysenter", "sysret", "svc"):
            syscalls.append(f"{ins.mnemonic} {ins.op_str}".strip())
        elif ins.mnemonic == "int" and ins.op_str.strip() in ("0x80", "128"):
            syscalls.append("int 0x80")
    if syscalls:
        uniq = sorted(set(syscalls))
        evidence.append("direct system calls: " + ", ".join(uniq[:4]))
        strong += 1

    # -- GetPC delta trick: call the next instruction ----------------------
    deltas = 0
    for ins in insns:
        if ins.mnemonic not in ("call", "bl"):
            continue
        target = _direct_target(ins)
        if target is not None and target == ins.addr + ins.size:
            deltas += 1
    if deltas:
        evidence.append(f"GetPC delta trick (call $+5) x{deltas}")
        strong += 1

    # -- indirect jmp reg (shellcode epilogue / API thunk) -----------------
    jmp_regs: List[str] = []
    for ins in insns:
        if ins.mnemonic in ("jmp", "br", "bx", "blr"):
            op = ins.op_str.strip().split(",")[0].strip()
            if op and JMP_REG_RE.match(op) and op not in ("pc", "ip"):
                jmp_regs.append(f"jmp {op}")
    if jmp_regs:
        evidence.append("indirect transfer: " + ", ".join(sorted(set(jmp_regs))[:4]))
        weak += 1

    # -- embedded API names (typical shellcode string-based resolution) ----
    api_hits = [name.decode() for name in SUSPICIOUS_APIS if name in data]
    if api_hits:
        strong_apis = [name for name in SUSPICIOUS_APIS
                       if name in data and name in STRONG_API_MARKERS]
        evidence.append("API references: " + ", ".join(api_hits[:8]))
        if strong_apis:
            strong += 1
        else:
            weak += 1
        existing = {entry.get("value") for entry in rep.strings}
        for name in api_hits[:10]:
            if name not in existing:
                rep.strings.append({"offset": plan.start, "value": name,
                                    "kind": "raw-api-name"})
                existing.add(name)

    # -- printable runs inside the region (stack strings) ------------------
    runs = [m.group().decode("latin-1") for m in PRINTABLE_RE.finditer(data)]
    runs = [r for r in runs if not r.startswith(("http", "\\x"))]
    if runs:
        evidence.append(f"stack strings: {len(runs)} (e.g. {runs[0][:40]!r})")
        weak += 1
        existing = {entry.get("value") for entry in rep.strings}
        added = 0
        for run in runs[:MAX_STRINGS]:
            if run in existing:
                continue
            rep.strings.append({"offset": plan.start, "value": run[:400],
                                "kind": "raw-stack-string"})
            existing.add(run)
            added += 1
            if added >= 15:
                break

    # -- high-entropy blob (encrypted / compressed payload) ----------------
    if len(data) >= 1024:
        hot = 0
        for off in range(0, len(data) - 256, 256):
            if entropy(data[off:off + 256]) > 7.2:
                hot += 1
        if hot:
            evidence.append(f"high-entropy blob: {hot} x 256-byte chunks "
                            f"(likely encrypted payload)")
            weak += 1

    # -- null-free (classic shellcode constraint), only for raw blobs ------
    if forced and getattr(rep, "format", "") == "unknown" and len(data) >= 32:
        window = data[: min(len(data), 4096)]
        if 0 not in window:
            evidence.append("null-free code (no 0x00 in the first "
                            f"{len(window)} bytes)")
            weak += 1
    return evidence, strong, weak


def _object_heuristics(data: bytes) -> List[str]:
    """Container-ish evidence that is cheap to collect: embedded archives."""
    indicators: List[str] = []
    if b"PK\x03\x04" in data:
        indicators.append("embedded ZIP archive")
    if b"\x7fELF" in data:
        indicators.append("embedded ELF header")
    if b"MZ" in data[:64]:
        indicators.append("embedded PE header")
    return indicators


BACKENDS = [RawBackend]
