"""VM dispatcher / bytecode tracing (v0.3 VM devirtualization, step 1).

This module executes a PE image inside Unicorn (re-using the forced-unpacker's
loader: image mapping, import stubbing, PEB/TEB setup) and watches for the
classic bytecode-interpreter pattern used by VM protectors:

* an **indirect call/jmp** whose target varies over a small set of addresses
  (the handler table) and which is executed many times (the dispatcher loop);
* repeated execution of the same small block of instructions between handler
  invocations (the dispatcher prefix);
* a **virtual IP** memory cell (or register) that advances by small amounts
  between dispatcher iterations;
* a contiguous region of data that is read monotonically / repeatedly next to
  the dispatcher: the (runtime-decrypted) **bytecode stream**.

The output is deliberately a compact, JSON-serialisable summary plus the
raw per-iteration event lists that the handler probe (:mod:`revdec.vm.handlers`)
needs to run each handler in a clean, re-seeded Unicorn context.

Design notes
------------
* Everything here is *observation only*: the sample is never executed
  natively, only interpreted by Unicorn.  Instruction count, wall clock,
  event counts and guest memory are capped; the result is always a partial
  snapshot on timeout/fault.
* The heavy machinery (PE parsing, image/stack/TEB/PEB mapping, WinAPI
  stubs) is re-used from :mod:`revdec.unpack.emulate` / ``peinfo`` / ``api``
  by subclassing :class:`ForceUnpacker`; only hooks and analysis are new.
"""
from __future__ import annotations

import bisect
import json
import os
import struct
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from ..unpack.peinfo import (MACHINE_X64, MACHINE_X86, PEImage, align_up)
from ..unpack.api import _HAVE_UNICORN, x86
from ..unpack.emulate import (API_SPAN, HEAP_BASE, HEAP_SIZE, PAGE, SENTINEL,
                              STACK_SIZE, X64_PEB, X64_STACK_BASE, X64_TEB,
                              X86_PEB, X86_STACK_BASE, X86_TEB, ForceUnpacker,
                              Limits)

if _HAVE_UNICORN:
    from unicorn import (UC_ARCH_X86, UC_HOOK_CODE, UC_HOOK_MEM_READ,
                         UC_HOOK_MEM_WRITE, UC_MODE_32, UC_MODE_64, Uc,
                         UcError)
    from unicorn.x86_const import (UC_X86_REG_EAX, UC_X86_REG_EBP,
                                   UC_X86_REG_EBX, UC_X86_REG_ECX,
                                   UC_X86_REG_EDI, UC_X86_REG_EDX,
                                   UC_X86_REG_EFLAGS, UC_X86_REG_EIP,
                                   UC_X86_REG_ESI, UC_X86_REG_ESP,
                                   UC_X86_REG_R8, UC_X86_REG_R9,
                                   UC_X86_REG_R10, UC_X86_REG_R11,
                                   UC_X86_REG_R12, UC_X86_REG_R13,
                                   UC_X86_REG_R14, UC_X86_REG_R15,
                                   UC_X86_REG_RAX, UC_X86_REG_RBP,
                                   UC_X86_REG_RBX, UC_X86_REG_RCX,
                                   UC_X86_REG_RDI, UC_X86_REG_RDX,
                                   UC_X86_REG_RIP, UC_X86_REG_RSI,
                                   UC_X86_REG_RSP)
else:  # pragma: no cover - only used when unicorn is missing
    Uc = object  # type: ignore
    UcError = Exception  # type: ignore

try:
    import capstone  # type: ignore
    from capstone import CS_ARCH_X86 as _CS_ARCH_X86
    from capstone.x86 import (X86_OP_IMM as _X86_OP_IMM,  # type: ignore
                              X86_OP_MEM as _X86_OP_MEM,
                              X86_OP_REG as _X86_OP_REG)
    _HAVE_CAPSTONE = True
except Exception:  # pragma: no cover
    capstone = None  # type: ignore
    _HAVE_CAPSTONE = False

# ---------------------------------------------------------------------------
# register tables
# ---------------------------------------------------------------------------
REG64: List[Tuple[str, int]] = [
    ("rax", UC_X86_REG_RAX), ("rbx", UC_X86_REG_RBX),
    ("rcx", UC_X86_REG_RCX), ("rdx", UC_X86_REG_RDX),
    ("rsi", UC_X86_REG_RSI), ("rdi", UC_X86_REG_RDI),
    ("rbp", UC_X86_REG_RBP), ("rsp", UC_X86_REG_RSP),
    ("r8", UC_X86_REG_R8), ("r9", UC_X86_REG_R9),
    ("r10", UC_X86_REG_R10), ("r11", UC_X86_REG_R11),
    ("r12", UC_X86_REG_R12), ("r13", UC_X86_REG_R13),
    ("r14", UC_X86_REG_R14), ("r15", UC_X86_REG_R15),
    ("rip", UC_X86_REG_RIP), ("rflags", UC_X86_REG_EFLAGS),
]
REG32: List[Tuple[str, int]] = [
    ("eax", UC_X86_REG_EAX), ("ebx", UC_X86_REG_EBX),
    ("ecx", UC_X86_REG_ECX), ("edx", UC_X86_REG_EDX),
    ("esi", UC_X86_REG_ESI), ("edi", UC_X86_REG_EDI),
    ("ebp", UC_X86_REG_EBP), ("esp", UC_X86_REG_ESP),
    ("eip", UC_X86_REG_EIP), ("eflags", UC_X86_REG_EFLAGS),
]
_GPR_NAMES = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
              "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
              "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"}

MAX_TRACE_EVENTS = 200_000       # cap for the trace.jsonl artifact
DEFAULT_MAX_INSNS = 40_000_000
DEFAULT_MAX_ITERATIONS = 4096
DEFAULT_MAX_MEM_EVENTS = 500_000
MAX_SNAPSHOT_TOTAL = 48 << 20    # bytes of guest memory kept for probing
MAX_SNAPSHOT_REGION = 24 << 20   # skip absurd single regions


# ---------------------------------------------------------------------------
# small data holders
# ---------------------------------------------------------------------------
@dataclass
class InsnInfo:
    valid: bool = False
    branch: bool = False
    indirect: bool = False
    mnemonic: str = ""
    op_str: str = ""


@dataclass
class BranchEvent:
    seq: int
    site: int
    target: int
    mnemonic: str
    regs: Dict[str, int]


@dataclass
class MemEvent:
    seq: int
    pc: int
    addr: int
    size: int
    value: int
    write: bool = False


@dataclass
class ApiEvent:
    seq: int
    addr: int
    name: str
    text: str = ""
    args: Tuple[int, ...] = ()
    arg_strings: Dict[int, str] = field(default_factory=dict)
    derefs: Dict[int, int] = field(default_factory=dict)


@dataclass
class HandlerInfo:
    va: int = 0
    rva: int = 0
    count: int = 0
    first_iter: int = 0
    dispatched: bool = True
    read_cells: List[Tuple[int, int]] = field(default_factory=list)
    write_cells: List[Tuple[int, int]] = field(default_factory=list)
    operand_values: List[int] = field(default_factory=list)
    api_calls: List[str] = field(default_factory=list)


@dataclass
class Iteration:
    idx: int = 0
    handler_va: int = 0
    handler_rva: int = 0
    regs: Dict[str, int] = field(default_factory=dict)
    opcode_reads: List[Tuple[int, int]] = field(default_factory=list)   # addr,size
    dispatcher_reads: List[Tuple[int, int, int]] = field(default_factory=list)  # addr,size,value
    operand_reads: List[Tuple[int, int]] = field(default_factory=list)
    handler_reads: List[Tuple[int, int]] = field(default_factory=list)
    handler_writes: List[Tuple[int, int]] = field(default_factory=list)
    api_events: List[ApiEvent] = field(default_factory=list)
    operand_values: List[int] = field(default_factory=list)
    vip: int = -1


class TraceResult:
    """JSON-friendly result of a VM trace (always a partial snapshot on fail)."""

    def __init__(self) -> None:
        self.ok = False
        self.error = ""
        self.partial = True
        self.note = ""
        self.stop_reason = ""
        self.stop_detail = ""
        self.insns = 0
        self.seconds = 0.0
        self.entry_va = 0
        self.vm_entry_va = 0
        self.image_base = 0
        self.image_size = 0
        self.bits = 0
        self.dispatcher: Dict[str, Any] = {}
        self.dispatcher_pcs: List[int] = []
        self.handlers: List[HandlerInfo] = []
        self.handler_table: Dict[str, Any] = {}
        self.vip: Dict[str, Any] = {}
        self.bytecode: Dict[str, Any] = {}
        self.bytecode_runtime = b""
        self.display_bytecode = b""     # decrypted if XOR key recovered
        self.iterations: List[Iteration] = []
        self.api_calls: List[ApiEvent] = []
        self.print_values: List[int] = []
        self.format_strings: List[str] = []
        self.dispatch_events: List[BranchEvent] = []
        self.mem_event_count = 0
        self.branch_event_count = 0
        self.region_kind = {}           # declared for JSON only
        self.extra: Dict[str, Any] = {}

    def handler_vas(self) -> List[int]:
        return [h.va for h in self.handlers]

    def to_dict(self) -> Dict[str, Any]:
        d = {
            "ok": self.ok, "partial": self.partial, "note": self.note,
            "error": self.error, "stop_reason": self.stop_reason,
            "stop_detail": self.stop_detail, "insns": self.insns,
            "seconds": round(self.seconds, 3),
            "entry_va": hex(self.entry_va) if self.entry_va else None,
            "vm_entry_va": hex(self.vm_entry_va) if self.vm_entry_va else None,
            "image_base": hex(self.image_base) if self.image_base else None,
            "image_size": self.image_size, "bits": self.bits,
            "dispatcher": self.dispatcher,
            "dispatcher_pcs": [hex(a) for a in self.dispatcher_pcs[:64]],
            "handler_count": len(self.handlers),
            "handlers": [h.va and h.__dict__ for h in self.handlers],
            "handler_table": self.handler_table,
            "vip": self.vip,
            "bytecode": self.bytecode,
            "api_call_count": len(self.api_calls),
            "print_values": self.print_values,
            "format_strings": self.format_strings,
            "iterations": len(self.iterations),
            "mem_event_count": self.mem_event_count,
            "branch_event_count": self.branch_event_count,
        }
        # make handler dicts JSON-safe
        d["handlers"] = [{
            "va": hex(h.va) if h.va else None,
            "rva": hex(h.rva) if h.rva else None,
            "count": h.count, "first_iter": h.first_iter,
            "dispatched": h.dispatched,
            "read_cells": [{"addr": hex(a), "size": s} for a, s in h.read_cells],
            "write_cells": [{"addr": hex(a), "size": s} for a, s in h.write_cells],
            "operand_values": h.operand_values[:16],
            "api_calls": h.api_calls[:8],
        } for h in self.handlers]
        d["extra"] = self.extra
        return d


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _signed(value: int, size: int) -> int:
    bits = max(size, 1) * 8
    value &= (1 << bits) - 1
    if value & (1 << (bits - 1)):
        value -= 1 << bits
    return value


def read_cstring(raw: bytes, limit: int = 200) -> str:
    raw = raw[:limit]
    return raw.split(b"\x00", 1)[0].decode("latin-1", "replace")


class _Insns:
    """Capstone-backed instruction cache (one decode per executed address)."""

    def __init__(self) -> None:
        self.cache: Dict[int, InsnInfo] = {}
        self.n = 0

    def decode(self, uc, address: int, bits: int) -> InsnInfo:
        cached = self.cache.get(address)
        if cached is not None:
            return cached
        raw = b""
        try:
            raw = bytes(uc.mem_read(address, 16))
        except Exception:
            raw = b""
        info = InsnInfo()
        if raw and _HAVE_CAPSTONE:
            try:
                md_mode = capstone.CS_MODE_64 if bits == 64 else capstone.CS_MODE_32
                md = _get_md(md_mode)
                insn = next(md.disasm(raw, address), None)
            except Exception:
                insn = None
            if insn is not None:
                mn = insn.mnemonic
                indirect = False
                branch = False
                if mn in ("jmp", "call", "ljmp", "lcall", "jmpq", "callq"):
                    branch = True
                    ops = insn.operands
                    if ops:
                        indirect = ops[0].type in (_X86_OP_REG, _X86_OP_MEM)
                elif mn in ("ret", "retf", "iret", "iretd", "iretq"):
                    branch = True
                    indirect = True
                elif insn.groups:
                    g = insn.groups
                    if (capstone.CS_GRP_JUMP in g or capstone.CS_GRP_CALL in g
                            or capstone.CS_GRP_RET in g):
                        branch = True
                        ops = insn.operands
                        if ops and ops[0].type in (_X86_OP_REG, _X86_OP_MEM):
                            indirect = True
                info = InsnInfo(True, branch, indirect, mn, insn.op_str)
        self.cache[address] = info
        self.n += 1
        if self.n > 300_000:
            self.cache.clear()
            self.n = 0
        return info


_MD_CACHE: Dict[int, Any] = {}


def _get_md(mode: int):
    md = _MD_CACHE.get(mode)
    if md is None:
        md = capstone.Cs(capstone.CS_ARCH_X86, mode)
        md.detail = True
        _MD_CACHE[mode] = md
    return md


# ---------------------------------------------------------------------------
# phase 1: trace the VM loop
# ---------------------------------------------------------------------------
class VmTracer(ForceUnpacker):
    """ForceUnpacker subclass that records dispatch / memory / API events."""

    def __init__(self, path: str, limits: Optional[Limits] = None,
                 vm_entry_va: int = 0, max_iterations: int = DEFAULT_MAX_ITERATIONS,
                 max_mem_events: int = DEFAULT_MAX_MEM_EVENTS,
                 log=None) -> None:
        super().__init__(path, limits=limits, trace=False, log=log)
        self.vm_entry_va = vm_entry_va
        self.max_iterations = max_iterations
        self.max_mem_events = max_mem_events
        self._seq = 0
        self._mem_reads: List[MemEvent] = []
        self._mem_writes: List[MemEvent] = []
        self._branch_events: List[BranchEvent] = []
        self._api_events: List[ApiEvent] = []
        self._rings: deque = deque(maxlen=48)
        self._insns = _Insns()
        self._pending_site = 0
        self._pending_mnem = ""
        self._site_prefix: Dict[int, Optional[Set[int]]] = {}
        self._site_windows: Dict[int, List[Tuple[int, ...]]] = {}
        self._windows_stored = 0
        self._site_counts: Dict[int, int] = {}
        self._site_targets: Dict[int, Set[int]] = {}
        self._n_branch = 0
        self._mem_cap_hit = 0
        self._api_base = 0x70000000  # replaced in _setup
        self._api_end = 0x78000000
        self._halting = ""
        self.vm_entry_override = vm_entry_va

    @property
    def bits(self) -> int:
        return self.pe.bits if self.pe is not None else 32

    # -- setup -----------------------------------------------------------
    def _setup(self) -> None:
        super()._setup()
        self._api_base = self.api.api_base
        self._api_end = self.api.api_base + self.api.api_slots * PAGE
        uc = self.uc
        uc.hook_add(UC_HOOK_CODE, self._trace_code)
        uc.hook_add(UC_HOOK_MEM_READ, self._trace_read)
        uc.hook_add(UC_HOOK_MEM_WRITE, self._trace_write)
        if self.vm_entry_override:
            if self.pe.bits == 64:
                uc.reg_write(UC_X86_REG_RIP, self.vm_entry_override)
            else:
                uc.reg_write(UC_X86_REG_EIP, self.vm_entry_override)

    def _on_page_enter(self, address: int, prev_page: int) -> None:  # no OEP logic
        return

    # -- accessors -------------------------------------------------------
    def _next_seq(self) -> int:
        self._seq += 1
        return self._seq

    def _pc(self, uc) -> int:
        try:
            if self.pe.bits == 64:
                return uc.reg_read(UC_X86_REG_RIP)
            return uc.reg_read(UC_X86_REG_EIP)
        except Exception:
            return 0

    def _read_regs(self, uc) -> Dict[str, int]:
        out: Dict[str, int] = {}
        names = REG64 if self.pe.bits == 64 else REG32
        for name, reg in names:
            try:
                out[name] = int(uc.reg_read(reg))
            except Exception:
                out[name] = 0
        return out

    # -- API hook (record then dispatch) ---------------------------------
    def _hook_api(self, uc, address, size, user_data) -> None:
        entry = self.api.entries.get(address)
        name = entry.name if entry is not None else "?"
        text = f"{entry.module}!{entry.name}" if entry is not None else "?"
        args: Tuple[int, ...] = ()
        if entry is not None:
            try:
                sp = uc.reg_read(UC_X86_REG_RSP if self.pe.bits == 64
                                 else UC_X86_REG_ESP)
                args = tuple(self.api._get_args(sp, entry.argc))
            except Exception:
                args = ()
        arg_strings: Dict[int, str] = {}
        derefs: Dict[int, int] = {}
        ptr = 8 if self.pe.bits == 64 else 4
        for idx, value in enumerate(args):
            if not value:
                continue
            try:
                raw = bytes(uc.mem_read(value, 64))
            except Exception:
                continue
            text_arg = read_cstring(raw)
            if len(text_arg) >= 2 and all(
                    32 <= ord(c) < 127 or c in "\n\t" for c in text_arg):
                arg_strings[idx] = text_arg
            if len(raw) >= ptr:
                dv = int.from_bytes(raw[:ptr], "little")
                if 0 < dv < (1 << 32):
                    derefs[idx] = dv
        self._api_events.append(ApiEvent(self._next_seq(), address, name, text,
                                         args, arg_strings, derefs))
        super()._hook_api(uc, address, size, user_data)

    # -- code hook: indirect-branch target + event cap -------------------
    def _trace_code(self, uc, address, size, user_data) -> None:
        if self._api_base <= address < self._api_end:
            return
        self._rings.append(address)
        pending = self._pending_site
        if pending:
            target = address
            ev = BranchEvent(self._next_seq(), pending, target,
                             self._pending_mnem, self._read_regs(uc))
            if len(self._branch_events) < self.max_mem_events:
                self._branch_events.append(ev)
            self._n_branch += 1
            # per-site target/count bookkeeping (for the online iteration cap)
            cnt = self._site_counts.get(pending, 0) + 1
            self._site_counts[pending] = cnt
            tg = self._site_targets.get(pending)
            if tg is None:
                tg = set()
                self._site_targets[pending] = tg
            if len(tg) < 256:
                tg.add(target)
            # remember the executed window before this indirect branch; the
            # common instruction set across iterations is the dispatcher body
            window = list(self._rings)[:-1]
            if len(window) > 48:
                window = window[-48:]
            if self._windows_stored < 30000 and len(window) >= 4:
                wins = self._site_windows.get(pending)
                if wins is None:
                    wins = self._site_windows[pending] = []
                if len(wins) < 4000:
                    wins.append(tuple(window))
                    self._windows_stored += 1
            self._pending_site = 0
            if (cnt > self.max_iterations and 2 <= len(tg)
                    and len(tg) <= 256):
                self._halting = "vm-iteration-cap"
                uc.emu_stop()
                return
        info = self._insns.decode(uc, address, self.pe.bits)
        if info.indirect:
            self._pending_site = address
            self._pending_mnem = info.mnemonic

    # -- memory hooks ----------------------------------------------------
    def _trace_read(self, uc, access, address, size, value, user_data) -> None:
        if len(self._mem_reads) >= self.max_mem_events:
            self._mem_cap_hit += 1
            return
        val = 0
        if 0 < size <= 8:
            try:
                val = int.from_bytes(bytes(uc.mem_read(address, size)),
                                     "little")
            except Exception:
                val = 0
        self._mem_reads.append(MemEvent(self._next_seq(), self._pc(uc),
                                        int(address), int(size), val, False))

    def _trace_write(self, uc, access, address, size, value, user_data) -> None:
        if len(self._mem_writes) >= self.max_mem_events:
            self._mem_cap_hit += 1
            return
        self._mem_writes.append(MemEvent(self._next_seq(), self._pc(uc),
                                         int(address), int(size), int(value or 0), True))

    # -- run -------------------------------------------------------------
    def run_trace(self) -> TraceResult:
        res = TraceResult()
        t0 = time.time()
        try:
            self.run()
        except Exception as exc:  # pragma: no cover - defensive
            import traceback
            res.error = f"{type(exc).__name__}: {exc}"
            res.note = traceback.format_exc(limit=3)
        res.seconds = round(time.time() - t0, 3)
        res.insns = self._insn
        base_res = self.result
        res.stop_reason = self._halting or base_res.stop_reason or "unknown"
        res.stop_detail = base_res.stop_detail or ""
        if self.pe is not None:
            res.image_base = self.pe.image_base
            res.image_size = align_up(max(self.pe.size_of_image,
                                          self.pe.max_section_end,
                                          self.pe.size_of_headers), PAGE)
            res.bits = self.pe.bits
            res.entry_va = self.pe.image_base + self.pe.entry_rva
            res.vm_entry_va = self.vm_entry_override or res.entry_va
        res.mem_event_count = len(self._mem_reads) + len(self._mem_writes)
        res.branch_event_count = len(self._branch_events)
        res.api_calls = list(self._api_events)
        # ---- analysis (never raises out)
        try:
            self._analyze(res)
        except Exception as exc:  # pragma: no cover - defensive
            import traceback
            res.error = (res.error + "; " if res.error else "") + \
                f"trace analysis: {type(exc).__name__}: {exc}"
            res.note = traceback.format_exc(limit=4)
        # keep the live Unicorn instance for bytecode / table dumps
        self._keep = (self.uc, self.pe, list(self._mem_reads), list(self._mem_writes))
        return res

    # -- analysis --------------------------------------------------------
    def _is_exec_mapped(self, va: int) -> bool:
        if not va:
            return False
        pe = self.pe
        if pe is not None and pe.image_base <= va < pe.image_base + max(
                pe.size_of_image, pe.max_section_end, pe.size_of_headers):
            return True
        if HEAP_BASE <= va < HEAP_BASE + HEAP_SIZE:
            return True
        for reg in self._regions:
            if reg.addr <= va < reg.addr + reg.size and "x" in reg.perms:
                return True
        return False

    def _analyze(self, res: TraceResult) -> None:
        pe = self.pe
        image_base = pe.image_base
        # ---------- 1. dispatcher candidate from indirect-branch sites
        stats: Dict[int, Dict[str, Any]] = {}
        for ev in self._branch_events:
            if ev.mnemonic in ("ret", "retf", "iret", "iretd", "iretq"):
                continue      # returns are not treated as VM dispatch sites
            st = stats.get(ev.site)
            if st is None:
                st = stats[ev.site] = {"n": 0, "targets": {}, "mnem": ev.mnemonic}
            st["n"] += 1
            if self._is_exec_mapped(ev.target):
                st["targets"][ev.target] = st["targets"].get(ev.target, 0) + 1
        best_site = 0
        best_score = -1.0
        candidates: List[Dict[str, Any]] = []
        for site, st in stats.items():
            ntargets = len(st["targets"])
            if st["n"] < 6 or ntargets < 2 or ntargets > 192:
                continue
            # every target should be executed more than once on average
            if st["n"] < ntargets:
                continue
            score = st["n"] * min(ntargets, 32) / (1.0 + abs(site - (image_base + pe.entry_rva)) / (64 << 20))
            candidates.append({"site": site, "n": st["n"], "ntargets": ntargets,
                               "score": round(score, 1), "mnem": st["mnem"]})
            if score > best_score:
                best_score = score
                best_site = site
        res.extra["dispatcher_candidates"] = sorted(
            candidates, key=lambda c: -c["score"])[:8]
        if not best_site:
            res.ok = False
            res.partial = True
            res.note = ("no varying indirect call/jmp with a small handler target "
                        "set was observed - the VM loop may not have been reached "
                        f"(stop={res.stop_reason}, {res.insns} insns)")
            return
        site = best_site
        st = stats[site]
        targets_sorted = sorted(st["targets"].items(), key=lambda kv: (-kv[1], kv[0]))
        handlers: List[int] = [t for t, _ in targets_sorted]
        dispatch_events = [ev for ev in self._branch_events if ev.site == site]
        n_disp = len(dispatch_events)
        res.dispatcher = {
            "va": hex(site), "rva": hex(site - image_base),
            "mnemonic": st["mnem"],
            "dispatches": n_disp,
            "target_count": len(handlers),
            "site_executions": st["n"],
            "candidate_score": round(best_score, 1),
        }
        handlers_info: List[HandlerInfo] = []
        for idx, target in enumerate(handlers):
            hi = HandlerInfo(va=target, rva=target - image_base,
                             count=0, first_iter=idx)
            handlers_info.append(hi)
        res.handlers = handlers_info
        wins = self._site_windows.get(site) or []
        dispatcher_pcs: Set[int] = set()
        if len(wins) >= 3:
            common = set(wins[2])
            for w in wins[3:]:
                common &= set(w)
                if len(common) <= 1:
                    break
            if len(common) >= 2:
                dispatcher_pcs = common
            else:
                dispatcher_pcs = set(wins[-1])
        elif wins:
            dispatcher_pcs = set(wins[-1])
        # keep only addresses that look like dispatcher code (non-handler)
        dispatcher_pcs.add(site)
        res.extra["dispatcher_window_samples"] = len(wins)
        res.dispatcher_pcs = sorted(dispatcher_pcs)
        res.dispatch_events = dispatch_events
        # ---------- 2. allocate memory events to iterations
        reads = self._mem_reads
        writes = self._mem_writes
        rseq = [e.seq for e in reads]
        wseq = [e.seq for e in writes]
        aseq = [e.seq for e in self._api_events]

        def rslice(lo: int, hi: int) -> List[MemEvent]:
            a = bisect.bisect_right(rseq, lo)
            b = bisect.bisect_left(rseq, hi)
            return reads[a:b] if b > a else []

        def wslice(lo: int, hi: int) -> List[MemEvent]:
            a = bisect.bisect_right(wseq, lo)
            b = bisect.bisect_left(wseq, hi)
            return writes[a:b] if b > a else []

        def aslice(lo: int, hi: int) -> List[ApiEvent]:
            a = bisect.bisect_right(aseq, lo)
            b = bisect.bisect_left(aseq, hi)
            return self._api_events[a:b] if b > a else []

        inf = 1 << 62
        dseq = [ev.seq for ev in dispatch_events]
        iterations: List[Iteration] = []
        for i, ev in enumerate(dispatch_events):
            it = Iteration(idx=i, handler_va=ev.target,
                           handler_rva=ev.target - image_base, regs=dict(ev.regs))
            # dispatcher prefix that fetched this opcode lives in the previous gap
            op_lo = dseq[i - 1] if i > 0 else -1
            op_hi = dseq[i]
            for r in rslice(op_lo, op_hi):
                if r.pc in dispatcher_pcs:
                    it.dispatcher_reads.append((r.addr, r.size, r.value))
                    if r.size == 1:
                        it.opcode_reads.append((r.addr, r.size))
            h_lo = dseq[i]
            h_hi = dseq[i + 1] if i + 1 < len(dseq) else inf
            h_reads = rslice(h_lo, h_hi)
            h_writes = wslice(h_lo, h_hi)
            # the handler ends at the first instruction back inside the
            # dispatcher body (return site); everything after that belongs to
            # the dispatcher (or, for the last dispatch, to CRT shutdown code)
            cut = inf
            for r in h_reads:
                if r.pc in dispatcher_pcs:
                    cut = min(cut, r.seq)
                    break
            for w in h_writes:
                if w.pc in dispatcher_pcs:
                    cut = min(cut, w.seq)
                    break
            for r in h_reads:
                if r.seq >= cut:
                    break
                if r.size <= 8:
                    it.handler_reads.append((r.addr, r.size))
                if r.size == 1:
                    it.operand_reads.append((r.addr, r.size))
            for w in h_writes:
                if w.seq >= cut:
                    break
                it.handler_writes.append((w.addr, w.size))
            it.api_events = aslice(h_lo, h_hi)
            # handler bookkeeping
            hi = handlers_info[self._handler_index(handlers, ev.target)]
            hi.count += 1
            for addr, size in it.handler_reads:
                cell = (addr, size)
                if cell not in hi.read_cells and len(hi.read_cells) < 64:
                    hi.read_cells.append(cell)
            for addr, size in it.handler_writes:
                cell = (addr, size)
                if cell not in hi.write_cells and len(hi.write_cells) < 64:
                    hi.write_cells.append(cell)
            for e in it.api_events:
                if e.text not in hi.api_calls and len(hi.api_calls) < 8:
                    hi.api_calls.append(e.text)
            iterations.append(it)
        res.iterations = iterations
        # ---------- 3. bytecode region
        self._find_bytecode(res, image_base)
        # ---------- 4. vip cell / register
        self._find_vip(res, image_base)
        # ---------- 5. handler table in image memory
        self._find_handler_table(res, image_base)
        # ---------- 6. per-handler operand bytes
        self._attach_operands(res)
        # ---------- 7. printed values / format strings
        self._find_prints(res)
        res.ok = len(res.handlers) >= 2 and bool(res.bytecode.get("size"))
        res.partial = not (res.ok and len(res.handlers) >= 2
                           and res.bytecode.get("size"))
        if not res.ok:
            if not res.bytecode.get("size"):
                res.note = ("indirect dispatch candidates were seen but no "
                            "bytecode stream could be identified - this does "
                            "not look like a devirtualizable VM loop "
                            f"(stop={res.stop_reason})")
        if res.ok:
            res.note = (f"dispatcher {res.dispatcher.get('va')} with "
                        f"{len(res.handlers)} handlers; "
                        f"{res.bytecode.get('size', 0)} bytecode bytes; "
                        f"{len(res.iterations)} dispatches")

    @staticmethod
    def _handler_index(handlers: List[int], target: int) -> int:
        try:
            return handlers.index(target)
        except ValueError:
            return 0

    # -- bytecode --------------------------------------------------------
    def _find_bytecode(self, res: TraceResult, image_base: int) -> None:
        if self.uc is None:
            return
        addrs: Dict[int, int] = {}
        n_iter_single = 0
        for it in res.iterations:
            for addr, size in it.opcode_reads:
                addrs[addr] = addrs.get(addr, 0) + 1
            for addr, size in it.operand_reads:
                addrs[addr] = addrs.get(addr, 0) + 1
            if it.opcode_reads:
                n_iter_single += 1
        if not addrs:
            res.note = "no byte-sized data reads observed in the dispatcher loop"
            return
        base = min(addrs)
        top = max(addrs)
        span = top - base + 1
        if span > (256 << 10):
            base = min(addrs, key=lambda a: addrs[a])
            top = base
            for a in addrs:
                if a - base < (256 << 10):
                    top = max(top, a)
            span = top - base + 1
        coverage = len(addrs) / float(span) if span else 0.0
        runtime = self._guest_read_any(base, span) or b""
        arr = bytearray(runtime)
        # overlay observed values (authoritative)
        for addr, cnt in addrs.items():
            off = addr - base
            if 0 <= off < len(arr):
                v = self._observed_byte(addr)
                if v is not None:
                    arr[off] = v
        runtime = bytes(arr)
        info: Dict[str, Any] = {
            "va": hex(base), "rva": hex(base - image_base) if base >= image_base else None,
            "size": span, "coverage": round(coverage, 3),
            "read_bytes": len(addrs),
            "iterations_with_opcode": n_iter_single,
            "region": self._region_kind(base),
            "encrypted": False, "xor_key": None, "static_offset": None,
        }
        # static ciphertext recovery: search image for runtime ^ key
        pe = self.pe
        key, off = self._recover_xor_key(runtime, pe.data if pe else b"")
        static_same = self._static_same_va_bytes(base, runtime, image_base)
        if key is not None:
            info["encrypted"] = True
            info["xor_key"] = key
            info["static_offset"] = hex(off) if off is not None else None
            info["decrypted"] = runtime.hex()
            info["static_cipher"] = self._patch_xor(runtime, key).hex()
            res.display_bytecode = runtime
        elif static_same:
            info["encrypted"] = True
            info["xor_key"] = None
            info["static_offset"] = hex(static_same[0])
            info["decrypted"] = runtime.hex()
            res.display_bytecode = runtime
        info["runtime"] = runtime[:4096].hex()
        res.bytecode = info
        res.bytecode_runtime = runtime
        res.display_bytecode = runtime

    def _observed_byte(self, addr: int) -> Optional[int]:
        # last observed byte read at addr (from the recorded read events)
        for e in reversed(self._mem_reads):
            if e.addr == addr and e.size == 1:
                return e.value & 0xFF
        return None

    def _guest_read_any(self, addr: int, size: int) -> bytes:
        if self.uc is None:
            return b""
        try:
            return bytes(self.uc.mem_read(addr, size))
        except Exception:
            pass
        out = bytearray()
        for off in range(0, size, PAGE):
            try:
                out.extend(bytes(self.uc.mem_read(addr + off, min(PAGE, size - off))))
            except Exception:
                out.extend(b"\x00" * min(PAGE, size - off))
        return bytes(out)

    @staticmethod
    def _recover_xor_key(runtime: bytes, file_data: bytes) -> Tuple[Optional[int], Optional[int]]:
        if len(runtime) < 8 or not file_data:
            return None, None
        sample = runtime[:min(len(runtime), 64)]
        if len(sample) < 8 or len(set(sample)) < 3:
            return None, None
        best: Tuple[Optional[int], Optional[int]] = (None, None)
        for key in range(1, 256):
            cand = bytes(b ^ key for b in sample)
            off = file_data.find(cand)
            if off >= 0:
                # prefer keys whose whole recovered stream is embedded contiguously
                full = bytes(b ^ key for b in runtime)
                off2 = file_data.find(full[:min(len(full), 256)])
                return key, (off2 if off2 >= 0 else off)
        return best

    def _static_same_va_bytes(self, base: int, runtime: bytes,
                              image_base: int) -> Optional[Tuple[int, bytes]]:
        """If the runtime buffer itself is image-resident, compare with file bytes."""
        pe = self.pe
        if pe is None or base < image_base:
            return None
        rva = base - image_base
        off = pe.rva_to_offset(rva)
        if off is None:
            return None
        stat = pe.data[off:off + len(runtime)]
        if len(stat) != len(runtime):
            return None
        if stat == runtime:
            return None
        return (off, runtime) if stat != runtime else None

    @staticmethod
    def _patch_xor(runtime: bytes, key: Optional[int]) -> bytes:
        if key is None:
            return runtime
        return bytes(b ^ key for b in runtime)

    def _region_kind(self, va: int) -> str:
        pe = self.pe
        if self._api_base <= va < self._api_end:
            return "api"
        if pe is not None and pe.image_base <= va < pe.image_base + max(
                pe.size_of_image, pe.max_section_end, pe.size_of_headers):
            return "image"
        if self.bits == 64:
            if X64_STACK_BASE <= va < X64_STACK_BASE + STACK_SIZE:
                return "stack"
            if X64_TEB <= va < X64_TEB + 0x4000:
                return "teb"
            if X64_PEB <= va < X64_PEB + 0x4000:
                return "peb"
        else:
            if X86_STACK_BASE <= va < X86_STACK_BASE + STACK_SIZE:
                return "stack"
            if X86_TEB <= va < X86_TEB + 0x4000:
                return "teb"
            if X86_PEB <= va < X86_PEB + 0x4000:
                return "peb"
        if HEAP_BASE <= va < HEAP_BASE + HEAP_SIZE:
            return "heap"
        return "other"

    # -- vip -------------------------------------------------------------
    def _find_vip(self, res: TraceResult, image_base: int) -> None:
        bc = res.bytecode
        base = int(bc.get("va", "0"), 16) if isinstance(bc.get("va"), str) else 0
        if not base or not res.iterations:
            return
        # derived virtual ip per iteration = opcode fetch address - bytecode base
        vips: List[int] = []
        for it in res.iterations:
            if it.opcode_reads:
                vips.append(it.opcode_reads[-1][0] - base)
            else:
                vips.append(-1)
        res_vips = vips
        # candidate memory cells: 4/8-byte reads by the dispatcher prefix
        values: Dict[Tuple[int, int], Dict[int, int]] = {}
        for i, it in enumerate(res.iterations):
            for addr, size, value in it.dispatcher_reads:
                if size not in (4, 8):
                    continue
                values.setdefault((addr, size), {})[i] = value
        best = None
        for (addr, size), vmap in values.items():
            known = [(i, vmap[i]) for i in range(len(vips)) if i in vmap and vips[i] >= 0]
            if len(known) < 3:
                continue
            deltas = [v - vips[i] for i, v in known]
            c = deltas[0]
            if all(d == c for d in deltas) and len(set(vips[i] for i, _ in known)) >= 2:
                score = len(known)
                if best is None or score > best[0]:
                    best = (score, addr, size, c)
        if best is not None:
            _, addr, size, c = best
            res.vip = {
                "kind": "memory",
                "va": hex(addr), "rva": hex(addr - image_base) if addr >= image_base else None,
                "size": size, "region": self._region_kind(addr),
                "delta": c, "samples": len(res.iterations),
                "values": [v for v in res_vips[:16]],
                "evidence": [f"memory cell read by dispatcher tracks opcode offsets "
                             f"(value = vip{'' if c == 0 else f'{c:+d}'})"],
            }
            return
        # register candidate
        for name in [n for n, _ in (REG64 if self.bits == 64 else REG32)]:
            deltas = []
            for i, it in enumerate(res.iterations):
                if i >= len(res_vips) or res_vips[i] < 0:
                    continue
                deltas.append(it.regs.get(name, 0) - res_vips[i])
            if len(deltas) >= 3:
                c = deltas[0]
                if all(d == c for d in deltas):
                    res.vip = {"kind": "register", "reg": name, "delta": c,
                               "samples": len(deltas),
                               "values": res_vips[:16],
                               "evidence": [f"register {name} tracks opcode offsets"]}
                    return
        res.vip = {"kind": "derived", "delta": 0, "samples": len(res.iterations),
                   "values": res_vips[:16],
                   "evidence": ["vip derived from consecutive opcode fetch addresses"]}

    # -- handler table ---------------------------------------------------
    def _find_handler_table(self, res: TraceResult, image_base: int) -> None:
        """Locate the handler table: a pointer array of code addresses that
        overlaps the traced handler set (some opcodes may be unexecuted)."""
        if self.uc is None or not res.handlers:
            return
        pe = self.pe
        if pe is None:
            return
        hset = {h.va for h in res.handlers}
        try:
            img = bytes(self.uc.mem_read(pe.image_base,
                                         min(res.image_size, 32 << 20)))
        except Exception:
            img = pe.data
        ptr = 8 if self.bits == 64 else 4
        fmt = "<Q" if ptr == 8 else "<I"
        known_hits: Dict[int, List[int]] = {}
        for off in range(0, len(img) - ptr + 1, ptr):
            try:
                val = struct.unpack_from(fmt, img, off)[0]
            except struct.error:
                break
            if val in hset:
                lvl = known_hits.get(off)
                known_hits[off] = val  # type: ignore[assignment]
        del known_hits
        # explicit run scan: entries must be plausible code pointers
        best: Optional[Dict[str, Any]] = None
        entries: List[int] = []
        start = -1
        last = -1
        for off in range(0, len(img) - ptr + 1, ptr):
            if off < last:
                continue
            try:
                val = struct.unpack_from(fmt, img, off)[0]
            except struct.error:
                break
            if self._is_exec_mapped(val):
                if start < 0 or off != last:
                    best = self._table_consider(best, img, start, entries,
                                                hset, image_base)
                    start = off
                    entries = []
                entries.append(val)
                last = off + ptr
            else:
                best = self._table_consider(best, img, start, entries,
                                            hset, image_base)
                start = -1
                entries = []
                last = off + ptr
        best = self._table_consider(best, img, start, entries, hset, image_base)
        if best:
            res.handler_table = best
            traced = {int(e, 16) for e in best.get("entries", [])} & hset
            untraced = [int(e, 16) for e in best.get("entries", [])
                        if int(e, 16) not in hset]
            best["traced_handlers"] = len(traced)
            best["unexecuted_handlers"] = [hex(a) for a in untraced]
            # adopt unexecuted entries as additional (not-yet-dispatched) handlers
            for va in untraced:
                if any(h.va == va for h in res.handlers):
                    continue
                res.handlers.append(HandlerInfo(va=va, rva=va - image_base,
                                                count=0, first_iter=-1,
                                                dispatched=False))
            best["handler_count"] = len(best.get("entries", []))

    def _table_consider(self, best, img, start, entries, hset, image_base):
        n = len(entries)
        if n < 3 or n > 64 or start < 0:
            return best
        hits = sum(1 for e in entries if e in hset)
        if hits < 3:
            return best
        if hits / float(n) < 0.5 and hits < 6:
            return best
        score = hits * 4 + n + (0 if hits < n else 4)
        if best is not None and score <= best.get("_score", -1):
            return best
        va = image_base + start
        return {
            "va": hex(va), "rva": hex(start),
            "entries": [hex(e) for e in entries],
            "entry_count": n,
            "index_is_opcode": True,
            "traced_handlers": hits,
            "detail": "contiguous code-pointer array overlapping the traced "
                      "indirect-call targets (handler table)",
            "_score": score,
        }

    # -- operands --------------------------------------------------------
    def _attach_operands(self, res: TraceResult) -> None:
        by_va = {h.va: h for h in res.handlers}
        for it in res.iterations:
            h = by_va.get(it.handler_va)
            if h is None:
                continue
            # operand bytes = byte-sized reads done inside the handler, in order
            vals: List[int] = []
            seen = set()
            for addr, size in it.operand_reads:
                if addr in seen:
                    continue
                seen.add(addr)
                v = self._observed_byte(addr)
                if v is not None:
                    vals.append(v)
            it.operand_values = vals
            h.operand_values.extend(vals)

    # -- prints ----------------------------------------------------------
    def _find_prints(self, res: TraceResult) -> None:
        """Recover printed values.

        mingw/ucrt routes printf() through ``__stdio_common_vfprintf``, whose
        arguments are (cookie, options, format, locale, va_list, ...).  Both
        that and plain printf-style calls are handled by looking at the
        captured argument strings / pointer dereferences.
        """
        formats: List[str] = []
        prints: List[int] = []
        for ev in res.api_calls:
            name = (ev.name or "").lower()
            if "printf" not in name and "puts" not in name:
                continue
            fmt = ""
            fmt_idx = -1
            for idx, text in ev.arg_strings.items():
                if "%" in text:
                    fmt = text
                    fmt_idx = idx
                    break
            if not fmt:
                for idx, text in ev.arg_strings.items():
                    if len(text) >= 1:
                        fmt, fmt_idx = text, idx
                        break
            if not fmt:
                continue
            if fmt not in formats:
                formats.append(fmt)
            values: List[int] = []
            if "vfprintf" in name or "vprintf" in name:
                # va_list = a pointer arg (usually into the guest stack);
                # the first slot holds the first variadic argument.
                for idx, dv in ev.derefs.items():
                    if idx == fmt_idx:
                        continue
                    arg = ev.args[idx] if idx < len(ev.args) else 0
                    if self._region_kind(arg) in ("stack", "heap", "image"):
                        if dw := dv:
                            values.append(dw)
            if not values:
                for i, value in enumerate(ev.args):
                    if i <= fmt_idx:
                        continue
                    if 0 < value < (1 << 32):
                        values.append(value)
            prints.extend(values)
        res.format_strings = formats[:8]
        if prints:
            seen = set()
            uniq: List[int] = []
            for p in prints:
                if p in seen:
                    continue
                seen.add(p)
                uniq.append(p)
            res.print_values = uniq[:32]
            res.extra["recovered_output"] = [str(v) for v in res.print_values]

# ---------------------------------------------------------------------------
# phase 2: capture clean per-handler entry states for differential probing
# ---------------------------------------------------------------------------
class _Snapshotter(ForceUnpacker):
    """Re-run the sample and snapshot guest memory + registers at handler entry."""

    def __init__(self, path: str, site: int, handlers: Sequence[int],
                 limits: Optional[Limits] = None, log=None) -> None:
        super().__init__(path, limits=limits, trace=False, log=log)
        self.site = site
        self.handler_set = set(handlers)
        self.snapshots: Dict[int, Dict[str, Any]] = {}
        self._insns = _Insns()
        self._pending_site = 0
        self._pending_mnem = ""
        self._api_base = 0x70000000
        self._api_end = 0x78000000
        self._halt = ""

    def _setup(self) -> None:
        super()._setup()
        self._api_base = self.api.api_base
        self._api_end = self.api.api_base + self.api.api_slots * PAGE
        self.uc.hook_add(UC_HOOK_CODE, self._snap_code)

    def _on_page_enter(self, address: int, prev_page: int) -> None:
        return

    def _read_regs(self, uc) -> Dict[str, int]:
        out: Dict[str, int] = {}
        for name, reg in (REG64 if self.pe.bits == 64 else REG32):
            try:
                out[name] = int(uc.reg_read(reg))
            except Exception:
                out[name] = 0
        return out

    def _snap_code(self, uc, address, size, user_data) -> None:
        if self._api_base <= address < self._api_end:
            return
        if self._pending_site == self.site and address in self.handler_set \
                and address not in self.snapshots:
            self._take_snapshot(uc, address)
            if len(self.snapshots) >= len(self.handler_set):
                self._halt = "snapshots-complete"
                uc.emu_stop()
                return
        info = self._insns.decode(uc, address, self.pe.bits)
        if info.indirect:
            self._pending_site = address
            self._pending_mnem = info.mnemonic
        else:
            self._pending_site = 0

    def _take_snapshot(self, uc, handler_va: int) -> None:
        bits = self.pe.bits
        try:
            sp = int(uc.reg_read(UC_X86_REG_RSP if bits == 64 else UC_X86_REG_ESP))
            ret_addr = int.from_bytes(self._read_bytes(uc, sp, 8 if bits == 64 else 4),
                                      "little")
        except Exception:
            sp, ret_addr = 0, 0
        regions: List[Dict[str, Any]] = []
        total = 0
        for reg in self._regions:
            if reg.origin.startswith("api"):
                continue
            if reg.size <= 0 or reg.size > MAX_SNAPSHOT_REGION:
                continue
            if total + reg.size > MAX_SNAPSHOT_TOTAL:
                continue
            data = self._read_bytes(uc, reg.addr, reg.size)
            if not data:
                continue
            regions.append({"addr": reg.addr, "size": len(data),
                            "perms": reg.perms, "origin": reg.origin,
                            "data": data})
            total += len(data)
        self.snapshots[handler_va] = {
            "handler_va": handler_va,
            "handler_rva": handler_va - self.pe.image_base,
            "regs": self._read_regs(uc),
            "sp": sp, "ret_addr": ret_addr,
            "regions": regions,
            "image_base": self.pe.image_base,
            "bits": bits,
        }

    def _read_bytes(self, uc, addr: int, size: int) -> bytes:
        try:
            return bytes(uc.mem_read(addr, size))
        except Exception:
            return b""

    def run_capture(self) -> Dict[int, Dict[str, Any]]:
        try:
            self.run()
        except Exception:
            pass
        return self.snapshots


# ---------------------------------------------------------------------------
# public entry points
# ---------------------------------------------------------------------------
def _unwrap_snapshot_regions(snap: Dict[str, Any]) -> List[Dict[str, Any]]:
    return snap.get("regions") or []


def trace_pe(path: str, timeout: float = 60.0, max_insns: int = DEFAULT_MAX_INSNS,
             vm_entry_va: int = 0, log=None,
             max_iterations: int = DEFAULT_MAX_ITERATIONS) -> Tuple[TraceResult, VmTracer]:
    """Phase 1: emulate the PE and detect the VM dispatcher / bytecode / handlers."""
    seconds = max(1.0, min(float(timeout), 90.0))
    limits = Limits(max_seconds=seconds,
                    max_insns=int(max_insns),
                    max_api_calls=200_000)
    tracer = VmTracer(path, limits=limits, vm_entry_va=vm_entry_va,
                      max_iterations=max_iterations, log=log)
    res = tracer.run_trace()
    return res, tracer


def capture_snapshots(path: str, trace: TraceResult, timeout: float = 30.0,
                      log=None) -> Dict[int, Dict[str, Any]]:
    """Phase 2: replay the sample and snapshot handler entry states."""
    if not trace.ok or not trace.dispatcher:
        return {}
    site = int(trace.dispatcher.get("va", "0"), 16)
    handlers = trace.handler_vas()
    if not site or not handlers:
        return {}
    seconds = max(1.0, min(float(timeout), 60.0))
    limits = Limits(max_seconds=seconds,
                    max_insns=min(DEFAULT_MAX_INSNS, 20_000_000),
                    max_api_calls=200_000)
    snap = _Snapshotter(path, site, handlers, limits=limits, log=log)
    return snap.run_capture()
