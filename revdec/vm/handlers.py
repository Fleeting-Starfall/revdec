"""Handler semantics inference by concrete differential probing (v0.3, step 2).

For every handler address found by :mod:`revdec.vm.trace` we have a snapshot of
the guest (memory + registers) taken exactly at handler entry.  This module
re-creates a *clean* Unicorn machine from that snapshot, runs the handler in
isolation, and then runs it many times more with controlled variations of the
inputs it actually observed (VM stack slots, virtual IP, bytecode operand
bytes, virtual registers, general purpose registers).

Observations per probe: output registers, memory writes, memory reads, API
calls and where the handler returns.  Fitting the outputs against the varied
inputs yields the handler semantics::

    h_add     : out_stack = a + b           (sp -= 1)     -> add
    h_push    : out_stack = bytecode[ip++]  (sp += 1)     -> push imm8
    h_jz      : ip += rel only if cond==0                 -> jz rel8
    h_print   : API printf(arg)           (sp -= 1)       -> print
    ...

Everything is deliberately heuristic and confidence-scored: for real
VMProtect/Themida handlers the fits will simply not be consistent and the
handler is reported as ``unknown`` instead of guessing.
"""
from __future__ import annotations

import random
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from ..unpack.api import API_BASE, API_SLOTS, WinAPIs
from ..unpack.emulate import HEAP_BASE, HEAP_SIZE, PAGE
from ..unpack.peinfo import PEImage

from .trace import (REG32, REG64, TraceResult, HandlerInfo, read_cstring)

try:
    from unicorn import (UC_ARCH_X86, UC_HOOK_CODE, UC_HOOK_MEM_READ,
                         UC_HOOK_MEM_WRITE, UC_MODE_32, UC_MODE_64, Uc,
                         UcError)
    from unicorn.x86_const import (UC_X86_REG_EFLAGS, UC_X86_REG_RIP,
                                   UC_X86_REG_RSP, UC_X86_REG_EIP,
                                   UC_X86_REG_ESP)
    _HAVE_UNICORN = True
except Exception:  # pragma: no cover
    _HAVE_UNICORN = False
    Uc = object  # type: ignore
    UcError = Exception  # type: ignore

PROBE_INSN_BUDGET = 400_000
MAX_INPUT_CELLS = 12
MAX_PROBES = 80


# ---------------------------------------------------------------------------
# probe result
# ---------------------------------------------------------------------------
@dataclass
class ProbeOut:
    ok: bool = False
    stop: str = ""
    insns: int = 0
    regs: Dict[str, int] = field(default_factory=dict)
    writes: List[Tuple[int, int, int]] = field(default_factory=list)   # addr,size,value
    reads: List[Tuple[int, int, int]] = field(default_factory=list)    # addr,size,value
    apis: List[str] = field(default_factory=list)
    error: str = ""

    def write_map(self) -> Dict[Tuple[int, int], int]:
        out: Dict[Tuple[int, int], int] = {}
        for addr, size, value in self.writes:
            out[(addr, size)] = value
        return out


@dataclass
class Probe:
    label: str
    cells: Dict[Tuple[int, int], int] = field(default_factory=dict)  # (addr,size)->value
    regs: Dict[str, int] = field(default_factory=dict)
    out: Optional[ProbeOut] = None


# ---------------------------------------------------------------------------
# probe engine: one clean Unicorn context per handler snapshot
# ---------------------------------------------------------------------------
class ProbeEngine:
    """Runs one handler in a re-seedable sandbox built from a trace snapshot."""

    def __init__(self, pe: PEImage, snap: Dict[str, Any], handler_va: int,
                 log=None) -> None:
        self.pe = pe
        self.snap = snap
        self.handler_va = handler_va
        self.log = log or (lambda m: None)
        self.bits = int(snap.get("bits") or pe.bits or 64)
        self.ret_addr = int(snap.get("ret_addr") or 0)
        self.entry_regs: Dict[str, int] = dict(snap.get("regs") or {})
        self._entry_sp = int(self.entry_regs.get(
            "rsp" if self.bits == 64 else "esp", 0) or 0)
        self.uc = None
        self.api = None
        self._page_bytes: Dict[int, bytes] = {}
        self._dirty: Set[int] = set()
        self._writes: List[Tuple[int, int, int]] = []
        self._reads: List[Tuple[int, int, int]] = []
        self._apis: List[str] = []
        self._stop = ""
        self._insns = 0
        self._api_base = 0
        self._api_end = 0
        self.error = ""
        try:
            self._setup()
        except Exception as exc:  # pragma: no cover - defensive
            self.error = f"{type(exc).__name__}: {exc}"

    # -- setup -----------------------------------------------------------
    def _setup(self) -> None:
        snap = self.snap
        mode = UC_MODE_64 if self.bits == 64 else UC_MODE_32
        uc = Uc(UC_ARCH_X86, mode)
        self.uc = uc
        mapped: List[Tuple[int, int]] = []
        for reg in snap.get("regions") or []:
            addr = int(reg["addr"])
            size = int(reg["size"])
            if size <= 0:
                continue
            if any(a <= addr < a + s for a, s in mapped):
                continue
            try:
                uc.mem_map(addr, size)
            except UcError:
                continue
            uc.mem_write(addr, reg["data"])
            mapped.append((addr, size))
            data = reg["data"]
            for off in range(0, size, PAGE):
                page = addr + off
                self._page_bytes[page] = data[off:off + PAGE]
        image_base = int(snap.get("image_base") or self.pe.image_base)
        self.api = WinAPIs(uc, self.bits, image_base, HEAP_BASE, HEAP_SIZE,
                           API_BASE, API_SLOTS, register_region=lambda *a, **k: None,
                           log=None)
        for imp in self.pe.imports:
            if imp.iat_rva:
                try:
                    self.api.fake_addr(imp.module, imp.name or "", imp.ordinal)
                except Exception:
                    pass
        self._api_base = self.api.api_base
        self._api_end = self.api.api_base + self.api.api_slots * PAGE
        # track guest-visible writes from API stubs so reset() can undo them
        orig_write = self.api.write
        engine = self

        def tracked_write(addr: int, data: bytes) -> bool:
            if addr and data:
                for off in range(0, len(data), PAGE):
                    engine._dirty.add((addr + off) & ~(PAGE - 1))
            return orig_write(addr, data)

        self.api.write = tracked_write  # type: ignore[assignment]
        uc.hook_add(UC_HOOK_CODE, self._hook_code)
        uc.hook_add(UC_HOOK_CODE, self._hook_api, begin=self._api_base,
                    end=self._api_end)
        uc.hook_add(UC_HOOK_MEM_WRITE, self._hook_write)
        uc.hook_add(UC_HOOK_MEM_READ, self._hook_read)

    # -- hooks -----------------------------------------------------------
    def _hook_code(self, uc, address, size, user_data) -> None:
        if self._api_base <= address < self._api_end:
            return
        if address == self.ret_addr:
            self._stop = "returned"
            uc.emu_stop()
            return
        self._insns += 1
        if self._insns > PROBE_INSN_BUDGET:
            self._stop = "budget"
            uc.emu_stop()

    def _hook_api(self, uc, address, size, user_data) -> None:
        entry = self.api.entries.get(address)
        name = entry.name if entry is not None else "?"
        self._apis.append(name)
        try:
            self.api.dispatch()
        except Exception as exc:  # pragma: no cover - defensive
            self._stop = f"api-fault:{exc}"
            uc.emu_stop()

    def _hook_write(self, uc, access, address, size, value, user_data) -> None:
        address = int(address)
        size = int(size)
        value = int(value or 0)
        if self._entry_sp and address < self._entry_sp:
            # handler prologue/epilogue stack save: not a VM-visible effect
            for off in range(0, size, PAGE):
                self._dirty.add((address + off) & ~(PAGE - 1))
            return
        if 0 < size <= 8:
            pass
        else:
            value = 0
        self._writes.append((address, size, value))
        for off in range(0, size, PAGE):
            self._dirty.add((address + off) & ~(PAGE - 1))

    def _hook_read(self, uc, access, address, size, value, user_data) -> None:
        if self._entry_sp and int(address) < self._entry_sp:
            return
        val = 0
        if 0 < size <= 8:
            try:
                val = int.from_bytes(bytes(uc.mem_read(address, size)), "little")
            except Exception:
                val = 0
        self._reads.append((int(address), int(size), val))

    # -- probing ---------------------------------------------------------
    def reset(self) -> None:
        uc = self.uc
        for page in self._dirty:
            data = self._page_bytes.get(page)
            if data is None:
                try:
                    uc.mem_write(page, b"\x00" * PAGE)
                except Exception:
                    pass
                self._page_bytes[page] = b"\x00" * PAGE
            else:
                try:
                    uc.mem_write(page, data)
                except Exception:
                    pass
        self._dirty = set()
        self._writes = []
        self._reads = []
        self._apis = []
        self._stop = ""
        self._insns = 0
        for name, reg in (REG64 if self.bits == 64 else REG32):
            if name in self.entry_regs:
                try:
                    uc.reg_write(reg, self.entry_regs[name])
                except Exception:
                    pass
        # make sure we always start at the handler entry, not wherever the
        # previous probe stopped
        try:
            uc.reg_write(UC_X86_REG_RIP if self.bits == 64 else UC_X86_REG_EIP,
                         self.handler_va)
        except Exception:
            pass

    def read_snap(self, addr: int, size: int) -> int:
        """Read a little-endian integer from the pristine snapshot memory."""
        page = addr & ~(PAGE - 1)
        off = addr - page
        chunk = self._page_bytes.get(page, b"")
        raw = chunk[off:off + size]
        if len(raw) < size:
            # fall back to the live map (covers non-snapshot pages)
            try:
                raw = bytes(self.uc.mem_read(addr, size))
            except Exception:
                return 0
        return int.from_bytes(raw[:size].ljust(size, b"\x00"), "little")

    def write_cell(self, addr: int, size: int, value: int) -> None:
        raw = (value & ((1 << (8 * size)) - 1)).to_bytes(size, "little")
        try:
            self.uc.mem_write(addr, raw)
        except Exception:
            pass
        self._dirty.add(addr & ~(PAGE - 1))

    def run(self, cells: Optional[Dict[Tuple[int, int], int]] = None,
            regs: Optional[Dict[str, int]] = None,
            timeout_us: int = 2_000_000) -> ProbeOut:
        self.reset()
        for (addr, size), value in (cells or {}).items():
            self.write_cell(addr, size, value)
        for name, value in (regs or {}).items():
            reg = dict(REG64 if self.bits == 64 else REG32).get(name)
            if reg is not None:
                try:
                    self.uc.reg_write(reg, value)
                except Exception:
                    pass
        start = self.handler_va
        try:
            self.uc.emu_start(start, 0, timeout=timeout_us)
        except UcError as exc:
            if not self._stop:
                self._stop = f"fault:{str(exc)[:80]}"
        out = ProbeOut(ok=(self._stop == "returned"), stop=self._stop,
                       insns=self._insns, writes=list(self._writes),
                       reads=list(self._reads), apis=list(self._apis))
        try:
            out.regs = {name: int(self.uc.reg_read(reg))
                        for name, reg in (REG64 if self.bits == 64 else REG32)}
        except Exception:
            out.regs = {}
        return out


# ---------------------------------------------------------------------------
# probe battery
# ---------------------------------------------------------------------------
def _interesting_read_cells(trace: TraceResult, handler_va: int,
                            limit: int = MAX_INPUT_CELLS) -> List[Tuple[int, int]]:
    """Memory cells the handler actually read during the traced run."""
    seen: Set[Tuple[int, int]] = set()
    order: List[Tuple[int, int]] = []
    for it in trace.iterations:
        if it.handler_va != handler_va:
            continue
        for addr, size in it.handler_reads:
            if size <= 0 or size > 8:
                continue
            cell = (addr, size)
            if cell in seen:
                continue
            seen.add(cell)
            order.append(cell)
            if len(order) >= limit * 4:
                break
        if len(order) >= limit * 4:
            break
    # prioritise small sizes (bytecode cells) and the VM-context fields that
    # look like counters (4/8-byte with small values); keep discovery order
    def rank(cell: Tuple[int, int]) -> Tuple[int, int]:
        addr, size = cell
        return (0 if size == 1 else 1 if size == 4 else 2, 0)

    return sorted(order, key=rank)[:limit]


def probe_handler(engine: ProbeEngine, trace: TraceResult, handler: HandlerInfo,
                  rng: random.Random, log=None,
                  cells: Optional[List[Tuple[int, int]]] = None) -> Dict[str, Any]:
    """Run the full differential battery for one handler."""
    handler_va = handler.va
    info: Dict[str, Any] = {"handler_va": handler_va,
                            "handler_rva": handler.rva,
                            "probes": [], "cells": [], "error": ""}
    if engine.error:
        info["error"] = engine.error
        return info
    if cells is None:
        cells = _interesting_read_cells(trace, handler_va)
    entry_vals: Dict[Tuple[int, int], int] = {}
    for (addr, size) in cells:
        v = engine.read_snap(addr, size)
        entry_vals[(addr, size)] = v
    info["cells"] = [{"addr": a, "size": s, "value": entry_vals[(a, s)]}
                     for a, s in cells]
    baseline = engine.run()
    info["baseline"] = _out_dict(baseline)
    if not baseline.ok:
        info["note"] = f"baseline probe did not return ({baseline.stop})"
        return info
    probes: List[Probe] = [Probe("baseline", {}, {}, baseline)]
    # single-cell variations
    variants: List[Tuple[str, int]] = []
    for (addr, size) in cells:
        base = entry_vals[(addr, size)]
        masks = [(1 << (8 * size)) - 1]
        vs: List[Tuple[str, int]] = [
            ("+1", (base + 1) & masks[0]),
            ("+0x100", (base + 0x100) & masks[0]),
            ("^0xff", (base ^ 0xFF) & masks[0] if size == 1 else (base ^ 0x100) & masks[0]),
        ]
        if size >= 4:
            vs.append(("+0x1000", (base + 0x1000) & masks[0]))
            vs.append(("zero", 0))
        for tag, value in vs:
            probes.append(Probe(f"cell@{addr:x}{tag}", {(addr, size): value},
                                {}, engine.run({(addr, size): value})))
    # two-cell grids for the most plausible data cells (non-bytecode)
    data_cells = [c for c in cells]
    grids = [(0, 1), (0, 2), (1, 2), (0, 3)]
    pats = [(3, 5), (0xFFFF, 2), (0x100, 0x1000), (7, 0), (0x7FFFFFFF, 1)]
    for (ia, ib) in grids:
        if ia >= len(data_cells) or ib >= len(data_cells):
            continue
        ca, cb = data_cells[ia], data_cells[ib]
        for (va, vb) in pats:
            ma = (1 << (8 * ca[1])) - 1
            mb = (1 << (8 * cb[1])) - 1
            cells_over = {ca: va & ma, cb: vb & mb}
            probes.append(Probe(f"grid@{ca[0]:x}+@{cb[0]:x}({va},{vb})",
                                cells_over, {}, engine.run(cells_over)))
    # register variations: detect handlers whose input is a register (e.g. a
    # VM context pointer kept in rdi) without breaking the address inputs
    for name in ("rax", "rbx", "rcx", "rdx", "rsi", "r8", "r9"):
        if name not in engine.entry_regs:
            continue
        base = engine.entry_regs[name]
        for delta in (1, 0x1000):
            probes.append(Probe(f"reg_{name}+{delta:x}", {}, {name: base + delta},
                                engine.run({}, {name: base + delta})))
    # random probes (robustness / conditional-branch discovery)
    for k in range(4):
        rv: Dict[Tuple[int, int], int] = {}
        for (addr, size) in data_cells:
            m = (1 << (8 * size)) - 1
            rv[(addr, size)] = rng.randrange(0, min(m, 0x10000) + 1)
        probes.append(Probe(f"random{k}", rv, {}, engine.run(rv)))
    for p in probes:
        if p.out is not None:
            info["probes"].append({
                "label": p.label,
                "cells": {f"{a:x}/{s}": v for (a, s), v in p.cells.items()},
                "regs": p.regs,
                "out": _out_dict(p.out),
            })
    info["entry_vals"] = {f"{a:x}/{s}": v for (a, s), v in entry_vals.items()}
    info["baseline_regs"] = baseline.regs
    info["_raw"] = {"baseline": baseline, "probes": probes,
                    "entry_vals": entry_vals}
    return info


def _out_dict(out: ProbeOut) -> Dict[str, Any]:
    return {
        "ok": out.ok, "stop": out.stop, "insns": out.insns,
        "writes": [[hex(a), s, v] for a, s, v in out.writes],
        "reads": [[hex(a), s, v] for a, s, v in out.reads[:64]],
        "apis": out.apis[:8],
        "regs": {k: hex(v) for k, v in out.regs.items()},
        "error": out.error,
    }


# ===========================================================================
# semantics fitting / classification
# ===========================================================================
MASK32 = 0xFFFFFFFF


def _mv(value: int, size: int) -> int:
    return value & ((1 << (8 * size)) - 1)


def _signed(value: int, size: int) -> int:
    bits = 8 * size
    value &= (1 << bits) - 1
    if value & (1 << (bits - 1)):
        value -= 1 << bits
    return value


def _raw(pinfo: Dict[str, Any]) -> Dict[str, Any]:
    return pinfo.get("_raw") or {}


def _probes(pinfo: Dict[str, Any]) -> List["Probe"]:
    return _raw(pinfo).get("probes") or []


def _entry_vals(pinfo: Dict[str, Any]) -> Dict[Tuple[int, int], int]:
    return _raw(pinfo).get("entry_vals") or {}


def _baseline(pinfo: Dict[str, Any]) -> Optional[ProbeOut]:
    return _raw(pinfo).get("baseline")


def _rows_for(pinfo: Dict[str, Any], out: Tuple[int, int],
              inputs: Sequence[Tuple[int, int]]) -> Tuple[List[Tuple[Dict[Tuple[int, int], int], int]], int]:
    """Rows for a formula over ``inputs``: probes varying only those cells."""
    vals = _entry_vals(pinfo)
    iset = set(inputs)
    rows: List[Tuple[Dict[Tuple[int, int], int], int]] = []
    n_ok = 0
    for p in _probes(pinfo):
        if p.out is None or not p.out.ok or p.regs:
            continue
        if not set(p.cells).issubset(iset):
            continue
        n_ok += 1
        wm = p.out.write_map()
        if out in wm:
            cv = {c: p.cells.get(c, vals.get(c, 0)) for c in inputs}
            rows.append((cv, wm[out]))
    return rows, n_ok


def _fit_unary(pinfo: Dict[str, Any], out: Tuple[int, int],
               cell: Tuple[int, int]) -> Optional[Dict[str, Any]]:
    size = out[1]
    mask = (1 << (8 * size)) - 1
    bits = 8 * size
    rows, n_ok = _rows_for(pinfo, out, [cell])
    if len(rows) < 3:
        return None
    ab = [(cv[cell] & mask, o & mask) for cv, o in rows]
    a_vals = {a for a, _ in ab}
    if len(a_vals) < 2:
        return None

    def ok(fn) -> bool:
        return all(fn(a) == o for a, o in ab)

    def addk(k):
        return lambda a: (a + k) & mask

    # derive additive / xor constants from the rows
    k_add = {(o - a) & mask for a, o in ab}
    if len(k_add) == 1:
        k = k_add.pop()
        return {"kind": "add" if _signed(k, size) >= 0 else "sub",
                "op": "add" if _signed(k, size) >= 0 else "sub",
                "const": _signed(k, size), "inputs": [cell], "rows": len(rows),
                "n_ok": n_ok, "formula": f"out = in {'+' if _signed(k,size)>=0 else '-'} {abs(_signed(k,size))}"}
    k_sub = {(a - o) & mask for a, o in ab}
    if len(k_sub) == 1:
        k = k_sub.pop()
        return {"kind": "sub", "op": "sub", "const": _signed(k, size),
                "inputs": [cell], "rows": len(rows), "n_ok": n_ok,
                "formula": f"out = in - {_signed(k, size)}"}
    k_xor = {(a ^ o) & mask for a, o in ab}
    if len(k_xor) == 1:
        k = next(iter(k_xor))
        if ok(lambda a, k=k: (a ^ k) & mask):
            return {"kind": "xor", "op": "xor", "const": _signed(k, size),
                    "inputs": [cell], "rows": len(rows), "n_ok": n_ok,
                    "formula": f"out = in ^ {k:#x}"}
    if ok(lambda a: a):
        return {"kind": "mov", "op": "mov", "const": 0, "inputs": [cell],
                "rows": len(rows), "n_ok": n_ok, "formula": "out = in"}
    if ok(lambda a: (~a) & mask):
        return {"kind": "not", "op": "not", "const": 0, "inputs": [cell],
                "rows": len(rows), "n_ok": n_ok, "formula": "out = ~in"}
    if ok(lambda a: (-a) & mask):
        return {"kind": "neg", "op": "neg", "const": 0, "inputs": [cell],
                "rows": len(rows), "n_ok": n_ok, "formula": "out = -in"}
    for k in range(1, bits):
        if ok(lambda a, k=k: (a << k) & mask):
            return {"kind": "shl", "op": "shl", "const": k, "inputs": [cell],
                    "rows": len(rows), "n_ok": n_ok, "formula": f"out = in << {k}"}
        if ok(lambda a, k=k: (a & mask) >> k):
            return {"kind": "shr", "op": "shr", "const": k, "inputs": [cell],
                    "rows": len(rows), "n_ok": n_ok, "formula": f"out = in >> {k}"}
        if ok(lambda a, k=k: (_signed(a, size) >> k) & mask):
            return {"kind": "sar", "op": "sar", "const": k, "inputs": [cell],
                    "rows": len(rows), "n_ok": n_ok, "formula": f"out = sar(in, {k})"}
        if ok(lambda a, k=k: ((a << k) | (a >> (bits - k))) & mask):
            return {"kind": "rol", "op": "rol", "const": k, "inputs": [cell],
                    "rows": len(rows), "n_ok": n_ok, "formula": f"out = rol(in, {k})"}
        if ok(lambda a, k=k: ((a >> k) | (a << (bits - k))) & mask):
            return {"kind": "ror", "op": "ror", "const": k, "inputs": [cell],
                    "rows": len(rows), "n_ok": n_ok, "formula": f"out = ror(in, {k})"}
    # masks / multiplies with candidate constants (from observed operands)
    for k in _const_candidates(pinfo):
        if k == 0:
            continue
        if ok(lambda a, k=k: (a & k) & mask):
            return {"kind": "and", "op": "and", "const": k, "inputs": [cell],
                    "rows": len(rows), "n_ok": n_ok, "formula": f"out = in & {k:#x}"}
        if ok(lambda a, k=k: (a | k) & mask):
            return {"kind": "or", "op": "or", "const": k, "inputs": [cell],
                    "rows": len(rows), "n_ok": n_ok, "formula": f"out = in | {k:#x}"}
        if ok(lambda a, k=k: (a * k) & mask):
            return {"kind": "mul", "op": "mul", "const": k, "inputs": [cell],
                    "rows": len(rows), "n_ok": n_ok, "formula": f"out = in * {k}"}
        if ok(lambda a, k=k: (a ^ k) & mask):
            return {"kind": "xor", "op": "xor", "const": k, "inputs": [cell],
                    "rows": len(rows), "n_ok": n_ok, "formula": f"out = in ^ {k:#x}"}
    return None


def _const_candidates(pinfo: Dict[str, Any]) -> List[int]:
    raw = _raw(pinfo)
    cands: List[int] = []
    for v in raw.get("operands") or []:
        cands.extend([v, _signed(v & 0xFF, 1) & MASK32, v & 0xFF])
    cands.extend([1, 2, 3, 4, 5, 7, 8, 10, 16, 255, 256, 0xFFFF, 0xFFFFFFFF])
    out: List[int] = []
    seen = set()
    for c in cands:
        c &= MASK32
        if c in seen:
            continue
        seen.add(c)
        out.append(c)
    return out[:32]


def _fit_binary(pinfo: Dict[str, Any], out: Tuple[int, int],
                c1: Tuple[int, int], c2: Tuple[int, int]) -> Optional[Dict[str, Any]]:
    if c1 == c2:
        return None
    size = out[1]
    if c1[1] > size or c2[1] > size:
        return None
    mask = (1 << (8 * size)) - 1
    bits = 8 * size
    rows, n_ok = _rows_for(pinfo, out, [c1, c2])
    if len(rows) < 3:
        return None
    ab = [(cv[c1] & mask, cv[c2] & mask, o & mask) for cv, o in rows]
    if len({a for a, _, _ in ab}) < 2 and len({b for _, b, _ in ab}) < 2:
        return None

    def ok(fn) -> bool:
        return all(fn(a, b) == o for a, b, o in ab)

    for name, fn in (
            ("add", lambda a, b: (a + b) & mask),
            ("sub", lambda a, b: (a - b) & mask),
            ("mul", lambda a, b: (a * b) & mask),
            ("xor", lambda a, b: (a ^ b) & mask),
            ("and", lambda a, b: (a & b) & mask),
            ("or", lambda a, b: (a | b) & mask),
    ):
        if ok(fn):
            return {"kind": name, "op": name, "const": None,
                    "inputs": [c1, c2], "rows": len(rows), "n_ok": n_ok,
                    "formula": f"out = {name}(in1, in2)"}
    # shifts by the second input
    for name, fn in (
            ("shl", lambda a, b: (a << (b % bits)) & mask),
            ("shr", lambda a, b: (a & mask) >> (b % bits)),
            ("sar", lambda a, b: (_signed(a, size) >> (b % bits)) & mask),
            ("rol", lambda a, b: (((a << (b % bits)) | (a >> (bits - (b % bits)))) & mask)
             if b % bits else a),
            ("ror", lambda a, b: (((a >> (b % bits)) | (a << (bits - (b % bits)))) & mask)
             if b % bits else a),
    ):
        if ok(fn):
            return {"kind": name, "op": name, "const": None,
                    "inputs": [c1, c2], "rows": len(rows), "n_ok": n_ok,
                    "formula": f"out = {name}(in1, in2)"}
    return None


def _best_formula(pinfo: Dict[str, Any], out: Tuple[int, int],
                  data_cells: Sequence[Tuple[int, int]]) -> Optional[Dict[str, Any]]:
    best: Optional[Dict[str, Any]] = None
    for i, c1 in enumerate(data_cells):
        for c2 in data_cells[i + 1:]:
            f = _fit_binary(pinfo, out, c1, c2)
            if f is not None:
                if best is None or f["rows"] > best["rows"]:
                    best = f
    if best is not None:
        return best
    for c in data_cells:
        f = _fit_unary(pinfo, out, c)
        if f is not None:
            if best is None or f["rows"] > best["rows"]:
                best = f
    return best


# ---------------------------------------------------------------------------
# per-handler classification
# ---------------------------------------------------------------------------
def _identify_sp_cell(pinfo: Dict[str, Any],
                      exclude: Optional[Sequence[Tuple[int, int]]] = None
                      ) -> Optional[Tuple[int, int]]:
    """The stack pointer cell: a cell whose +1 variation shifts a 4-byte data
    write/read address by exactly 4 in the returned probes."""
    vals = _entry_vals(pinfo)
    excluded = set(exclude or ())
    base = _baseline(pinfo)
    if base is None or not base.ok:
        return None
    bm = base.write_map()
    b_waddr = {a for (a, s) in bm if s == 4}
    b_raddr4 = {a for (a, s, _v) in base.reads if s == 4}
    scores: Dict[Tuple[int, int], int] = {}
    for p in _probes(pinfo):
        if p.out is None or not p.out.ok or len(p.cells) != 1 or p.regs:
            continue
        cell = next(iter(p.cells))
        size = cell[1]
        value = p.cells[cell]
        if size != 4 or cell not in vals or cell in excluded:
            continue
        if cell not in bm:
            continue      # the handler must *write* the stack pointer cell
        if vals[cell] > 0x10000:
            continue      # a stack index, not a pointer
        delta = value - vals[cell]
        if delta not in (1, 2):
            continue
        pm = p.out.write_map()
        p_waddr = {a for (a, s) in pm if s == 4}
        shift = 4 * delta
        if b_waddr and ({a + shift for a in b_waddr} & p_waddr):
            scores[cell] = scores.get(cell, 0) + 2
        p_raddr4 = {a for (a, s, _v) in p.out.reads if s == 4}
        if b_raddr4 and ({a + shift for a in b_raddr4} & p_raddr4):
            scores[cell] = scores.get(cell, 0) + 1
    if not scores:
        return None
    cell = max(scores, key=lambda c: scores[c])
    if scores[cell] < 2:
        return None
    return cell


def _is_bytecode_cell(addr: int, size: int, bc_lo: int, bc_hi: int) -> bool:
    return size == 1 and bc_lo <= addr < bc_hi


def classify_handler(trace: TraceResult, handler: HandlerInfo,
                     pinfo: Dict[str, Any], ctx: Dict[str, Any]) -> Dict[str, Any]:
    """Turn probe data + trace observations into a semantic classification."""
    out: Dict[str, Any] = {
        "handler_va": hex(handler.va), "handler_rva": hex(handler.rva),
        "dispatched": handler.dispatched, "kind": "unknown", "confidence": 0.0,
        "sp_delta": 0, "ip_delta": None, "operand_bytes": 0,
        "inputs": [], "outputs": [], "evidence": [],
    }
    base = _baseline(pinfo)
    if base is None or not base.ok:
        out["evidence"].append("baseline probe failed: "
                               + (base.stop if base else "no probe"))
        return out
    entry_vals = _entry_vals(pinfo)
    vals = entry_vals
    bc_lo = int(ctx.get("bc_lo") or 0)
    bc_hi = int(ctx.get("bc_hi") or 0)
    ip_cell: Optional[Tuple[int, int]] = ctx.get("ip_cell")
    sp_cell = ctx.get("sp_cell")
    if sp_cell is None:
        sp_cell = _identify_sp_cell(pinfo, exclude=[ip_cell] if ip_cell else None)
    if sp_cell is not None:
        ctx["sp_cell"] = sp_cell
    bm = base.write_map()
    operands = list(pinfo.get("operands") or [])
    operand_width = int(pinfo.get("operand_width") or 0)
    if not operand_width and operands:
        operand_width = 1
    out["operand_bytes"] = operand_width
    # ----- effects on the special cells
    ip_written = False
    if ip_cell is not None and ip_cell in bm:
        ip_written = True
    # fraction of returned probes that write the ip cell
    ip_write_rows = 0
    ip_total_rows = 0
    if ip_cell is not None:
        for p in _probes(pinfo):
            if p.out is None or not p.out.ok or p.regs:
                continue
            ip_total_rows += 1
            if ip_cell in p.out.write_map():
                ip_write_rows += 1
    sp_delta = 0
    if sp_cell is not None and sp_cell in bm:
        entry_sp = vals.get(sp_cell, 0)
        sp_out = bm[sp_cell]
        sp_delta = _signed((sp_out - entry_sp) & MASK32, 4)
        # verify the delta is stable over single-cell variations of unrelated
        # cells (ignore probes that changed the sp cell itself)
    # ----- data outputs (writes that are not ip/sp)
    special = {c for c in (ip_cell, sp_cell) if c is not None}
    data_outputs = [(a, s) for (a, s) in bm
                    if s in (4, 8) and (a, s) not in special]
    # the running/halt flag: 4-byte write of 0 to an unread cell, no stack work
    read_cells = set(_entry_vals(pinfo).keys())
    running_out = None
    if sp_delta == 0:
        for (addr, size) in data_outputs:
            if size == 4 and bm[(addr, size)] == 0 and (addr, size) not in read_cells:
                running_out = (addr, size)
                break
    if running_out is not None:
        data_outputs = [o for o in data_outputs if o != running_out]
    # ----- API effect
    apis = [a for a in base.apis if a]
    print_like = [a for a in apis if any(k in a.lower() for k in
                                         ("printf", "puts", "putchar", "write", "fwrite"))]
    # ----- data-cell fits
    data_cells = []
    for cell, value in vals.items():
        if cell in special or cell[1] not in (1, 4, 8):
            continue
        if cell[1] == 1 and not _is_bytecode_cell(cell[0], cell[1], bc_lo, bc_hi):
            continue
        data_cells.append(cell)
    data_cells.sort(key=lambda c: (0 if c[1] in (4, 8) else 1, c[0]))
    fits: List[Dict[str, Any]] = []
    identity: Optional[Tuple[Tuple[int, int], int]] = None
    for out_cell in data_outputs:
        f = _best_formula(pinfo, out_cell, data_cells)
        if f is not None:
            f["output"] = out_cell
            fits.append(f)
        if identity is None:
            ident = _identity_source(pinfo, out_cell, data_cells)
            if ident is not None:
                identity = (ident, out_cell)
    ip_out_vals: Set[int] = set()
    if ip_cell is not None:
        control_special = {c for c in (ip_cell, sp_cell) if c is not None}
        for p in _probes(pinfo):
            if p.out is None or not p.out.ok or p.regs:
                continue
            if not _control_probe_ok(p, entry_vals, control_special):
                continue
            wm = p.out.write_map()
            if ip_cell in wm:
                ip_out_vals.add(wm[ip_cell] & MASK32)
    ip_control = (ip_cell is not None and len(ip_out_vals) > 1) or \
                 (ip_cell is not None and ip_write_rows > 0 and not ip_written)
    # ----- decision tree
    kind = "unknown"
    conf = 0.3
    evidence: List[str] = []
    if print_like:
        kind = "print"
        conf = 0.9
        evidence.append("calls " + ",".join(sorted(set(print_like))[:3]))
    elif running_out is not None and sp_delta == 0 and not data_outputs:
        kind = "halt"
        conf = 0.9 if ctx.get("last_handler_va") == handler.va else 0.7
        evidence.append(f"writes 0 to flag cell {running_out[0]:#x}; no stack effect")
    elif sp_delta > 0 and data_outputs:
        src_kind = None
        if identity is not None:
            src_cell = identity[0]
            if _is_bytecode_cell(src_cell[0], src_cell[1], bc_lo, bc_hi):
                src_kind = "push"
            elif operands:
                src_kind = "load"
            else:
                src_kind = "dup"
        if src_kind == "push":
            kind, conf = "push", 0.9
            evidence.append("moves a bytecode operand byte onto the VM stack")
        elif src_kind == "load":
            kind, conf = "load", 0.9
            evidence.append("moves a virtual register onto the VM stack")
        elif src_kind == "dup":
            kind, conf = "dup", 0.8
            evidence.append("duplicates the top of the VM stack")
        else:
            kind, conf = "push", 0.5
            evidence.append("increments the stack pointer and writes a slot")
    elif sp_delta < 0 and data_outputs:
        # in-place arithmetic on stack slots, or a virtual-register store
        out_cell = data_outputs[0]
        inplace = out_cell in read_cells
        f = next((f for f in fits if f.get("output") == out_cell), None)
        if f is not None and inplace and f["op"] in (
                "add", "sub", "mul", "xor", "and", "or", "shl", "shr",
                "sar", "rol", "ror", "not", "neg", "inc", "dec"):
            kind = f["op"]
            conf = 0.85 if f.get("inputs") and len(f.get("inputs", [])) > 1 else 0.7
            evidence.append(f.get("formula", f["op"]))
        elif f is not None and not inplace:
            kind, conf = "store", 0.85
            evidence.append("moves the top of the VM stack into a virtual register")
        elif identity is not None and not inplace:
            kind, conf = "store", 0.7
            evidence.append("writes the top of the VM stack to a memory cell")
        else:
            kind, conf = "unknown", 0.35
    elif sp_delta < 0 and not data_outputs:
        if ip_control:
            kind, conf, evidence = _classify_control(pinfo, ip_cell, read_cells,
                                                     ip_write_rows, ip_total_rows,
                                                     sp_delta, sp_cell)
        else:
            kind, conf = "pop", 0.85
            evidence.append("decrements the stack pointer only")
    elif data_outputs:
        # arithmetic that keeps sp (rare) or partial-stack ops
        out_cell = data_outputs[0]
        f = next((f for f in fits if f.get("output") == out_cell), None)
        if f is not None:
            kind = f["op"]
            conf = 0.6
            evidence.append(f.get("formula", f["op"]))
    if kind in ("unknown", "mov") and (ip_written or ip_control) and sp_delta == 0 \
            and not data_outputs:
        # control flow: conditional or unconditional relative jump
        kind, conf, evidence = _classify_control(pinfo, ip_cell, read_cells,
                                                 ip_write_rows, ip_total_rows,
                                                 sp_delta, sp_cell)
    elif ip_written and kind in ("unknown",):
        evidence.append("ip is also updated")
    if kind == "unknown" and not data_outputs and not ip_written and not apis \
            and sp_delta == 0:
        kind, conf = "nop", 0.4
        evidence.append("no observable effect")
    if kind == "mov" and (ip_written or ip_control) and sp_delta == 0:
        kind, conf, evidence = _classify_control(pinfo, ip_cell, read_cells,
                                                 ip_write_rows, ip_total_rows,
                                                 sp_delta, sp_cell)
    if identity is not None:
        evidence.append(f"output identity from cell {identity[0][0]:#x}")
    out.update({
        "kind": kind, "confidence": round(conf, 2),
        "sp_delta": int(sp_delta),
        "ip_written": bool(ip_written),
        "operand_bytes": operand_width,
        "inputs": ([{"addr": hex(c[0]), "size": c[1], "value": vals.get(c)}
                    for c in (fits[-1].get("inputs") or [])]
                   if fits else []),
        "outputs": [{"addr": hex(a), "size": s, "value": bm[(a, s)]}
                    for (a, s) in data_outputs],
        "evidence": evidence[:6],
        "fits": [{k: (hex(v) if isinstance(v, int) and k == "output" else v)
                  for k, v in f.items() if k != "inputs"} for f in fits[:3]],
    })
    return out


def _identity_source(pinfo: Dict[str, Any], out_cell: Tuple[int, int],
                     data_cells: Sequence[Tuple[int, int]]) -> Optional[Tuple[int, int]]:
    size = out_cell[1]
    mask = (1 << (8 * size)) - 1
    entry = _entry_vals(pinfo)
    best = None
    for cell in data_cells:
        rows, _n = _rows_for(pinfo, out_cell, [cell])
        if len(rows) < 3:
            continue
        if all((cv[cell] & mask) == (o & mask) for cv, o in rows):
            if best is None or len(rows) > best[1]:
                best = (cell, len(rows))
    return best[0] if best else None



def _looks_like_address(value: int, size: int) -> bool:
    v = value & ((1 << (8 * size)) - 1)
    if size >= 8:
        return v > 0x10000
    return 0x10000 <= v <= 0x7FFFFFFF


def _control_probe_ok(p: "Probe", entry: Dict[Tuple[int, int], int],
                      special: Set[Tuple[int, int]]) -> bool:
    """A control-flow fitting row must not vary a pointer/index/VM-stack cell."""
    for cell in p.cells:
        if cell in special:
            return False
        if _looks_like_address(entry.get(cell, 0), cell[1]):
            return False
    return True


def _classify_control(pinfo: Dict[str, Any], ip_cell: Optional[Tuple[int, int]],
                      read_cells: Set[Tuple[int, int]], ip_rows: int,
                      ip_total: int, sp_delta: int = 0,
                      sp_cell: Optional[Tuple[int, int]] = None
                      ) -> Tuple[str, float, List[str]]:
    """Classify a relative-jump handler from the ip values it computes.

    ``JMP``: ip delta is fully determined by the fetched operand byte(s).
    ``JZ`` : ip delta is the fallthrough 1 usually, and the operand-dependent
             branch delta exactly when the popped condition cell is == 0.
    """
    if ip_cell is None or ip_total < 2:
        return "unknown", 0.3, []
    entry = _entry_vals(pinfo)
    special = {c for c in (ip_cell, sp_cell) if c is not None}
    rows: List[Tuple[Dict[Tuple[int, int], int], int]] = []
    for p in _probes(pinfo):
        if p.out is None or not p.out.ok or p.regs:
            continue
        if not _control_probe_ok(p, entry, special):
            continue
        wm = p.out.write_map()
        if ip_cell not in wm:
            continue
        cv = {c: p.cells.get(c, entry.get(c, 0)) for c in read_cells}
        cv[ip_cell] = p.cells.get(ip_cell, entry.get(ip_cell, 0))
        rows.append((cv, wm[ip_cell] & MASK32))
    if not rows:
        return "branch", 0.4, ["ip is written but never observed"]

    def delta(cv, out):
        return _signed((out - cv[ip_cell]) & MASK32, 4)

    # (a) unconditional: delta fixed once the operand byte(s) are known
    operand_cells = [c for c in read_cells if c[1] == 1]
    sigs: Dict[Tuple[int, ...], Set[int]] = {}
    for cv, out in rows:
        sig = tuple(cv.get(c, 0) & 0xFF for c in operand_cells)
        sigs.setdefault(sig, set()).add(delta(cv, out))
    if sigs and all(len(v) == 1 for v in sigs.values()):
        ds = sorted({d for v in sigs.values() for d in v})
        return "jmp", 0.8, [
            f"ip delta depends only on the operand byte(s): {ds} "
            f"({len(sigs)} operand values)"]

    # (b) conditional: one non-bytecode cell decides between 1 and the branch
    for cell in read_cells:
        if cell[1] == 1 or cell == ip_cell or cell == sp_cell:
            continue
        zero_d: Set[int] = set()
        nz_d: Set[int] = set()
        for cv, out in rows:
            d = delta(cv, out)
            if (cv.get(cell, 0) & MASK32) == 0:
                zero_d.add(d)
            else:
                nz_d.add(d)
        if not zero_d or not nz_d:
            continue
        if nz_d == {1} and any(d != 1 for d in zero_d):
            return "jz", 0.85, [
                f"ip delta != fallthrough only when {cell[0]:#x} == 0: "
                f"{sorted(zero_d)} vs {sorted(nz_d)}"]
        if zero_d == {1} and any(d != 1 for d in nz_d):
            return "jnz", 0.7, [
                f"ip delta != fallthrough only when {cell[0]:#x} != 0"]
    return "branch", 0.55, [
        f"ip deltas {sorted({delta(cv, out) for cv, out in rows})}"]

# ---------------------------------------------------------------------------
# recovered-op reconstruction + lightweight evaluation
# ---------------------------------------------------------------------------
OP_NAMES = {
    "push": "push", "pop": "pop", "dup": "dup", "add": "add", "sub": "sub",
    "mul": "mul", "xor": "xor", "and": "and", "or": "or", "not": "not",
    "neg": "neg", "inc": "inc", "dec": "dec", "shl": "shl", "shr": "shr",
    "sar": "sar", "rol": "rol", "ror": "ror", "load": "load", "store": "store",
    "print": "print", "halt": "halt", "jmp": "jmp", "jz": "jz", "jnz": "jnz",
    "nop": "nop", "call": "call",
}
NEEDS_OPERAND = {"push", "load", "store", "jmp", "jz", "jnz", "shl", "shr",
                 "sar", "rol", "ror", "and", "or"}


def reconstruct_ops(trace: TraceResult,
                    semantics: Dict[int, Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Map every traced dispatch to its recovered op, in execution order."""
    ops: List[Dict[str, Any]] = []
    for it in trace.iterations:
        sem = semantics.get(it.handler_va) or {}
        kind = sem.get("kind", "unknown")
        if kind not in OP_NAMES:
            kind = "unknown"
        operands = list(it.operand_values or [])
        op: Dict[str, Any] = {
            "index": it.idx,
            "handler": hex(it.handler_va),
            "handler_rva": hex(it.handler_rva),
            "kind": kind,
            "vip": it.vip,
        }
        if kind == "unknown":
            op["text"] = f"op_{it.handler_rva:#x}?"
            ops.append(op)
            continue
        if kind in ("push", "load", "store", "dup") and operands:
            imm = operands[0]
            if kind == "store" or kind == "load":
                imm &= 0x7
            op["imm"] = imm
            op["text"] = f"{kind} {imm}"
        elif kind in ("jmp", "jz", "jnz"):
            rel = _signed(operands[0] & 0xFF, 1) if operands else 0
            op["rel"] = rel
            op["text"] = f"{kind} {rel}"
        elif kind in ("shl", "shr", "sar", "rol", "ror", "and", "or") and operands:
            op["imm"] = operands[0]
            op["text"] = f"{kind} {operands[0]}"
        else:
            op["text"] = kind
        ops.append(op)
    # branch targets: next op's vip (bytecode offset)
    for i, op in enumerate(ops):
        if op["kind"] in ("jmp", "jz", "jnz") and i + 1 < len(ops):
            op["target"] = ops[i + 1].get("vip")
    return ops


def evaluate_ops(ops: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Run the recovered op list on a small abstract stack/register VM."""
    stack: List[int] = []
    vregs: Dict[int, int] = {}
    printed: List[int] = []
    error = ""
    for op in ops:
        kind = op.get("kind")
        try:
            if kind == "push" or kind == "load" and "imm" in op:
                if kind == "load":
                    stack.append(vregs.get(op["imm"] & 0x7, 0))
                else:
                    stack.append(op.get("imm", 0))
            elif kind == "store":
                vregs[op["imm"] & 0x7] = stack.pop()
            elif kind in ("add", "sub", "mul", "xor", "and", "or"):
                b = stack.pop()
                a = stack.pop()
                if kind == "add":
                    stack.append((a + b) & MASK32)
                elif kind == "sub":
                    stack.append((a - b) & MASK32)
                elif kind == "mul":
                    stack.append((a * b) & MASK32)
                elif kind == "xor":
                    stack.append((a ^ b) & MASK32)
                elif kind == "and":
                    stack.append((a & b) & MASK32)
                else:
                    stack.append((a | b) & MASK32)
            elif kind in ("not", "neg", "inc", "dec"):
                a = stack.pop()
                if kind == "not":
                    stack.append((~a) & MASK32)
                elif kind == "neg":
                    stack.append((-a) & MASK32)
                elif kind == "inc":
                    stack.append((a + 1) & MASK32)
                else:
                    stack.append((a - 1) & MASK32)
            elif kind in ("shl", "shr", "sar", "rol", "ror"):
                a = stack.pop()
                k = op.get("imm", 0) % 32
                if kind == "shl":
                    stack.append((a << k) & MASK32)
                elif kind == "shr":
                    stack.append((a & MASK32) >> k)
                elif kind == "sar":
                    stack.append((_signed(a, 4) >> k) & MASK32)
                elif kind == "rol":
                    stack.append((((a & MASK32) << k) | ((a & MASK32) >> (32 - k))) & MASK32
                                 if k else a)
                else:
                    stack.append((((a & MASK32) >> k) | ((a & MASK32) << (32 - k))) & MASK32
                                 if k else a)
            elif kind == "print":
                printed.append(stack.pop() if stack else 0)
            elif kind == "dup":
                stack.append(stack[-1] if stack else 0)
            elif kind == "pop":
                if stack:
                    stack.pop()
            elif kind == "jz":
                if stack:
                    stack.pop()
            elif kind == "halt":
                break
        except IndexError:
            error = f"stack underflow at op {op.get('index')} ({kind})"
            break
    return {"printed": printed, "stack_depth": len(stack), "error": error,
            "vregs": {str(k): v for k, v in vregs.items()}}


def print_result_values(printed: Sequence[int], formats: Sequence[str]) -> List[str]:
    return [str(v) for v in printed]
