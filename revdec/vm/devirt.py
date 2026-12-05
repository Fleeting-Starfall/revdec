"""VM partial devirtualization pipeline (v0.3, step 3).

Ties together the three stages:

1. :mod:`revdec.vm.trace`   - emulate the PE, find the dispatcher / handler
   table / virtual IP / (runtime-decrypted) bytecode stream;
2. :mod:`revdec.vm.handlers` - differential probing of every handler in a
   clean, re-seeded Unicorn context and semantic fitting;
3. this module               - orchestration, recovered-op sequence, a small
   abstract evaluation of the recovered program, artifact payloads and the
   ``tool_results["vm_devirt"]`` dictionary consumed by the backend.

The result is intentionally honest about its limits: on a toy/self-written VM
the recovered op sequence reproduces the program; on VMProtect/Themida-style
mutated handlers the dispatcher/handler table/bytecode are reported but most
handler semantics stay ``unknown`` (``partial=True``).
"""
from __future__ import annotations

import json
import os
import random
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..unpack.peinfo import PEImage
from .handlers import (ProbeEngine, classify_handler, evaluate_ops,
                       probe_handler, reconstruct_ops, print_result_values)
from .trace import (TraceResult, capture_snapshots, trace_pe)

DEFAULT_TIMEOUT = 60.0
MAX_DISPATCHES = 4096
MAX_RECOVERED_OPS = 200
OP_NAME_SET = {"halt", "push", "pop", "add", "sub", "xor", "mul", "jmp", "jz",
               "print", "load", "store"}
# opcode names are used only to render the recovered listing; the ordering in
# the sequence comes from the trace, not from this table.


class DevirtResult:
    """Everything the backend needs; ``to_dict`` is JSON-serialisable."""

    def __init__(self) -> None:
        self.ok = False
        self.partial = True
        self.error = ""
        self.note = ""
        self.elapsed = 0.0
        self.trace: Optional[TraceResult] = None
        self.handlers: List[Dict[str, Any]] = []
        self.handler_count = 0
        self.handler_table: Dict[str, Any] = {}
        self.ops: List[Dict[str, Any]] = []
        self.semantics: Dict[int, Dict[str, Any]] = {}
        self.probe_infos: Dict[int, Dict[str, Any]] = {}
        self.eval_result: Dict[str, Any] = {}
        self.ctx: Dict[str, Any] = {}
        self.artifacts: Dict[str, bytes] = {}
        self.handlers_json: bytes = b""
        self.bytecode_bin: bytes = b""
        self.trace_jsonl: bytes = b""
        self.ops_text: bytes = b""
        self.stats: Dict[str, Any] = {}
        self.path = ""

    # ---------------------------------------------------------------- views
    def recovered_ops(self) -> List[str]:
        return [op.get("text", "") for op in self.ops][:MAX_RECOVERED_OPS]

    def ops_names(self) -> List[str]:
        return [op.get("kind", "unknown") for op in self.ops][:MAX_RECOVERED_OPS]

    def ops_structured(self) -> List[List[Any]]:
        out: List[List[Any]] = []
        for op in self.ops[:MAX_RECOVERED_OPS]:
            kind = op.get("kind")
            if kind in ("push", "load", "store", "dup") and "imm" in op:
                out.append([kind, op["imm"]])
            elif kind in ("jmp", "jz", "jnz") and "rel" in op:
                out.append([kind, op["rel"]])
            else:
                out.append([kind])
        return out

    def to_dict(self) -> Dict[str, Any]:
        trace = self.trace
        bytecode: Dict[str, Any] = {}
        if trace is not None:
            bytecode = dict(trace.bytecode)
        bc_size = int(bytecode.get("size") or 0)
        decrypted = bytecode.get("decrypted")
        d: Dict[str, Any] = {
            "ok": self.ok,
            "partial": self.partial,
            "error": self.error,
            "note": self.note,
            "elapsed": round(self.elapsed, 3),
            "dispatcher": trace.dispatcher if trace is not None else {},
            "handler_count": self.handler_count,
            "handler_table": self.handler_table,
            "bytecode_bytes": bc_size,
            "bytecode": bytecode,
            "bytecode_hex": decrypted or (trace.bytecode_runtime.hex() if trace else ""),
            "vip": trace.vip if trace is not None else {},
            "handlers": self.handlers,
            "ops_count": len(self.ops),
            "recovered_ops": self.recovered_ops(),
            "ops_names": self.ops_names(),
            "ops_structured": self.ops_structured(),
            "dynamic_ops_count": len(self.ops),
            "print_values": trace.print_values if trace is not None else [],
            "format_strings": trace.format_strings if trace is not None else [],
            "evaluated_output": self.eval_result.get("printed", []),
            "trace_events": int(self.stats.get("trace_events", 0)),
            "iterations": int(self.stats.get("iterations", 0)),
            "confidence": round(float(self.stats.get("confidence", 0.0)), 2),
            "context": self.ctx,
            "elapsed_phases": self.stats.get("phases", {}),
        }
        return d


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------
def _read_snap_int(snap: Dict[str, Any], addr: int, size: int) -> int:
    for reg in snap.get("regions") or []:
        ra = int(reg["addr"])
        if ra <= addr and addr + size <= ra + int(reg["size"]):
            off = addr - ra
            raw = reg["data"][off:off + size]
            return int.from_bytes(raw.ljust(size, b"\x00"), "little")
    return 0


def _union_cells(infos: Sequence[Dict[str, Any]], sp_cell, ip_cell,
                 limit: int = 12) -> List[Tuple[int, int]]:
    seen: List[Tuple[int, int]] = []
    for info in infos:
        for cell in info.get("cells") or []:
            key = (int(cell["addr"]), int(cell["size"]))
            if key not in seen:
                seen.append(key)
    pri: List[Tuple[int, int]] = []
    if sp_cell:
        pri.append(tuple(sp_cell))
    if ip_cell:
        pri.append(tuple(ip_cell))
    for c in seen:
        if c not in pri:
            pri.append(c)
    # prefer 4-byte data cells; keep bytecode cells last
    pri.sort(key=lambda c: (0 if c in (tuple(sp_cell) if sp_cell else (),) else
                            1 if c[1] == 4 else 2 if c[1] == 8 else 3))
    return pri[:limit]


def _serialize_json(data: Any) -> bytes:
    return json.dumps(data, indent=2, default=str).encode("utf-8")


# ---------------------------------------------------------------------------
# main entry point
# ---------------------------------------------------------------------------
def devirtualize(path: str, timeout: float = DEFAULT_TIMEOUT,
                 max_insns: int = 40_000_000, log=None,
                 probe_unexecuted: bool = True) -> DevirtResult:
    """Run the full trace -> snapshot -> probe -> classify -> rebuild pipeline."""
    result = DevirtResult()
    result.path = path
    t0 = time.time()
    log = log or (lambda m: None)
    budget = max(2.0, min(float(timeout), 90.0))
    phases: Dict[str, float] = {}
    try:
        # -- phase 1: trace ------------------------------------------------
        t = time.time()
        trace, tracer = trace_pe(path, timeout=budget * 0.55,
                                 max_insns=max_insns, log=log,
                                 max_iterations=MAX_DISPATCHES)
        phases["trace"] = round(time.time() - t, 3)
        result.trace = trace
        if trace.error:
            result.error = trace.error
        if not trace.ok:
            result.note = trace.note or "no VM dispatcher found"
            result.partial = True
            result.stats["phases"] = phases
            result.elapsed = round(time.time() - t0, 3)
            return result
        result.handler_table = trace.handler_table
        log(f"vm_devirt: dispatcher {trace.dispatcher.get('va')}, "
            f"{trace.handler_count if hasattr(trace, 'handler_count') else len(trace.handlers)} handlers, "
            f"{trace.bytecode.get('size', 0)} bytecode bytes")
        # -- phase 2: handler-entry snapshots ------------------------------
        t = time.time()
        remaining = budget - (time.time() - t0)
        snaps = capture_snapshots(path, trace, timeout=max(2.0, remaining * 0.5),
                                  log=log)
        phases["snapshots"] = round(time.time() - t, 3)
        try:
            pe = PEImage(path)
        except Exception:
            pe = None
        # -- phase 3: differential probing ---------------------------------
        t = time.time()
        rng = random.Random(0xC0FFEE)
        probe_infos: Dict[int, Dict[str, Any]] = {}
        semantics: Dict[int, Dict[str, Any]] = {}
        ctx: Dict[str, Any] = {
            "bc_lo": int(trace.bytecode.get("va", "0"), 16)
            if isinstance(trace.bytecode.get("va"), str) else 0,
            "bc_hi": 0,
            "ip_cell": None, "sp_cell": None,
            "last_handler_va": trace.iterations[-1].handler_va
            if trace.iterations else 0,
        }
        ctx["bc_hi"] = ctx["bc_lo"] + int(trace.bytecode.get("size") or 0)
        if trace.vip.get("kind") == "memory" and trace.vip.get("va"):
            ctx["ip_cell"] = (int(trace.vip["va"], 16), int(trace.vip.get("size") or 4))
        if pe is not None:
            for h in trace.handlers:
                if not h.dispatched or h.va not in snaps:
                    continue
                try:
                    engine = ProbeEngine(pe, snaps[h.va], h.va, log=log)
                    info = probe_handler(engine, trace, h, rng, log=log)
                except Exception as exc:  # pragma: no cover - defensive
                    info = {"handler_va": h.va, "handler_rva": h.rva,
                            "probes": [], "cells": [], "_raw": {},
                            "error": f"{type(exc).__name__}: {exc}"}
                probe_infos[h.va] = info
            # global sp-cell inference from all dispatched handlers
            sp_votes: Dict[Tuple[int, int], int] = {}
            from .handlers import _identify_sp_cell, _raw, _entry_vals
            ip_cell = ctx.get("ip_cell")
            excl = [ip_cell] if ip_cell else None
            for hva, info in probe_infos.items():
                cell = _identify_sp_cell(info, exclude=excl)
                if cell is not None:
                    sp_votes[cell] = sp_votes.get(cell, 0) + 1
            if sp_votes:
                ctx["sp_cell"] = max(sp_votes, key=lambda c: sp_votes[c])
        phases["probe_dispatched"] = round(time.time() - t, 3)
        # -- phase 3b: probe handlers that never ran (e.g. POP/XOR unused by
        #    the program): synthesize an entry state from the snapshot with
        #    the deepest VM stack so their semantics can still be recovered.
        t = time.time()
        unexecuted = [h for h in trace.handlers if not h.dispatched]
        if probe_unexecuted and pe is not None and unexecuted and snaps:
            sp_cell = ctx.get("sp_cell")
            base_va = 0
            best_sp = -1
            if sp_cell is not None:
                for hva, snap in snaps.items():
                    v = _read_snap_int(snap, sp_cell[0], sp_cell[1])
                    if v > best_sp:
                        best_sp = v
                        base_va = hva
            if not base_va:
                base_va = next(iter(snaps))
            base_snap = snaps[base_va]
            cells = _union_cells([probe_infos.get(k, {}) for k in snaps],
                                 ctx.get("sp_cell"), ctx.get("ip_cell"))
            for h in unexecuted:
                try:
                    snap2 = dict(base_snap)
                    snap2["handler_va"] = h.va
                    snap2["handler_rva"] = h.rva
                    engine = ProbeEngine(pe, snap2, h.va, log=log)
                    info = probe_handler(engine, trace, h, rng, log=log,
                                         cells=cells)
                    info["synthesized_entry"] = hex(base_va)
                    info["cells"] = [{"addr": a, "size": s, "value": v}
                                     for (a, s), v in
                                     (_raw(info).get("entry_vals") or {}).items()]
                    probe_infos[h.va] = info
                except Exception as exc:  # pragma: no cover - defensive
                    probe_infos[h.va] = {
                        "handler_va": h.va, "handler_rva": h.rva, "error":
                        f"{type(exc).__name__}: {exc}", "cells": [], "_raw": {}}
        phases["probe_unexecuted"] = round(time.time() - t, 3)
        # -- phase 4: classification ---------------------------------------
        t = time.time()
        if pe is not None:
            for h in trace.handlers:
                info = probe_infos.get(h.va)
                if info is None:
                    semantics[h.va] = {
                        "handler_va": hex(h.va), "handler_rva": hex(h.rva),
                        "kind": "unknown", "confidence": 0.0,
                        "evidence": ["no handler state captured (not executed)"],
                    }
                    continue
                info["operands"] = list(h.operand_values)
                widths = [len(it.operand_values) for it in trace.iterations
                          if it.handler_va == h.va]
                info["operand_width"] = max(widths) if widths else 0
                try:
                    sem = classify_handler(trace, h, info, ctx)
                except Exception as exc:  # pragma: no cover - defensive
                    sem = {"handler_va": hex(h.va), "handler_rva": hex(h.rva),
                           "kind": "unknown", "confidence": 0.0,
                           "evidence": [f"classification error: {exc}"]}
                semantics[h.va] = sem
        phases["classify"] = round(time.time() - t, 3)
        result.ctx = dict(ctx)
        result.semantics = semantics
        result.probe_infos = probe_infos
        # -- phase 5: recovered op sequence + abstract evaluation ----------
        ops = reconstruct_ops(trace, semantics)
        result.ops = ops
        ev = evaluate_ops(ops)
        result.eval_result = ev
        if ev.get("printed") and trace.print_values:
            match = list(ev["printed"])[:len(trace.print_values)] == list(trace.print_values)
            result.stats["evaluation_matches_trace"] = bool(match)
        known = [s for s in semantics.values() if s.get("kind") not in ("unknown",)]
        confs = [float(s.get("confidence") or 0) for s in known]
        result.stats["confidence"] = (sum(confs) / len(confs)) if confs else 0.0
        result.stats["known_handlers"] = len(known)
        result.stats["trace_events"] = (trace.mem_event_count
                                        + trace.branch_event_count)
        result.stats["iterations"] = len(trace.iterations)
        # -- verdict (computed before rendering the artifacts) --------------
        n_known = len([s for s in semantics.values()
                       if s.get("kind") not in ("unknown", "nop")])
        partial = not (n_known >= max(2, result.handler_count // 2)
                       and bool(getattr(trace, "display_bytecode", b"")
                                or trace.bytecode_runtime))
        # -- artifact payloads ---------------------------------------------
        table = trace.handler_table or {}
        entries: List[int] = []
        for ent in table.get("entries") or []:
            try:
                entries.append(int(ent, 16))
            except Exception:
                pass
        opcode_of: Dict[int, int] = {}
        if entries:
            for idx, va in enumerate(entries):
                opcode_of[va] = idx
        handler_rows: List[Dict[str, Any]] = []
        for h in trace.handlers:
            sem = semantics.get(h.va) or {}
            row = {
                "handler_va": hex(h.va) if h.va else None,
                "handler_rva": hex(h.rva) if h.rva else None,
                "dispatched": h.dispatched,
                "executions": h.count,
                "table_index": opcode_of.get(h.va),
                "kind": sem.get("kind"),
                "confidence": sem.get("confidence"),
                "sp_delta": sem.get("sp_delta"),
                "operand_bytes": sem.get("operand_bytes"),
                "evidence": sem.get("evidence") or [],
                "fits": sem.get("fits") or [],
                "operand_values": (h.operand_values or [])[:8],
            }
            handler_rows.append(row)
            sem["name"] = _kind_name(sem.get("kind"))
        result.handlers = handler_rows
        result.handler_count = len(trace.handlers)
        result.bytecode_bin = bytes(getattr(trace, "display_bytecode", b"")
                                    or trace.bytecode_runtime or b"")
        handlers_doc = {
            "dispatcher": trace.dispatcher,
            "handler_table": trace.handler_table,
            "vip": trace.vip,
            "bytecode": {k: v for k, v in (trace.bytecode or {}).items()
                         if k in ("va", "rva", "size", "coverage", "encrypted",
                                  "xor_key", "static_offset", "region",
                                  "decrypted", "static_cipher", "runtime")},
            "handlers": handler_rows,
            "context": {k: (hex(v) if isinstance(v, int) else v)
                        for k, v in ctx.items()},
        }
        result.handlers_json = _serialize_json(handlers_doc)
        result.ops_text = _render_ops_text(trace, result, path,
                                           partial).encode("utf-8")
        result.bytecode_bin = (result.bytecode_bin if result.bytecode_bin
                               else bytes.fromhex(trace.bytecode.get("decrypted") or ""))
        result.trace_jsonl = _render_trace_jsonl(tracer) if tracer is not None else b""
        # -- verdict ------------------------------------------------------
        result.ok = True
        result.partial = partial
        result.note = (f"dispatcher {trace.dispatcher.get('va')} with "
                       f"{result.handler_count} handlers "
                       f"({len([h for h in trace.handlers if h.dispatched])} executed); "
                       f"{len(result.bytecode_bin)} bytecode bytes"
                       + (" (XOR key "
                          f"{trace.bytecode.get('xor_key')})"
                          if trace.bytecode.get("xor_key") is not None else "")
                       + f"; {n_known}/{result.handler_count} handler semantics "
                       f"recovered; {len(ops)} executed ops reconstructed"
                       + ("; evaluated output " + repr(ev.get("printed"))
                          if ev.get("printed") else ""))
        result.stats["phases"] = phases
        result.elapsed = round(time.time() - t0, 3)
        return result
    except Exception as exc:  # pragma: no cover - defensive
        import traceback
        result.error = f"{type(exc).__name__}: {exc}"
        result.note = traceback.format_exc(limit=4)
        result.partial = True
        result.stats["phases"] = phases
        result.elapsed = round(time.time() - t0, 3)
        return result


def _kind_name(kind: Optional[str]) -> str:
    return kind or "unknown"


def _render_ops_text(trace: TraceResult, result: DevirtResult,
                     path: str = "", partial: bool = True) -> str:
    lines: List[str] = []
    d = trace.dispatcher or {}
    lines.append("VM devirtualization" + (" (partial)" if partial else "")
                 + " - " + os.path.basename(path or result.path or ""))
    lines.append(f"dispatcher : {d.get('va', '?')} ({d.get('dispatches', 0)} dispatches)")
    lines.append(f"handlers   : {len(trace.handlers)}")
    lines.append(f"bytecode   : {int((trace.bytecode or {}).get('size') or 0)} bytes "
                 f"(xor_key={(trace.bytecode or {}).get('xor_key')})")
    lines.append("")
    lines.append("recovered handler semantics:")
    by_kind: Dict[str, int] = {}
    for s in result.semantics.values():
        k = s.get("kind") or "unknown"
        by_kind[k] = by_kind.get(k, 0) + 1
    lines.append("  " + ", ".join(f"{k} x{v}" for k, v in sorted(by_kind.items())))
    lines.append("")
    lines.append("recovered operation sequence (execution order):")
    for i, op in enumerate(result.ops):
        lines.append(f"{i:4d}  {op.get('text', '')}")
    ev = result.eval_result or {}
    if ev.get("printed"):
        lines.append("")
        lines.append("abstract evaluation: printed " + repr(ev["printed"]))
        if trace.print_values:
            lines.append("trace printf args   : " + repr(trace.print_values))
    return "\n".join(lines) + "\n"


def _render_trace_jsonl(tracer) -> bytes:
    """Compact, capped trace artifact: dispatch + iteration + memory events."""
    lines: List[str] = []
    try:
        branch = getattr(tracer, "_branch_events", []) or []
        reads = getattr(tracer, "_mem_reads", []) or []
        writes = getattr(tracer, "_mem_writes", []) or []
        total = len(reads) + len(writes) + len(branch)
        lines.append(json.dumps({"kind": "summary",
                                 "branch_events": len(branch),
                                 "mem_reads": len(reads),
                                 "mem_writes": len(writes),
                                 "total": total}))
        cap = 200_000
        n = 0
        for ev in branch:
            if n >= cap:
                break
            lines.append(json.dumps({"ev": "branch", "seq": ev.seq,
                                     "site": hex(ev.site), "target": hex(ev.target),
                                     "mnem": ev.mnemonic}))
            n += 1
        for ev in reads:
            if n >= cap:
                break
            lines.append(json.dumps({"ev": "r", "seq": ev.seq, "pc": hex(ev.pc),
                                     "addr": hex(ev.addr), "size": ev.size,
                                     "value": ev.value}))
            n += 1
        for ev in writes:
            if n >= cap:
                break
            lines.append(json.dumps({"ev": "w", "seq": ev.seq, "pc": hex(ev.pc),
                                     "addr": hex(ev.addr), "size": ev.size,
                                     "value": ev.value}))
            n += 1
    except Exception:
        pass
    return ("\n".join(lines) + "\n").encode("utf-8")


def probe_only(path: str, timeout: float = DEFAULT_TIMEOUT,
               log=None) -> DevirtResult:
    """Trace + probe without writing artifacts (used by tests / debugging)."""
    return devirtualize(path, timeout=timeout, log=log)
