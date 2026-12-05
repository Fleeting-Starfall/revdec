"""VM devirtualization backend (v0.3, stage ``analysis``, priority 45).

Turns the VM dispatcher tracing / handler probing pipeline of
:mod:`revdec.vm` into report data:

* ``tool_results["vm_devirt"]`` - dispatcher, handler table, handler semantics,
  dumped bytecode (runtime-decrypted), recovered op sequence;
* artifacts - ``vm-handlers.json``, ``vm-bytecode.bin``, ``vm-trace.jsonl``,
  ``vm-recovered_ops.txt``;
* findings - one notice with the summary (clearly marked ``partial`` when
  handler semantics could not be recovered, e.g. VMProtect/Themida-style
  mutated handlers).

The backend runs when ``--vm-trace`` is passed or when VM-protector markers
were detected by earlier backends (``vm_shell`` / packer triage).  It also has
a cheap static auto-detect for small self-written VM interpreters (a global
table of >=8 code pointers plus an indirect ``call/jmp [reg+reg*8]``) so the
toy-VM fixture is analysed without extra flags.

It never raises: failures are recorded in the report, never propagated.
"""
from __future__ import annotations

import os
import struct
import time
from typing import Any, Dict, List, Optional, Tuple

from ..model import Report
from ..unpack.peinfo import MACHINE_X64, MACHINE_X86, PEImage
from .base import STAGE_ANALYSIS, Backend, Context

VM_MARKERS = {
    "VMProtect", "Themida", "WinLicense", "CodeVirtualizer", "Enigma",
    "Obsidium", "Themida/WinLicense", "VMProtect 3.x", "VMP", "Themida/WL",
}
SUPPORTED_ARCH = {"x86", "x86_64"}
MAX_EMULATE_SIZE = 80 << 20
DEFAULT_BUDGET = 60.0
AUTO_BUDGET = 12.0
AUTO_MAX_SIZE = 4 << 20          # the static auto-detect is for small binaries
AUTO_MAX_RUNS = 32               # handler tables are small; Go itab tables are not
AUTO_MAX_ENTRIES = 64


def _has_code(rep: Report) -> bool:
    for sec in rep.sections or []:
        flags = " ".join(getattr(sec, "flags", []) or []).lower()
        if "x" in flags or "exec" in flags or "code" in flags:
            return True
    return bool(rep.functions)


class VmDevirtBackend(Backend):
    name = "vm_devirt"
    stage = STAGE_ANALYSIS
    priority = 45
    description = ("VM 反虚拟化 (partial devirtualization): trace the bytecode-VM "
                   "dispatcher, extract handlers + encrypted bytecode, probe handler "
                   "semantics and rebuild the executed VM program")

    # ------------------------------------------------------------- capability
    def available(self) -> bool:
        try:
            from ..unpack.emulate import _HAVE_UNICORN
            from ..unpack.api import _HAVE_UNICORN as _HAVE_UNICORN2  # noqa: F401
            import capstone  # noqa: F401
            return bool(_HAVE_UNICORN)
        except Exception:
            return False

    def unavailable_reason(self) -> str:
        return "unicorn/capstone not installed (pip install unicorn capstone)"

    def supports(self, rep: Report) -> bool:
        if rep.format != "pe" or os.path.isdir(rep.path):
            return False
        if not os.path.isfile(rep.path):
            return False
        if "dotnet" in (rep.subformat or "").lower():
            return False
        if rep.arch and rep.arch not in SUPPORTED_ARCH:
            return False
        if rep.bits and rep.bits not in (32, 64):
            return False
        try:
            if os.path.getsize(rep.path) > MAX_EMULATE_SIZE:
                return False
        except OSError:
            return False
        return True

    # ------------------------------------------------------------- detection
    @staticmethod
    def _vm_markers(rep: Report) -> List[str]:
        hits: List[str] = []
        for name in rep.packed or []:
            if name in VM_MARKERS:
                hits.append(name)
        vm = rep.tool_results.get("vm_shell")
        if isinstance(vm, dict):
            for prot in vm.get("protections") or []:
                prod = str(prot.get("product") or "")
                if prod:
                    hits.append(prod)
        # order-preserving de-dup
        out: List[str] = []
        for h in hits:
            if h not in out:
                out.append(h)
        return out

    def _auto_detect(self, rep: Report) -> Dict[str, Any]:
        """Cheap static check for a self-written bytecode interpreter.

        Looks for (a) a contiguous array of >=8 distinct code pointers in a
        data section and (b) an indirect call/jmp using a scaled register index
        (``FF /2``/``FF /4`` with SIB) in the executable sections.  Both are
        strong VM-dispatch hints; ordinary PE programs almost never have a
        long pure code-pointer run *and* that dispatch form.
        """
        out: Dict[str, Any] = {"matched": False}
        if rep.size and rep.size > AUTO_MAX_SIZE:
            return out
        try:
            pe = PEImage(rep.path)
        except Exception:
            return out
        if pe.error or pe.bits not in (32, 64):
            return out
        ptr = 8 if pe.bits == 64 else 4
        fmt = "<Q" if ptr == 8 else "<I"
        # (a) pointer runs in non-executable sections
        runs: List[Tuple[int, int]] = []
        for sec in pe.sections:
            if sec.is_exec or sec.raw_size < ptr * 8:
                continue
            blob = pe.data[sec.raw_offset:sec.raw_offset + min(sec.raw_size, 1 << 20)]
            good = 0
            start = -1
            last = -1
            for off in range(0, len(blob) - ptr + 1, ptr):
                if off < last:
                    continue
                val = struct.unpack_from(fmt, blob, off)[0]
                target = val
                if not (pe.image_base <= target < pe.image_base + max(
                        pe.size_of_image, pe.max_section_end)):
                    good = 0
                    start = -1
                    last = off + ptr
                    continue
                tsec = pe.section_at_rva(target - pe.image_base)
                if tsec is None or not tsec.is_exec:
                    good = 0
                    start = -1
                    last = off + ptr
                    continue
                if start < 0 or off != last:
                    start = off
                    good = 0
                good += 1
                last = off + ptr
                if good >= 8:
                    runs.append((sec.raw_offset + start, good))
        if not runs:
            return out
        # (b) indirect call/jmp [reg + reg*8] in executable bytes
        patterns = [b"\xff\x14", b"\xff\x24", b"\xff\x54", b"\xff\x64",
                    b"\xff\x15", b"\xff\x25"]
        dispatch_hits = 0
        for sec in pe.sections:
            if not sec.is_exec or sec.raw_size <= 0:
                continue
            blob = pe.data[sec.raw_offset:sec.raw_offset + sec.raw_size]
            for pat in patterns:
                dispatch_hits += blob.count(pat)
        best_entries = max((n for _o, n in runs), default=0)
        out.update({
            "matched": bool(runs and dispatch_hits
                            and len(runs) <= AUTO_MAX_RUNS
                            and 8 <= best_entries <= AUTO_MAX_ENTRIES),
            "pointer_runs": len(runs),
            "best_run_entries": max((n for _o, n in runs), default=0),
            "indirect_dispatch_sites": dispatch_hits,
        })
        return out

    # ----------------------------------------------------------------- work
    def apply(self, rep: Report, ctx: Context) -> None:
        try:
            self._apply(rep, ctx)
        except Exception as exc:  # never kill the pipeline
            msg = f"{type(exc).__name__}: {exc}"
            rep.tool_results["vm_devirt"] = {"ok": False, "error": msg,
                                             "partial": True}
            rep.error(self.name, f"VM devirtualization crashed: {msg}")
            rep.add_finding("notice", "VM 反虚拟化失败 / VM devirtualization failed",
                            msg, self.name)

    def _apply(self, rep: Report, ctx: Context) -> None:
        force = bool(getattr(ctx.opts, "vm_trace", False))
        # v1.0 production budget: never spend (tens of) seconds tracing VMs in a
        # fast scan - it is opt-in via --vm-trace there.
        if not force and getattr(ctx.opts, "profile", "balanced") == "fast":
            rep.tool_results["vm_devirt"] = {
                "skipped": True,
                "reason": "fast profile: VM tracing disabled (use --vm-trace)",
            }
            return
        markers = self._vm_markers(rep)
        auto: Dict[str, Any] = {}
        if not force and not markers:
            auto = self._auto_detect(rep)
            if not auto.get("matched"):
                # not a VM-protected sample and no explicit request: stay out
                # of the way of normal analyses entirely.
                return
        try:
            from ..vm.devirt import devirtualize
        except Exception as exc:  # pragma: no cover - defensive
            rep.tool_results["vm_devirt"] = {
                "ok": False, "error": f"import failed: {exc}", "partial": True}
            rep.error(self.name, f"vm package import failed: {exc}")
            return
        timeout = float(getattr(ctx.opts, "timeout", 240.0) or 240.0)
        budget = min(DEFAULT_BUDGET, max(10.0, timeout * 0.5))
        if auto.get("matched") and not force and not markers:
            budget = min(budget, AUTO_BUDGET)
        ctx.emit(f"vm_devirt: tracing {os.path.basename(rep.path)} "
                 f"(force={force}, markers={markers or '-'}, budget={budget:.0f}s)")
        t0 = time.time()
        res = devirtualize(rep.path, timeout=budget, log=ctx.emit)
        elapsed = round(time.time() - t0, 3)
        auto_attempt = bool(auto.get("matched")) and not force and not markers
        if auto_attempt and not res.ok:
            # static hint was a false positive: keep the report clean
            ctx.emit("vm_devirt: static VM hint did not lead to a VM loop; "
                     "ignoring")
            return

        # ---- artifacts ---------------------------------------------------
        artifacts: Dict[str, str] = {}
        try:
            if res.handlers_json:
                p = ctx.save_bytes("vm-handlers.json", res.handlers_json)
                artifacts["handlers"] = os.path.basename(p)
                rep.add_artifact("vm_handlers", p, self.name,
                                 "VM handler table + recovered handler semantics")
            if res.bytecode_bin:
                p = ctx.save_bytes("vm-bytecode.bin", res.bytecode_bin)
                artifacts["bytecode"] = os.path.basename(p)
                rep.add_artifact("vm_bytecode", p, self.name,
                                 "runtime-decrypted VM bytecode stream")
            if res.trace_jsonl:
                p = ctx.save_bytes("vm-trace.jsonl", res.trace_jsonl)
                artifacts["trace"] = os.path.basename(p)
                rep.add_artifact("vm_trace", p, self.name,
                                 "dispatcher/memory trace (capped)")
            if res.ops_text:
                p = ctx.save_bytes("vm-recovered_ops.txt", res.ops_text)
                artifacts["ops"] = os.path.basename(p)
                rep.add_artifact("vm_recovered_ops", p, self.name,
                                 "recovered VM operation sequence + semantics")
        except Exception as exc:
            ctx.emit(f"vm_devirt: artifact write failed: {exc}")

        doc = res.to_dict()
        trace = res.trace
        doc.update({
            "ok": bool(res.ok),
            "partial": bool(res.partial),
            "elapsed": elapsed,
            "artifacts": artifacts,
            "forced": force,
            "markers": markers,
            "auto_detect": auto or None,
            "bytecode_artifact": artifacts.get("bytecode"),
            "trace_artifact": artifacts.get("trace"),
            "handler_count": int(doc.get("handler_count") or 0),
            "bytecode_bytes": int(doc.get("bytecode_bytes") or 0),
            "ops_count": int(doc.get("dynamic_ops_count") or 0),
        })
        if trace is not None:
            doc["dispatcher"] = trace.dispatcher or doc.get("dispatcher")
            doc["vip"] = trace.vip or doc.get("vip")
            doc["handlers"] = doc.get("handlers") or []
            doc["print_values"] = trace.print_values
            doc["format_strings"] = trace.format_strings
        rep.tool_results["vm_devirt"] = doc

        # ---- findings ----------------------------------------------------
        handlers = doc.get("handlers") or []
        n_known = sum(1 for h in handlers
                      if h.get("kind") not in (None, "unknown", "nop"))
        bc_bytes = doc.get("bytecode_bytes") or 0
        ops_count = doc.get("ops_count") or 0
        partial = bool(doc.get("partial"))
        if res.ok:
            detail = (f"dispatcher={doc.get('dispatcher', {}).get('va')}, "
                      f"handlers={doc.get('handler_count')} "
                      f"({n_known} semantics recovered), bytecode={bc_bytes}B"
                      + (f" (xor key {res.trace.bytecode.get('xor_key')})"
                         if res.trace and res.trace.bytecode.get('xor_key') is not None
                         else "")
                      + f", ops={ops_count}")
            if res.trace and res.trace.print_values:
                detail += f", printed values {res.trace.print_values}"
            if res.eval_result.get("printed"):
                detail += f", evaluated output {res.eval_result['printed']}"
            if partial:
                detail += ("; PARTIAL: some handler semantics are obfuscated/"
                           "mutated (typical for VMProtect 3.x / Themida) - "
                           "bytecode + handler trace dumped for follow-up tools")
            rep.add_finding("notice" if partial else "info",
                            f"VM 反虚拟化: {doc.get('handler_count')} handlers, "
                            f"{bc_bytes} bytecode bytes, {ops_count} ops recovered"
                            + (" (partial)" if partial else ""),
                            detail, self.name)
        else:
            why = (doc.get("note") or doc.get("error") or "no VM dispatcher found")
            rep.add_finding("notice", "VM 反虚拟化: 未找到 VM dispatcher / "
                                      "no VM dispatcher detected",
                            str(why)[:600], self.name)
        ctx.emit(f"vm_devirt: done ok={res.ok} partial={partial} "
                 f"handlers={doc.get('handler_count')} bc={bc_bytes}B "
                 f"ops={ops_count} in {elapsed:.2f}s")


BACKENDS = [VmDevirtBackend]
