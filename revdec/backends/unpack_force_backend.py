"""Emulation-based forced unpacking backend (stage ``unpack``).

Runs after the UPX backend: if a PE still looks packed by a non-UPX packer
(or ``--force`` was requested), the packer stub is executed inside a Unicorn
sandbox with stubbed WinAPI imports.  Memory writes and control flow are
watched until control reaches freshly-written code (the OEP); the guest image
is then snapshotted and rebuilt into a normal PE which is analysed recursively
by the regular pipeline.

Failure is never fatal: raw artifacts (memory dump, API log, stats) are written
and a finding explains what happened, while the ordinary analysis backends keep
working on the packed file.
"""
from __future__ import annotations

import os
import time
from typing import Dict, List, Optional

from ..model import Report
from ..util import file_entropy, human_size
from .base import STAGE_UNPACK, Backend, Context

# markers that mean "not UPX, but try emulation" (UPX itself is handled earlier)
NON_UPX_PACKERS = {
    "ASPack", "ASProtect", "Themida", "VMProtect", "Enigma", "MPRESS",
    "PKLITE", "PECompact", "Petite", "FSG", "Armadillo", "Obsidium",
    "ConfuserEx", ".NET Reactor", "Dotfuscator", "Eazfuscator",
    "SmartAssembly", "PEtite", "Morphine", "UPolyX",
}
SUPPORTED_ARCH = {"x86", "x86_64"}
MAX_UNPACK_SECONDS = 90.0
MIN_UNPACK_SECONDS = 10.0


def _is_exec(section) -> bool:
    flags = " ".join(getattr(section, "flags", []) or []).lower()
    return "x" in flags or "exec" in flags


def _is_write(section) -> bool:
    flags = " ".join(getattr(section, "flags", []) or []).lower()
    return "w" in flags or "write" in flags


MAX_AUTO_SIZE = 64 << 20  # automatic (non-forced) emulation only on sane sizes


class UnpackForceBackend(Backend):
    name = "unpack_force"
    stage = STAGE_UNPACK
    priority = 25
    description = ("emulation-based forced unpacking (Unicorn): emulate the "
                   "packer stub, detect the OEP, dump and rebuild the PE")

    # ----------------------------------------------------------- capability
    def available(self) -> bool:
        try:
            from ..unpack.emulate import _HAVE_UNICORN
            return bool(_HAVE_UNICORN)
        except Exception:
            return False

    def unavailable_reason(self) -> str:
        return "unicorn engine not installed (pip install unicorn)"

    def supports(self, rep: Report) -> bool:
        if rep.format != "pe" or os.path.isdir(rep.path):
            return False
        if not os.path.isfile(rep.path):
            return False
        if rep.arch not in SUPPORTED_ARCH or rep.bits not in (32, 64):
            return False
        previous = rep.tool_results.get("upx")
        if isinstance(previous, dict) and previous.get("unpacked_path"):
            return False    # already unpacked by `upx -d`
        # The pipeline only passes the Report to supports(), so the final
        # force/heuristics decision happens in apply() where Backend.Context
        # (and Options.force_unpack) is available.
        return True

    # -------------------------------------------------------------- detect
    def _section_entropy(self, rep: Report, sec) -> float:
        ent = float(getattr(sec, "entropy", 0.0) or 0.0)
        if ent > 0.0:
            return ent
        raw_off = int(getattr(sec, "raw_offset", 0) or 0)
        raw_size = int(getattr(sec, "raw_size", 0) or 0)
        if raw_off and raw_size:
            return file_entropy(rep.path, raw_off, min(raw_size, 1 << 20))
        return 0.0

    def _looks_packed(self, rep: Report) -> bool:
        """Cheap static heuristics for "this PE is packed by something else"."""
        packed = [p for p in (rep.packed or []) if p]
        non_upx = [p for p in packed if p.upper() != "UPX"]
        if non_upx:
            return True
        if "UPX" in packed:
            # `upx -d` either already failed or the upx tool is unavailable
            # (otherwise supports() would have bailed): emulating the UPX stub
            # is a genuine fallback for unusual UPX builds / tool-less hosts.
            return True
        sections = rep.sections or []
        if not sections:
            return False
        entry = rep.entrypoint
        entry_idx = None
        if entry:
            for i, sec in enumerate(sections):
                span = max(getattr(sec, "vsize", 0), getattr(sec, "raw_size", 0))
                if sec.va <= entry < sec.va + span:
                    entry_idx = i
                    break
        # (a) high entropy in the entry section or in executable code
        for i, sec in enumerate(sections):
            span = max(getattr(sec, "vsize", 0), getattr(sec, "raw_size", 0))
            if span <= 2048:
                continue
            if i != entry_idx and not _is_exec(sec):
                continue
            if self._section_entropy(rep, sec) > 7.2:
                return True
        # (b) entry point outside the first executable section / in the last one
        if entry_idx is not None:
            exec_idx = [i for i, s in enumerate(sections) if _is_exec(s) and s.va]
            if exec_idx and (entry_idx != exec_idx[0]
                             or entry_idx == len(sections) - 1):
                return True
        # (c) almost no imports while having several writable sections
        writable = sum(1 for s in sections if _is_write(s))
        if len(rep.imports) < 5 and writable > 2:
            return True
        # (d) runtime code generation: dynamic allocation + protection changes
        # are exactly what a self-decrypting/packing stub needs.
        imported = {i.name for i in rep.imports if i.name}
        if ({"VirtualAlloc", "VirtualAllocEx"} & imported) and \
                ({"VirtualProtect", "VirtualProtectEx"} & imported) and \
                len(rep.imports) <= 64:
            return True
        return False

    # ----------------------------------------------------------------- work
    def apply(self, rep: Report, ctx: Context) -> None:
        if rep.size > MAX_AUTO_SIZE and not ctx.opts.force_unpack:
            rep.tool_results["unpack_force"] = {
                "attempted": False,
                "skipped": True,
                "reason": (f"file too large for automatic emulation "
                           f"({human_size(rep.size)} > 64MB); rerun with --force"),
            }
            rep.add_finding("notice", "强制脱壳已跳过（大文件）",
                            f"{human_size(rep.size)}；需要时用 --force 显式开启",
                            self.name)
            return
        force = bool(getattr(ctx.opts, "force_unpack", False))
        profile = getattr(ctx.opts, "profile", "balanced")
        # v1.0: production budgets.  Emulating every PE that merely imports
        # VirtualAlloc/VirtualProtect is far too expensive for fast scans; the
        # full timeout is reserved for explicit --force / deep runs.
        known_packer = any(m in ("UPX", "VMProtect", "Themida", "WinLicense",
                                 "ASPack", "MPRESS", "Enigma", "ConfuserEx",
                                 "CodeVirtualizer")
                           for m in (rep.packed or []))
        if profile == "fast" and not force and not known_packer:
            rep.tool_results["unpack_force"] = {
                "attempted": False, "skipped": True,
                "reason": "fast profile: emulation disabled (use --force / --deep)",
            }
            return
        if not force and not known_packer and profile != "deep":
            rep.tool_results["unpack_force"] = {
                "attempted": False, "skipped": True,
                "reason": f"{profile} profile: no strong packer evidence",
            }
            return
        if force:
            time_budget = float(ctx.opts.timeout or 240)
        elif profile == "deep":
            time_budget = float(ctx.opts.timeout or 240)
        else:
            time_budget = min(30.0, float(ctx.opts.timeout or 240))
        workdir = ctx.workdir("unpack-force")
        try:
            self._apply(rep, ctx, workdir, force, time_budget)
        except Exception as exc:   # never let the unpacker kill the pipeline
            rep.tool_results.setdefault("unpack_force", {})
            rep.tool_results["unpack_force"].update(
                {"ok": False, "error": f"{type(exc).__name__}: {exc}"})
            rep.error(self.name, f"forced unpack crashed: {type(exc).__name__}: {exc}")
            rep.add_finding("notice", "forced unpack failed",
                            f"{type(exc).__name__}: {exc}", self.name)

    def _apply(self, rep: Report, ctx: Context, workdir: str, force: bool,
               time_budget: float) -> None:
        from ..unpack.emulate import ForceUnpacker, Limits
        from ..unpack.pe_rebuild import rebuild, validate_pe

        if not force:
            if getattr(rep, "depth", 0) >= 1:
                return      # never recurse the emulation endlessly
            if not self._looks_packed(rep):
                return      # plain PE: leave it to the regular backends
        seconds = max(MIN_UNPACK_SECONDS, min(float(time_budget),
                                              MAX_UNPACK_SECONDS))
        limits = Limits(max_seconds=seconds,
                        max_insns=int(min(50_000_000, max(2_000_000, seconds * 1_000_000))))
        ctx.emit(f"unpack_force: emulating {os.path.basename(rep.path)} "
                 f"(force={force}, cap {seconds:.0f}s)")
        t0 = time.time()
        unpacker = ForceUnpacker(rep.path, limits=limits, log=ctx.emit)
        res = unpacker.run()
        elapsed = round(time.time() - t0, 3)

        # raw artifacts are always written, success or not
        artifact_paths: Dict[str, str] = {}
        try:
            artifact_paths = unpacker.write_artifacts(workdir)
        except Exception as exc:
            ctx.emit(f"unpack_force: could not write raw artifacts: {exc}")

        stats: Dict = {
            "ok": bool(res.ok),
            "force": force,
            "stop_reason": res.stop_reason,
            "stop_detail": res.stop_detail,
            "oep": hex(res.oep_va) if res.oep_va else None,
            "oep_rva": hex(res.oep_rva) if res.oep_rva else None,
            "confidence": round(res.confidence, 2),
            "reason": res.rule,
            "oep_candidates": [c.to_dict() for c in res.candidates[:16]],
            "insns": res.insns,
            "seconds": elapsed,
            "api_calls": len(res.api_calls),
            "api_call_log": [
                {"api": f"{c.module}!{c.name}", "args": [hex(a) for a in c.args],
                 "ret": hex(c.ret)} for c in res.api_calls[:200]
            ],
            "unimplemented_apis": dict(list(res.unimplemented.items())[:40]),
            "write_ranges": len(res.writes),
            "written_bytes": sum(max(0, end - start) for start, end in res.writes),
            "dumped_regions": [
                {"addr": reg.addr, "size": reg.size, "perms": reg.perms,
                 "origin": reg.origin, "written": reg.written}
                for reg in res.regions
            ],
            "dumped_region_count": len(res.regions),
            "allocations": len(res.allocations),
            "error": res.error,
            "artifacts": {k: os.path.basename(v) for k, v in artifact_paths.items()},
        }
        if res.error:
            stats["error"] = res.error[:2000]

        if not res.ok:
            rep.tool_results["unpack_force"] = stats
            if artifact_paths.get("memory_dump"):
                rep.add_artifact("memory_dump", artifact_paths["memory_dump"],
                                 self.name, "forced-unpack memory snapshot")
            if artifact_paths.get("stats"):
                rep.add_artifact("unpack_stats", artifact_paths["stats"],
                                 self.name, "forced-unpack statistics")
            reason = res.stop_reason or "unknown"
            detail = (res.stop_detail or "")[:300]
            rep.add_finding(
                "notice", f"forced unpack failed/partial ({reason})",
                f"emulation of the packer stub stopped before an OEP was found "
                f"after {res.insns} instructions / {len(res.api_calls)} API calls"
                + (f": {detail}" if detail else ""), self.name)
            ctx.emit(f"unpack_force: no OEP (stop={reason}, "
                     f"{res.insns} insns, {len(res.api_calls)} API calls)")
            return

        # ---- rebuild a PE from the dumped image
        rr = rebuild(res)
        if not rr.data:
            stats["ok"] = False
            stats["error"] = "PE rebuild produced no data"
            rep.tool_results["unpack_force"] = stats
            rep.add_finding("notice", "forced unpack: PE rebuild failed",
                            "the OEP was found but the dumped image could not be "
                            "turned into a PE", self.name)
            return
        unpacked_path = ctx.save_bytes("unpacked.exe", rr.data)
        validation = validate_pe(unpacked_path)
        stats.update({
            "rebuild_mode": rr.mode,
            "unpacked_path": unpacked_path,
            "unpacked_size": len(rr.data),
            "rebuild": rr.to_dict(),
            "validation": {
                "ok": validation.get("ok"),
                "error": validation.get("error"),
                "entrypoint": validation.get("entrypoint"),
                "import_count": validation.get("import_count"),
                "sections": validation.get("sections"),
            },
            "sections": [s["name"] for s in rr.sections],
            "imports_recovered": rr.imports_recovered,
            "iat_slots_restored": rr.iat_slots_restored,
            "dynamic_imports": rr.dynamic_imports,
            "pointers_rewritten": rr.pointers_rewritten,
            "image_dump_size": rr.image_dump_size,
            "writes": [[hex(a), hex(b)] for a, b in res.writes[:64]],
        })
        rep.tool_results["unpack_force"] = stats
        rep.add_artifact("unpacked", unpacked_path, self.name,
                         f"forced-unpacked PE ({rr.mode}, OEP "
                         f"{stats['oep']}, {human_size(len(rr.data))})")
        if artifact_paths.get("memory_dump"):
            rep.add_artifact("memory_dump", artifact_paths["memory_dump"],
                             self.name, "forced-unpack memory snapshot")

        low = res.confidence < 0.7
        rep.add_finding(
            "warn" if low else "notice",
            f"forced unpack: OEP found at {stats['oep']} "
            f"(confidence {res.confidence:.2f})",
            f"rule={res.rule}; {res.insns} emulated instructions, "
            f"{len(res.api_calls)} API calls; rebuilt as {rr.mode} "
            f"({human_size(len(rr.data))}), {rr.imports_recovered} imports "
            f"recovered, {len(rr.sections)} sections"
            + (" (low confidence: verify the entry point)" if low else ""),
            self.name)
        ctx.emit(f"unpack_force: success OEP={stats['oep']} conf={res.confidence:.2f} "
                 f"mode={rr.mode} -> {os.path.basename(unpacked_path)}")

        # ---- recurse into the unpacked binary with the full pipeline
        child: Optional[Report] = None
        # The rebuilt file is already unpacked: never force-unpack it again.
        saved_force = getattr(ctx.opts, "force_unpack", False)
        ctx.opts.force_unpack = False
        try:
            child = ctx.analyze_child(unpacked_path)
        except Exception as exc:
            rep.error(self.name, f"child analysis failed: {type(exc).__name__}: {exc}")
        finally:
            ctx.opts.force_unpack = saved_force
        if child is not None:
            child.parent = rep.path
            rep.children.append(child)
            stats["child_format"] = child.format
            stats["child_functions"] = len(child.functions)
            stats["child_decompiled"] = sum(1 for f in child.functions if f.decompiled)
            rep.tool_results["unpack_force"] = stats
            ctx.emit(f"unpack_force: child analysis: format={child.format} "
                     f"functions={len(child.functions)}")


BACKENDS = [UnpackForceBackend]
