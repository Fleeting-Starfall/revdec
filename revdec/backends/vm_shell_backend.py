"""VM shell detection + hardened partial unpacking (stage ``unpack``).

Priority 5 puts this backend *before* the plain forced-unpack backend
(priority 25) so it can fingerprint VM-based protectors -- VMProtect, Themida,
WinLicense, Code Virtualizer, Enigma Protector, EagleVM -- and mark the sample
for the rest of the pipeline (``report.packed``) before any generic unpacking
heuristic runs.

The backend has two clearly separated halves:

1. **Static detection** (always, no execution): named protector sections,
   product strings, high-entropy protector payload, entry-stub / VM dispatcher
   patterns, TLS callbacks, anti-debug imports, overlay, import obfuscation.
   Written to ``report.tool_results["vm_shell"]`` and as findings.

2. **Hardened dynamic attempt** (only for a detected/VM-like sample and only
   when ``--vm-trace`` / ``--force`` / ``--deep`` asked for it -- and only at
   depth 0): emulate the stub under Unicorn with the v0.3 anti-anti-debug
   hardening (virtual CPUID/RDTSC, debugger-free PEB/TEB, TLS callbacks), keep
   staged memory snapshots, and - even when OEP detection fails - rebuild the
   *best* snapshot into a PE and analyse it as a child.

Honesty rule: for a real VM shell the best possible result is the packer's
outer layer / decrypted VM payload.  The original protected code and VM handler
semantics are never claimed to be recovered; ``partial`` stays True.

``supports()`` cannot see :class:`~revdec.backends.base.Context` (the pipeline
only passes the Report), so the vm_trace/force decision is made in
:meth:`VmShellBackend.apply`.
"""
from __future__ import annotations

import os
import time
from typing import Any, Dict, List, Optional

from ..model import Report
from ..util import human_size
from .base import STAGE_UNPACK, Backend, Context

SUPPORTED_ARCH = {"x86", "x86_64"}
VM_EMULATE_MAX_SECONDS = 60.0
VM_EMULATE_MIN_SECONDS = 15.0
VM_MAX_INSNS = 30_000_000


class VmShellBackend(Backend):
    name = "vm_shell"
    stage = STAGE_UNPACK
    priority = 5
    description = ("VM shell detection (VMProtect/Themida/WinLicense/"
                   "CodeVirtualizer/Enigma) + hardened emulation with staged "
                   "memory dumps and partial outer-layer rebuild")

    # ----------------------------------------------------------- capability
    def available(self) -> bool:
        return True

    def supports(self, rep: Report) -> bool:
        if rep.format != "pe" or os.path.isdir(rep.path):
            return False
        if not os.path.isfile(rep.path):
            return False
        if "dotnet" in (rep.subformat or "").lower():
            return False            # managed assemblies: no native protector stub
        if rep.arch not in SUPPORTED_ARCH or rep.bits not in (32, 64):
            return False
        upx = rep.tool_results.get("upx")
        if isinstance(upx, dict) and upx.get("unpacked_path"):
            return False            # already unpacked by `upx -d`
        # The static fingerprinting below is cheap and safe on every PE; the
        # expensive emulation is gated in apply() where Options is available.
        return True

    # ----------------------------------------------------------------- work
    def apply(self, rep: Report, ctx: Context) -> None:
        started = time.time()
        try:
            self._apply(rep, ctx, started)
        except Exception as exc:   # never let detection kill the pipeline
            info = rep.tool_results.setdefault("vm_shell", {})
            info.setdefault("detected", False)
            info.setdefault("protections", [])
            info["error"] = f"{type(exc).__name__}: {exc}"
            info["elapsed"] = round(time.time() - started, 3)
            rep.error(self.name, f"{type(exc).__name__}: {exc}")
            rep.add_finding("notice", "VM 壳检测失败",
                            f"{type(exc).__name__}: {exc}", self.name)

    def _apply(self, rep: Report, ctx: Context, started: float) -> None:
        from ..unpack.vmshell import detect_vm_shell

        info = detect_vm_shell(rep)
        info.setdefault("stage_dumps", [])
        info.setdefault("attempts", [])
        info.setdefault("decrypted_sections", [])
        info.setdefault("anti_analysis_hits", {})
        info["unpacked_path"] = None
        info["partial"] = bool(info.get("detected"))
        info["dynamic_attempt"] = False
        info["dynamic_skip_reason"] = ""

        detected = bool(info.get("detected"))
        vm_like = bool(info.get("vm_like"))
        products = [p.get("product", "") for p in info.get("protections", [])]

        # Make the protector visible to the rest of the pipeline -- notably to
        # the generic forced-unpack backend's packing heuristics.
        existing = {str(p).strip().lower() for p in (rep.packed or [])}
        for product in products:
            if product and product.strip().lower() not in existing:
                rep.packed.append(product)
                existing.add(product.strip().lower())

        # ------------------------------------------------------- findings
        if detected:
            self._add_detection_finding(rep, ctx, info)
        elif vm_like:
            rep.add_finding(
                "info", "VM-like traits (no named protector fingerprint)",
                "; ".join(info.get("heuristics", [])[:8])
                or "entropy/entry/import traits suggest a virtualiser but no "
                   "known product fingerprint matched", self.name)
        if ctx.opts.vm_trace and not detected and not vm_like:
            rep.add_finding(
                "info", "VM 壳检测: 未检测到 VM 壳 (no VM shell detected)",
                "no VMProtect/Themida/WinLicense/CodeVirtualizer/Enigma "
                "fingerprint in sections, strings, imports, TLS callbacks or "
                "the entry stub; dynamic devirtualisation not attempted",
                self.name)
            ctx.emit("vm_shell: no VM shell detected (static, fast path)")

        # ------------------------------------------- hardened dynamic attempt
        trigger = bool(getattr(ctx.opts, "vm_trace", False)
                       or getattr(ctx.opts, "force_unpack", False)
                       or getattr(ctx.opts, "deep", False))
        want_attempt = bool(
            trigger and ctx.depth == 0 and (detected or (vm_like and
                                                         ctx.opts.vm_trace)))
        if want_attempt:
            self._attempt_dynamic(rep, ctx, info)
        elif detected:
            if ctx.depth > 0:
                info["dynamic_skip_reason"] = "child report (depth > 0)"
            elif not trigger:
                info["dynamic_skip_reason"] = ("no --vm-trace/--force/--deep "
                                               "requested; static detection only")
        else:
            info["dynamic_skip_reason"] = "no VM shell fingerprint detected"

        info["elapsed"] = round(time.time() - started, 3)
        rep.tool_results["vm_shell"] = info
        if detected:
            top = info["protections"][0]["product"] if info.get("protections") else "?"
            ctx.emit(f"vm_shell: {top}-like detected "
                     f"({len(info.get('vm_sections', []))} VM section(s), "
                     f"partial={info.get('partial')}, "
                     f"attempts={len(info.get('attempts', []))})")

    # ------------------------------------------------------------ findings
    def _add_detection_finding(self, rep: Report, ctx: Context,
                               info: Dict[str, Any]) -> None:
        protections = info.get("protections", [])
        top = protections[0] if protections else {"product": "VM shell",
                                                  "confidence": 0.6,
                                                  "evidence": []}
        parts: List[str] = []
        sec_names = [s["name"] for s in info.get("vm_sections", [])][:4]
        if sec_names:
            parts.append("section " + "/".join(sec_names))
        entropies = [float(s.get("entropy") or 0.0)
                     for s in info.get("vm_sections", [])]
        if not entropies:
            entropies = [float(s.get("entropy") or 0.0)
                         for s in info.get("high_entropy_sections", [])]
        if entropies:
            parts.append(f"entropy {max(entropies):.2f}")
        if info.get("vm_entry"):
            parts.append(f"VM entry candidate {info['vm_entry']['va']}")
        if info.get("anti_debug"):
            parts.append(f"反调试 API {len(info['anti_debug'])}")
        if info.get("tls_callbacks"):
            parts.append(f"TLS callback {len(info['tls_callbacks'])}")
        title = f"VM 壳检测: {top.get('product', '?')}-like"
        if parts:
            title += f" ({', '.join(parts)})"
        evidence: List[str] = []
        for prot in protections[:3]:
            evidence.append(
                f"{prot.get('product')} conf={prot.get('confidence')}: "
                + "; ".join(prot.get("evidence", [])[:5]))
        if info.get("vm_entry"):
            evidence.append("VM entry: " + "; ".join(
                info["vm_entry"].get("evidence", [])[:5]))
        if info.get("tls_callbacks"):
            evidence.append("TLS callbacks: " + ", ".join(
                str(c.get("va")) for c in info["tls_callbacks"][:6]))
        if info.get("overlay"):
            evidence.append(f"overlay {info['overlay'].get('size')} bytes")
        evidence.append(info.get("note", ""))
        level = "warn" if float(top.get("confidence") or 0.0) >= 0.8 else "notice"
        rep.add_finding(level, title, "; ".join(e for e in evidence if e),
                        self.name)

    # ----------------------------------------------------- dynamic attempt
    def _attempt_dynamic(self, rep: Report, ctx: Context,
                         info: Dict[str, Any]) -> None:
        from ..unpack.emulate import ForceUnpacker, Limits
        from ..unpack.pe_rebuild import rebuild_from_snapshot, validate_pe

        info["dynamic_attempt"] = True
        timeout = float(getattr(ctx.opts, "timeout", 240.0) or 240.0)
        seconds = max(VM_EMULATE_MIN_SECONDS, min(timeout, VM_EMULATE_MAX_SECONDS))
        limits = Limits(
            max_seconds=seconds,
            max_insns=int(min(VM_MAX_INSNS,
                              max(2_000_000, seconds * 500_000))),
            stage_snapshots=True,
            snapshot_every=250_000,
            max_snapshots=8,
        )
        ctx.emit(f"vm_shell: hardened emulation attempt for "
                 f"{os.path.basename(rep.path)} (cap {seconds:.0f}s, "
                 f"TLS callbacks + staged snapshots)")
        workdir = ctx.workdir("vm-shell")
        unpacker = ForceUnpacker(rep.path, limits=limits,
                                 trace=bool(getattr(ctx.opts, "verbose", False)),
                                 log=ctx.emit)
        emu_started = time.time()
        try:
            res = unpacker.run()
        except Exception as exc:
            info["attempts"].append({
                "kind": "hardened_emulation", "attempted": True,
                "error": f"{type(exc).__name__}: {exc}", "partial": True,
            })
            rep.error(self.name, f"VM emulation crashed: "
                                 f"{type(exc).__name__}: {exc}")
            return
        elapsed = round(time.time() - emu_started, 3)
        attempt = unpacker.attempt_summary()
        attempt["elapsed"] = elapsed
        info["attempts"].append(attempt)
        info["tls_callbacks"] = list(res.tls_callbacks) or info.get(
            "tls_callbacks", [])
        info["decrypted_sections"] = list(res.decrypted_sections)
        info["anti_analysis_hits"] = dict(res.anti_analysis_hits)

        # raw artifacts + one file per retained stage snapshot
        artifact_paths: Dict[str, str] = {}
        try:
            artifact_paths = unpacker.write_artifacts(workdir)
        except Exception as exc:
            ctx.emit(f"vm_shell: could not write raw artifacts: {exc}")
        try:
            dumps = unpacker.write_stage_dumps(workdir)
        except Exception as exc:
            dumps = []
            ctx.emit(f"vm_shell: could not write stage dumps: {exc}")
        info["stage_dumps"] = dumps
        # the attempt summary must carry the staged-dump evidence too
        attempt["stage_dump_files"] = [
            {"tag": d.get("tag"), "path": d.get("path"),
             "insn": d.get("insn"), "size": d.get("size"),
             "sha256": d.get("sha256"), "score": d.get("score")}
            for d in dumps]
        for dump in dumps:
            try:
                rep.add_artifact("vm_stage_dump", dump["path"], self.name,
                                 f"VM stage dump '{dump['tag']}' @ insn "
                                 f"{dump['insn']} (score {dump['score']})")
            except Exception:
                pass
        if artifact_paths.get("memory_dump"):
            rep.add_artifact("memory_dump", artifact_paths["memory_dump"],
                             self.name, "VM-shell hardened-emulation memory dump")
        if artifact_paths.get("stats"):
            rep.add_artifact("vm_unpack_stats", artifact_paths["stats"],
                             self.name, "VM-shell emulation statistics")

        # Even without an OEP, rebuild the best staged snapshot: for a VM shell
        # this yields the packer's outer layer / decrypted payload, not the
        # original program.
        snapshot = unpacker.best_snapshot()
        child: Optional[Report] = None
        if snapshot is not None:
            try:
                rr = rebuild_from_snapshot(res, snapshot)
            except Exception as exc:
                rr = None
                info["attempts"].append({
                    "kind": "best_snapshot_rebuild", "attempted": True,
                    "error": f"{type(exc).__name__}: {exc}", "partial": True,
                })
            if rr is not None and rr.data:
                path = ctx.save_bytes("vm_stage_rebuilt.exe", rr.data)
                validation = validate_pe(path)
                record = {
                    "kind": "best_snapshot_rebuild",
                    "attempted": True,
                    "snapshot_tag": snapshot.tag,
                    "snapshot_insn": snapshot.insn,
                    "snapshot_score": round(snapshot.score, 2),
                    "mode": rr.mode,
                    "entry_rva": hex(rr.entry_rva),
                    "oep_va": hex(rr.oep_va) if rr.oep_va else None,
                    "size": len(rr.data),
                    "imports_recovered": rr.imports_recovered,
                    "iat_slots_restored": rr.iat_slots_restored,
                    "notes": rr.notes[:8],
                    "validation": {
                        "ok": validation.get("ok"),
                        "error": validation.get("error"),
                        "entrypoint": validation.get("entrypoint"),
                        "import_count": validation.get("import_count"),
                    },
                    "path": path,
                    "partial": True,
                }
                info["attempts"].append(record)
                info["unpacked_path"] = path
                if isinstance(info["attempts"][0], dict):
                    info["attempts"][0]["unpacked_path"] = path
                    info["attempts"][0]["partial"] = True
                rep.add_artifact(
                    "vm_stage_rebuilt", path, self.name,
                    f"VM-shell outer-layer rebuild from snapshot "
                    f"'{snapshot.tag}' ({rr.mode}, entry {hex(rr.entry_rva)})")
                ctx.emit(f"vm_shell: rebuilt best snapshot "
                         f"'{snapshot.tag}' -> {os.path.basename(path)} "
                         f"({human_size(len(rr.data))}, {rr.mode})")
                child = self._analyze_rebuilt(rep, ctx, path, info)
        if child is not None:
            info["child"] = {
                "format": child.format,
                "functions": len(child.functions),
                "decompiled": sum(1 for f in child.functions if f.decompiled),
                "imports": len(child.imports),
            }

        # ------------------------------------------------------- finding
        if res.ok:
            rep.add_finding(
                "warn" if info.get("protections") else "notice",
                f"VM 壳脱壳: 仅部分成功 - OEP {hex(res.oep_va)} "
                f"(confidence {res.confidence:.2f})",
                f"rule={res.rule}; {res.insns} emulated instructions, "
                f"{len(res.api_calls)} API calls, "
                f"{len(unpacker.snapshots)} stage dump(s). "
                + self._limits_note(info), self.name)
        else:
            rep.add_finding(
                "warn", f"VM 壳脱壳: 未恢复 OEP（partial, stop={res.stop_reason}）",
                f"emulation stopped after {res.insns} instructions / "
                f"{len(res.api_calls)} API calls "
                f"({res.stop_detail or res.stop_reason}); "
                f"{len(unpacker.snapshots)} stage dump(s) retained, "
                f"best-snapshot rebuild="
                f"{'yes' if info.get('unpacked_path') else 'no'}. "
                + self._limits_note(info), self.name)
        ctx.emit(f"vm_shell: attempt done stop={res.stop_reason} "
                 f"insns={res.insns} dumps={len(unpacker.snapshots)} "
                 f"rebuild={'yes' if info.get('unpacked_path') else 'no'} "
                 f"oep={hex(res.oep_va) if res.oep_va else '-'}")

    @staticmethod
    def _limits_note(info: Dict[str, Any]) -> str:
        return ("partial only: the packer outer layer / decrypted VM payload "
                "was dumped; the original protected code and VM handler "
                "semantics are NOT recovered")

    def _analyze_rebuilt(self, rep: Report, ctx: Context, path: str,
                         info: Dict[str, Any]) -> Optional[Report]:
        """Run the regular pipeline on the rebuilt outer layer."""
        saved_force = bool(getattr(ctx.opts, "force_unpack", False))
        saved_trace = bool(getattr(ctx.opts, "vm_trace", False))
        ctx.opts.force_unpack = False
        ctx.opts.vm_trace = False
        child: Optional[Report] = None
        try:
            child = ctx.analyze_child(path)
        except Exception as exc:
            rep.error(self.name, f"child analysis failed: "
                                 f"{type(exc).__name__}: {exc}")
        finally:
            ctx.opts.force_unpack = saved_force
            ctx.opts.vm_trace = saved_trace
        if child is not None:
            child.parent = rep.path
            rep.children.append(child)
            ctx.emit(f"vm_shell: child analysis: format={child.format} "
                     f"functions={len(child.functions)}")
        return child


BACKENDS = [VmShellBackend]
