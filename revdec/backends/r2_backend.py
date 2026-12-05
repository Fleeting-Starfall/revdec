"""radare2 analysis backend (stage ``analysis``).

Runs one radare2 analysis pass per file and harvests:

* the function list (``aflj``): address, size, instruction count, names;
* pseudo-C decompilation (``pdc``) for the most interesting functions;
* fallback imports / exports / symbols / strings / sections through
  ``rabin2``.

A single persistent r2 session is driven through ``r2pipe`` when available
(fast: analysis runs exactly once); otherwise a two-pass batch script mode is
used.  Analysis phases are snapshotted incrementally and a watchdog enforces
the planned wall-clock budget, so partial results survive slow binaries.

v1.0 production hardening: the backend consults :mod:`revdec.budget` first.
Three execution modes exist and are selected from the object size/profile:

``full``
    current behaviour: ``aac``, conditional ``aa`` fallback, ``aao``, ``pdc``.
``fast``
    one bounded ``aac`` pass, no ``aa``/``aao``; ``pdc`` only if affordable.
``symbols``
    radare2 is not started at all; only ``rabin2`` metadata/imports/exports/
    symbols/sections/strings are harvested (safe for 150 MiB - 1 GiB+ objects
    where even loading the binary into r2 costs tens of seconds).

The whole r2 phase (analysis + supplement + pdc) is bounded by one hard
deadline derived from the budget, and the plan is recorded in
``tool_results`` (``radare2`` and ``r2``) for the report.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from .. import budget as budget_mod
from ..model import Export, Function, Import, Report, Section, Symbol
from ..util import decode, truncate, try_json
from .base import STAGE_ANALYSIS, Backend, Context

_MAX_FUNCTIONS_LISTED = 20000      # legacy cap (small objects)
_PDC_CHAR_LIMIT = 12000
_GENERIC_NAME_PREFIXES = ("fcn.", "loc.", "sub.", "sym.imp.", "sym.", "imp.")
_IMPORT_PREFIX = "sym.imp."


def _target(rep: Report) -> str:
    try:
        from ..macho_slice import analysis_target
        return analysis_target(rep)
    except Exception:
        return rep.path


class R2Backend(Backend):
    name = "radare2"
    stage = STAGE_ANALYSIS
    priority = 30
    description = "radare2 analysis: function recovery, call refs and pdc pseudocode"

    # ------------------------------------------------------------- capability
    def available(self) -> bool:
        return self.tc.has("r2")

    def unavailable_reason(self) -> str:
        return "radare2 not found (expected tools/radare2/bin/r2 or $REVDEC_R2)"

    def supports(self, rep: Report) -> bool:
        if getattr(rep, "format", "") == "bundle" or os.path.isdir(rep.path):
            return False
        if rep.format not in ("pe", "elf", "macho", "dex", "unknown"):
            return False
        if not os.path.isfile(rep.path) or not os.path.getsize(rep.path):
            return False
        if _unpacked_replacement(rep):
            return False
        return True

    # ------------------------------------------------------------------ work
    def apply(self, rep: Report, ctx: Context) -> None:
        # Huge installers (NSIS/Inno): the payload children are the targets;
        # analysing the 270MB self-extractor parent with rabin2 costs ~15s and
        # most of the RSS.  Triage + the archive backend provide the info.
        if (getattr(ctx, "installer", False)
                and getattr(ctx.opts, "profile", "balanced") == "fast"
                and rep.size > 96 << 20):
            rep.tool_results["r2"] = {
                "skipped": True,
                "reason": "huge installer (fast profile): parent analysis skipped; "
                          "archive payloads are the target",
            }
            return
        started = time.time()
        # Universal ("fat") Mach-O: analyzers choke on the container; materialise
        # the host slice and analyse that instead (VAs stay slice-local).
        try:
            from ..macho_slice import analysis_target, ensure_thin_image
            if rep.format == "macho" and ensure_thin_image(rep, ctx)[0]:
                ctx.emit(f"radare2: analysing extracted slice "
                         f"{os.path.basename(analysis_target(rep))}")
        except Exception:
            pass
        plan = budget_mod.plan_for(rep, ctx.opts, self.tc)
        mode = str(plan.get("r2_mode") or "full")
        try:
            budget_seconds = max(10.0, float(plan.get("r2_timeout") or 30.0))
        except (TypeError, ValueError):
            budget_seconds = 60.0
        # Hard deadline for *everything* this backend does (analysis + rabin2
        # supplement + pdc).  A small grace period covers process teardown.
        deadline = started + budget_seconds + 3.0
        decompile = ctx.opts.decompile in ("auto", "r2")

        result: Dict[str, Any] = {
            "session": "r2pipe",
            "mode": mode,
            "size_class": plan.get("size_class"),
            "budget_seconds": budget_seconds,
            "functions": 0,
            "decompiled": 0,
            "analysis_seconds": 0.0,
            "timed_out": False,
        }
        # Explicit decompilation request (revdec decompile): the budget's
        # symbols-only shortcut would yield zero pseudocode, so upgrade to a
        # bounded fast analysis for reasonably-sized objects.
        if mode == "symbols" and ctx.opts.decompile in ("r2", "ghidra") \
                and rep.size < (64 << 20):
            mode = "fast"
            budget_seconds = min(budget_seconds, 60.0)
            plan["r2_mode"] = "fast"
            plan["pdc"] = True
            result["mode"] = mode
            result["budget_note"] = ("explicit decompile request: symbols-only "
                                     "shortcut upgraded to bounded fast analysis")
            ctx.emit("radare2: explicit decompile -> bounded fast analysis")
        funcs: List[Dict[str, Any]] = []
        decompiled: List[Tuple[int, str, List[int]]] = []
        ctx.emit(f"radare2: mode={mode} budget={budget_seconds:.0f}s "
                 f"({plan.get('size_class')} object)")

        try:
            if mode == "symbols":
                result["session"] = "rabin2-symbols"
                funcs = self._symbol_analyze(rep, ctx, plan, deadline, result)
            elif mode in ("full", "fast"):
                try:
                    import r2pipe  # noqa: F401
                    has_r2pipe = True
                except Exception:
                    has_r2pipe = False
                if not has_r2pipe:
                    result["session"] = "batch"
                    ctx.emit("radare2: r2pipe unavailable, using batch script mode")
                    funcs, decompiled = self._batch_analyze(
                        rep, ctx, plan, deadline, decompile)
                else:
                    funcs, decompiled, extra = self._session_analyze(
                        rep, ctx, plan, deadline, decompile)
                    result.update(extra)
            else:  # "off": r2/rabin2 unavailable - keep any earlier data
                result["session"] = "none"
                result["note"] = "r2 and rabin2 unavailable; skipped"
        except Exception as exc:  # never raise out
            result["error"] = f"{type(exc).__name__}: {exc}"
            ctx.emit(f"radare2: analysis failed: {exc}")

        result["analysis_seconds"] = round(time.time() - started, 2)

        # ---- merge functions (bounded by the planned report cap) ---------
        cap_total = max(1, int(plan.get("max_functions_total") or
                               _MAX_FUNCTIONS_LISTED))
        listed = funcs[:_safe_int(plan.get("r2_aflj_limit"),
                                  _MAX_FUNCTIONS_LISTED)]
        added, merged = self._merge_functions(rep, listed, cap_total)
        result["functions"] = len(funcs)
        result["functions_listed"] = len(listed)
        result["functions_added"] = added
        result["functions_merged"] = merged
        result["total_functions_in_report"] = len(rep.functions)

        # ---- decompiled pseudo-C -----------------------------------------
        pdc_allowed = bool(plan.get("pdc", decompile)) and decompile
        if decompile and not pdc_allowed:
            result["pdc_skipped"] = "budget disables pdc for this object"
        if decompile and funcs and result.get("timed_out"):
            pdc_allowed = False
            result["pdc_skipped"] = "analysis timed out; pdc skipped"
        if decompile and funcs and len(funcs) > cap_total:
            pdc_allowed = False
            result["pdc_skipped"] = (f"{len(funcs)} functions recovered > "
                                     f"{cap_total} report cap; pdc skipped")
        if pdc_allowed and decompiled:
            added_pdc = self._apply_decompiled(rep, ctx, decompiled)
            result["decompiled"] = added_pdc

        # ---- rabin2 supplement (always, bounded by the same deadline) ----
        self._supplement(rep, ctx, plan, deadline)

        # If r2 analysis produced nothing (stripped 100 MiB PE DLLs are a
        # real-world case: `aac` finds 0 functions), fall back to the symbol /
        # export metadata that other stages and the supplement already
        # collected.  Cheap, deterministic and much better than an empty report.
        if not funcs and not result.get("error"):
            merged_meta = self._functions_from_metadata(rep, plan)
            if merged_meta:
                more_added, more_merged = self._merge_functions(
                    rep, merged_meta, cap_total)
                added += more_added
                merged += more_merged
                funcs = merged_meta
                result["functions"] = len(funcs)
                result["functions_added"] = added
                result["functions_merged"] = merged
                result["session"] = (str(result.get("session") or "") +
                                     "+metadata")
                result["metadata_fallback"] = len(merged_meta)
                ctx.emit(f"radare2: analysis empty, recovered "
                         f"{len(merged_meta)} functions from symbol metadata")

        # Safety net for big objects: if the pipeline does not run the final
        # budget.apply() (older embedders), trim here so the emitted report can
        # never blow up on a 500 MiB binary.  Small/medium objects are left
        # untouched so fixture behaviour stays byte-for-byte identical.
        if plan.get("size_class") in ("large", "huge"):
            try:
                trimmed = budget_mod.apply(rep, plan)
                if trimmed:
                    result["trimmed"] = trimmed
            except Exception:
                pass

        # ---- report -------------------------------------------------------
        summary = {
            "mode": mode,
            "session": result.get("session"),
            "elapsed": result["analysis_seconds"],
            "functions": len(funcs),
            "functions_added": added,
            "decompiled": result.get("decompiled", 0),
            "timed_out": bool(result.get("timed_out")),
            "budget_note": plan.get("budget_note", ""),
        }
        rep.tool_results["radare2"] = result
        rep.tool_results["r2"] = summary
        rep.tool_results.setdefault("budget", budget_mod.describe(plan))

        ctx.emit(f"radare2: mode={mode}, {len(funcs)} functions, "
                 f"{result.get('decompiled', 0)} decompiled "
                 f"in {result['analysis_seconds']}s")
        if rep.entrypoint:
            result["entrypoint"] = hex(rep.entrypoint)

        # Failure policy (v1.0): an *empty* result caused by an adaptive
        # budget decision (symbols-only path, watchdog timeout, stripped
        # object) is a notice, never a backend error.  Only a hard failure
        # (r2pipe crash, process error) is recorded as an error.
        if result.get("error"):
            rep.error(self.name,
                      f"radare2 analysis failed: {result['error']}")
        if not funcs and not rep.functions:
            if mode == "symbols":
                title = "large binary: symbols-only radare2 path"
                detail = (f"{plan.get('size_class')} object "
                          f"({plan.get('size_mib')} MiB), profile "
                          f"{plan.get('profile')}: full r2 analysis skipped by "
                          f"budget (bounded at {budget_seconds:.0f}s); symbol "
                          f"table/imports were harvested instead. Use --deep "
                          f"to attempt analysis with a hard cap.")
            elif result.get("timed_out"):
                title = "radare2 analysis hit its time budget"
                detail = (f"mode={mode}, budget={budget_seconds:.0f}s; no "
                          f"functions recovered before the deadline. Use "
                          f"--deep or raise --timeout for a longer pass.")
            else:
                title = "radare2 recovered no functions"
                detail = ("r2 analysis found no functions (stripped or packed "
                          "binary); other backends may still recover symbols.")
            rep.add_finding("notice", title, detail, self.name)
        if funcs:
            rep.add_finding(
                "info", "radare2 analysis",
                f"{len(funcs)} functions recovered (mode {mode})"
                + (f", {result.get('decompiled', 0)} decompiled with pdc"
                   if result.get("decompiled") else ", decompilation skipped")
                + f" ({result['analysis_seconds']}s)",
                self.name)
        if result.get("timed_out"):
            rep.add_finding("notice", "radare2 analysis hit its time budget",
                            f"mode={mode}, budget={budget_seconds:.0f}s; "
                            f"partial results kept; raise --timeout or use "
                            f"--deep for a longer pass", self.name)

    # -------------------------------------------------------- pdc merge
    def _apply_decompiled(self, rep: Report, ctx: Context,
                          decompiled: List[Tuple[int, str, List[int]]]) -> int:
        by_va = {f.va: f for f in rep.functions}
        artifact_lines: List[str] = []
        count = 0
        for va, code, calls in decompiled:
            text = truncate(code.replace("\r\n", "\n").strip(), _PDC_CHAR_LIMIT)
            if not text:
                continue
            fn = by_va.get(va)
            if fn is None:
                fn = Function(name=f"fcn.{va:x}", va=va)
                rep.functions.append(fn)
                by_va[va] = fn
            fn.decompiled = text
            fn.decompiler = "radare2:pdc"
            if calls and not fn.calls:
                fn.calls = calls
            artifact_lines.append(f"/* {fn.name} @ {fn.va:#x} */\n{text}\n")
            count += 1
        if artifact_lines:
            path = ctx.save_text("radare2-pdc.c", "\n".join(artifact_lines))
            rep.add_artifact("decompiled", path, self.name,
                             "radare2 pdc pseudocode")
        return count

    # ------------------------------------------------------ r2pipe session
    def _session_analyze(self, rep: Report, ctx: Context,
                         plan: Dict[str, Any], deadline: float,
                         decompile: bool,
                         ) -> Tuple[List[Dict[str, Any]],
                                    List[Tuple[int, str, List[int]]],
                                    Dict[str, Any]]:
        tool = self.tc.get("r2")
        mode = str(plan.get("r2_mode") or "full")
        total = max(10.0, deadline - time.time())
        # Leave room for the rabin2 supplement (imports/strings) after analysis.
        share = 0.55 if mode == "fast" else 0.65
        session_budget = max(12.0, total * share)
        session = _R2Session(tool, _target(rep), session_budget)
        result: Dict[str, Any] = {"session": "r2pipe", "mode": mode}
        funcs: List[Dict[str, Any]] = []
        decompiled: List[Tuple[int, str, List[int]]] = []
        try:
            session.open()
            session.cmd("e scr.color=0")
            session.cmd("e scr.html=false")
            session.cmd("e bin.relocs.apply=true")
            session.cmd("e anal.timeout=%d" % max(10, int(session_budget)))
            # Cheap snapshot first: on symbol-rich binaries r2 already knows
            # the function table after loading, and this survives a watchdog
            # kill during `aac` (partial results are never thrown away).
            funcs = self._aflj(session)
            ctx.emit("radare2: fast call analysis (aac)")
            session.cmd("aac")
            more = self._aflj(session)
            if len(more) > len(funcs):
                funcs = more
            real_count = sum(1 for item in funcs
                             if not str(item.get("name") or "").startswith(
                                 _IMPORT_PREFIX))
            elapsed = session.elapsed
            # If a cheap container-metadata backend (funcbounds) or earlier
            # symbol recovery already produced a function inventory, the slow
            # `aa` fallback cannot add value: skip it and keep pdc for a few
            # interesting functions instead.
            funcbounds = (rep.tool_results.get("funcbounds") or {})
            inventory_known = (
                _safe_int((funcbounds or {}).get("total"), 0) > 0
                or len(rep.functions) >= 64)
            if mode == "full" and session.alive:
                # `aa` finds code that `aac` misses but is very slow on
                # symbolized Go binaries; only run it when aac found little.
                if not inventory_known and real_count < 32 \
                        and elapsed < session_budget * 0.5:
                    ctx.emit("radare2: full analysis (aa)")
                    session.cmd("aa")
                    more = self._aflj(session)
                    if len(more) > len(funcs):
                        funcs = more
                    if session.alive and session.elapsed < session_budget * 0.6:
                        session.cmd("aac")
                        more = self._aflj(session)
                        if len(more) > len(funcs):
                            funcs = more
                if session.alive and session.elapsed < session_budget * 0.8:
                    session.cmd("aao")  # objc metadata / stubs (mach-o)
                    more = self._aflj(session)
                    if len(more) >= len(funcs):
                        funcs = more
            injected = self._inject_metadata_names(session, rep, ctx) \
                if session.alive else 0
            if injected:
                result["injected_names"] = injected
                refreshed = self._aflj(session)
                if len(refreshed) >= len(funcs):
                    funcs = refreshed
            result["timeout"] = bool(session.killed)
            result["timed_out"] = bool(session.killed)
            if session.killed:
                ctx.emit("radare2: analysis exceeded its budget, keeping "
                         "partial results")

            if decompile and funcs and session.alive and plan.get("pdc"):
                pdc_limit = max(1, _safe_int(plan.get("max_pdc"),
                                             plan.get("max_functions", 1)))
                selected = _select_for_decompile(funcs, rep, pdc_limit)
                for func in selected:
                    if not session.alive or time.time() > deadline:
                        result["timed_out"] = True
                        break
                    addr = int(func.get("addr") or 0)
                    # functions known only from gosym/symbols are not in
                    # r2's function list yet: define them before pdc
                    session.cmd("af @ %d" % addr)
                    code = session.cmd("pdc @ %d" % addr)
                    if not _looks_like_pseudocode(code):
                        continue
                    calls = _calls_from_pdfj(session, addr)
                    decompiled.append((addr, code, calls))
        finally:
            session.close()
        return funcs, decompiled, result

    def _inject_metadata_names(self, session: "_R2Session",
                               rep: Report, ctx: Context) -> int:
        """Rename r2 functions from recovered Apple/Swift/ObjC metadata.

        ``apple_meta`` runs before r2 and knows class/method/IMP names; feeding
        them back with ``afn`` makes the pseudocode and the function table show
        real selectors instead of ``sym.imp.objc_msgSend``-derived junk.
        """
        meta = rep.tool_results.get("apple_meta")
        if not isinstance(meta, dict) or meta.get("skipped"):
            return 0
        names: Dict[str, str] = {}
        symbol_names = meta.get("symbol_names") or {}
        if isinstance(symbol_names, dict):
            names.update({str(key): str(value) for key, value in symbol_names.items()})
        method_names = meta.get("objc_method_names") or {}
        if isinstance(method_names, dict):
            names.update({str(key): str(value) for key, value in method_names.items()})
        if not names:
            return 0
        injected = 0
        for address, name in list(names.items())[:4000]:
            try:
                value = int(address, 16)
            except (TypeError, ValueError):
                continue
            safe = name.replace("\\", "\\\\").replace('"', '\\"')
            if len(safe) > 200:
                safe = safe[:200]
            output = (session.cmd(f'afn "{safe}" @ {value}') or "").strip().lower()
            # `afn` prints nothing on success; only error text means failure.
            if not output or not any(token in output[:80]
                                     for token in ("error", "cannot", "unknown")):
                injected += 1
        if injected:
            ctx.emit(f"radare2: injected {injected} recovered metadata names")
        return injected

    @staticmethod
    def _aflj(session: "_R2Session") -> List[Dict[str, Any]]:
        data = session.cmdj("aflj")
        if not isinstance(data, list):
            return []
        funcs = []
        for item in data:
            if not isinstance(item, dict):
                continue
            try:
                addr = int(item.get("addr") or item.get("offset") or 0)
            except (TypeError, ValueError):
                continue
            if not addr:
                continue
            funcs.append(item)
        return funcs

    # -------------------------------------------------------- batch mode
    def _batch_analyze(self, rep: Report, ctx: Context,
                       plan: Dict[str, Any], deadline: float,
                       decompile: bool,
                       ) -> Tuple[List[Dict[str, Any]],
                                  List[Tuple[int, str, List[int]]]]:
        tool = self.tc.get("r2")
        mode = str(plan.get("r2_mode") or "full")
        workdir = ctx.workdir("r2")
        script = os.path.join(workdir, "analyze.r2")
        marker = "REVDEC_AFLJ"
        remaining = max(10.0, deadline - time.time())
        with open(script, "w", encoding="utf-8") as fh:
            fh.write("e scr.color=0\n")
            fh.write("e scr.html=false\n")
            fh.write("e anal.timeout=%d\n" % max(10, int(remaining)))
            fh.write("aflj\n")
            fh.write("?e %s_START\n" % marker)
            fh.write("aac\n")
            fh.write("aflj\n")
            fh.write("?e %s_MID\n" % marker)
            if mode == "full":
                fh.write("aa\n")
                fh.write("aflj\n")
            fh.write("?e %s_END\n" % marker)
        res = tool.run("-2", "-q", "-i", script, _target(rep),
                       timeout=max(5.0, deadline - time.time()), cwd=workdir)
        text = decode(res.stdout)
        funcs = _parse_batch_funcs(text, marker)
        if not funcs:
            return [], []
        if not decompile or not plan.get("pdc") or time.time() > deadline:
            return funcs, []
        pdc_limit = max(1, _safe_int(plan.get("max_pdc"),
                                     plan.get("max_functions", 1)))
        selected = _select_for_decompile(funcs, rep, pdc_limit)
        if not selected:
            return funcs, []
        script2 = os.path.join(workdir, "decompile.r2")
        with open(script2, "w", encoding="utf-8") as fh:
            fh.write("e scr.color=0\n")
            for idx, func in enumerate(selected):
                addr = int(func.get("addr") or 0)
                fh.write("?e REVDEC_FN_BEGIN_%d\n" % idx)
                fh.write("s %d\n" % addr)
                fh.write("pdc\n")
                fh.write("?e REVDEC_FN_END_%d\n" % idx)
        res2 = tool.run("-2", "-q", "-i", script2, _target(rep),
                        timeout=max(5.0, deadline - time.time()), cwd=workdir)
        blocks = _parse_batch_blocks(decode(res2.stdout), len(selected))
        decompiled: List[Tuple[int, str, List[int]]] = []
        for idx, func in enumerate(selected):
            code = blocks.get(idx, "")
            if _looks_like_pseudocode(code):
                decompiled.append((int(func.get("addr") or 0), code, []))
        return funcs, decompiled

    # ------------------------------------------------- symbols-only mode
    def _symbol_analyze(self, rep: Report, ctx: Context, plan: Dict[str, Any],
                        deadline: float, result: Dict[str, Any],
                        ) -> List[Dict[str, Any]]:
        """rabin2-only pass: symbols/imports/exports/sections/strings.

        Never starts radare2: on 150 MiB+ objects loading the binary is
        already too expensive, while ELF/Mach-O/PE symbol tables still give
        named functions, imports and section metadata cheaply.
        """
        tool = self.tc.get("rabin2")
        if tool is None or not tool.available:
            result["note"] = "rabin2 unavailable; symbols-only path produced nothing"
            return []
        funcs: List[Dict[str, Any]] = []

        def run_json(args: Tuple[str, ...], cap: float) -> Any:
            remaining = deadline - time.time()
            if remaining < 2.0:
                return None
            try:
                res = tool.run(*args, _target(rep),
                               timeout=max(2.0, min(cap, remaining)))
            except Exception:
                return None
            if getattr(res, "returncode", 0) == 124:
                result["timed_out"] = True
                return None
            return try_json(decode(res.stdout))

        # symbols first: they are the only source of function names
        max_symbols = max(1, _safe_int(plan.get("max_symbols"), 2000))
        data = run_json(("-sj",), 60.0)
        entries = _symbol_entries_from_rabin2(data)
        if not entries:
            # rabin2 may crash/return nothing on exotic huge binaries; earlier
            # format backends often already collected a symbol table.
            entries = _entries_from_report_metadata(rep)
            if entries:
                result["metadata_source"] = "earlier-stage symbols/exports"
        symbols: List[Symbol] = []
        for name, va, size, kind, is_imported in entries:
            if va and len(symbols) < max_symbols:
                symbols.append(Symbol(name=name, va=va, size=size, kind=kind))
            if is_imported or kind not in ("function", "code"):
                continue
            if _is_generic(name) or name.startswith("ltmp"):
                continue
            funcs.append({"addr": va, "name": name, "size": size})
        if symbols and not rep.symbols:
            rep.symbols.extend(symbols)
            rep.tool_results.setdefault("rabin2", {})["symbols"] = len(symbols)
        entry = _safe_int(rep.entrypoint, 0)
        known = {int(item.get("addr") or 0) for item in funcs}
        if entry and entry not in known:
            funcs.insert(0, {"addr": entry, "name": "entry0", "size": 0})
        funcs.sort(key=lambda item: int(item.get("addr") or 0))
        funcs = funcs[:_safe_int(plan.get("r2_aflj_limit"), 2000)]
        result["symbols_collected"] = len(symbols)
        return funcs

    # --------------------------------------------- metadata function list
    @staticmethod
    def _functions_from_metadata(rep: Report,
                                 plan: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Build a function list from symbols/exports already in the report.

        Used when radare2 analysis recovers nothing (common on large stripped
        or instrumented PE DLLs where `aac` finds 0 functions): symbol tables
        and export tables still describe real callable code, and a named
        function list is far more useful than an empty report.
        """
        entries = _metadata_entries(rep)
        if not entries:
            return []
        cap = max(1, _safe_int(plan.get("r2_aflj_limit"), 5000))
        funcs: List[Dict[str, Any]] = []
        wanted = ("function", "code", "text", "t")
        for name, va, size, kind, _imported in entries:
            if kind not in wanted:
                continue
            funcs.append({"addr": va, "name": name, "size": size})
            if len(funcs) >= cap:
                break
        return funcs

    # ---------------------------------------------------------- supplement
    def _supplement(self, rep: Report, ctx: Context, plan: Dict[str, Any],
                    deadline: float) -> None:
        """Fill imports/exports/symbols/sections/strings via rabin2.

        Every call is bounded by the shared backend deadline; on huge objects
        the whole-file ``-zzj`` string scan is skipped (earlier stages already
        collected strings) to keep memory and time bounded.
        """
        tool = self.tc.get("rabin2")
        if tool is None or not tool.available:
            return
        counters = {"imports": 0, "exports": 0, "symbols": 0, "strings": 0,
                    "sections": 0}
        limits = budget_mod.caps(plan)

        def run_json(*args: str, cap: float = 60.0):
            remaining = deadline - time.time()
            if remaining < 2.0:
                return None
            try:
                res = tool.run(*args, _target(rep),
                               timeout=max(2.0, min(cap, remaining)))
            except Exception:
                return None
            if getattr(res, "returncode", 0) == 124:
                return None
            return try_json(decode(res.stdout))

        # info: skip on big files (headers already parsed by the format
        # stage; `rabin2 -Ij` costs seconds on a 100 MiB+ binary, which is a
        # meaningful fraction of the fast-profile budget).
        size = _safe_int(getattr(rep, "size", 0), 0)
        existing = rep.tool_results.get("rabin2")
        if size <= 64 * 1024 * 1024 and (
                not isinstance(existing, dict) or "info" not in existing):
            data = run_json("-Ij", cap=20.0)
            if isinstance(data, dict):
                raw_info = data.get("info")
                if not isinstance(raw_info, dict):
                    raw_info = data
                info = {k: v for k, v in raw_info.items()
                        if k in ("arch", "baddr", "binsz", "bintype", "bits",
                                 "canary", "class", "compiler", "endian",
                                 "havecode", "intrp", "lang", "linenum",
                                 "machine", "nx", "os", "pic", "relocs",
                                 "rpath", "static", "stripped", "subsys", "va")}
                if info:
                    rep.tool_results.setdefault("rabin2", {})["info"] = info

        def add_imports(data: Any) -> None:
            if not isinstance(data, dict):
                return
            items = _imports_from_rabin2(data)
            if not items:
                return
            cap = max(1, limits["imports"])
            if not rep.imports:
                rep.imports.extend(items[:cap])
                counters["imports"] = len(rep.imports)
                return
            known_pairs = {(i.module, i.name) for i in rep.imports}
            known_names = {i.name for i in rep.imports}
            for item in items:
                if len(rep.imports) >= cap:
                    break
                if (item.module, item.name) in known_pairs or \
                        item.name in known_names:
                    continue
                rep.imports.append(item)
                known_pairs.add((item.module, item.name))
                known_names.add(item.name)
                counters["imports"] += 1

        if len(rep.imports) < max(1, limits["imports"]):
            add_imports(run_json("-ij", cap=40.0))
        if not rep.exports:
            exports = _exports_from_rabin2(run_json("-Ej", cap=30.0))
            if exports:
                rep.exports.extend(exports[:max(1, limits["exports"])])
                counters["exports"] = len(rep.exports)
        if not rep.sections:
            sections = _sections_from_rabin2(run_json("-SSj", cap=30.0))
            if sections:
                rep.sections.extend(sections[:max(1, limits["sections"])])
                counters["sections"] = len(rep.sections)
        if not rep.symbols:
            entries = _symbol_entries_from_rabin2(run_json("-sj", cap=45.0))
            if entries:
                cap = max(1, limits["symbols"])
                for name, va, size, kind, _imported in entries[:cap]:
                    if va:
                        rep.symbols.append(Symbol(name=name, va=va, size=size,
                                                  kind=kind))
                counters["symbols"] = len(rep.symbols)

        # strings: only when earlier stages found few, and only for objects
        # small enough that dumping every string stays cheap.
        limit = max(1, limits["strings"])
        size = _safe_int(getattr(rep, "size", 0), 0)
        if len(rep.strings) < limit:
            if size <= 64 * 1024 * 1024:
                args = ("-zj",) if size > 16 * 1024 * 1024 else ("-zzj",)
                data = run_json(*args, cap=45.0)
                strings = _strings_from_rabin2(data, limit - len(rep.strings))
                known_values = {str(s.get("value")) for s in rep.strings}
                added = 0
                for item in strings:
                    if item["value"] in known_values:
                        continue
                    rep.strings.append(item)
                    known_values.add(item["value"])
                    added += 1
                    if len(rep.strings) >= limit:
                        break
                counters["strings"] = added
            else:
                ctx.emit("radare2: skipping whole-file string scan on large "
                         "object (earlier stages collected strings)")
        if any(counters.values()):
            existing = rep.tool_results.get("rabin2")
            if not isinstance(existing, dict):
                existing = {}
            existing.update({k: v for k, v in counters.items() if v})
            rep.tool_results["rabin2"] = existing

    # -------------------------------------------------------------- merge
    @staticmethod
    def _merge_functions(rep: Report, funcs: List[Dict[str, Any]],
                         cap_total: int) -> Tuple[int, int]:
        by_va: Dict[int, Function] = {f.va: f for f in rep.functions}
        added = merged = 0
        for item in funcs:
            if len(rep.functions) >= cap_total:
                break
            try:
                va = int(item.get("addr") or item.get("offset") or 0)
            except (TypeError, ValueError):
                continue
            if not va:
                continue
            name = str(item.get("name") or "")
            if name.startswith(_IMPORT_PREFIX):
                continue  # import thunk, recorded under imports, not functions
            try:
                size = int(item.get("size") or item.get("realsz") or 0)
            except (TypeError, ValueError):
                size = 0
            try:
                n_instr = int(item.get("ninstrs") or 0)
            except (TypeError, ValueError):
                n_instr = 0
            existing = by_va.get(va)
            if existing is not None:
                if not existing.size and size:
                    existing.size = size
                if not existing.n_instr and n_instr:
                    existing.n_instr = n_instr
                if _is_generic(existing.name) and not _is_generic(name):
                    existing.name = name
                merged += 1
                continue
            rep.functions.append(Function(name=name or f"fcn.{va:x}", va=va,
                                          size=size, n_instr=n_instr))
            by_va[va] = rep.functions[-1]
            added += 1
        return added, merged


# --------------------------------------------------------------------- helpers
def _kill_child_r2_processes(root_pid: int) -> None:
    """SIGKILL radare2 descendants of *root_pid* (startup-hang escape hatch).

    r2pipe's own ``process`` handle is only available after ``open()`` returns,
    so a binary that makes r2 hang while *loading* cannot be stopped through the
    normal watchdog.  This walks ``ps`` for descendants whose executable name
    looks like radare2/r2 and kills them; that closes the pipe r2pipe is
    blocked on and lets the caller continue with an empty/timeout result.
    """
    try:
        output = subprocess.run(["ps", "-axo", "pid=,ppid=,comm="],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=5, text=True).stdout
    except (OSError, subprocess.SubprocessError):
        return
    children: Dict[int, List[Tuple[int, str]]] = {}
    for line in output.splitlines():
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        try:
            pid = int(parts[0])
            ppid = int(parts[1])
        except ValueError:
            continue
        children.setdefault(ppid, []).append((pid, parts[2]))
    stack = [root_pid]
    targets: List[int] = []
    while stack:
        current = stack.pop()
        for pid, command in children.get(current, []):
            stack.append(pid)
            base = os.path.basename(command.strip())
            if "radare2" in base or base == "r2":
                targets.append(pid)
    for pid in targets:
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass


class _R2Session:
    """Thin r2pipe wrapper: env from Toolchain, hard timeout watchdog."""

    def __init__(self, tool, path: str, budget: float) -> None:
        self.tool = tool
        self.path = path
        self.budget = budget
        self.r2 = None
        self.killed = False
        self.timer: Optional[threading.Timer] = None
        self.started = 0.0
        self._saved_env: Dict[str, Optional[str]] = {}

    @property
    def elapsed(self) -> float:
        return time.time() - self.started

    @property
    def alive(self) -> bool:
        return self.r2 is not None and not self.killed

    def open(self) -> "_R2Session":
        import r2pipe
        for key, value in self.tool.extra_env.items():
            self._saved_env[key] = os.environ.get(key)
            os.environ[key] = value
        home = os.path.dirname(self.tool.path)
        # r2pipe expects a directory that contains a "radare2" executable
        candidate = os.path.join(home, "radare2")
        r2home = home if os.path.isfile(candidate) else None
        # IMPORTANT: r2pipe's normalize_open_target() splits a plain string on
        # spaces (treating the rest as r2 file arguments), which breaks every
        # path like "/Applications/Google Chrome.app/...".  Passing a one-item
        # list skips that legacy parsing and keeps the path intact.
        # Arm the watchdog *before* opening: r2pipe.open() blocks while r2
        # loads/parses the file, and that startup can hang on pathological
        # binaries (observed: >15 min for a small Mach-O).  In that phase the
        # r2pipe process handle does not exist yet, so _kill falls back to
        # killing radare2 descendants by pid.
        self.started = time.time()
        self.timer = threading.Timer(self.budget, self._kill)
        self.timer.daemon = True
        self.timer.start()
        try:
            self.r2 = r2pipe.open([self.path], flags=["-2"], radare2home=r2home)
        except Exception:
            self.killed = True
            raise
        if self.killed:
            process = getattr(self.r2, "process", None)
            try:
                if process is not None:
                    process.kill()
            except Exception:
                pass
        return self

    def _kill(self) -> None:
        self.killed = True
        process = getattr(self.r2, "process", None) if self.r2 is not None else None
        if process is not None:
            try:
                process.kill()
            except Exception:
                pass
        # Startup-phase fallback (and belt-and-braces when the direct kill
        # races): kill any radare2 child processes still alive.
        _kill_child_r2_processes(os.getpid())

    def cmd(self, command: str) -> str:
        if self.r2 is None or self.killed:
            return ""
        try:
            out = self.r2.cmd(command)
        except Exception:
            self.killed = True
            return ""
        if isinstance(out, (bytes, bytearray)):
            return out.decode("utf-8", "replace")
        return out or ""

    def cmdj(self, command: str) -> Any:
        text = self.cmd(command).strip()
        if not text:
            return None
        try:
            return json.loads(text)
        except ValueError:
            return try_json(text)

    def close(self) -> None:
        if self.timer is not None:
            self.timer.cancel()
            self.timer = None
        try:
            if self.r2 is not None and not self.killed:
                self.r2.quit()
        except Exception:
            pass
        self.r2 = None
        for key, value in self._saved_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        self._saved_env.clear()


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _unpacked_replacement(rep: Report) -> bool:
    upx = rep.tool_results.get("upx")
    if isinstance(upx, dict) and upx.get("unpacked_path"):
        return True
    if rep.packed and getattr(rep, "children", None):
        child = rep.children[0]
        if child.format in ("elf", "pe", "macho"):
            return True
    return False


def _is_generic(name: str) -> bool:
    return (not name) or name.startswith(_GENERIC_NAME_PREFIXES)


def _select_for_decompile(funcs: List[Dict[str, Any]], rep: Report,
                          max_functions: int) -> List[Dict[str, Any]]:
    """Application functions first (GoReSym/symbol knowledge), then the largest
    named functions from r2; imports and tiny stubs are skipped."""
    limit = max(1, int(max_functions or 1))
    selected: List[Dict[str, Any]] = []
    seen: set = set()

    def add(item: Dict[str, Any], addr: int) -> None:
        if addr and addr not in seen and len(selected) < limit:
            seen.add(addr)
            selected.append(item)

    # 1) functions we already know are application code (gosym etc.)
    for function in sorted(rep.functions, key=lambda fn: -fn.size):
        if function.name and not _is_generic(function.name):
            add({"addr": function.va, "name": function.name,
                 "size": function.size}, function.va)

    # 2) r2's own function list: entry point, then named/large functions
    entry = rep.entrypoint
    candidates: List[Tuple[int, int, int, Dict[str, Any]]] = []
    for item in funcs:
        try:
            addr = int(item.get("addr") or 0)
            size = int(item.get("size") or item.get("realsz") or 0)
        except (TypeError, ValueError):
            continue
        name = str(item.get("name") or "")
        if not addr or size < 8 or name.startswith(_IMPORT_PREFIX):
            continue
        if addr in seen:
            continue
        on_entry = 1 if entry and (addr == entry or addr <= entry < addr + size) else 0
        generic = 1 if _is_generic(name) else 0
        candidates.append((-on_entry, generic, -size, item))
    candidates.sort(key=lambda row: (row[0], row[1], row[2],
                                     row[3].get("addr", 0)))
    for row in candidates:
        add(row[3], int(row[3].get("addr") or 0))
        if len(selected) >= limit:
            break
    return selected


def _looks_like_pseudocode(code: str) -> bool:
    if not code or len(code.strip()) < 12:
        return False
    text = code.strip()
    if text.startswith(("ERROR", "WARN", "Cannot", "Invalid")):
        return False
    return "{" in text or ";" in text


def _calls_from_pdfj(session: "_R2Session", addr: int) -> List[int]:
    data = session.cmdj("pdfj @ %d" % addr)
    calls: List[int] = []
    if isinstance(data, dict):
        for op in data.get("ops") or []:
            if not isinstance(op, dict):
                continue
            if op.get("type") not in ("call", "rcall", "icall", "ucall"):
                continue
            target = op.get("jump") or op.get("ptr")
            try:
                target = int(target)
            except (TypeError, ValueError):
                continue
            if target and target not in calls:
                calls.append(target)
    return calls[:64]


def _parse_batch_funcs(text: str, marker: str) -> List[Dict[str, Any]]:
    if not text:
        return []
    start = text.find(marker + "_START")
    if start < 0:
        return []
    start = text.find("\n", start)
    end = text.find(marker + "_MID", start if start > 0 else 0)
    if end < 0:
        end = text.find(marker + "_END", start if start > 0 else 0)
    if start < 0 or end < 0:
        return []
    data = try_json(text[start:end])
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    return []


def _parse_batch_blocks(text: str, expected: int) -> Dict[int, str]:
    blocks: Dict[int, str] = {}
    lines = text.splitlines()
    idx: Optional[int] = None
    buf: List[str] = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("REVDEC_FN_BEGIN_"):
            try:
                idx = int(stripped.rsplit("_", 1)[1])
            except ValueError:
                idx = None
            buf = []
            continue
        if stripped.startswith("REVDEC_FN_END_"):
            if idx is not None:
                blocks[idx] = "\n".join(buf)
            idx = None
            buf = []
            continue
        if idx is not None:
            buf.append(line)
    return blocks


# --------------------------------------------------------- rabin2 adapters
def _imports_from_rabin2(data: Any) -> List[Import]:
    imports: List[Import] = []
    if not isinstance(data, dict):
        return imports
    for item in data.get("imports") or []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        module = str(item.get("libname") or item.get("module") or
                     item.get("lib") or "").strip()
        ordinal = item.get("ordinal")
        try:
            ordinal = int(ordinal) if ordinal not in (None, "") else None
        except (TypeError, ValueError):
            ordinal = None
        imports.append(Import(module=module, name=name, ordinal=ordinal))
    return imports


def _exports_from_rabin2(data: Any) -> List[Export]:
    exports: List[Export] = []
    if not isinstance(data, dict):
        return exports
    for item in data.get("exports") or data.get("symbols") or []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        try:
            va = int(item.get("vaddr") or item.get("paddr") or 0)
        except (TypeError, ValueError):
            va = 0
        kind = str(item.get("type") or item.get("bind") or "").lower()
        exports.append(Export(name=name, va=va, kind=kind))
    return exports


def _sections_from_rabin2(data: Any) -> List[Section]:
    sections: List[Section] = []
    if not isinstance(data, dict):
        return sections
    for item in (data.get("sections") or data.get("segments") or []):
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if not name:
            continue

        def as_int(key: str) -> int:
            try:
                return int(item.get(key) or 0)
            except (TypeError, ValueError):
                return 0

        perm = str(item.get("perm") or "")
        flags = [perm] if perm else []
        sections.append(Section(
            name=name, va=as_int("vaddr"), vsize=as_int("vsize") or as_int("size"),
            raw_offset=as_int("paddr"), raw_size=as_int("size"), flags=flags))
    return sections


def _symbol_entries_from_rabin2(data: Any,
                                ) -> List[Tuple[str, int, int, str, bool]]:
    """Normalise ``rabin2 -sj`` output to (name, va, size, kind, imported).

    rabin2 emits ``{"symbols": [...]}``; older/other builds emit a bare list.
    """
    entries: List[Tuple[str, int, int, str, bool]] = []
    if isinstance(data, dict):
        data = data.get("symbols") or data.get("exports") or []
    if not isinstance(data, list):
        return entries
    kind_map = {
        "func": "function", "function": "function", "code": "code",
        "object": "object", "data": "object", "notype": "notype",
    }
    for item in data:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or item.get("realname") or
                   item.get("flagname") or "").strip()
        if not name:
            continue
        try:
            va = int(item.get("vaddr") or item.get("paddr") or 0)
        except (TypeError, ValueError):
            va = 0
        try:
            size = int(item.get("size") or 0)
        except (TypeError, ValueError):
            size = 0
        raw_kind = str(item.get("type") or "").strip().lower()
        kind = kind_map.get(raw_kind, raw_kind or "symbol")
        imported = bool(item.get("is_imported"))
        entries.append((name, va, size, kind, imported))
    return entries


def _metadata_entries(rep: Report,
                      ) -> List[Tuple[str, int, int, str, bool]]:
    """Function candidates from symbols/exports already in the report."""
    entries: List[Tuple[str, int, int, str, bool]] = []
    seen = set()
    for sym in getattr(rep, "symbols", []) or []:
        name = str(getattr(sym, "name", "") or "")
        try:
            va = int(getattr(sym, "va", 0) or 0)
            size = int(getattr(sym, "size", 0) or 0)
        except (TypeError, ValueError):
            continue
        if not va or va in seen or not name:
            continue
        kind = str(getattr(sym, "kind", "") or "").lower() or "symbol"
        if kind in ("function", "code", "func", "text", "t") or \
                name.startswith(("_$s", "sym.", "sub_")):
            seen.add(va)
            entries.append((name, va, size,
                            "function" if kind in ("function", "code", "func")
                            else kind, False))
    for exp in getattr(rep, "exports", []) or []:
        name = str(getattr(exp, "name", "") or "")
        try:
            va = int(getattr(exp, "va", 0) or 0)
        except (TypeError, ValueError):
            continue
        if not va or va in seen or not name:
            continue
        seen.add(va)
        entries.append((name, va, 0, "function", False))
    entries.sort(key=lambda row: row[1])
    return entries


def _entries_from_report_metadata(rep: Report,
                                 ) -> List[Tuple[str, int, int, str, bool]]:
    return _metadata_entries(rep)


def _strings_from_rabin2(data: Any, limit: int) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(data, list):
        return out
    for item in data:
        if not isinstance(item, dict):
            continue
        value = item.get("string")
        if value is None:
            continue
        value = str(value)
        if not value.strip():
            continue
        try:
            offset = int(item.get("paddr") or item.get("vaddr") or 0)
        except (TypeError, ValueError):
            offset = 0
        out.append({"offset": offset, "value": value[:400], "kind": ""})
        if len(out) >= limit:
            break
    return out


BACKENDS = [R2Backend]
