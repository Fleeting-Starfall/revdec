"""Analysis pipeline: triage -> format -> unpack -> container -> analysis."""
from __future__ import annotations

import os
import time
from typing import Dict, List, Optional

from . import triage as triage_mod
from .backends import all_backends
from .backends.base import (STAGE_ANALYSIS, STAGE_CONTAINER, STAGE_FORMAT,
                            STAGE_ORDER, STAGE_UNPACK, Context, Options)
from .model import Report
from .tools import Toolchain


def initialize_report(rep: Report, tri: triage_mod.Triage) -> None:
    """Copy triage results onto the report."""
    rep.format = tri.format
    rep.subformat = tri.subformat
    rep.arch = tri.arch
    rep.bits = tri.bits
    rep.endian = tri.endian or ("little" if tri.format in
                                ("pe", "elf", "macho", "dex") else "")
    rep.machine = tri.machine
    rep.entrypoint = tri.entrypoint
    rep.image_base = tri.image_base
    rep.subsystem = tri.subsystem
    if tri.packed_hint:
        rep.packed.append(tri.packed_hint)
    for note in tri.notes:
        rep.add_finding("info", note, "", "triage")
    rep.tool_results["triage"] = tri.to_dict()


def analyze(path: str, outdir: Optional[str] = None, opts: Optional[Options] = None,
            tc: Optional[Toolchain] = None, depth: int = 0,
            parent: str = "") -> Report:
    opts = opts or Options()
    tc = tc or Toolchain()
    if not outdir:
        base = opts.outdir or os.path.join(os.getcwd(), "out")
        outdir = os.path.join(base, os.path.basename(path) or "sample")
    rep = Report.from_path(path, depth=depth, parent=parent)
    rep.tool_results["host"] = {"tools": {k: v for k, v in tc.status().items()}}
    ctx = Context(path, outdir, opts, tc, depth=depth, parent=parent)
    started = time.time()

    # ---------------------------------------------------------------- triage
    try:
        tri = triage_mod.detect(path)
        initialize_report(rep, tri)
        ctx.emit(f"triage: format={rep.format} subformat={rep.subformat or '-'} "
                 f"arch={rep.arch or '-'}/{rep.bits or '-'}")
        try:
            from .budget import plan_for as _plan_for
            ctx.plan = _plan_for(rep, opts, tc)
            ctx.installer = bool(
                rep.format == "pe"
                and any(m in ("NSIS", "Inno Setup", "InstallShield", "MSI")
                        for m in map(str, rep.packed)))
        except Exception:
            ctx.plan = {}
            ctx.installer = False
    except Exception as exc:  # pragma: no cover - defensive
        rep.error("triage", f"{type(exc).__name__}: {exc}")

    # -------------------------------------------------------------- backends
    backends = all_backends(tc)
    for stage in STAGE_ORDER:
        if stage == STAGE_UNPACK and not opts.unpack:
            continue
        if stage == STAGE_CONTAINER and not opts.extract:
            continue
        for backend in sorted(backends.get(stage, []), key=lambda b: b.priority):
            if not backend.supports(rep):
                continue
            if not backend.available():
                rep.tool_results.setdefault("skipped", {})[backend.name] = (
                    backend.unavailable_reason() or "unavailable")
                continue
            step = time.time()
            ctx.emit(f"backend {backend.name} ({stage})")
            try:
                backend.apply(rep, ctx)
            except Exception as exc:  # keep going: one bad backend != failure
                rep.error(backend.name, f"{type(exc).__name__}: {exc}")
                ctx.emit(f"backend {backend.name} failed: {exc}")
            finally:
                rep.tool_results.setdefault("timings", {})[backend.name] = round(
                    time.time() - step, 3)

    _finalize(rep, ctx)
    rep.elapsed = time.time() - started
    return rep


def analyze_triage(path: str, tc: Optional[Toolchain] = None) -> triage_mod.Triage:
    """Lightweight front-end used by ``revdec triage``."""
    return triage_mod.detect(path)


_SYNTHETIC = ("sub_", "fcn.", "FUN_", "sym.imp.", "loc.", "unk.", "entry0",
              "fcn.", "sym.", "imp.")
_DECOMPILER_RANK = {"ghidra": 3, "radare2:pdc": 1, "": 0}


def _name_score(name: str) -> int:
    if not name:
        return 0
    if name.lower().startswith(_SYNTHETIC):
        return 0
    if "." in name:          # Go / ObjC / namespaced symbols
        return 3
    return 2


def _merge_functions(rep: Report) -> None:
    """Several backends may report the same function; merge instead of duplicating."""
    merged = {}
    order = []
    for fn in rep.functions:
        key = fn.va if fn.va else ("name", fn.name)
        cur = merged.get(key)
        if cur is None:
            merged[key] = fn
            order.append(key)
            continue
        if _name_score(fn.name) > _name_score(cur.name):
            cur.name = fn.name
        if len(fn.decompiled or "") > len(cur.decompiled or ""):
            cur.decompiled = fn.decompiled
            cur.decompiler = fn.decompiler
        elif fn.decompiled and not cur.decompiler:
            cur.decompiled = fn.decompiled
            cur.decompiler = fn.decompiler
        if fn.n_instr > cur.n_instr:
            cur.n_instr = fn.n_instr
        if fn.size > cur.size:
            cur.size = fn.size
        for call in fn.calls:
            if call not in cur.calls:
                cur.calls.append(call)
    rep.functions = [merged[k] for k in order]
    rep.functions.sort(key=lambda f: f.va)


def _dedupe_findings(rep: Report) -> None:
    """Collapse duplicate findings coming from several backends."""
    merged = {}
    order = []
    for finding in rep.findings:
        key = (finding.level, finding.title)
        cur = merged.get(key)
        if cur is None:
            merged[key] = finding
            order.append(key)
            continue
        if finding.detail and finding.detail not in cur.detail:
            cur.detail = (cur.detail + "; " + finding.detail)[:1200]
        if finding.source not in cur.source:
            cur.source = (cur.source + "," + finding.source).strip(",")
    rep.findings = [merged[k] for k in order]


def _dedupe(rep: Report) -> None:
    seen_imports = set()
    imports = []
    for imp in rep.imports:
        key = (imp.module, imp.name, imp.ordinal)
        if key in seen_imports:
            continue
        seen_imports.add(key)
        imports.append(imp)
    rep.imports = imports

    seen_strings = set()
    strings = []
    for entry in rep.strings:
        value = entry.get("value", "")
        if value in seen_strings:
            continue
        seen_strings.add(value)
        strings.append(entry)
    rep.strings = strings

    seen_exports = set()
    exports = []
    for exp in rep.exports:
        key = (exp.name, exp.va)
        if key in seen_exports:
            continue
        seen_exports.add(key)
        exports.append(exp)
    rep.exports = exports

    seen_sections = set()
    sections = []
    for sec in rep.sections:
        key = (sec.name, sec.va, sec.raw_offset)
        if key in seen_sections:
            continue
        seen_sections.add(key)
        sections.append(sec)
    rep.sections = sections

    seen_artifacts = set()
    artifacts = []
    for art in rep.artifacts:
        if art.path in seen_artifacts:
            continue
        seen_artifacts.add(art.path)
        artifacts.append(art)
    rep.artifacts = artifacts


def _finalize(rep: Report, ctx: Context) -> None:
    _merge_functions(rep)
    _dedupe(rep)
    _dedupe_findings(rep)
    # v1.1: aggregate a risk score (0-100) for operators / CI gates
    try:
        from .risk import score_report
        rep.tool_results["risk"] = score_report(rep)
    except Exception as exc:
        rep.tool_results["risk"] = {"error": f"{type(exc).__name__}: {exc}"}
    # v1.0: adaptive budget - trim report collections so huge binaries stay
    # bounded, and record the plan for operators/CI.
    try:
        from .budget import apply as _apply_budget, describe as _describe, plan_for as _plan_for
        plan = _plan_for(rep, ctx.opts, ctx.tc)
        rep.tool_results["budget"] = _describe(plan)
        _apply_budget(rep, plan)
    except Exception as exc:  # never let budgeting break analysis
        rep.tool_results["budget"] = {"error": f"{type(exc).__name__}: {exc}"}
    executable = rep.format in ("pe", "elf", "macho", "dex", "unknown")
    if (not rep.functions and executable
            and "dotnet" not in (rep.subformat or "")):
        rep.add_finding("info", "no functions recovered",
                        "No analysis backend found functions (stripped or "
                        "unsupported format).", "pipeline")
    if not rep.imports and rep.format in ("pe", "elf", "macho"):
        rep.add_finding("notice", "no imports recovered",
                        "Static imports are empty; the binary may be packed, "
                        "stripped, or statically linked.", "pipeline")
    if ctx.log:
        rep.tool_results["log"] = ctx.log
