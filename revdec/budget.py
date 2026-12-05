"""Adaptive execution budget for real-world binaries.

revdec must stay useful on multi-hundred-megabyte production binaries
(Chrome Framework ~513 MiB, Electron Framework ~160 MiB, WeChat Installer,
...) where an unconditional ``r2 aaa`` / Ghidra auto-analysis would blow the
time budget (minutes to hours) or the memory budget (Ghidra's JVM on a
500 MiB Mach-O).

This module turns cheap, observable facts about the current object -- file
size, container format, symbol/section counts already recovered by earlier
stages, the user profile, tool availability and available RAM -- into one
plain dictionary that the analysis backends consume::

    from ..budget import plan_for, describe

    plan = plan_for(rep, ctx.opts, ctx.tc)
    if plan["r2_mode"] == "symbols":
        ...  # rabin2 metadata/imports/symbols/strings only, no r2 analysis
    ...
    rep.tool_results["budget"] = describe(plan)

``plan_for`` is pure and deterministic (no wall-clock, no measurements of the
target): the same report+options produce the same plan on every run.  It never
raises: unknown/missing attributes fall back to conservative defaults.

Size classes (``size_class``):

==========  =================  ============================================
class       file size          default behaviour
==========  =================  ============================================
small       < 5 MiB            current (v0.3) behaviour
medium      5 - 40 MiB         fast: aac only, no Ghidra; balanced: auto
large       40 - 150 MiB       fast/balanced: aac only; Ghidra only tiny
huge        > 150 MiB          fast/balanced: symbols only, never Ghidra
==========  =================  ============================================

``apply(rep, plan)`` trims the report collections (functions/strings/imports/
symbols/exports/sections) to the planned caps so the JSON stays bounded.  It
is intended to be called once at the very end of the pipeline (finalize), not
between analysis backends.
"""
from __future__ import annotations

import os
from typing import Any, Dict, Iterable, List, Optional, Sequence

MIB = 1024 * 1024
KIB = 1024

#: size thresholds in bytes (MiB * 1024 * 1024)
SMALL_MAX = 5 * MIB
MEDIUM_MAX = 40 * MIB
LARGE_MAX = 150 * MIB
#: > this is "off the charts" (fat multi-arch binaries, installers): even a
#: *deep* profile is forced onto the symbol/import/string fast path.
ABSOLUTE_MAX = 1024 * MIB

SIZE_SMALL = "small"
SIZE_MEDIUM = "medium"
SIZE_LARGE = "large"
SIZE_HUGE = "huge"

PROFILES = ("fast", "balanced", "deep")

#: Backends that never make sense on huge objects (kept for documentation /
#: report rendering); consumed from the plan below.
_R2_MODES = ("full", "fast", "symbols", "off")


# --------------------------------------------------------------------------
# observation helpers
# --------------------------------------------------------------------------
def available_ram_gb() -> float:
    """Best-effort total physical RAM in GiB (0.0 when unknown).

    ``psutil`` is optional; ``os.sysconf`` is the dependency-free fallback
    (supported on macOS and Linux).
    """
    try:  # preferred: honours cgroups etc.
        import psutil  # type: ignore

        return round(psutil.virtual_memory().total / (1024.0 ** 3), 2)
    except Exception:
        pass
    try:
        pages = os.sysconf("SC_PHYS_PAGES")
        page_size = os.sysconf("SC_PAGE_SIZE")
        if pages > 0 and page_size > 0:
            return round((pages * page_size) / (1024.0 ** 3), 2)
    except (AttributeError, ValueError, OSError):
        pass
    return 0.0


def classify_size(size: int) -> str:
    """Map a byte size to a budget size class."""
    try:
        size = int(size or 0)
    except (TypeError, ValueError):
        size = 0
    if size < SMALL_MAX:
        return SIZE_SMALL
    if size < MEDIUM_MAX:
        return SIZE_MEDIUM
    if size < LARGE_MAX:
        return SIZE_LARGE
    return SIZE_HUGE


def _tool_available(tc: Any, name: str) -> bool:
    if tc is None:
        return False
    try:
        return bool(tc.has(name))
    except Exception:
        return False


def _get(obj: Any, name: str, default: Any = None) -> Any:
    try:
        return getattr(obj, name, default)
    except Exception:
        return default


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def estimate_functions(rep: Any) -> int:
    """Estimate how many functions the binary contains, from what is known.

    Everything here was produced by earlier (cheap) stages: symbol tables,
    Go ``pclntab`` recovery, exports.  Never launches a tool.
    """
    candidates: List[int] = []
    try:
        candidates.append(len(_get(rep, "functions", []) or []))
        symbols = _get(rep, "symbols", []) or []
        candidates.append(len(symbols))
        # function-like symbols are a better signal than all symbols
        func_like = 0
        for sym in symbols:
            kind = str(_get(sym, "kind", "") or "").lower()
            name = str(_get(sym, "name", "") or "")
            if kind in ("function", "code", "func", "text", "t") or name.startswith(("_$s", "sub_", "FUN_")):
                func_like += 1
        candidates.append(func_like)
        candidates.append(len(_get(rep, "exports", []) or []))
        tool_results = _get(rep, "tool_results", {}) or {}
        go = tool_results.get("go")
        if isinstance(go, dict):
            candidates.append(_int(go.get("user_functions")) +
                              _int(go.get("std_functions")))
        go_any = tool_results.get("gore") or tool_results.get("gosym")
        if isinstance(go_any, dict):
            candidates.append(_int(go_any.get("functions")) +
                              _int(go_any.get("user_functions")))
        for key in ("macho", "lief", "elftools", "pefile"):
            summary = tool_results.get(key)
            if isinstance(summary, dict):
                for field in ("symbols", "n_symbols", "functions",
                              "n_functions", "function_count"):
                    candidates.append(_int(summary.get(field)))
    except Exception:
        pass
    return max(candidates or [0])


def _is_go_binary(rep: Any) -> bool:
    compiler = str(_get(rep, "compiler", "") or "")
    if compiler.startswith("go"):
        return True
    tool_results = _get(rep, "tool_results", {}) or {}
    return bool(tool_results.get("go"))


# --------------------------------------------------------------------------
# budget tables
#
# Every profile row is a dict with the tunables for one (size_class, profile)
# pair.  ``timeout`` values are wall-clock seconds for the *whole* r2 backend
# phase (analysis + rabin2 supplement + pdc), not per command.
# --------------------------------------------------------------------------
_BUDGETS: Dict[str, Dict[str, Dict[str, Any]]] = {
    SIZE_SMALL: {
        "fast": dict(r2_mode="fast", r2_timeout=60.0, ghidra=False,
                     ghidra_timeout=0.0, max_functions=8, max_strings=300,
                     max_imports=4000, max_functions_total=5000,
                     max_symbols=5000, max_exports=4000, max_sections=256,
                     r2_aflj_limit=20000, max_pdc=8),
        "balanced": dict(r2_mode="full", r2_timeout=240.0, ghidra=None,
                         ghidra_timeout=240.0, max_functions=25,
                         max_strings=800, max_imports=8000,
                         max_functions_total=20000, max_symbols=5000,
                         max_exports=4000, max_sections=256,
                         r2_aflj_limit=20000, max_pdc=25),
        "deep": dict(r2_mode="full", r2_timeout=900.0, ghidra=True,
                     ghidra_timeout=300.0, max_functions=120,
                     max_strings=2000, max_imports=8000,
                     max_functions_total=50000, max_symbols=8000,
                     max_exports=4000, max_sections=256,
                     r2_aflj_limit=20000, max_pdc=120),
    },
    SIZE_MEDIUM: {
        "fast": dict(r2_mode="symbols", r2_timeout=30.0, ghidra=False,
                     ghidra_timeout=0.0, max_functions=8, max_strings=150,
                     max_imports=1500, max_functions_total=5000,
                     max_symbols=4000, max_exports=2500, max_sections=256,
                     r2_aflj_limit=15000, max_pdc=8),
        "balanced": dict(r2_mode="full", r2_timeout=180.0, ghidra=None,
                         ghidra_timeout=180.0, max_functions=25,
                         max_strings=500, max_imports=3000,
                         max_functions_total=15000, max_symbols=5000,
                         max_exports=3000, max_sections=256,
                         r2_aflj_limit=20000, max_pdc=25),
        "deep": dict(r2_mode="full", r2_timeout=600.0, ghidra=True,
                     ghidra_timeout=300.0, max_functions=80,
                     max_strings=1200, max_imports=6000,
                     max_functions_total=40000, max_symbols=8000,
                     max_exports=4000, max_sections=256,
                     r2_aflj_limit=20000, max_pdc=80),
    },
    SIZE_LARGE: {
        "fast": dict(r2_mode="symbols", r2_timeout=30.0, ghidra=False,
                     ghidra_timeout=0.0, max_functions=5, max_strings=150,
                     max_imports=1000, max_functions_total=4000,
                     max_symbols=3000, max_exports=1500, max_sections=128,
                     r2_aflj_limit=8000, max_pdc=5),
        "balanced": dict(r2_mode="fast", r2_timeout=120.0, ghidra=None,
                         ghidra_timeout=120.0, max_functions=10,
                         max_strings=300, max_imports=1500,
                         max_functions_total=6000, max_symbols=3000,
                         max_exports=1500, max_sections=128,
                         r2_aflj_limit=8000, max_pdc=10),
        "deep": dict(r2_mode="full", r2_timeout=420.0, ghidra=True,
                     ghidra_timeout=300.0, max_functions=40,
                     max_strings=800, max_imports=4000,
                     max_functions_total=30000, max_symbols=8000,
                     max_exports=3000, max_sections=256,
                     r2_aflj_limit=15000, max_pdc=40),
    },
    SIZE_HUGE: {
        "fast": dict(r2_mode="symbols", r2_timeout=45.0, ghidra=False,
                     ghidra_timeout=0.0, max_functions=3, max_strings=100,
                     max_imports=200, max_functions_total=2000,
                     max_symbols=2000, max_exports=500, max_sections=64,
                     r2_aflj_limit=2000, max_pdc=3),
        "balanced": dict(r2_mode="symbols", r2_timeout=90.0, ghidra=False,
                         ghidra_timeout=0.0, max_functions=8, max_strings=150,
                         max_imports=500, max_functions_total=2000,
                         max_symbols=2000, max_exports=500, max_sections=64,
                         r2_aflj_limit=2000, max_pdc=8),
        "deep": dict(r2_mode="fast", r2_timeout=300.0, ghidra=None,
                     ghidra_timeout=300.0, max_functions=20,
                     max_strings=500, max_imports=2000,
                     max_functions_total=20000, max_symbols=4000,
                     max_exports=1000, max_sections=128,
                     r2_aflj_limit=10000, max_pdc=20),
    },
}

#: ``--all-functions`` cannot be honoured beyond this per class.
_ALL_FUNCTION_CAPS = {
    SIZE_SMALL: 500, SIZE_MEDIUM: 200, SIZE_LARGE: 80, SIZE_HUGE: 20,
}
#: report-list cap used when the caller did not set ``max_functions_total``
_FUNCTION_TOTAL_CAPS = {
    SIZE_SMALL: 20000, SIZE_MEDIUM: 10000, SIZE_LARGE: 5000, SIZE_HUGE: 2000,
}
#: how many *candidates* r2 aflj may contribute on top of existing functions
#: (the merge loop itself is bounded by ``r2_aflj_limit``)
_R2_MODES_DOWNGRADE = {"full": "fast", "fast": "symbols", "symbols": "symbols"}


def _apply_low_ram(plan: Dict[str, Any], ram_gb: float, notes: List[str]) -> None:
    """Downgrade analysis aggressiveness on memory-constrained hosts."""
    if ram_gb <= 0:
        notes.append("RAM unknown; using profile defaults")
        return
    notes.append(f"RAM {ram_gb:.1f} GiB")
    if ram_gb < 8 and plan["r2_mode"] in ("full", "fast"):
        plan["r2_mode"] = _R2_MODES_DOWNGRADE[plan["r2_mode"]]
        plan["max_functions"] = min(plan["max_functions"], 10)
        notes.append("low RAM (<8 GiB): r2 analysis downgraded, "
                     "decompile cap reduced")
    if ram_gb < 4:
        plan["r2_mode"] = "symbols"
        plan["ghidra"] = False
        plan["ghidra_timeout"] = 0.0
        plan["max_functions"] = min(plan["max_functions"], 5)
        plan["max_functions_total"] = min(plan["max_functions_total"], 2000)
        notes.append("very low RAM (<4 GiB): symbols-only, Ghidra disabled")
    if ram_gb < 2:
        plan["r2_mode"] = "symbols"
        plan["max_functions"] = min(plan["max_functions"], 1)
        plan["max_functions_total"] = min(plan["max_functions_total"], 500)


# --------------------------------------------------------------------------
# public API
# --------------------------------------------------------------------------
def plan_for(rep: Any, opts: Any, tc: Any = None) -> Dict[str, Any]:
    """Return the adaptive budget for the object represented by ``rep``.

    Parameters
    ----------
    rep : revdec.model.Report
        Report of the current object; earlier stages may already have filled
        ``symbols``/``sections``/``tool_results`` (used for estimates only).
    opts : revdec.backends.base.Options
        User options (``profile``, ``timeout``, ``max_functions``, ``deep``,
        ``max_functions_total``, ``strings_limit``, ``decompile`` ...).
    tc : revdec.tools.Toolchain, optional
        Used only to know whether r2/rabin2/Ghidra are installed.

    Returns
    -------
    dict
        ``size_class``, ``r2_mode`` (``full``/``fast``/``symbols``/``off``),
        ``r2_timeout``, ``ghidra``, ``ghidra_timeout``, ``max_functions``,
        ``max_strings``, ``max_imports``, ``max_functions_total`` plus
        secondary caps and human-readable ``notes``.
    """
    notes: List[str] = []
    size = _int(_get(rep, "size", 0))
    profile = str(_get(opts, "profile", "balanced") or "balanced").lower()
    if profile not in PROFILES:
        notes.append(f"unknown profile {profile!r}; using 'balanced'")
        profile = "balanced"
    fmt = str(_get(rep, "format", "") or "")

    # ---- base row ------------------------------------------------------
    cls = classify_size(size)
    row = dict(_BUDGETS[cls][profile])
    plan: Dict[str, Any] = dict(row)
    plan.update({
        "size_class": cls,
        "profile": profile,
        "size": size,
        "size_mib": round(size / MIB, 2),
        "format": fmt,
        "notes": notes,
    })
    notes.append(f"{cls} object ({plan['size_mib']:.1f} MiB), profile {profile}")

    # ---- user caps -----------------------------------------------------
    requested_functions = _int(_get(opts, "max_functions", 0))
    all_functions = bool(_get(opts, "all_functions", False))
    if all_functions:
        plan["max_functions"] = _ALL_FUNCTION_CAPS[cls]
        notes.append(f"--all-functions capped to {plan['max_functions']} "
                     f"decompilations for a {cls} object")
    elif requested_functions > 0:
        plan["max_functions"] = min(requested_functions, plan["max_functions"])
    else:
        notes.append(f"max_functions unlimited -> class cap "
                     f"{plan['max_functions']}")
    plan["max_pdc"] = min(int(plan.get("max_pdc", plan["max_functions"])),
                          plan["max_functions"])

    requested_total = _int(_get(opts, "max_functions_total", 0))
    if requested_total > 0:
        plan["max_functions_total"] = min(
            requested_total, _FUNCTION_TOTAL_CAPS[cls])
    else:
        plan["max_functions_total"] = _FUNCTION_TOTAL_CAPS[cls]
    plan["max_functions_total"] = max(1, plan["max_functions_total"])

    requested_strings = _int(_get(opts, "strings_limit", 0))
    if requested_strings > 0:
        plan["max_strings"] = min(requested_strings, plan["max_strings"])
    plan["max_strings"] = max(1, plan["max_strings"])

    # ---- total time budget ---------------------------------------------
    try:
        user_timeout = float(_get(opts, "timeout", 0) or 0)
    except (TypeError, ValueError):
        user_timeout = 0.0
    if user_timeout > 0:
        plan["r2_timeout"] = max(10.0, min(user_timeout, plan["r2_timeout"]))
    plan["r2_timeout"] = round(float(plan["r2_timeout"]), 1)

    # ---- tool availability --------------------------------------------
    has_r2 = _tool_available(tc, "r2")
    has_rabin2 = _tool_available(tc, "rabin2")
    has_ghidra = _tool_available(tc, "ghidra")
    if tc is None:
        # Standalone planning (tests, embedders): assume the normal toolchain
        # so the plan reflects the object, not the caller's missing Toolchain.
        has_r2 = has_rabin2 = has_ghidra = True
        notes.append("toolchain unknown; assuming r2/rabin2/ghidra installed")
    if not has_r2 and not has_rabin2:
        if plan["r2_mode"] != "off":
            notes.append("neither r2 nor rabin2 available; radare2 backend "
                         "will be limited to python fallbacks")
        plan["r2_mode"] = "off"
    elif not has_r2 and plan["r2_mode"] != "symbols":
        notes.append("r2 missing but rabin2 present: symbols-only path")
        plan["r2_mode"] = "symbols"
    if tc is not None and not has_rabin2 and has_r2:
        notes.append("rabin2 missing: imports/strings supplement unavailable")

    # ---- estimated size in functions ----------------------------------
    estimated = estimate_functions(rep)
    plan["estimated_functions"] = estimated
    if estimated > 50000 and plan["r2_mode"] != "symbols" and profile != "deep":
        plan["r2_mode"] = "symbols"
        notes.append(f"~{estimated} known functions: symbols-only path")
    # ---- fast profile: symbol/metadata path for everything that is not tiny.
    # Measured (real WeChat payload): `aac` on 6-100 MiB PEs costs 30-70 s and
    # often recovers nothing; symbol tables + funcbounds already give a better
    # function inventory in milliseconds.
    if profile == "fast" and cls != SIZE_SMALL and plan["r2_mode"] != "symbols":
        plan["r2_mode"] = "symbols"
        notes.append("fast profile: symbols-only (no r2 analysis above 5 MiB)")

    # ---- function inventory already known (funcbounds .pdata / large symbol
    #      table): r2 analysis adds little, so balanced skips it as well.
    funcbounds = (getattr(rep, "tool_results", {}) or {}).get("funcbounds")
    inventory = 0
    if isinstance(funcbounds, dict):
        inventory = _int(funcbounds.get("total")) or _int(funcbounds.get("added"))
    inventory = max(inventory, len(_get(rep, "functions", []) or []))
    plan["inventory_functions"] = inventory
    if (profile == "balanced" and cls in (SIZE_MEDIUM, SIZE_LARGE)
            and inventory >= 1000 and plan["r2_mode"] in ("full", "fast")):
        plan["r2_mode"] = "symbols"
        notes.append(f"function inventory already known ({inventory} functions "
                     f"from container metadata): r2 analysis skipped")

    if plan["r2_mode"] == "symbols" and profile in ("fast", "balanced"):
        notes.append(f"{cls} object: symbols-only r2 path (metadata/imports/"
                     f"symbols/strings, no r2 analysis; use --deep to attempt "
                     f"analysis with a hard cap)")
    if size > ABSOLUTE_MAX:
        plan["r2_mode"] = "symbols"
        plan["max_functions"] = min(plan["max_functions"], 2)
        plan["max_pdc"] = min(plan["max_pdc"], 2)
        plan["max_functions_total"] = min(plan["max_functions_total"], 1000)
        notes.append(f"object > 1 GiB: absolute size guard, symbols-only")
    if fmt in ("unknown", "raw", ""):
        plan["r2_mode"] = "symbols" if size > MEDIUM_MAX else plan["r2_mode"]

    # ---- Ghidra decision ----------------------------------------------
    requested_decompile = str(_get(opts, "decompile", "auto") or "auto").lower()
    deep = bool(_get(opts, "deep", False)) or profile == "deep"
    ghidra_flag = plan.get("ghidra")
    ghidra_allowed = False
    ghidra_reason = ""
    if requested_decompile in ("none", "r2"):
        ghidra_reason = f"--decompile {requested_decompile}"
    elif not has_ghidra:
        ghidra_reason = "Ghidra headless not available"
    elif requested_decompile == "ghidra" and profile == "fast":
        ghidra_reason = ("fast profile never runs Ghidra (use --profile "
                         "balanced or deep)")
    elif requested_decompile == "ghidra":
        # explicit user request bypasses the auto-skip, but hard caps remain
        ghidra_allowed = True
        ghidra_reason = "explicit --decompile ghidra override"
        if cls == SIZE_HUGE and size > ABSOLUTE_MAX:
            notes.append("explicit Ghidra on >1 GiB object: bounded by hard "
                         "timeout, expect partial/failed analysis")
    elif cls == SIZE_HUGE and size > 300 * MIB and requested_decompile == "auto":
        ghidra_reason = (f"huge object ({plan['size_mib']:.0f} MiB): automatic "
                         f"Ghidra would exceed the time budget")
    elif ghidra_flag is False:
        ghidra_reason = f"profile {profile}: Ghidra disabled for {cls} objects"
    elif ghidra_flag is None:
        if deep:
            ghidra_allowed = True
            ghidra_reason = "deep profile"
        elif cls == SIZE_SMALL:
            ghidra_allowed = True
            ghidra_reason = "small object: auto (current behaviour)"
        elif cls == SIZE_MEDIUM:
            if size < 25 * MIB and estimated <= 3000:
                ghidra_allowed = True
                ghidra_reason = "medium object small enough for Ghidra"
            else:
                ghidra_reason = ("medium object too large/too many functions "
                                 "for automatic Ghidra")
        elif cls == SIZE_LARGE:
            if size < 60 * MIB and estimated <= 2000:
                ghidra_allowed = True
                ghidra_reason = "large object within Ghidra guard"
            else:
                ghidra_reason = ("large object exceeds automatic Ghidra guard "
                                 "(<60 MiB and <=2000 functions)")
        else:
            ghidra_reason = f"profile {profile}: Ghidra disabled for {cls} objects"
    else:  # explicit True in the table
        ghidra_allowed = True
        ghidra_reason = "budget table allows Ghidra"

    # keep the historical Go guard: huge Go binaries are Ghidra poison
    if ghidra_allowed and requested_decompile != "ghidra" and _is_go_binary(rep) \
            and size > 6 * MIB:
        ghidra_allowed = False
        ghidra_reason = "large Go binary (Ghidra auto-analysis too slow)"

    plan["ghidra"] = bool(ghidra_allowed)
    plan["ghidra_reason"] = ghidra_reason
    if ghidra_allowed:
        try:
            ghidra_cap = float(plan.get("ghidra_timeout", 0) or 0)
        except (TypeError, ValueError):
            ghidra_cap = 0.0
        if ghidra_cap <= 0:
            ghidra_cap = 120.0
        if user_timeout > 0:
            ghidra_cap = min(ghidra_cap, user_timeout)
        plan["ghidra_timeout"] = round(max(30.0, min(300.0, ghidra_cap)), 1)
        notes.append(f"Ghidra enabled ({ghidra_reason})")
    else:
        plan["ghidra_timeout"] = 0.0
        notes.append(f"Ghidra disabled ({ghidra_reason})")

    # ---- pdc / decompilation ------------------------------------------
    plan["pdc"] = bool(
        plan["r2_mode"] in ("full", "fast")
        and str(_get(opts, "decompile", "auto") or "auto").lower() in ("auto", "r2")
        and plan["max_functions"] > 0
    )
    if plan["r2_mode"] == "symbols":
        plan["pdc"] = False

    # ---- memory / size sanity -----------------------------------------
    plan["ram_gb"] = available_ram_gb()
    _apply_low_ram(plan, plan["ram_gb"], notes)

    # ---- final consistency --------------------------------------------
    plan["max_functions"] = max(0, int(plan["max_functions"]))
    plan["max_pdc"] = max(0, min(int(plan["max_pdc"]),
                                 int(plan["max_functions"])))
    if plan["r2_mode"] not in ("full", "fast"):
        plan["pdc"] = False
    if plan["r2_mode"] == "symbols":
        # metadata/strings only: no analysis to wait for
        plan["r2_timeout"] = min(plan["r2_timeout"], 60.0)
    plan["r2_timeout"] = round(float(plan["r2_timeout"]), 1)
    plan["r2_aflj_limit"] = max(1, int(plan.get("r2_aflj_limit", 20000)))
    plan["budget_note"] = "; ".join(notes)
    return plan


def describe(budget: Dict[str, Any]) -> Dict[str, Any]:
    """Compact, JSON-safe view of a budget for ``tool_results``."""
    keys = (
        "size_class", "profile", "size_mib", "r2_mode", "r2_timeout",
        "ghidra", "ghidra_timeout", "ghidra_reason", "pdc",
        "max_functions", "max_pdc", "max_functions_total", "max_strings",
        "max_imports", "max_symbols", "max_exports", "max_sections",
        "r2_aflj_limit", "estimated_functions", "ram_gb", "budget_note",
    )
    out: Dict[str, Any] = {}
    for key in keys:
        if key in budget:
            value = budget[key]
            if isinstance(value, float):
                value = round(value, 1)
            out[key] = value
    return out


def caps(plan: Dict[str, Any]) -> Dict[str, int]:
    """Return only the report-list caps (helper for :func:`apply`)."""
    return {
        "functions": max(0, _int(plan.get("max_functions_total"))),
        "strings": max(0, _int(plan.get("max_strings"))),
        "imports": max(0, _int(plan.get("max_imports"))),
        "symbols": max(0, _int(plan.get("max_symbols"))),
        "exports": max(0, _int(plan.get("max_exports"))),
        "sections": max(0, _int(plan.get("max_sections"))),
    }


def _function_priority(fn: Any) -> tuple:
    """Sort key: decompiled first, then larger, then lower address."""
    return (
        0 if str(_get(fn, "decompiled", "") or "") else 1,
        -int(_get(fn, "size", 0) or 0),
        int(_get(fn, "va", 0) or 0),
    )


def _trim_functions(functions: Sequence[Any], limit: int,
                    entrypoint: Optional[int]) -> List[Any]:
    """Keep decompiled + entry + largest functions up to ``limit``.

    Deterministic (no dict/set iteration order) and always keeps the entry
    function when one is known.
    """
    functions = list(functions)
    if limit <= 0 or len(functions) <= limit:
        return functions
    chosen: List[Any] = []
    chosen_ids = set()

    def take(fn: Any) -> None:
        if len(chosen) < limit and id(fn) not in chosen_ids:
            chosen.append(fn)
            chosen_ids.add(id(fn))

    entry_addr = _int(entrypoint, 0)
    if entry_addr:
        for fn in functions:
            va = _int(_get(fn, "va", 0))
            size = _int(_get(fn, "size", 0))
            if va == entry_addr or (va <= entry_addr < va + max(1, size)):
                take(fn)
                break
    decompiled = [fn for fn in functions
                  if str(_get(fn, "decompiled", "") or "")]
    for fn in sorted(decompiled, key=_function_priority):
        take(fn)
    for fn in sorted(functions, key=_function_priority):
        take(fn)
    # deterministic report order, matching pipeline._merge_functions
    chosen.sort(key=lambda fn: _int(_get(fn, "va", 0)))
    return chosen


def _trim_tail(items: Iterable[Any], limit: int) -> List[Any]:
    items = list(items)
    if limit <= 0 or len(items) <= limit:
        return items
    return items[:limit]


def apply(rep: Any, plan: Dict[str, Any]) -> Dict[str, Any]:
    """Trim report collections to the planned caps, in place.

    Call **once**, at the end of the pipeline (after every backend ran): other
    backends still see the full collections.  Returns a dict of removed counts
    (``{"functions": n, "strings": n, ...}``) when something was trimmed and
    ``{}`` otherwise; the plan itself is recorded in ``tool_results["budget"]``.

    Trimming is deterministic: report order of the surviving entries is
    stable, so two runs on the same input produce the same JSON.
    """
    limits = caps(plan)
    removed: Dict[str, int] = {}

    try:
        rep.tool_results.setdefault("budget", describe(plan))
    except Exception:
        pass

    try:
        functions = list(_get(rep, "functions", []) or [])
        trimmed = _trim_functions(functions, limits["functions"],
                                  _get(rep, "entrypoint"))
        if len(trimmed) != len(functions):
            removed["functions"] = len(functions) - len(trimmed)
            rep.functions = trimmed
    except Exception:
        pass

    for field, limit_key in (("strings", "strings"), ("imports", "imports"),
                             ("symbols", "symbols"), ("exports", "exports"),
                             ("sections", "sections")):
        try:
            items = list(_get(rep, field, []) or [])
            limit = limits[limit_key]
            if field == "sections":
                limit = max(limit, 1)
            trimmed = _trim_tail(items, limit)
            if len(trimmed) != len(items):
                removed[field] = len(items) - len(trimmed)
                setattr(rep, field, trimmed)
        except Exception:
            continue

    if removed:
        try:
            rep.tool_results.setdefault("budget", describe(plan))
            rep.tool_results["budget"]["trimmed"] = dict(removed)
        except Exception:
            pass
    return removed
