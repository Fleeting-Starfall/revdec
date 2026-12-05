"""Ghidra headless decompiler backend (stage ``analysis``).

Runs a Ghidra Java script (``revdec/ghidra_scripts/DecompileAll.java``) through
``analyzeHeadless``: Ghidra imports the binary, analyzes it and the script uses
``DecompInterface`` with the ``decompile`` simplification style to emit real
C-like function bodies as JSON.  The JSON is merged into ``rep.functions``
(``decompiler="ghidra"``), overriding the cheaper ``radare2:pdc`` output when
both ran.

Environment notes:
  * Ghidra 12.2 needs a JDK 25+ runtime; the vendored ``tools/jdk`` may be
    older, so a suitable JDK is searched for explicitly (``REVDEC_JAVA_HOME``,
    ``JAVA_HOME``, ``tools/jdk/*``, system JVM dirs).
  * Ghidra writes settings/cache/project data below ``$HOME``; those locations
    are redirected into the analysis work directory through
    ``JAVA_TOOL_OPTIONS`` so the run stays inside the output tree.

Budget integration (v1.0): the backend asks :mod:`revdec.budget` whether a
Ghidra run is affordable for the current object.  When the planner says no,
the backend records ``tool_results["ghidra"] = {"skipped": true, "reason":
...}`` plus a notice finding -- it does **not** raise an error.  The
decompiler is then bounded by hard caps: at most ``budget.max_functions``
function bodies, ``-analysisTimeoutPerFile`` clamped to
``min(budget.ghidra_timeout, 300)`` seconds and a process wall clock of
``ghidra_timeout + 120`` seconds.  An explicit ``--decompile ghidra`` bypasses
the auto-skip (the user asked for it) but still uses those hard caps.
"""
from __future__ import annotations

import glob
import json
import os
import time
from typing import Any, Dict, List, Optional

from .. import budget as budget_mod
from ..model import Function, Report
from ..util import decode, truncate
from .base import STAGE_ANALYSIS, Backend, Context

_SCRIPT_NAME = "DecompileAll.java"
_SCRIPT_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ghidra_scripts")
_DEFAULT_REQUIRED_JAVA = 25
_JAVA_CACHE: Dict[str, int] = {}
_MIN_JDK_BY_GHIDRA: Dict[str, int] = {}
_CODE_LIMIT = 60000


def _target(rep: Report) -> str:
    try:
        from ..macho_slice import analysis_target
        return analysis_target(rep)
    except Exception:
        return rep.path


class GhidraBackend(Backend):
    name = "ghidra"
    stage = STAGE_ANALYSIS
    priority = 60
    description = "Ghidra headless decompiler (DecompInterface C output)"

    # ------------------------------------------------------------- capability
    def available(self) -> bool:
        return self.tc.has("ghidra") and bool(self._resolve_java_home())

    def unavailable_reason(self) -> str:
        if not self.tc.has("ghidra"):
            return "Ghidra headless not found (tools/ghidra/*/support/analyzeHeadless)"
        required = self._required_java_major()
        return (f"Ghidra needs a JDK {required}+ runtime; none found "
                f"(set REVDEC_JAVA_HOME or install one under tools/jdk/)")

    def supports(self, rep: Report) -> bool:
        if rep.format not in ("pe", "elf", "macho"):
            return False
        # Managed .NET assemblies are IL, not native code: nothing for Ghidra.
        if "dotnet" in (rep.subformat or ""):
            return False
        if os.path.isdir(rep.path) or not os.path.isfile(rep.path):
            return False
        if _unpacked_replacement(rep):
            return False
        return True

    # ------------------------------------------------------------------ work
    def apply(self, rep: Report, ctx: Context) -> None:
        plan = budget_mod.plan_for(rep, ctx.opts, self.tc)
        requested = str(ctx.opts.decompile or "auto").lower()
        # Explicit ``--decompile ghidra`` always wins over the auto-skip (the
        # user asked for it), but it is still clamped by the budget's hard
        # caps: at most 300 s of analysis, at most ``max_functions`` bodies.
        explicit = requested == "ghidra"
        if requested in ("none", "r2"):
            self._record_skip(
                rep, ctx, plan,
                f"--decompile {requested} (r2 handles/omits pdc)", requested)
            return
        if not plan.get("ghidra") and not explicit:
            self._record_skip(rep, ctx, plan,
                              str(plan.get("ghidra_reason") or
                                  "budget disables Ghidra for this object"),
                              requested)
            return
        tool = self.tc.get("ghidra")
        if tool is None or not tool.available:
            rep.error(self.name, "Ghidra headless analyzer is not installed")
            return
        java_home = self._resolve_java_home()
        if not java_home:
            message = self.unavailable_reason()
            rep.error(self.name, message)
            rep.tool_results["ghidra"] = {"error": message}
            return
        if not os.path.isfile(os.path.join(_SCRIPT_DIR, _SCRIPT_NAME)):
            rep.error(self.name, f"missing Ghidra script {_SCRIPT_NAME}")
            return

        try:
            from ..macho_slice import analysis_target, ensure_thin_image
            if rep.format == "macho":
                ensure_thin_image(rep, ctx)
        except Exception:
            pass
        workdir = ctx.workdir("ghidra")
        project_dir = os.path.join(workdir, "project")
        home_dir = os.path.join(workdir, "home")
        settings_dir = os.path.join(workdir, "settings")
        cache_dir = os.path.join(workdir, "cache")
        for directory in (project_dir, home_dir, settings_dir, cache_dir):
            os.makedirs(directory, exist_ok=True)
        out_json = os.path.join(workdir, "decompiled.json")

        # ---- hard caps from the budget ---------------------------------
        limit = max(1, int(plan.get("max_functions") or 1))
        try:
            user_timeout = float(ctx.opts.timeout or 240.0)
        except (TypeError, ValueError):
            user_timeout = 240.0
        ghidra_budget = float(plan.get("ghidra_timeout") or 0.0)
        override = bool(explicit and not plan.get("ghidra"))
        if ghidra_budget <= 0.0:
            # explicit override on an object the planner deemed too expensive:
            # honour the request, but never beyond the hard 300 s cap.
            ghidra_budget = user_timeout
        ghidra_budget = max(30.0, min(300.0, ghidra_budget))
        analysis_timeout = int(min(ghidra_budget, 300.0))
        per_function_timeout = int(max(10, min(120, ghidra_budget / 4.0)))
        # Wall clock: analysis timeout + JVM import/exit overhead.
        timeout = ghidra_budget + 120.0
        expected = int(plan.get("estimated_functions") or
                       _estimated_functions(rep) or 0)

        symbols_path = self._write_symbols(rep, workdir)
        args = [
            project_dir, "revdecproj",
            "-import", _target(rep),
            "-scriptPath", _SCRIPT_DIR,
            "-postScript", _SCRIPT_NAME, out_json, str(limit),
            str(per_function_timeout), symbols_path,
            "-deleteProject",
            "-analysisTimeoutPerFile", str(analysis_timeout),
        ]
        env = tool.env(os.environ)
        env.update({
            "JAVA_HOME": java_home,
            "HOME": home_dir,
            "JAVA_TOOL_OPTIONS": (
                f"-Dapplication.settingsdir={settings_dir} "
                f"-Dapplication.cachedir={cache_dir} "
                f"-Duser.home={home_dir}"),
        })
        ctx.emit(f"ghidra: importing {os.path.basename(_target(rep))} "
                 f"(max {limit} functions, analysis timeout {analysis_timeout}s, "
                 f"wall {timeout:.0f}s)")
        if override:
            rep.add_finding(
                "notice", "Ghidra forced by --decompile ghidra",
                f"auto-skip bypassed for a {plan.get('size_class')} object; "
                f"hard caps applied: {limit} functions, "
                f"{analysis_timeout}s analysis, {timeout:.0f}s wall clock",
                self.name)
            ctx.emit("ghidra: explicit override of the budget auto-skip")
        rep.tool_results.setdefault("budget", budget_mod.describe(plan))
        started = time.time()
        try:
            res = tool.run(*args, timeout=timeout, cwd=workdir, env=env)
        except Exception as exc:  # defensive
            rep.error(self.name, f"{type(exc).__name__}: {exc}")
            return
        elapsed = time.time() - started
        stdout = decode(res.stdout)
        stderr = decode(res.stderr)
        log = stdout + ("\n" + stderr if stderr else "")
        data = _load_json(out_json)
        if res.returncode == 124 and not data:
            data = None

        if not isinstance(data, dict) or data.get("error"):
            detail = (data or {}).get("error") if isinstance(data, dict) else ""
            tail = "\n".join(line for line in log.splitlines()[-12:])
            message = truncate((detail or tail or
                                f"analyzeHeadless exited {res.returncode}"), 2500)
            self._save_log(rep, ctx, log)
            rep.error(self.name, message)
            rep.tool_results["ghidra"] = {
                "error": message[:1000],
                "elapsed": round(elapsed, 2),
                "timed_out": res.returncode == 124,
            }
            ctx.emit(f"ghidra: failed after {elapsed:.0f}s: {message.splitlines()[-1][:160]}")
            return

        functions = data.get("functions") or []
        decompiled = 0
        added = 0
        merged = 0
        by_va: Dict[int, Function] = {}
        for function in rep.functions:
            by_va.setdefault(function.va, function)
        artifact_lines: List[str] = []
        for item in functions:
            if not isinstance(item, dict):
                continue
            try:
                va = int(item.get("entry") or 0)
                size = int(item.get("size") or 0)
            except (TypeError, ValueError):
                continue
            if not va:
                continue
            code = str(item.get("code") or "").strip()
            valid_code = bool(code) and not code.startswith("/* decompile failed")
            name = str(item.get("name") or "")
            callees: List[int] = []
            for callee in item.get("callees") or []:
                try:
                    callee = int(callee)
                except (TypeError, ValueError):
                    continue
                if callee and callee not in callees:
                    callees.append(callee)
            existing = by_va.get(va)
            if existing is None:
                existing = Function(name=name or f"FUN_{va:x}", va=va, size=size)
                rep.functions.append(existing)
                by_va[va] = existing
                added += 1
            else:
                merged += 1
                if _is_generic(existing.name) and name:
                    existing.name = name
                if not existing.size and size:
                    existing.size = size
            if valid_code:
                existing.decompiled = truncate(code, _CODE_LIMIT)
                existing.decompiler = "ghidra"
                decompiled += 1
                artifact_lines.append(
                    f"/* {existing.name} @ {existing.va:#x} "
                    f"({size} bytes) */\n{code}\n")
            if callees:
                existing.calls = callees[:64]

        if artifact_lines:
            path = ctx.save_text("ghidra-decompiled.c", "\n".join(artifact_lines))
            rep.add_artifact("decompiled", path, self.name, "Ghidra C pseudocode")
        result = {
            "program": data.get("program") or os.path.basename(rep.path),
            "total_functions": data.get("total_functions") or len(functions),
            "selected": len(functions),
            "decompiled": decompiled,
            "functions_added": added,
            "functions_merged": merged,
            "elapsed": round(elapsed, 2),
            "java_home": java_home,
            "timed_out": res.returncode == 124,
            "mode": "explicit" if override else "auto",
            "analysis_timeout": analysis_timeout,
            "wall_timeout": round(timeout, 1),
            "max_functions_applied": limit,
            "budget": budget_mod.describe(plan),
        }
        rep.tool_results["ghidra"] = result
        if decompiled == 0:
            self._save_log(rep, ctx, log)
            rep.error(self.name, "Ghidra produced no decompiled functions")
            rep.add_finding("notice", "Ghidra decompiled nothing",
                            "analysis finished but no function body was produced",
                            self.name)
            return
        rep.add_finding(
            "info", "Ghidra decompiled C",
            f"{decompiled}/{len(functions)} functions "
            f"(of {result['total_functions']} total) in {elapsed:.0f}s",
            self.name)
        ctx.emit(f"ghidra: {decompiled} functions decompiled in {elapsed:.0f}s")

    # ---------------------------------------------------------------- helpers
    @staticmethod
    def _write_symbols(rep: Report, workdir: str) -> str:
        """Export recovered class/method names as ``0xADDR<TAB>name`` lines.

        DecompileAll.java imports them into the Ghidra program before
        decompiling, so pseudocode calls show ``-[AppDelegate foo:]`` instead
        of ``FUN_10002878c``.
        """
        entries: Dict[int, str] = {}
        meta = rep.tool_results.get("apple_meta")
        if isinstance(meta, dict) and not meta.get("skipped"):
            for key in ("symbol_names", "objc_method_names"):
                mapping = meta.get(key)
                if not isinstance(mapping, dict):
                    continue
                for address, name in list(mapping.items())[:8000]:
                    try:
                        value = int(str(address), 16)
                    except (TypeError, ValueError):
                        continue
                    clean = str(name).replace("\t", " ").replace("\n", " ")
                    if clean:
                        entries.setdefault(value, clean)
        path = os.path.join(workdir, "symbols.txt")
        try:
            with open(path, "w", encoding="utf-8") as fh:
                for value in sorted(entries):
                    fh.write(f"0x{value:x}\t{entries[value]}\n")
        except OSError:
            return ""
        return path if entries else ""

    def _record_skip(self, rep: Report, ctx: Context, plan: Dict[str, Any],
                     reason: str, requested: str) -> None:
        """Record a budget-driven skip: no error, explicit reason in results."""
        info = {
            "skipped": True,
            "reason": reason,
            "requested": requested,
            "size": rep.size,
            "size_class": plan.get("size_class"),
            "profile": plan.get("profile"),
            "estimated_functions": plan.get("estimated_functions"),
            "budget_note": plan.get("budget_note", ""),
        }
        rep.tool_results["ghidra"] = info
        rep.tool_results.setdefault("budget", budget_mod.describe(plan))
        title = "Ghidra skipped by budget"
        detail = (f"{reason}. r2 pdc/ghidra symbol knowledge covers "
                  f"decompilation; use --deep or --decompile ghidra to force "
                  f"a bounded Ghidra run.")
        if not plan.get("ghidra") and requested not in ("auto",):
            title = "Ghidra skipped"
        rep.add_finding("info", title, detail, self.name)
        ctx.emit(f"ghidra: skipped ({reason})")

    def _save_log(self, rep: Report, ctx: Context, log: str) -> None:
        try:
            path = ctx.save_text("ghidra.log", truncate(log, 200000))
            rep.add_artifact("log", path, self.name, "analyzeHeadless output")
        except Exception:
            pass

    def _required_java_major(self) -> int:
        tool = self.tc.get("ghidra")
        if tool is None:
            return _DEFAULT_REQUIRED_JAVA
        root = os.path.dirname(os.path.dirname(os.path.abspath(tool.path)))
        properties = os.path.join(root, "Ghidra", "application.properties")
        try:
            stamp = os.path.getmtime(properties)
        except OSError:
            return _DEFAULT_REQUIRED_JAVA
        key = f"{properties}:{stamp}"
        if key in _MIN_JDK_BY_GHIDRA:
            return _MIN_JDK_BY_GHIDRA[key]
        required = _DEFAULT_REQUIRED_JAVA
        try:
            with open(properties, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if line.startswith("application.java.min="):
                        value = line.split("=", 1)[1].strip()
                        if value.isdigit():
                            required = int(value)
                        break
        except OSError:
            pass
        _MIN_JDK_BY_GHIDRA[key] = required
        return required

    def _resolve_java_home(self) -> str:
        tool = self.tc.get("ghidra")
        if tool is None:
            return ""
        required = self._required_java_major()
        candidates: List[str] = []
        for env_name in ("REVDEC_JAVA_HOME", "GHIDRA_JAVA_HOME", "JAVA_HOME"):
            value = os.environ.get(env_name)
            if value:
                candidates.append(value)
        candidates.append(tool.extra_env.get("JAVA_HOME", ""))
        jdk_root = os.path.join(self.tc.tools_dir, "jdk")
        candidates.extend(sorted(glob.glob(os.path.join(jdk_root, "*", "Contents", "Home"))))
        candidates.extend(sorted(glob.glob(os.path.join(jdk_root, "*"))))
        patterns = (
            "/opt/homebrew/opt/openjdk*/libexec/openjdk.jdk/Contents/Home",
            "/opt/homebrew/opt/openjdk*",
            "/Library/Java/JavaVirtualMachines/*/Contents/Home",
            os.path.expanduser("~/.jdks/*"),
            os.path.expanduser("~/.sdkman/candidates/java/*"),
            "/usr/lib/jvm/*",
        )
        for pattern in patterns:
            candidates.extend(sorted(glob.glob(pattern), reverse=True))
        best_home, best_major = "", 0
        for candidate in dict.fromkeys(candidates):
            if not candidate:
                continue
            java = os.path.join(candidate, "bin", "java")
            if not os.path.isfile(java):
                continue
            major = _java_major(java)
            if major >= required and major > best_major:
                best_home, best_major = candidate, major
        return best_home


# --------------------------------------------------------------------- helpers
def _java_major(java: str) -> int:
    if java in _JAVA_CACHE:
        return _JAVA_CACHE[java]
    major = 0
    try:
        import subprocess
        env = {key: value for key, value in os.environ.items()
               if key not in ("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS")}
        res = subprocess.run([java, "-version"], capture_output=True, timeout=20,
                             env=env)
        text = (res.stderr or b"") + (res.stdout or b"")
        for token in text.decode("utf-8", "replace").split():
            token = token.strip().strip('"')
            if token[:1].isdigit():
                parts = token.replace("+", ".").split(".")
                try:
                    major = int(parts[0])
                except ValueError:
                    major = 0
                break
    except Exception:
        major = 0
    _JAVA_CACHE[java] = major
    return major


def _unpacked_replacement(rep: Report) -> bool:
    upx = rep.tool_results.get("upx")
    if isinstance(upx, dict) and upx.get("unpacked_path"):
        return True
    if rep.packed and getattr(rep, "children", None):
        child = rep.children[0]
        if child.format in ("elf", "pe", "macho"):
            return True
    return False


def _is_go_binary(rep: Report) -> bool:
    if str(rep.compiler or "").startswith("go"):
        return True
    return bool(rep.tool_results.get("go"))


def _estimated_functions(rep: Report) -> int:
    estimate = len(rep.functions)
    go = rep.tool_results.get("go")
    if isinstance(go, dict):
        try:
            estimate = max(estimate, int(go.get("user_functions") or 0)
                           + int(go.get("std_functions") or 0))
        except (TypeError, ValueError):
            pass
    return estimate


def _ghidra_too_expensive(rep: Report) -> bool:
    """Skip Ghidra by default when analysis would blow the time budget.

    Go binaries carry thousands of functions and Ghidra's auto-analysis on a
    ~8MB Go binary takes >7 minutes; r2's pdc already provides decompilation.
    """
    if _is_go_binary(rep) and rep.size > 6 * 1024 * 1024:
        return True
    return _estimated_functions(rep) > 3000


def _is_generic(name: str) -> bool:
    if not name:
        return True
    return name.startswith(("FUN_", "fcn.", "sub_", "loc.", "thunk_FUN_", "sym.imp."))


def _load_json(path: str) -> Optional[Dict[str, Any]]:
    if not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


BACKENDS = [GhidraBackend]
