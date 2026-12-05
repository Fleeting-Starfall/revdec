"""Loadability-repair backend (stage ``analysis``, priority 14).

Unpacker / dump-import rebuilt images usually *parse* but are not really
loadable: the entry point still points at the packer boot stub, the import
directory is a Themida dummy, ``SECURITY`` / ``EXCEPTION`` / ``TLS`` data
directories point into the virtual-machine section and section permissions are
RWX.  :mod:`revdec.loadfix` repairs that and validates the result with
``pefile`` + LIEF + a built-in static loader simulation.

This backend only fires for inputs that actually need it:

* a dump / snapshot directory (``memory_map.json`` / ``stage_dumps.json``), or
* an image that the pipeline itself rebuilt (``dump_import.rebuilt_path`` /
  ``snapshot_analysis.rebuild.path``), or
* a file whose name says it is a rebuilt artifact (``*rebuilt*.exe`` /
  ``*unpacked*.exe``).

It never raises and never modifies the input file: the repaired copy is
written under the run's artifacts and the ``tool_results["loadfix"]`` payload
holds entry scoring, import recovery, structure fixes, the three validation
layers, ``load_score`` and an honest ``partial`` flag.
"""
from __future__ import annotations

import os
import time
from typing import Any, Dict, List, Optional

from ..model import Report
from ..util import human_size
from .base import STAGE_ANALYSIS, Backend, Context

_REBUILT_TAGS = ("rebuilt", "unpacked", "loadfix_", "stage_rebuilt")


def _is_rebuilt_artifact_name(path: str) -> bool:
    low = os.path.basename(path).lower()
    if not low.endswith((".exe", ".dll", ".sys")):
        return False
    if low.endswith(".fixed.exe"):
        # never recurse on our own output
        return False
    return any(tag in low for tag in _REBUILT_TAGS)


def _dir_has_rebuilt_artifact(directory: str) -> bool:
    """True when ``directory/artifacts`` holds a rebuilt image."""
    try:
        names = os.listdir(os.path.join(directory, "artifacts"))
    except OSError:
        return False
    return any(_is_rebuilt_artifact_name(n) for n in names)


class LoadFixBackend(Backend):
    name = "loadfix"
    stage = STAGE_ANALYSIS
    priority = 14
    description = ("rebuilt-image loadability repair: entry scoring, import "
                   "directory rebuild, structure/TLS/reloc/section fixes and "
                   "three-layer load validation with a load score")

    # ----------------------------------------------------------- capability
    def supports(self, rep: Report) -> bool:
        path = rep.path or ""
        if not path:
            return False
        if os.path.isdir(path):
            for marker in ("memory_map.json", "stage_dumps.json"):
                if os.path.isfile(os.path.join(path, marker)):
                    return True
            # a dump root (report.json + intermediate/) still carries rebuilt
            # images in its artifacts
            if _dir_has_rebuilt_artifact(path):
                return True
            return bool(self._known_rebuilt_paths(rep))
        if _is_rebuilt_artifact_name(path):
            return True
        return bool(self._known_rebuilt_paths(rep))

    def available(self) -> bool:
        return True

    # ----------------------------------------------------------------- work
    def apply(self, rep: Report, ctx: Context) -> None:
        started = time.time()
        try:
            self._apply(rep, ctx, started)
        except Exception as exc:  # noqa: BLE001 - never kill the pipeline
            info = rep.tool_results.setdefault("loadfix", {})
            info["error"] = f"{type(exc).__name__}: {exc}"
            info["elapsed_total"] = round(time.time() - started, 3)
            rep.error(self.name, f"{type(exc).__name__}: {exc}")
            rep.add_finding("notice", "可加载性修复失败",
                            f"{type(exc).__name__}: {exc}", self.name)

    # ------------------------------------------------------------- internals
    @staticmethod
    def _known_rebuilt_paths(rep: Report) -> List[str]:
        """Rebuilt images other backends produced for this run."""
        out: List[str] = []
        tr = rep.tool_results or {}
        di = tr.get("dump_import")
        if isinstance(di, dict):
            path = str(di.get("rebuilt_path") or "")
            if path and os.path.isfile(path) and path not in out:
                out.append(path)
        sa = tr.get("snapshot_analysis")
        if isinstance(sa, dict):
            rebuild = sa.get("rebuild")
            if isinstance(rebuild, dict):
                path = str(rebuild.get("path") or "")
                if path and os.path.isfile(path) and path not in out:
                    out.append(path)
        return out

    def _apply(self, rep: Report, ctx: Context, started: float) -> None:
        from ..loadfix import analyze_dump_dir, fix_image

        target = ""
        if os.path.isfile(rep.path) and _is_rebuilt_artifact_name(rep.path):
            target = rep.path
        if not target:
            known = self._known_rebuilt_paths(rep)
            if known:
                target = known[0]

        # dump directory without a known rebuilt image: recover candidates and
        # repair whatever rebuilt artifact is lying next to it
        if not target and os.path.isdir(rep.path):
            ctx.emit(f"loadfix: analysing dump directory "
                     f"{os.path.basename(rep.path)}")
            info = analyze_dump_dir(rep.path, ctx.workdir("loadfix-dump"))
            info["backend"] = self.name
            info["elapsed_total"] = round(time.time() - started, 3)
            rep.tool_results["loadfix"] = info
            self._register_artifacts(rep, ctx, info)
            self._add_findings(rep, info)
            ctx.emit(f"loadfix: dump analysis done "
                     f"(imports recovered={(info.get('imports') or {}).get('recovered', 0)}, "
                     f"score={info.get('load_score')}, "
                     f"partial={info.get('partial')})")
            return

        if not target or not os.path.isfile(target):
            return

        ctx.emit(f"loadfix: repairing rebuilt image {os.path.basename(target)}")
        workdir = ctx.workdir("loadfix")
        info = fix_image(target, workdir)
        info["backend"] = self.name
        info["target"] = target
        info["elapsed_total"] = round(time.time() - started, 3)
        rep.tool_results["loadfix"] = info
        self._register_artifacts(rep, ctx, info)
        self._add_findings(rep, info)

        # surface the chosen entry point only when it was deliberately replaced
        entry = info.get("entry") or {}
        if isinstance(entry, dict) and not entry.get("kept_original"):
            chosen = entry.get("chosen_va")
            if chosen:
                try:
                    rep.entrypoint = int(str(chosen), 0)
                except (TypeError, ValueError):
                    pass
        ctx.emit(f"loadfix: done score={info.get('load_score')} "
                 f"partial={info.get('partial')} "
                 f"imports={(info.get('imports') or {}).get('functions')} "
                 f"in {time.time() - started:.1f}s")

    # ------------------------------------------------------------- reporting
    def _register_artifacts(self, rep: Report, ctx: Context,
                            info: Dict[str, Any]) -> None:
        for item in info.get("artifacts") or []:
            if not isinstance(item, dict):
                continue
            path = item.get("path") or ""
            if not path or not os.path.isfile(path):
                continue
            try:
                rep.add_artifact(item.get("kind") or "loadfix_artifact", path,
                                 self.name, str(item.get("detail") or "")[:300])
                ctx.artifacts.append(path)
            except Exception:  # noqa: BLE001
                continue

    def _add_findings(self, rep: Report, info: Dict[str, Any]) -> None:
        if info.get("error"):
            rep.add_finding("notice", "可加载性修复未完成",
                            str(info.get("error"))[:500], self.name)
            return
        fixed = info.get("fixed") if isinstance(info.get("fixed"), dict) else info
        entry = (fixed.get("entry") or {}) if isinstance(fixed, dict) else {}
        imports = (fixed.get("imports") or {}) if isinstance(fixed, dict) else {}
        sections = (fixed.get("sections") or {}) if isinstance(fixed, dict) else {}
        validation = (fixed.get("validation") or {}) if isinstance(fixed, dict) else {}
        score = fixed.get("load_score", info.get("load_score"))
        partial = bool(fixed.get("partial", info.get("partial", True)))
        issues = validation.get("issues") or []
        counts = validation.get("issue_counts") or {}
        before = fixed.get("before") or {}
        if not fixed.get("ok") and not fixed.get("path"):
            rep.add_finding("warn", "无可修复的重建镜像",
                            str(fixed.get("reason")
                                or "no rebuilt artifact found")[:400], self.name)
            return
        fixes = sections.get("fixed_items") or []
        additions = sections.get("split") or sections.get("added") or []
        detail = (
            f"target={os.path.basename(str(fixed.get('input') or ''))} -> "
            f"{os.path.basename(str(fixed.get('path') or ''))} "
            f"({human_size(fixed.get('size') or 0)}); "
            f"entry={entry.get('chosen')} (score {entry.get('score')}, "
            f"kept_original={entry.get('kept_original')}); "
            f"imports={imports.get('modules')} modules/"
            f"{imports.get('functions')} functions "
            f"({imports.get('rewritten')} IAT slots rewritten, "
            f"source={imports.get('source')}); "
            f"structure fixes={len(fixes) if fixes else sections.get('fixed')}; "
            f"validation ok={validation.get('ok')} "
            f"pefile={validation.get('pefile_ok')} "
            f"lief={validation.get('lief_ok')} "
            f"loader={validation.get('loader_ok')} "
            f"issues={len(issues)}; load_score="
            f"{before.get('load_score')} -> {score}; partial={partial}"
            + (f"; remaining: {str(fixed.get('reason'))[:300]}" if partial else "")
        )
        level = "warn" if partial else "notice"
        title = (f"可加载性修复 (partial): load_score {score}"
                 if partial else f"可加载性修复: load_score {score}")
        rep.add_finding(level, title, detail, self.name)
        if counts.get("error") or counts.get("fatal"):
            rep.add_finding(
                "warn", f"修复后仍有 {counts.get('error', 0) + counts.get('fatal', 0)} "
                        f"项加载错误",
                "; ".join(str(i) for i in issues[:6])[:800], self.name)
        if additions and partial:
            rep.add_finding(
                "info", f"结构修复: {len(fixes) if fixes else sections.get('fixed')} 项",
                "; ".join(str(f) for f in fixes[:6])[:800],
                self.name)


BACKENDS: List[type] = [LoadFixBackend]
