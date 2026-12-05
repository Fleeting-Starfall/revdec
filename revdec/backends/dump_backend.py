"""Memory-dump import backend (stage ``container``).

Bridges the Windows side of an investigation back into the static pipeline:
given a *dynamic* artifact - a raw memory image plus a mapping description, a
PE-sieve output directory, or a Scylla style dump + IAT text - this backend
runs :func:`revdec.dumpimport.ingest`, which reconstructs a parseable PE,
repairs the import table, and recurses into the rebuilt image through
:meth:`revdec.backends.base.Context.analyze_child` for disassembly /
decompilation.

The heavy lifting lives in :mod:`revdec.dumpimport`; this module is only the
pipeline adapter:

* ``supports()`` is a cheap probe (``dumpimport.detect``) so regular
  executables, archives and bundles are never hijacked;
* ``apply()`` records everything under ``report.tool_results["dump_import"]``
  (JSON-safe), appends the rebuilt PE as an artifact and attaches the
  decompiled child report.

Registered with priority 3 so a dump directory is recognised before the
archive/bundle extractors run.
"""
from __future__ import annotations

import os
from typing import Any, Dict, Optional

from .. import dumpimport
from ..model import Report
from .base import STAGE_CONTAINER, Backend, Context


class DumpImportBackend(Backend):
    """Import dynamic memory dumps and rebuild an analysable PE."""

    name = "dump_import"
    stage = STAGE_CONTAINER
    priority = 3
    description = ("dynamic memory dump import (raw image+map, PE-sieve dir, "
                   "Scylla dump+IAT text): rebuild PE, repair IAT, decompile")

    def __init__(self, tc) -> None:
        super().__init__(tc)
        self._probe_path = ""
        self._probe: Optional[Dict[str, Any]] = None

    # ------------------------------------------------------------- capability
    def available(self) -> bool:
        return True

    def unavailable_reason(self) -> str:
        return ""

    def _detect(self, path: str) -> Optional[Dict[str, Any]]:
        if path == self._probe_path:
            return self._probe
        probe = dumpimport.detect(path)
        self._probe_path, self._probe = path, probe
        return probe

    def supports(self, rep: Report) -> bool:
        # another backend already handled this object?
        if isinstance(rep.tool_results.get("dump_import"), dict):
            return False
        path = rep.path or ""
        if not path or not os.path.exists(path):
            return False
        # cheap: the probe only stats files / sniffs 1 KiB headers
        try:
            return self._detect(path) is not None
        except Exception:
            return False

    # ------------------------------------------------------------------ work
    def apply(self, rep: Report, ctx: Context) -> None:
        probe = self._detect(rep.path)
        if probe is None:
            return
        try:
            block = dumpimport.ingest(rep.path, ctx.outdir, opts=ctx.opts,
                                      tc=ctx.tc, ctx=ctx)
        except Exception as exc:          # never raise into the pipeline
            rep.tool_results["dump_import"] = {
                "format": probe.get("format", ""),
                "error": f"{type(exc).__name__}: {exc}",
                "partial": True,
            }
            rep.error(self.name, f"{type(exc).__name__}: {exc}")
            return

        # NOTE: for *directory* inputs the analysis-stage strings backend
        # reports a benign "Is a directory" error after this container backend
        # has already consumed the dump; that is a pipeline/CLI concern (the
        # CLI exits non-zero on rep.errors), not something this backend can
        # patch from an earlier stage.
        child = block.pop("child_report", None) if isinstance(block, dict) \
            else None
        if isinstance(block, dict):
            rep.tool_results["dump_import"] = block
            # a dump-backed run is a *container*: surface the real format
            fmt = str(block.get("format") or "")
            if fmt in ("scylla", "pesieve", "raw-image", "memory-dump",
                       "revdec-dump"):
                rep.format = "dump"
                rep.subformat = fmt
            elif fmt:
                rep.subformat = rep.subformat or fmt
            for finding in block.get("findings") or []:
                if not isinstance(finding, dict):
                    continue
                rep.add_finding(str(finding.get("level") or "info"),
                                str(finding.get("title") or ""),
                                str(finding.get("detail") or ""),
                                self.name)
            for artifact in block.get("artifacts") or []:
                if not isinstance(artifact, dict):
                    continue
                path = artifact.get("path") or ""
                if path and os.path.isfile(path):
                    rep.add_artifact(str(artifact.get("kind") or "dump"),
                                     path, self.name,
                                     str(artifact.get("detail") or ""))
        if child is not None:
            try:
                rep.children.append(child)
            except Exception:
                pass
        rebuilt = (block or {}).get("rebuilt_path") if isinstance(block, dict) \
            else ""
        ctx.emit(
            f"dump_import: format={(block or {}).get('format', '-')} "
            f"rebuilt={os.path.basename(rebuilt) if rebuilt else '-'} "
            f"iat={(block or {}).get('iat', {}).get('functions', 0)} fn "
            f"confidence={(block or {}).get('confidence')} "
            f"partial={(block or {}).get('partial')}")


BACKENDS = [DumpImportBackend]
