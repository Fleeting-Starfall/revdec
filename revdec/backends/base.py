"""Backend contract.

A backend is a small adapter around one external engine (or the standard
library).  It mutates the :class:`revdec.model.Report` in place and never
raises to the caller: the pipeline catches and records failures so one broken
backend cannot kill the analysis.

Stages, in execution order:

1. ``format``    - parse container/executable headers (LIEF, pefile, ...)
2. ``unpack``    - remove packers/protectors, recursing on the output
3. ``container`` - extract nested content (APK, asar, PyInstaller, ...)
4. ``analysis``  - disassembly, decompilation, resource/strings mining
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Dict, List, Optional

from ..model import Report
from ..tools import Toolchain

if TYPE_CHECKING:  # pragma: no cover
    from ..pipeline import Options

STAGE_FORMAT = "format"
STAGE_UNPACK = "unpack"
STAGE_CONTAINER = "container"
STAGE_ANALYSIS = "analysis"
STAGE_ORDER = (STAGE_FORMAT, STAGE_UNPACK, STAGE_CONTAINER, STAGE_ANALYSIS)


class Backend:
    """Base class for all backends."""

    name = "backend"
    stage = STAGE_ANALYSIS
    priority = 100  # lower runs first inside a stage
    description = ""

    def __init__(self, tc: Toolchain) -> None:
        self.tc = tc

    # -- capability -------------------------------------------------------
    def available(self) -> bool:
        return True

    def unavailable_reason(self) -> str:
        return ""

    def supports(self, rep: Report) -> bool:
        return True

    # -- work -------------------------------------------------------------
    def apply(self, rep: Report, ctx: "Context") -> None:
        raise NotImplementedError


@dataclass
class Options:
    decompile: str = "auto"          # auto | ghidra | r2 | none
    max_functions: int = 30
    timeout: float = 240.0
    deep: bool = False
    extract: bool = True
    unpack: bool = True
    max_depth: int = 2
    strings_limit: int = 300
    outdir: str = ""
    verbose: bool = False
    keep_intermediate: bool = True
    # -- v0.2 capabilities -------------------------------------------------
    raw: bool = False            # treat unknown blob as raw code/shellcode
    arch: str = ""               # raw mode: x86 | x86_64 | arm64 | arm | mips
    force_unpack: bool = False   # emulation-based forced unpacking
    all_functions: bool = False  # decompile every function (no top-N limit)
    vm_trace: bool = False       # trace VM dispatchers / attempt devirtualization
    # -- v1.0 production knobs ---------------------------------------------
    profile: str = "balanced"    # fast | balanced | deep
    max_functions_total: int = 0  # 0 = unlimited; caps raw report size
    max_strings_total: int = 0
    child_budget: int = 40        # max nested objects analysed per input


class Context:
    """State shared by every backend for one analysis run."""

    def __init__(self, path: str, outdir: str, opts: Options,
                 tc: Toolchain, depth: int = 0, parent: str = "") -> None:
        self.path = os.path.abspath(path)
        self.outdir = os.path.abspath(outdir)
        self.opts = opts
        self.tc = tc
        self.depth = depth
        self.parent = parent
        self.log: List[str] = []
        self.artifacts: List[str] = []
        self._sequence = 0
        self.plan: Dict[str, Any] = {}
        self.installer = False
        os.makedirs(self.outdir, exist_ok=True)

    # -- logging ----------------------------------------------------------
    def emit(self, message: str) -> None:
        self.log.append(message)
        if self.opts.verbose:
            print(f"[revdec] {message}", flush=True)

    # -- filesystem -------------------------------------------------------
    def workdir(self, name: str = "") -> str:
        """Create and return a scratch directory under the output dir."""
        self._sequence += 1
        sub = f"{self._sequence:02d}-{name or 'work'}"
        path = os.path.join(self.outdir, "intermediate", sub)
        os.makedirs(path, exist_ok=True)
        return path

    def save_bytes(self, name: str, data: bytes, kind: str = "file",
                   detail: str = "") -> str:
        self._sequence += 1
        filename = f"{self._sequence:02d}-{name}"
        path = os.path.join(self.outdir, "artifacts", filename)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        self.artifacts.append(path)
        return path

    def save_text(self, name: str, text: str, kind: str = "text") -> str:
        return self.save_bytes(name, text.encode("utf-8", "replace"), kind)

    # -- recursion --------------------------------------------------------
    def analyze_child(self, path: str, kind: str = "") -> Optional[Report]:
        """Run the full pipeline on an extracted nested file."""
        from ..pipeline import analyze  # lazy import to avoid a cycle
        if self.depth >= self.opts.max_depth:
            self.emit(f"max depth reached, not descending into {os.path.basename(path)}")
            return None
        sub_out = os.path.join(self.outdir, "children",
                               f"{self._sequence:02d}-{os.path.basename(path)}")
        # Nested children are secondary: use the cheap decompiler (r2) and a
        # smaller function budget so installers/archives with dozens of files
        # stay fast.  The top-level object keeps the user's settings.
        from dataclasses import replace
        child_opts = replace(
            self.opts,
            decompile=("r2" if self.opts.decompile == "auto" else self.opts.decompile),
            max_functions=min(self.opts.max_functions, 10),
        )
        return analyze(path, sub_out, child_opts, tc=self.tc,
                       depth=self.depth + 1, parent=self.path)

    def ref(self, report: Report, kind: str) -> None:
        report.add_artifact(kind, report.path, self.name)
