"""Rust symbol demangling backend (stage ``analysis``).

Modern rustc emits *v0* mangled symbols (``_RNv...``); older toolchains and
some crates still use the Itanium-style legacy scheme (``_ZN..17h<hash>E``).
``c++filt`` only decodes the legacy form (and keeps the hash suffix), so a
dedicated demangler is needed for Rust.

``rustfilt`` (built from the ``rustfilt`` crate, installed under
``tools/cargo-tools/bin`` by the bootstrap script) handles both forms.  The
backend feeds it every Rust-looking symbol/function name, renames them in the
report and maps the demangled names back onto ``sub_*`` functions by address,
exactly like the C++ and Swift passes.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Dict, List, Optional

from ..model import Report
from .base import STAGE_ANALYSIS, Backend, Context

NAME = "rust_names"
MAX_NAMES = 8000

_RUST_V0_RE = re.compile(r"^(?:sym\.|imp\.)?_+R[A-Za-z0-9_$.]*$")
_RUST_LEGACY_RE = re.compile(r"^(?:sym\.|imp\.)?_+ZN.*17h[0-9a-f]{16}E$")
_PREFIX_RE = re.compile(r"^(?:sym\.|imp\.)+")

_RUSTFILT: Optional[str] = None
_RUSTFILT_PROBED = False
_CACHE: Dict[str, str] = {}


def _rustfilt() -> Optional[str]:
    global _RUSTFILT, _RUSTFILT_PROBED
    if _RUSTFILT_PROBED:
        return _RUSTFILT
    _RUSTFILT_PROBED = True
    candidates = [shutil.which("rustfilt"),
                  str(Path(__file__).resolve().parents[2] /
                      "tools" / "cargo-tools" / "bin" / "rustfilt")]
    for candidate in candidates:
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            _RUSTFILT = candidate
            return _RUSTFILT
    return _RUSTFILT


def _looks_rust(name: str) -> bool:
    return bool(name) and bool(_RUST_V0_RE.match(name) or _RUST_LEGACY_RE.match(name))


def _bare(name: str) -> str:
    text = _PREFIX_RE.sub("", name or "")
    # Mach-O symbols carry one extra leading underscore (__RNv... / __ZN...).
    if text.startswith("__R") or text.startswith("__Z"):
        text = text[1:]
    return text


def _demangle_rust(names: List[str]) -> Dict[str, str]:
    todo: List[str] = []
    for name in dict.fromkeys(n for n in names if n):
        if name not in _CACHE:
            todo.append(name)
    if not todo:
        return {n: _CACHE.get(n, n) for n in names if n}
    tool = _rustfilt()
    if not tool:
        return {n: n for n in names if n}
    for start in range(0, len(todo), 500):
        batch = todo[start:start + 500]
        try:
            proc = subprocess.run([tool], input="\n".join(batch) + "\n",
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  timeout=30, text=True)
            lines = (proc.stdout or "").splitlines()
        except (OSError, subprocess.SubprocessError):
            lines = []
        if len(lines) == len(batch):
            for src, dst in zip(batch, lines):
                _CACHE[src] = dst.strip() or src
        else:
            for src in batch:
                _CACHE[src] = src
    return {n: _CACHE.get(n, n) for n in names if n}


class RustNameBackend(Backend):
    name = NAME
    stage = STAGE_ANALYSIS
    priority = 65   # before apple_names (66) / cxx_names (67): Rust legacy wins
    description = "Rust v0/legacy symbol demangling via rustfilt"

    def available(self) -> bool:
        return _rustfilt() is not None

    def unavailable_reason(self) -> str:
        return ("rustfilt not found (build it with "
                "`cargo install rustfilt --root tools/cargo-tools`)")

    def supports(self, rep: Report) -> bool:
        return bool(rep.symbols or rep.functions)

    def apply(self, rep: Report, ctx: Context) -> None:
        wanted: List[str] = []
        for symbol in rep.symbols:
            if _looks_rust(symbol.name):
                wanted.append(_bare(symbol.name))
        for fn in rep.functions:
            if _looks_rust(fn.name):
                wanted.append(_bare(fn.name))
        if not wanted:
            return
        wanted = list(dict.fromkeys(wanted))[:MAX_NAMES]
        mapping = _demangle_rust(wanted)

        renamed_symbols = 0
        by_va: Dict[int, str] = {}
        for symbol in rep.symbols:
            if not _looks_rust(symbol.name):
                continue
            target = mapping.get(_bare(symbol.name))
            if target and target != _bare(symbol.name):
                symbol.name = target
                renamed_symbols += 1
            if symbol.name and not _looks_rust(symbol.name):
                by_va.setdefault(symbol.va, symbol.name)
        renamed_functions = 0
        for fn in rep.functions:
            target = None
            if _looks_rust(fn.name):
                candidate = mapping.get(_bare(fn.name))
                if candidate and candidate != _bare(fn.name):
                    target = candidate
            elif fn.va in by_va and fn.name.startswith(
                    ("sub_", "fcn.", "loc.", "sym.", "func_")):
                target = by_va[fn.va]
            if target:
                fn.name = target
                renamed_functions += 1
        if renamed_symbols or renamed_functions:
            rep.tool_results[NAME] = {
                "tool": _rustfilt(),
                "demangled_symbols": renamed_symbols,
                "demangled_functions": renamed_functions,
            }
            ctx.emit(f"rust_names: {renamed_functions} functions and "
                     f"{renamed_symbols} symbols demangled")


BACKENDS = [RustNameBackend]
