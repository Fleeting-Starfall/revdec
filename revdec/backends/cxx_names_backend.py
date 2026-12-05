"""C++ / Rust-legacy Itanium symbol demangling (stage ``analysis``).

ELF, PE and Mach-O binaries compiled from C++ (and older Rust targets) expose
mangled names such as ``_ZN3Foo3barEi`` / ``__Z3foov`` / ``_ZN4test3fooE``.
``c++filt`` (GNU binutils, present by default on macOS with the CLT and on
most Linux distributions) turns them into ``Foo::bar(int)`` / ``foo()``.

This backend runs after the decompilers and renames the report's symbols and
functions in place, so ``Functions`` and import lists become readable for
C++/Rust targets -- the same idea as the Swift demangling in
``apple_meta_backend`` but for every executable format.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from typing import Dict, List, Optional

from ..model import Report
from .base import STAGE_ANALYSIS, Backend, Context

NAME = "cxx_names"
MAX_NAMES = 8000

_ITANIUM_RE = re.compile(r"^(?:sym\.|imp\.)?_+Z")
_PREFIX_RE = re.compile(r"^(?:sym\.|imp\.)+")

_FILT: Optional[str] = None
_FILT_PROBED = False
_CACHE: Dict[str, str] = {}


def _filt() -> Optional[str]:
    global _FILT, _FILT_PROBED
    if _FILT_PROBED:
        return _FILT
    _FILT_PROBED = True
    for candidate in (shutil.which("c++filt"), "/usr/bin/c++filt"):
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            _FILT = candidate
            return _FILT
    try:
        out = subprocess.run(["xcrun", "--find", "c++filt"], stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, timeout=10, text=True)
        path = (out.stdout or "").strip()
        if out.returncode == 0 and path and os.path.isfile(path):
            _FILT = path
    except (OSError, subprocess.SubprocessError):
        pass
    return _FILT


def _looks_itanium(name: str) -> bool:
    return bool(name) and bool(_ITANIUM_RE.match(name))


def _bare(name: str) -> str:
    return _PREFIX_RE.sub("", name or "")


def _demangle(names: List[str]) -> Dict[str, str]:
    todo: List[str] = []
    for name in dict.fromkeys(n for n in names if n):
        if name not in _CACHE:
            todo.append(name)
    if not todo:
        return {n: _CACHE.get(n, n) for n in names if n}
    tool = _filt()
    if not tool:
        return {n: n for n in names if n}
    for start in range(0, len(todo), 500):
        batch = todo[start:start + 500]
        try:
            proc = subprocess.run([tool, "-n"], input="\n".join(batch) + "\n",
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


class CxxNameBackend(Backend):
    name = NAME
    stage = STAGE_ANALYSIS
    priority = 67   # after apple_names (66), before C# enrichment (70)
    description = "Itanium C++/Rust symbol demangling via c++filt"

    def available(self) -> bool:
        return _filt() is not None

    def unavailable_reason(self) -> str:
        return "c++filt not found (binutils / Xcode CLT)"

    def supports(self, rep: Report) -> bool:
        return bool(rep.symbols or rep.functions)

    def apply(self, rep: Report, ctx: Context) -> None:
        wanted: List[str] = []
        for symbol in rep.symbols:
            if _looks_itanium(symbol.name):
                wanted.append(_bare(symbol.name))
        for fn in rep.functions:
            if _looks_itanium(fn.name):
                wanted.append(_bare(fn.name))
        if not wanted:
            return
        wanted = list(dict.fromkeys(wanted))[:MAX_NAMES]
        mapping = _demangle(wanted)

        renamed_symbols = 0
        for symbol in rep.symbols:
            if not _looks_itanium(symbol.name):
                continue
            target = mapping.get(_bare(symbol.name))
            if target and target != _bare(symbol.name):
                symbol.name = target
                renamed_symbols += 1
        renamed_functions = 0
        by_va = {symbol.va: symbol.name for symbol in rep.symbols
                 if symbol.name and not _looks_itanium(symbol.name)}
        for fn in rep.functions:
            target = None
            if _looks_itanium(fn.name):
                target = mapping.get(_bare(fn.name))
                if target == _bare(fn.name):
                    target = None
            elif fn.va in by_va and (not fn.name or fn.name.startswith(
                    ("sub_", "fcn.", "loc.", "sym."))):
                target = by_va[fn.va]
            if target:
                fn.name = target
                renamed_functions += 1
        if renamed_symbols or renamed_functions:
            rep.tool_results[NAME] = {
                "tool": _filt(),
                "demangled_symbols": renamed_symbols,
                "demangled_functions": renamed_functions,
            }
            ctx.emit(f"cxx_names: {renamed_functions} functions and "
                     f"{renamed_symbols} symbols demangled")


BACKENDS = [CxxNameBackend]
