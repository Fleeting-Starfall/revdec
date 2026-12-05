"""Unified data model for revdec reports.

Every backend fills in parts of a :class:`Report`.  The model is deliberately
plain (dataclasses + ``to_dict``) so it can be serialised to JSON or rendered
to Markdown with no extra dependencies.
"""
from __future__ import annotations

import hashlib
import os
import platform
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


def _hex(v: Optional[int]) -> Optional[str]:
    return None if v is None else hex(v)


@dataclass
class Section:
    name: str = ""
    va: int = 0
    vsize: int = 0
    raw_offset: int = 0
    raw_size: int = 0
    entropy: float = 0.0
    flags: List[str] = field(default_factory=list)
    md5: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "va": _hex(self.va),
            "vsize": self.vsize,
            "raw_offset": _hex(self.raw_offset),
            "raw_size": self.raw_size,
            "entropy": round(self.entropy, 3),
            "flags": list(self.flags),
            "md5": self.md5,
        }


@dataclass
class Import:
    module: str = ""
    name: str = ""
    ordinal: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {"module": self.module, "name": self.name, "ordinal": self.ordinal}


@dataclass
class Export:
    name: str = ""
    va: int = 0
    ordinal: Optional[int] = None
    kind: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "va": _hex(self.va),
                "ordinal": self.ordinal, "kind": self.kind}


@dataclass
class Symbol:
    name: str = ""
    va: int = 0
    size: int = 0
    kind: str = ""
    module: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "va": _hex(self.va), "size": self.size,
                "kind": self.kind, "module": self.module}


@dataclass
class Function:
    name: str = ""
    va: int = 0
    size: int = 0
    calls: List[int] = field(default_factory=list)
    n_instr: int = 0
    decompiled: str = ""
    decompiler: str = ""

    def to_dict(self) -> Dict[str, Any]:
        d = {"name": self.name, "va": _hex(self.va), "size": self.size,
             "n_instr": self.n_instr, "n_calls": len(self.calls),
             "calls": [_hex(c) for c in self.calls[:64]],
             "decompiler": self.decompiler}
        if self.decompiled:
            d["decompiled"] = self.decompiled
        return d


@dataclass
class Artifact:
    kind: str = ""
    path: str = ""
    size: int = 0
    source: str = ""
    detail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"kind": self.kind, "path": self.path, "size": self.size,
                "source": self.source, "detail": self.detail}


@dataclass
class Resource:
    name: str = ""
    kind: str = ""
    size: int = 0
    offset: int = 0
    language: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "kind": self.kind, "size": self.size,
                "offset": _hex(self.offset), "language": self.language}


@dataclass
class Finding:
    level: str = "info"          # info | notice | warn | risk
    title: str = ""
    detail: str = ""
    source: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"level": self.level, "title": self.title,
                "detail": self.detail, "source": self.source}


@dataclass
class Report:
    # identity
    path: str = ""
    size: int = 0
    sha256: str = ""
    md5: str = ""
    # triage
    format: str = "unknown"       # pe | elf | macho | apk | jar | zip | asar | ...
    subformat: str = ""           # e.g. ".net", "fat", "bundle"
    arch: str = ""
    bits: int = 0
    endian: str = "little"
    machine: str = ""
    entrypoint: Optional[int] = None
    image_base: Optional[int] = None
    subsystem: str = ""
    compiler: str = ""
    packed: List[str] = field(default_factory=list)
    # content
    sections: List[Section] = field(default_factory=list)
    imports: List[Import] = field(default_factory=list)
    exports: List[Export] = field(default_factory=list)
    symbols: List[Symbol] = field(default_factory=list)
    functions: List[Function] = field(default_factory=list)
    libraries: List[str] = field(default_factory=list)
    resources: List[Resource] = field(default_factory=list)
    strings: List[Dict[str, Any]] = field(default_factory=list)
    # containers / nesting
    children: List["Report"] = field(default_factory=list)
    parent: str = ""
    depth: int = 0
    # outcome
    findings: List[Finding] = field(default_factory=list)
    artifacts: List[Artifact] = field(default_factory=list)
    tool_results: Dict[str, Any] = field(default_factory=dict)
    errors: List[Dict[str, str]] = field(default_factory=list)
    started_at: float = 0.0
    elapsed: float = 0.0

    # ------------------------------------------------------------------ utils
    def add_finding(self, level: str, title: str, detail: str = "",
                    source: str = "") -> None:
        self.findings.append(Finding(level, title, detail, source))

    def add_artifact(self, kind: str, path: str, source: str = "",
                     detail: str = "") -> None:
        try:
            size = os.path.getsize(path)
        except OSError:
            size = 0
        self.artifacts.append(Artifact(kind, path, size, source, detail))

    def error(self, backend: str, message: str) -> None:
        self.errors.append({"backend": backend, "error": str(message)[:4000]})

    def has(self, attribute: str) -> bool:
        v = getattr(self, attribute, None)
        return bool(v)

    @classmethod
    def from_path(cls, path: str, depth: int = 0, parent: str = "") -> "Report":
        rep = cls(path=os.path.abspath(path), depth=depth, parent=parent,
                  started_at=time.time())
        try:
            if os.path.isdir(path):
                rep.size = _dir_size(path)
            else:
                rep.size = os.path.getsize(path)
        except OSError:
            rep.size = 0
        rep.md5, rep.sha256 = _hashes(path)
        return rep

    def to_dict(self, with_children: bool = True) -> Dict[str, Any]:
        d: Dict[str, Any] = {
            "path": self.path,
            "size": self.size,
            "sha256": self.sha256,
            "md5": self.md5,
            "format": self.format,
            "subformat": self.subformat,
            "arch": self.arch,
            "bits": self.bits,
            "endian": self.endian,
            "machine": self.machine,
            "entrypoint": _hex(self.entrypoint),
            "image_base": _hex(self.image_base),
            "subsystem": self.subsystem,
            "compiler": self.compiler,
            "packed": list(self.packed),
            "sections": [s.to_dict() for s in self.sections],
            "imports": [i.to_dict() for i in self.imports],
            "exports": [e.to_dict() for e in self.exports],
            "symbols": [s.to_dict() for s in self.symbols],
            "functions": [f.to_dict() for f in self.functions],
            "libraries": list(self.libraries),
            "resources": [r.to_dict() for r in self.resources],
            "strings": list(self.strings),
            "findings": [f.to_dict() for f in self.findings],
            "artifacts": [a.to_dict() for a in self.artifacts],
            "tool_results": self.tool_results,
            "errors": list(self.errors),
            "depth": self.depth,
            "parent": self.parent,
            "started_at": self.started_at,
            "elapsed": round(self.elapsed, 3),
        }
        if with_children:
            d["children"] = [c.to_dict(with_children=True) for c in self.children]
        return d

    # convenience counters used by the report renderer
    def summary(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "format": self.format + ("/" + self.subformat if self.subformat else ""),
            "arch": f"{self.arch}/{self.bits}" if self.bits else self.arch,
            "size": self.size,
            "sections": len(self.sections),
            "imports": len(self.imports),
            "exports": len(self.exports),
            "functions": len(self.functions),
            "decompiled": sum(1 for f in self.functions if f.decompiled),
            "strings": len(self.strings),
            "children": len(self.children),
            "findings": len(self.findings),
            "errors": len(self.errors),
        }


def _dir_size(path: str, limit: int = 1 << 30) -> int:
    total = 0
    for dirpath, _dirs, names in os.walk(path):
        for name in names:
            try:
                total += os.path.getsize(os.path.join(dirpath, name))
            except OSError:
                continue
            if total > limit:
                return total
    return total


def _hashes(path: str) -> tuple:
    md5 = hashlib.md5()
    sha = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                md5.update(chunk)
                sha.update(chunk)
    except OSError:
        return "", ""
    return md5.hexdigest(), sha.hexdigest()


def host_info() -> Dict[str, Any]:
    return {
        "python": platform.python_version(),
        "system": platform.platform(),
        "machine": platform.machine(),
    }
