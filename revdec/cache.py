"""Content-addressed analysis cache for the production scan engine.

A cache entry is keyed by the *content* of the analysed file plus everything
that can change the analysis result::

    key = sha256(sha256(file) + profile + options-hash + toolchain-fingerprint)

so renaming / moving a file reuses its result while a revdec upgrade, a new
radare2 build or a different ``--profile`` invalidates it.

Layout under ``root``::

    <key>.json        Report.to_dict() of the analysed object (compact JSON)
    <key>.meta.json   provenance: source path, size, mtime, elapsed, profile,
                      tool fingerprint, cache version
    meta.json         aggregate index (written on demand by :meth:`write_index`)

Everything is written with a tmp-file + ``os.replace`` dance, so a killed scan
never leaves a half-written entry; a corrupted entry is ignored on read and
simply overwritten by the next successful analysis.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from typing import Any, Dict, Optional

from . import __version__

CACHE_VERSION = 1

# Only these Options fields change the analysis output (see task-12); budget /
# output-directory fields are deliberately excluded so moving ``-o`` keeps hits.
_RELEVANT_OPTION_FIELDS = (
    "decompile",
    "max_functions",
    "strings_limit",
    "deep",
    "vm_trace",
    "force_unpack",
)


# --------------------------------------------------------------------------- io
def atomic_write_json(path: str, obj: Any, *, indent: Optional[int] = None) -> None:
    """Write ``obj`` as JSON atomically (tmp file in the same dir + rename)."""
    directory = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", suffix=".json", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, ensure_ascii=False, indent=indent, default=str)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:  # pragma: no cover - exotic filesystems
                pass
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def atomic_write_text(path: str, text: str) -> None:
    """Write a text file atomically."""
    directory = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", suffix=".txt", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:  # pragma: no cover
                pass
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# ------------------------------------------------------------------ fingerprints
def tool_fingerprint(tc: Any) -> str:
    """Short stable fingerprint of revdec + every *available* external tool.

    ``tc`` is a :class:`revdec.tools.Toolchain` (or anything with ``status()``);
    ``None`` yields a fingerprint that only covers revdec itself.
    """
    parts = [f"revdec={__version__}", f"cache={CACHE_VERSION}"]
    status: Dict[str, Any] = {}
    if tc is not None:
        try:
            status = tc.status() or {}
        except Exception:
            status = {}
    for name in sorted(status):
        info = status[name] or {}
        available = info.get("available")
        if available in (True, "yes", "Yes", "YES"):
            version = str(info.get("version") or "")[:120]
            parts.append(f"{name}={version}")
    return hashlib.sha256("\n".join(parts).encode("utf-8", "replace")).hexdigest()[:16]


def options_fingerprint(opts: Any) -> str:
    """Hash the Options fields that actually change the analysis result."""
    payload: Dict[str, Any] = {}
    if opts is not None:
        for field_name in _RELEVANT_OPTION_FIELDS:
            payload[field_name] = getattr(opts, field_name, None)
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()[:16]


# ----------------------------------------------------------------------- cache
class FileCache:
    """Content-addressed report cache (safe for repeated scans)."""

    def __init__(self, root: str, tool_fp: str = "", profile: str = "") -> None:
        self.root = os.path.abspath(root) if root else ""
        self.tool_fp = tool_fp or "no-tools"
        self.profile = profile or ""
        self.hits = 0
        self.misses = 0
        self.stores = 0
        self.corrupt = 0

    # -- paths -------------------------------------------------------------
    def report_path(self, key: str) -> str:
        return os.path.join(self.root, f"{key}.json")

    def meta_path(self, key: str) -> str:
        return os.path.join(self.root, f"{key}.meta.json")

    def index_path(self) -> str:
        return os.path.join(self.root, "meta.json")

    # -- key ---------------------------------------------------------------
    def key(self, sha256_hex: str, opts: Any = None, profile: str = "") -> str:
        prof = profile or self.profile or (
            getattr(opts, "profile", "") if opts is not None else "")
        payload = {
            "cache": CACHE_VERSION,
            "sha256": str(sha256_hex or ""),
            "profile": prof or "",
            "tools": self.tool_fp,
            "opts": options_fingerprint(opts) if opts is not None else "",
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True).encode("utf-8")
        ).hexdigest()

    # -- read --------------------------------------------------------------
    def get(self, key: str) -> Optional[Dict[str, Any]]:
        path = self.report_path(key)
        if not key or not os.path.isfile(path):
            self.misses += 1
            return None
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            self.corrupt += 1
            self._drop(path)
            self.misses += 1
            return None
        if not isinstance(data, dict) or "format" not in data or "functions" not in data:
            self.corrupt += 1
            self._drop(path)
            self.misses += 1
            return None
        self.hits += 1
        return data

    # -- write -------------------------------------------------------------
    def put(self, key: str, report: Dict[str, Any],
            meta: Optional[Dict[str, Any]] = None) -> bool:
        if not key or not isinstance(report, dict):
            return False
        os.makedirs(self.root, exist_ok=True)
        info: Dict[str, Any] = {
            "key": key,
            "path": report.get("path", ""),
            "size": report.get("size", 0),
            "format": report.get("format", ""),
            "subformat": report.get("subformat", ""),
            "mtime": 0.0,
            "elapsed": report.get("elapsed", 0.0),
            "profile": self.profile,
            "tool_fingerprint": self.tool_fp,
            "revdec_version": __version__,
            "cache_version": CACHE_VERSION,
            "cached_at": round(time.time(), 3),
        }
        source = info["path"]
        if source:
            try:
                st = os.stat(source)
                info["size"] = info["size"] or st.st_size
                info["mtime"] = round(st.st_mtime, 3)
            except OSError:
                pass
        if meta:
            info.update({k: v for k, v in meta.items() if v is not None})
        try:
            atomic_write_json(self.report_path(key), report)
            atomic_write_json(self.meta_path(key), info)
        except OSError:
            return False
        self.stores += 1
        return True

    # -- housekeeping ------------------------------------------------------
    def _drop(self, path: str) -> None:
        try:
            os.unlink(path)
        except OSError:
            pass

    def stats(self) -> Dict[str, Any]:
        entries = 0
        total = 0
        if self.root and os.path.isdir(self.root):
            for name in os.listdir(self.root):
                if not name.endswith(".json") or name == "meta.json":
                    continue
                if name.endswith(".meta.json"):
                    continue
                entries += 1
                try:
                    total += os.path.getsize(os.path.join(self.root, name))
                except OSError:
                    continue
        return {
            "root": self.root,
            "entries": entries,
            "bytes": total,
            "hits": self.hits,
            "misses": self.misses,
            "stores": self.stores,
            "corrupt": self.corrupt,
            "tool_fingerprint": self.tool_fp,
            "cache_version": CACHE_VERSION,
        }

    def write_index(self) -> Optional[Dict[str, Any]]:
        """Write the aggregate ``meta.json`` index (last state of the cache)."""
        if not self.root or not os.path.isdir(self.root):
            return None
        items: Dict[str, Any] = {}
        for name in sorted(os.listdir(self.root)):
            if not name.endswith(".meta.json"):
                continue
            key = name[: -len(".meta.json")]
            try:
                with open(os.path.join(self.root, name), "r", encoding="utf-8") as fh:
                    items[key] = json.load(fh)
            except (OSError, ValueError):
                continue
        index = {
            "generated_at": round(time.time(), 3),
            "revdec_version": __version__,
            "cache_version": CACHE_VERSION,
            "tool_fingerprint": self.tool_fp,
            "profile": self.profile,
            "entries": len(items),
            "items": items,
        }
        try:
            atomic_write_json(self.index_path(), index, indent=2)
        except OSError:
            return None
        return index
