"""Production scan engine: recursive discovery, parallel analysis, caching.

``revdec scan TARGET`` walks a directory, a macOS ``.app`` bundle or an
unpacked installer, orders every analysable object by value (main executable
and Electron ``app.asar`` first, frameworks next, archives after, resources
never), then analyses them with a pool of worker processes - one output
directory and one isolated failure per object - while streaming one JSON line
per finished object.  Reports are stored in a content-addressed cache, so an
identical second scan reuses every result and finishes near-instantly.

Public API
----------
``discover(target, ...) -> List[Candidate]``
    Deterministic (priority, path) list of discovered candidates.
``run_scan(target, outdir=..., opts=..., jobs=..., cache_dir=...,
           jsonl_path=..., max_files=..., quiet=..., timeout=...) -> dict``
    Execute the scan and write ``summary.json``, ``index.md``, ``scan.jsonl``
    and per-item ``items/<NNNN>-<sha>-<name>/report.json`` under ``outdir``.
``render_summary(summary) -> str``
    Human/Markdown rendering of the summary dict.
"""
from __future__ import annotations

import concurrent.futures as cf
import json
import multiprocessing
import multiprocessing.connection
import os
import signal
import sys
import time
import traceback
from collections import Counter
from dataclasses import dataclass, replace
from typing import Any, Dict, List, Optional, Tuple

from . import __version__, cache as cache_mod
from .backends.base import Options
from .pipeline import analyze
from .tools import Toolchain
from .triage import detect
from .util import human_size, safe_name, sha256_file

# --------------------------------------------------------------------- limits
DEFAULT_MAX_ITEMS = 500          # hard safety cap when --max-files is 0
WALK_FILE_LIMIT = 500_000        # stop walking pathological trees
CANDIDATE_LIMIT = 100_000        # stop collecting after this many candidates
MAX_WORKERS = 64
GIB = 1 << 30
MIB = 1 << 20
HARD_FILE_CAP = 2 * GIB          # main targets / --deep: never read above this
LARGE_FILE_CAP = 250 * MIB       # secondary objects: skip above this by default
# Fast triage scans of huge app frameworks are bounded lower; the main
# executable / app.asar / installer stay analysable regardless.
PROFILE_SECONDARY_CAP = {
    "fast": 96 * MIB,
    "balanced": LARGE_FILE_CAP,
    "deep": HARD_FILE_CAP,
}
# Hard per-object wall-clock budget enforced around analyze() (SIGALRM).  The
# CLI's --timeout can only tighten this, never exceed the profile ceiling, so a
# fast triage scan cannot inherit a 900s backend timeout from a deep preset.
PROFILE_HARD_TIMEOUT = {
    "fast": 120.0,
    "balanced": 240.0,
    "deep": 900.0,
}
CACHE_DIR_NAMES = {".cache", "node_modules", "__pycache__", ".git", ".svn", ".hg",
                   "bower_components", ".gradle", "DerivedData"}

# --------------------------------------------------------------- extensions
SCRIPT_EXTS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".py", ".pyw", ".sh",
               ".bash", ".zsh", ".fish", ".ps1", ".psm1", ".bat", ".cmd", ".vbs",
               ".vbe", ".rb", ".pl", ".pm", ".lua", ".php", ".tcl", ".awk",
               ".sed", ".coffee", ".dart", ".kt", ".scala", ".rs", ".go"}
PLIST_EXTS = {".plist", ".strings", ".stringsdict", ".entitlements"}
IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tif", ".tiff", ".webp",
              ".ico", ".icns", ".svg", ".heic", ".psd", ".xcf", ".cur", ".ani",
              ".tga", ".exr", ".hdr"}
FONT_EXTS = {".ttf", ".otf", ".ttc", ".woff", ".woff2", ".eot", ".dfont", ".pfb",
             ".pfa"}
MEDIA_EXTS = {".mp3", ".mp4", ".m4a", ".wav", ".aiff", ".aif", ".flac", ".ogg",
              ".ogv", ".avi", ".mov", ".mkv", ".webm", ".wmv", ".flv", ".m4v",
              ".mid", ".midi", ".webp"}
DOC_EXTS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf",
            ".epub", ".pages", ".numbers", ".key", ".odt", ".ods"}
TEXT_EXTS = {".txt", ".md", ".markdown", ".rst", ".html", ".htm", ".xhtml",
             ".css", ".scss", ".less", ".json", ".json5", ".jsonl", ".xml",
             ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".map", ".csv",
             ".tsv", ".log", ".nfo", ".reg", ".desktop", ".gyp", ".gypi",
             ".cmake", ".mk", ".gradle", ".properties", ".po", ".pot",
             ".resx", ".srt", ".vtt", ".wasm.map"}
DATA_EXTS = {".pak", ".dat", ".bin", ".db", ".sqlite", ".sqlite3", ".idx",
             ".tmp", ".lock", ".bak", ".old", ".pyc", ".pyo", ".o", ".a",
             ".lib", ".obj", ".pdb", ".ilk", ".exp", ".res", ".toc",
             ".snapshot", ".blob", ".nib", ".xib", ".storyboard", ".car",
             ".pch", ".gch", ".dSYM"}
ARCHIVE_EXTS = {".zip", ".jar", ".apk", ".aar", ".war", ".asar", ".7z", ".rar",
                ".cab", ".dmg", ".msi", ".xpi", ".nupkg", ".whl", ".egg",
                ".tar", ".gz", ".tgz", ".bz2", ".xz", ".zst", ".zstd",
                ".pkg", ".appx", ".msix", ".snap", ".crx", ".xar", ".deb",
                ".rpm", ".ipa", ".vsix", ".cab"}
BINARY_EXTS = {".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".efi", ".dylib",
               ".so", ".node", ".bundle", ".appex", ".dSYM"}
_EXT_FORMAT_HINTS = {
    ".exe": "pe", ".dll": "pe", ".sys": "pe", ".scr": "pe", ".cpl": "pe",
    ".ocx": "pe", ".efi": "pe", ".dylib": "macho", ".so": "elf",
    ".node": "binary", ".bundle": "macho", ".appex": "macho",
    ".zip": "zip", ".jar": "jar", ".apk": "apk", ".aar": "jar", ".war": "jar",
    ".asar": "asar", ".7z": "7z", ".rar": "rar", ".cab": "cab", ".dmg": "dmg",
    ".msi": "msi", ".xpi": "zip", ".nupkg": "zip", ".whl": "zip",
    ".egg": "zip", ".crx": "zip", ".vsix": "zip", ".tar": "tar",
    ".gz": "gzip", ".tgz": "gzip", ".bz2": "bzip2", ".xz": "xz",
    ".zst": "zstd", ".zstd": "zstd", ".pkg": "pkg", ".appx": "zip",
    ".msix": "zip", ".ipa": "zip", ".xar": "xar", ".deb": "archive",
    ".rpm": "archive",
}
BINARY_FORMATS = {"pe", "elf", "macho", "dex", "javaclass", "binary"}
ARCHIVE_FORMATS = {"zip", "jar", "apk", "asar", "7z", "rar", "cab", "dmg",
                   "msi", "tar", "gzip", "bzip2", "xz", "zstd", "pkg", "xar",
                   "cfb", "archive", "crx", "executable"}

_MACHO_MAGICS = {b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
                 b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"}
_FAT_MAGICS = {b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"}

PRIORITY_MAIN = 0
PRIORITY_CONTAINER = 1
PRIORITY_FRAMEWORK = 2
PRIORITY_BINARY = 3
PRIORITY_ARCHIVE = 4
PRIORITY_SCRIPT = 5
PRIORITY_METADATA = 6


# ------------------------------------------------------------------ candidate
@dataclass
class Candidate:
    """One discovered object, ordered by (priority, rel path)."""

    path: str                 # absolute path
    rel: str                  # path relative to the scan target (for display)
    format: str               # cheap magic/extension guess
    size: int
    priority: int
    kind: str                 # target | main-executable | asar | installer | ...
    actionable: bool = True   # False = metadata only (script/plist/...)
    reason: str = ""          # why it is not actionable

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "rel": self.rel,
            "format": self.format,
            "size": self.size,
            "priority": self.priority,
            "kind": self.kind,
            "actionable": self.actionable,
            "reason": self.reason,
        }


# --------------------------------------------------------------- cheap sniff
def _read_head(path: str, size: int = 512) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(size)
    except OSError:
        return b""


def _read_tail(path: str, size: int = 512) -> bytes:
    try:
        total = os.path.getsize(path)
        with open(path, "rb") as fh:
            fh.seek(max(0, total - size))
            return fh.read(size)
    except OSError:
        return b""


def _looks_like_asar(head: bytes, size: int) -> bool:
    if len(head) < 8 or size <= 8:
        return False
    header_size = int.from_bytes(head[0:4], "little")
    if not (4 < header_size < size):
        return False
    return head[4:5] in (b"{", b"\x00")


def _magic_format(path: str, ext: str, size: int) -> str:
    """Cheap 512-byte magic sniff (no external tool, no full read)."""
    head = _read_head(path, 512)
    if not head:
        return ""
    if head.startswith(b"#!"):
        return "script"  # shebang launcher, never a binary
    if head.startswith(b"MZ"):
        return "pe"
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head[:4] in _MACHO_MAGICS:
        return "macho"
    if head[:4] in _FAT_MAGICS:
        major = int.from_bytes(head[6:8], "big") if len(head) >= 8 else 0
        return "javaclass" if 45 <= major <= 80 else "macho"
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06") \
            or head.startswith(b"PK\x07\x08"):
        return "zip"
    if head.startswith(b"dex\n"):
        return "dex"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if head.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if head.startswith(b"MSCF"):
        return "cab"
    if head.startswith(b"\xd0\xcf\x11\xe0"):
        return "cfb"
    if head.startswith(b"%PDF"):
        return "pdf"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"BZh"):
        return "bzip2"
    if head[:4] == b"\xfd7zXZ\x00":
        return "xz"
    if head[:4] == b"\x28\xb5\x2f\xfd":
        return "zstd"
    if head[257:262] == b"ustar":
        return "tar"
    if _looks_like_asar(head, size):
        return "asar"
    if ext == ".dmg":
        tail = _read_tail(path, 512)
        if tail[:4] == b"koly" or b"koly" in tail:
            return "dmg"
    return ""


def sniff_format(path: str, size: int = -1) -> str:
    """Best cheap format guess from extension + magic prefix."""
    ext = os.path.splitext(path)[1].lower()
    if size < 0:
        try:
            size = os.path.getsize(path)
        except OSError:
            return "unknown"
    fmt = _magic_format(path, ext, size)
    hint = _EXT_FORMAT_HINTS.get(ext, "")
    if fmt == "zip" and hint in ("apk", "jar"):
        fmt = hint
    elif fmt == "cfb" and ext == ".msi":
        fmt = "msi"
    elif not fmt:
        fmt = hint
    if ext == ".asar" or fmt == "asar":
        fmt = "asar"
    return fmt or "unknown"


def _ignore_category(ext: str, name: str) -> str:
    if ext in IMAGE_EXTS:
        return "image"
    if ext in FONT_EXTS:
        return "font"
    if ext in MEDIA_EXTS:
        return "media"
    if ext in DOC_EXTS:
        return "document"
    if ext in SCRIPT_EXTS:
        return "script"
    if ext in PLIST_EXTS:
        return "plist"
    if ext in TEXT_EXTS:
        return "text"
    if ext in DATA_EXTS:
        return "data"
    if name == ".DS_Store" or name.lower().endswith((".ds_store", ".localized")):
        return "system"
    return "unclassified"


def _classify(rel: str, ext: str, fmt: str, target_is_file: bool
              ) -> Optional[Tuple[str, int, bool, str]]:
    """Return (kind, priority, actionable, reason) or None to ignore."""
    low = rel.lower().replace("\\", "/")
    name = low.rsplit("/", 1)[-1]
    dirs = low.split("/")[:-1]
    bonus = 2 if any(part in CACHE_DIR_NAMES for part in dirs) else 0
    if target_is_file:
        return ("target", PRIORITY_MAIN, True, "")
    if name == "app.asar":
        return ("asar", PRIORITY_CONTAINER + bonus, True, "")
    is_main = "contents/macos/" in "/" + low
    # Text lives in Resources/MacOS too (JS launchers, shell wrappers): judge
    # the content first so a .js file never gets analysed as an executable.
    if fmt in BINARY_FORMATS:
        if is_main:
            return ("main-executable", PRIORITY_MAIN, True, "")
        frameworkish = (
            ext in (".dylib", ".so", ".node", ".bundle")
            or "frameworks/" in low
            or ".framework/" in low
        )
        if frameworkish:
            return ("framework-binary", PRIORITY_FRAMEWORK + bonus, True, "")
        if fmt == "pe" and any(k in name for k in ("setup", "install", "update",
                                                   "patch")):
            return ("installer", PRIORITY_CONTAINER + bonus, True, "")
        return ("binary", PRIORITY_BINARY + bonus, True, "")
    if fmt in ARCHIVE_FORMATS:
        return ("archive", PRIORITY_ARCHIVE + bonus, True, "")
    if fmt == "pdf":
        return None
    if ext in SCRIPT_EXTS or fmt == "script":
        return ("script", PRIORITY_SCRIPT + bonus, False, "metadata-only")
    if ext in PLIST_EXTS:
        return ("plist", PRIORITY_METADATA + bonus, False, "metadata-only")
    if is_main:
        # Unknown-content file in a MacOS/ directory (odd wrapper); worth a
        # cheap analysis rather than silently dropping it.
        return ("main-executable", PRIORITY_MAIN, True, "")
    return None


# ------------------------------------------------------------------- discovery
def _excluded(path: str, excluded: List[str]) -> bool:
    real = os.path.realpath(path)
    for ex in excluded:
        if real == ex or real.startswith(ex + os.sep):
            return True
    return False


def _dir_names(names: List[str]) -> List[str]:
    """Prune VCS caches and symlinked directories, keep everything analysable."""
    kept = []
    for name in names:
        if name in (".git", ".svn", ".hg", "__pycache__", ".Trash"):
            continue
        kept.append(name)
    kept.sort()
    return kept


def _discover(target: str, outdir: str = "", cache_dir: str = ""
              ) -> Tuple[List[Candidate], Counter, Counter, List[str], int]:
    """Walk ``target`` and classify every file.

    Returns ``(candidates, skipped_reasons, ignored_categories, notes,
    ignored_total)``.
    """
    notes: List[str] = []
    candidates: List[Candidate] = []
    skipped: Counter = Counter()
    ignored: Counter = Counter()
    ignored_total = 0
    target = os.path.abspath(target)
    target_is_file = os.path.isfile(target)
    excluded = [p for p in (os.path.realpath(outdir) if outdir else "",
                            os.path.realpath(cache_dir) if cache_dir else "")
                if p]
    base = target if target_is_file else target
    files_seen = 0

    def add_file(path: str, rel: str) -> None:
        nonlocal ignored_total
        if len(candidates) >= CANDIDATE_LIMIT:
            return
        try:
            st = os.lstat(path)
        except OSError:
            ignored["unreadable"] += 1
            ignored_total += 1
            return
        if os.path.islink(path):
            ignored["symlink"] += 1
            ignored_total += 1
            return
        size = st.st_size
        name = os.path.basename(path)
        ext = os.path.splitext(name)[1].lower()
        fmt = sniff_format(path, size)
        classified = _classify(rel, ext, fmt, target_is_file)
        if classified is None and len(candidates) < CANDIDATE_LIMIT:
            # Second chance: no extension and no magic hit.  Run revdec's cheap
            # triage on the prefix - this catches extension-less executables,
            # FAT/PyInstaller stubs and archives renamed to .dat/.bin.
            if fmt in ("unknown", "") and size >= 1024 and \
                    _ignore_category(ext, name.lower()) == "unclassified":
                try:
                    tri = detect(path)
                except Exception:  # pragma: no cover - triage never raises
                    tri = None
                tfmt = (getattr(tri, "format", "") or "") if tri else ""
                if tfmt in BINARY_FORMATS:
                    classified = ("binary", PRIORITY_BINARY, True, "")
                    fmt = tfmt
                elif tfmt in ARCHIVE_FORMATS:
                    classified = ("archive", PRIORITY_ARCHIVE, True, "")
                    fmt = tfmt
        if classified is None:
            ignored[_ignore_category(ext, name.lower())] += 1
            ignored_total += 1
            return
        kind, priority, actionable, reason = classified
        candidates.append(Candidate(
            path=path, rel=rel, format=fmt, size=size,
            priority=max(0, min(int(priority), 99)), kind=kind,
            actionable=actionable, reason=reason,
        ))

    if target_is_file:
        add_file(target, os.path.basename(target))
    elif os.path.isdir(target):
        stop = False
        for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
            if _excluded(dirpath, excluded):
                dirnames[:] = []
                continue
            dirnames[:] = [d for d in _dir_names(dirnames)
                           if not os.path.islink(os.path.join(dirpath, d))]
            if not dirnames and not filenames:
                continue
            for name in sorted(filenames):
                files_seen += 1
                if files_seen > WALK_FILE_LIMIT:
                    notes.append(f"walk stopped after {WALK_FILE_LIMIT} files "
                                 f"(pathological tree); results are partial")
                    stop = True
                    break
                add_file(os.path.join(dirpath, name),
                         os.path.relpath(os.path.join(dirpath, name), base))
            if stop:
                break
            if len(candidates) >= CANDIDATE_LIMIT:
                notes.append(f"candidate list capped at {CANDIDATE_LIMIT} entries")
                break
    elif os.path.islink(target):
        add_file(target, os.path.basename(target))
    else:
        notes.append(f"target does not exist: {target}")

    candidates.sort(key=lambda c: (c.priority, c.rel))
    return candidates, skipped, ignored, notes, ignored_total


def discover(target: str, *, outdir: str = "", cache_dir: str = "",
             max_files: int = 0) -> List[Candidate]:
    """Deterministically ordered candidates found under ``target``.

    ``max_files`` caps the returned *analysable* candidates (``0`` = all
    discovered, up to the safety cap); metadata-only candidates are always
    included so callers can report them.
    """
    candidates = _discover(target, outdir=outdir, cache_dir=cache_dir)[0]
    actionable = [c for c in candidates if c.actionable]
    if max_files and max_files > 0:
        keep = {id(c) for c in actionable[:max_files]}
        return [c for c in candidates if (not c.actionable) or id(c) in keep]
    return candidates


# ------------------------------------------------------------- queue selection
def _select_queue(candidates: List[Candidate], opts: Options, max_files: int,
                  notes: List[str]) -> Tuple[List[Candidate],
                                             Counter, Counter, int]:
    """Split discovered candidates into the analysis queue and skip counters."""
    skipped: Counter = Counter()
    metadata: Counter = Counter()
    profile = (getattr(opts, "profile", "") or "balanced").lower()
    deep = bool(getattr(opts, "deep", False))
    secondary_cap = PROFILE_SECONDARY_CAP.get(profile, LARGE_FILE_CAP)
    if deep:
        secondary_cap = HARD_FILE_CAP
    explicit_cap = max_files if max_files and max_files > 0 else 0
    env_cap = 0
    try:
        if os.environ.get("REVDEC_SCAN_MAX_ITEMS"):
            env_cap = int(os.environ["REVDEC_SCAN_MAX_ITEMS"])
    except (TypeError, ValueError):
        env_cap = 0
    cap = explicit_cap or env_cap or DEFAULT_MAX_ITEMS
    queue: List[Candidate] = []
    too_large: Counter = Counter()
    for cand in candidates:
        if not cand.actionable:
            metadata[cand.kind] += 1
            skipped["metadata-only"] += 1
            continue
        if cand.size <= 0:
            skipped["empty-file"] += 1
            continue
        limit = HARD_FILE_CAP if (
            deep or cand.priority <= PRIORITY_CONTAINER) else secondary_cap
        if cand.size > limit:
            too_large[cand.kind] += 1
            skipped["too-large"] += 1
            continue
        if len(queue) >= cap:
            skipped["analysis-cap"] += 1
            continue
        queue.append(cand)
    if explicit_cap and skipped["analysis-cap"]:
        notes.append(f"--max-files {explicit_cap}: skipped "
                     f"{skipped['analysis-cap']} analysable candidates")
    elif skipped["analysis-cap"] and not explicit_cap:
        notes.append(f"analysis cap {cap} applied (skipped "
                     f"{skipped['analysis-cap']} candidates; set "
                     f"REVDEC_SCAN_MAX_ITEMS to raise it)")
    if too_large:
        detail = ", ".join(f"{n} {k}" for k, n in sorted(too_large.items()))
        notes.append(f"skipped {sum(too_large.values())} object(s) above the "
                     f"{human_size(secondary_cap)} profile budget ({detail}); "
                     f"use --deep to analyse them")
    if metadata:
        detail = ", ".join(f"{n} {k}" for k, n in sorted(metadata.items()))
        notes.append(f"{sum(metadata.values())} metadata-only candidates "
                     f"(not analysed): {detail}")
    return queue, skipped, metadata, cap


# ------------------------------------------------------------------ worker glue
_WORKER_TC: Optional[Toolchain] = None


class _AnalysisTimeout(BaseException):
    """Raised by the SIGALRM watchdog inside a worker process."""


def _timeout_handler(signum, frame):  # noqa: ARG001 - signal API
    raise _AnalysisTimeout("per-file analysis budget exceeded")


def _arm_timeout(seconds: float) -> Any:
    if not seconds or seconds <= 0 or not hasattr(signal, "SIGALRM"):
        return None
    try:
        previous = signal.signal(signal.SIGALRM, _timeout_handler)
        signal.setitimer(signal.ITIMER_REAL, max(1.0, float(seconds)))
        return previous
    except (ValueError, OSError, AttributeError):  # pragma: no cover
        return None


def _disarm_timeout(previous: Any) -> None:
    if previous is None or not hasattr(signal, "SIGALRM"):
        return
    try:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
    except (ValueError, OSError):  # pragma: no cover
        pass


def _worker_init() -> None:
    global _WORKER_TC
    try:
        _WORKER_TC = Toolchain()
    except Exception:  # pragma: no cover - never kill a worker over this
        _WORKER_TC = None


def _get_worker_toolchain() -> Optional[Toolchain]:
    global _WORKER_TC
    if _WORKER_TC is None:
        try:
            _WORKER_TC = Toolchain()
        except Exception:  # pragma: no cover
            _WORKER_TC = None
    return _WORKER_TC


def _analyze_worker(task: Dict[str, Any]) -> Dict[str, Any]:
    """Analyse one candidate inside a worker process; never raises to the pool."""
    started = time.time()
    path = task.get("path", "")
    outdir = task.get("outdir", "")
    opts: Options = task.get("opts") or Options()
    budget = float(task.get("timeout") or 0)
    previous = None
    try:
        tc = _get_worker_toolchain()
        previous = _arm_timeout(budget)
        rep = analyze(path, outdir, opts, tc=tc)
        _disarm_timeout(previous)
        previous = None
        return {"ok": True, "path": path, "report": rep.to_dict(),
                "elapsed": time.time() - started}
    except _AnalysisTimeout:
        _disarm_timeout(previous)
        return {"ok": False, "path": path, "timeout": True,
                "error": f"analysed exceeded the per-file budget of "
                         f"{budget:.0f}s",
                "elapsed": time.time() - started}
    except BaseException as exc:  # noqa: BLE001 - isolation is the point
        _disarm_timeout(previous)
        return {"ok": False, "path": path,
                "error": f"{type(exc).__name__}: {exc}",
                "traceback": traceback.format_exc(limit=4),
                "elapsed": time.time() - started}


def _kill_process_tree(pid: int) -> None:
    """SIGKILL a worker and every tool it spawned (new session => killpg)."""
    if pid <= 0:
        return
    try:
        os.killpg(pid, signal.SIGKILL)
        return
    except (ProcessLookupError, PermissionError, OSError):
        pass
    try:
        os.kill(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _worker_entry(conn: Any) -> None:
    """Long-lived worker: analyse tasks until told to stop.

    Kept alive across tasks so the expensive Python imports / Toolchain
    discovery are paid once per worker instead of once per analysed object
    (the spawn-per-task version added seconds of overhead to every file).
    """
    try:
        os.setsid()   # process-group leader: the parent can kill our tools too
    except OSError:   # pragma: no cover
        pass
    while True:
        try:
            payload = conn.recv()
        except (EOFError, OSError):
            break
        if payload is None:
            break
        try:
            result = _analyze_worker(payload)
        except BaseException as exc:  # noqa: BLE001 - isolation is the point
            result = {"ok": False, "path": payload.get("path", ""),
                      "error": f"{type(exc).__name__}: {exc}", "elapsed": 0.0}
        try:
            conn.send(result)
        except (BrokenPipeError, OSError, EOFError):
            break
    try:
        conn.close()
    except OSError:
        pass


def _run_tasks_with_watchdog(tasks: List[Dict[str, Any]], opts: Options,
                             hard_timeout: float, item_backend_timeout: float,
                             jobs: int,
                             on_result: Any, notes: List[str],
                             grace: float = 5.0) -> None:
    """Run analysis tasks on long-lived worker processes with a hard deadline.

    SIGALRM inside a shared worker is not reliable when a native tool
    (radare2/ghidra) blocks in C: a real scan once recorded 943 s for an object
    whose fast-profile budget was 120 s.  Each worker is a process-group leader;
    the parent enforces the per-object deadline and SIGKILLs the whole group
    when it passes (tools spawned by the worker die with it), then starts a
    replacement worker.  Workers are reused between tasks so spawn overhead is
    paid once per worker, not once per object.
    """
    context = multiprocessing.get_context("spawn")
    pending = list(tasks)
    workers: List[Dict[str, Any]] = []
    timed_out = 0
    crashed = 0

    def start_worker() -> Dict[str, Any]:
        parent_conn, child_conn = context.Pipe(duplex=True)
        process = context.Process(target=_worker_entry, args=(child_conn,),
                                  daemon=True)
        process.start()
        child_conn.close()
        return {"process": process, "conn": parent_conn, "item": None,
                "deadline": 0.0}

    def stop_worker(worker: Dict[str, Any]) -> None:
        _kill_process_tree(worker["process"].pid or 0)
        try:
            worker["process"].join(timeout=1.0)
        except Exception:  # pragma: no cover
            pass
        try:
            worker["conn"].close()
        except OSError:
            pass

    def restart_worker(worker: Dict[str, Any]) -> None:
        try:
            workers.remove(worker)
        except ValueError:
            pass
        stop_worker(worker)
        try:
            workers.append(start_worker())
        except (OSError, ValueError, NotImplementedError):
            pass

    try:
        wanted = min(max(1, int(jobs)), max(1, len(pending)))
        try:
            workers = [start_worker() for _ in range(wanted)]
        except (OSError, ValueError, NotImplementedError) as exc:
            notes.append(f"worker processes unavailable ({exc}); analysing "
                         f"in-process")
            raise
        while pending or any(worker["item"] is not None for worker in workers):
            for worker in list(workers):
                if worker["item"] is not None or not pending:
                    continue
                item = pending.pop(0)
                payload = {
                    "path": item["cand"].path,
                    "outdir": item["outdir"],
                    "opts": replace(opts, outdir=item["outdir"],
                                    timeout=item_backend_timeout),
                    "timeout": hard_timeout,
                }
                try:
                    worker["conn"].send(payload)
                except (BrokenPipeError, OSError, EOFError):
                    crashed += 1
                    restart_worker(worker)
                    pending.insert(0, item)
                    continue
                worker["item"] = item
                worker["deadline"] = time.time() + float(hard_timeout) + grace
            busy = [worker for worker in workers if worker["item"] is not None]
            if not busy:
                continue
            now = time.time()
            nearest = min(worker["deadline"] for worker in busy)
            wait_for = max(0.05, min(1.0, nearest - now))
            try:
                ready = multiprocessing.connection.wait(
                    [worker["conn"] for worker in busy], timeout=wait_for)
            except (OSError, ValueError):
                ready = []
            for worker in list(busy):
                if worker["conn"] not in ready:
                    continue
                item = worker["item"]
                result = None
                try:
                    if worker["conn"].poll(0.5):
                        result = worker["conn"].recv()
                except (EOFError, OSError):
                    result = None
                worker["item"] = None
                if not isinstance(result, dict):
                    crashed += 1
                    replaced = worker in workers
                    if replaced:
                        restart_worker(worker)
                    result = {"ok": False, "path": item["cand"].path,
                              "error": "worker process died without a result",
                              "elapsed": 0.0}
                on_result(item, result)
            now = time.time()
            for worker in list(workers):
                if worker["item"] is None or now <= worker["deadline"]:
                    continue
                item = worker["item"]
                timed_out += 1
                worker["item"] = None
                restart_worker(worker)
                on_result(item, {
                    "ok": False,
                    "path": item["cand"].path,
                    "timeout": True,
                    "error": (f"exceeded the per-object budget of "
                              f"{hard_timeout:.0f}s; worker killed"),
                    "elapsed": hard_timeout,
                })
    finally:
        for worker in list(workers):
            stop_worker(worker)
        if timed_out:
            notes.append(f"hard-killed {timed_out} object(s) that exceeded the "
                         f"{hard_timeout:.0f}s per-object budget")
        if crashed:
            notes.append(f"{crashed} worker process(es) died without a result")



# ------------------------------------------------------------------ run scan
def _resolve_jobs(jobs: int, total: int) -> int:
    cpus = os.cpu_count() or 4
    if jobs is None or int(jobs) <= 0:
        workers = min(8, cpus)
    else:
        workers = int(jobs)
    return max(1, min(workers, max(1, total), MAX_WORKERS))


def _safe_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _decoded_bytes(report: Dict[str, Any]) -> int:
    total = 0
    for fn in report.get("functions") or []:
        if isinstance(fn, dict):
            total += len(fn.get("decompiled") or "")
    return total


def _write_jsonl(fh, record: Dict[str, Any]) -> None:
    if fh is None:
        return
    try:
        fh.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
        fh.flush()
    except (OSError, ValueError):
        pass


def _write_item_report(outdir: str, report: Dict[str, Any]) -> None:
    try:
        cache_mod.atomic_write_json(os.path.join(outdir, "report.json"), report,
                                    indent=2)
    except OSError:
        pass


def _write_final_artifacts(outdir: str, summary: Dict[str, Any]) -> None:
    try:
        cache_mod.atomic_write_json(os.path.join(outdir, "summary.json"), summary,
                                    indent=2)
    except OSError:
        pass
    text = render_summary(summary)
    try:
        cache_mod.atomic_write_text(os.path.join(outdir, "index.md"), text)
    except OSError:
        pass


def run_scan(target: str, outdir: str = "", opts: Optional[Options] = None,
             jobs: int = 0, cache_dir: str = "", jsonl_path: str = "",
             max_files: int = 0, quiet: bool = False,
             timeout: float = 240.0) -> Dict[str, Any]:
    """Scan ``target`` recursively and analyse every interesting object.

    See the module docstring for the output contract.  Returns the summary dict
    that is also written to ``<outdir>/summary.json``.
    """
    opts = opts or Options()
    profile = getattr(opts, "profile", "") or "balanced"
    started = time.time()
    target_abs = os.path.abspath(target)
    if not outdir:
        name = os.path.basename(target_abs.rstrip(os.sep)) or "target"
        outdir = os.path.join("out", "scan-" + safe_name(name))
    outdir = os.path.abspath(outdir)
    cache_root = os.path.abspath(cache_dir or os.path.join(outdir, ".cache"))
    jsonl_path = os.path.abspath(jsonl_path or os.path.join(outdir, "scan.jsonl"))
    try:
        os.makedirs(outdir, exist_ok=True)
        os.makedirs(os.path.join(outdir, "items"), exist_ok=True)
    except OSError as exc:
        raise RuntimeError(f"cannot create output directory {outdir}: {exc}") from exc

    notes: List[str] = []
    errors: List[Dict[str, Any]] = []
    formats: Counter = Counter()
    findings: Counter = Counter()
    finding_levels: Dict[str, str] = {}
    largest: List[Dict[str, Any]] = []
    slowest: List[Dict[str, Any]] = []
    skipped_reasons: Counter = Counter()
    analysed = 0
    cached_hits = 0
    failed = 0
    analysed_bytes = 0
    backend_error_count = 0
    backend_error_kinds: Counter = Counter()
    done_ids: set = set()
    interrupted = False
    pool = None
    jsonl_fh = None

    # -- toolchain + cache ---------------------------------------------------
    tool_fp = ""
    tc: Optional[Toolchain] = None
    try:
        tc = Toolchain()
        tool_fp = cache_mod.tool_fingerprint(tc)
    except Exception as exc:  # pragma: no cover - defensive
        notes.append(f"toolchain discovery failed: {exc}")
        tool_fp = cache_mod.tool_fingerprint(None)
    file_cache = cache_mod.FileCache(cache_root, tool_fp=tool_fp,
                                     profile=profile)

    # -- discovery -----------------------------------------------------------
    candidates: List[Candidate] = []
    ignored_total = 0
    if not os.path.exists(target_abs):
        notes.append(f"target does not exist: {target_abs}")
        errors.append({"path": target_abs, "error": "target does not exist"})
        failed = 1
        summary = _finalize_summary(
            target_abs, outdir, profile, jobs, [], candidates, analysed,
            cached_hits, failed, skipped_reasons, formats, findings,
            largest, slowest, errors, notes, ignored_total, 0.0, started,
            file_cache, jsonl_path, tool_fp, interrupted,
            backend_errors=backend_error_count,
            backend_error_kinds=dict(backend_error_kinds))
        _write_final_artifacts(outdir, summary)
        return summary
    try:
        candidates, skipped_reasons, ignored_cats, walk_notes, ignored_total = \
            _discover(target_abs, outdir=outdir, cache_dir=cache_root)
        notes.extend(walk_notes)
    except Exception as exc:  # pragma: no cover - defensive
        notes.append(f"discovery failed: {type(exc).__name__}: {exc}")
        errors.append({"path": target_abs,
                       "error": f"discovery failed: {type(exc).__name__}: {exc}"})
        failed = 1
    if ignored_total:
        detail = ", ".join(f"{n} {k}" for k, n in ignored_cats.most_common(6))
        notes.append(f"ignored {ignored_total} non-analysable file(s) ({detail})")
    queue, select_skipped, metadata, cap = _select_queue(
        candidates, opts, max_files, notes)
    skipped_reasons.update(select_skipped)
    jobs_effective = _resolve_jobs(jobs, max(1, len(queue)))
    if queue:
        notes.append(f"profile {profile}: {len(queue)} object(s) selected for "
                     f"analysis ({jobs_effective} worker(s))")
    else:
        notes.append("nothing analysable discovered")

    # -- jsonl + analysis ----------------------------------------------------
    try:
        os.makedirs(os.path.dirname(jsonl_path) or ".", exist_ok=True)
        jsonl_fh = open(jsonl_path, "w", encoding="utf-8")
    except OSError as exc:
        notes.append(f"cannot open JSONL output {jsonl_path}: {exc}")
        jsonl_fh = None

    hard_timeout = _safe_float(timeout, 0.0) or _safe_float(opts.timeout, 240.0)
    if hard_timeout <= 0:
        hard_timeout = 240.0
    ceiling = PROFILE_HARD_TIMEOUT.get(profile.lower())
    if ceiling:
        hard_timeout = min(hard_timeout, ceiling)
    hard_timeout = max(10.0, hard_timeout)
    # Every backend subprocess inside analyze() also uses the same tighter
    # budget, so downstream tools (r2/emulation) cannot outlive the object.
    item_backend_timeout = min(_safe_float(opts.timeout, hard_timeout)
                              or hard_timeout, hard_timeout)
    notes.append(f"per-object budget: {hard_timeout:.0f}s hard wall, "
                 f"{item_backend_timeout:.0f}s per backend call")

    def _consume(item: Dict[str, Any], result: Optional[Dict[str, Any]],
                 cached: bool = False) -> None:
        nonlocal analysed, cached_hits, failed, analysed_bytes
        nonlocal backend_error_count
        cand: Candidate = item["cand"]
        done_ids.add(item["idx"])
        elapsed = _safe_float((result or {}).get("elapsed"), 0.0)
        ok = bool(result and result.get("ok"))
        if ok:
            report: Dict[str, Any] = result.get("report") or {}
            report["path"] = cand.path
            analysed += 1
            if cached:
                cached_hits += 1
            # Aggregate tool/backend errors that happened *inside* a report
            # (pipeline isolates them per backend; the object still succeeds).
            for backend_error in report.get("errors") or []:
                backend_error_count += 1
                key = str((backend_error or {}).get("backend") or "unknown")
                backend_error_kinds[key] += 1
            fmt = str(report.get("format") or cand.format or "unknown")
            formats[fmt] += 1
            size = int(report.get("size") or cand.size or 0)
            analysed_bytes += size
            finding_list = report.get("findings") or []
            for finding in finding_list:
                if not isinstance(finding, dict):
                    continue
                title = str(finding.get("title") or "")[:160]
                if not title:
                    continue
                level = str(finding.get("level") or "info")
                findings[(title, level)] += 1
                finding_levels.setdefault(title, level)
            funcs = len(report.get("functions") or [])
            nfind = len(finding_list)
            largest.append({"path": cand.rel, "size": size, "format": fmt,
                            "functions": funcs, "findings": nfind,
                            "kind": cand.kind, "cached": cached})
            slowest.append({"path": cand.rel, "elapsed": round(elapsed, 3),
                            "size": size, "format": fmt, "cached": cached})
            _write_jsonl(jsonl_fh, {
                "path": cand.path,
                "rel": cand.rel,
                "format": fmt,
                "subformat": str(report.get("subformat") or ""),
                "kind": cand.kind,
                "size": size,
                "functions": funcs,
                "findings": nfind,
                "imports": len(report.get("imports") or []),
                "strings": len(report.get("strings") or []),
                "decoded_bytes": _decoded_bytes(report),
                "elapsed": round(elapsed, 3),
                "cached": cached,
                "status": "ok",
                "error": "",
            })
            if item.get("outdir"):
                _write_item_report(item["outdir"], report)
            if not quiet:
                tag = " (cached)" if cached else ""
                print(f"[scan] {cand.rel} -> {fmt} "
                      f"fn={funcs} findings={nfind}{tag}", file=sys.stderr,
                      flush=True)
        else:
            # A hard-killed over-budget object is reported as a *skipped*
            # timeout, not as a fatal failure: the scan itself is healthy and
            # the object simply did not fit the per-object budget.  Genuine
            # crashes still count as failures and set the exit code.
            timed_out = bool((result or {}).get("timeout"))
            message = str((result or {}).get("error") or "analysis failed")
            if timed_out:
                skipped_reasons["timeout"] += 1
            else:
                failed += 1
            if len(errors) < 400:
                errors.append({"path": cand.rel, "error": message[:500],
                               "timeout": timed_out})
            _write_jsonl(jsonl_fh, {
                "path": cand.path,
                "rel": cand.rel,
                "format": cand.format,
                "subformat": "",
                "kind": cand.kind,
                "size": cand.size,
                "functions": 0,
                "findings": 0,
                "imports": 0,
                "strings": 0,
                "decoded_bytes": 0,
                "elapsed": round(elapsed, 3),
                "cached": False,
                "status": "timeout" if timed_out else "failed",
                "error": message[:1000],
            })
            if not quiet:
                tag = "TIMEOUT (budget)" if timed_out else "FAILED"
                print(f"[scan] {cand.rel} -> {tag}: {message[:120]}",
                      file=sys.stderr, flush=True)

    def _store_cache(item: Dict[str, Any],
                     result: Optional[Dict[str, Any]]) -> None:
        """Persist a successful analysis so the next scan is a cache hit."""
        if not result or not result.get("ok") or not result.get("report"):
            return
        try:
            file_cache.put(item["key"], result["report"], {
                "path": item["cand"].path,
                "size": item["cand"].size,
                "elapsed": result.get("elapsed", 0.0),
            })
        except OSError:
            pass

    def _run_task(task: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Analyse one non-cached queue item with a hard per-file budget."""
        cand: Candidate = task["cand"]
        outdir_item = task["outdir"]
        item_opts = replace(opts, outdir=outdir_item,
                            timeout=item_backend_timeout)
        payload = {"path": cand.path, "outdir": outdir_item, "opts": item_opts,
                   "timeout": hard_timeout}
        try:
            return _analyze_worker(payload)
        except BaseException as exc:  # pragma: no cover - defensive
            return {"ok": False, "path": cand.path,
                    "error": f"{type(exc).__name__}: {exc}", "elapsed": 0.0}

    try:
        # ---- pass 1: hash + cache lookup, consume hits immediately --------
        tasks: List[Dict[str, Any]] = []
        for position, cand in enumerate(queue, start=1):
            try:
                digest = sha256_file(cand.path)
            except OSError as exc:
                failed += 1
                done_ids.add(position)
                if len(errors) < 400:
                    errors.append({"path": cand.rel,
                                   "error": f"cannot read file: {exc}"[:500]})
                _write_jsonl(jsonl_fh, {
                    "path": cand.path, "rel": cand.rel, "format": cand.format,
                    "subformat": "", "kind": cand.kind, "size": cand.size,
                    "functions": 0, "findings": 0, "imports": 0, "strings": 0,
                    "decoded_bytes": 0, "elapsed": 0.0, "cached": False,
                    "status": "failed", "error": f"cannot read file: {exc}"[:1000],
                })
                continue
            key = file_cache.key(digest, opts, profile)
            item_outdir = os.path.join(
                outdir, "items",
                f"{position:04d}-{digest[:10]}-{safe_name(cand.rel, 60)}")
            item = {"idx": position, "cand": cand, "sha256": digest,
                    "key": key, "outdir": item_outdir}
            cached_report = file_cache.get(key) if file_cache.root else None
            if cached_report is not None:
                try:
                    os.makedirs(item_outdir, exist_ok=True)
                except OSError:
                    pass
                _consume(item, {"ok": True, "report": cached_report,
                                "elapsed": 0.0}, cached=True)
                continue
            tasks.append(item)

        # ---- pass 2: run the uncached analyses in parallel ----------------
        pool = None
        if tasks:
            def _on_result(item: Dict[str, Any], result: Dict[str, Any]) -> None:
                if result.get("ok") and result.get("report"):
                    _store_cache(item, result)
                _consume(item, result)

            try:
                _run_tasks_with_watchdog(tasks, opts, hard_timeout,
                                         item_backend_timeout, jobs_effective,
                                         _on_result, notes)
            except (OSError, ValueError, NotImplementedError) as exc:
                notes.append(f"worker processes unavailable ({exc}); analysing "
                             f"in-process")
                for item in tasks:
                    result = _run_task(item)
                    _store_cache(item, result)
                    _consume(item, result)
    except KeyboardInterrupt:
        interrupted = True
        notes.append("interrupted: partial results were kept")
        raise
    finally:
        if pool is not None:
            try:
                pool.shutdown(wait=False, cancel_futures=True)
            except Exception:  # pragma: no cover
                pass
            if interrupted:
                # ProcessPoolExecutor clears _processes on shutdown; never let
                # cleanup break the partial-summary write below.
                try:
                    processes = getattr(pool, "_processes", None) or {}
                    for proc in list(processes.values()):
                        try:
                            proc.terminate()
                        except Exception:  # pragma: no cover
                            pass
                except Exception:  # pragma: no cover
                    pass
        if jsonl_fh is not None:
            try:
                jsonl_fh.close()
            except Exception:  # pragma: no cover
                pass
        try:
            not_run = max(0, len(queue) - len(done_ids))
            if not_run:
                skipped_reasons["interrupted" if interrupted
                                else "not-run"] += not_run
            summary = _finalize_summary(
                target_abs, outdir, profile, jobs_effective, queue, candidates,
                analysed, cached_hits, failed, skipped_reasons, formats,
                findings, largest, slowest, errors, notes, ignored_total,
                analysed_bytes, started, file_cache, jsonl_path, tool_fp,
                interrupted, backend_errors=backend_error_count,
                backend_error_kinds=dict(backend_error_kinds))
            try:
                file_cache.write_index()
            except Exception:  # pragma: no cover
                pass
            _write_final_artifacts(outdir, summary)
        except Exception:  # pragma: no cover - never hide the real error
            if not quiet:
                traceback.print_exc(file=sys.stderr)

    return summary  # type: ignore[possibly-undefined]


def _finalize_summary(target: str, outdir: str, profile: str, jobs: int,
                      queue: List[Candidate], candidates: List[Candidate],
                      analysed: int, cached_hits: int, failed: int,
                      skipped_reasons: Counter, formats: Counter,
                      findings: Counter, largest: List[Dict[str, Any]],
                      slowest: List[Dict[str, Any]],
                      errors: List[Dict[str, Any]], notes: List[str],
                      ignored_total: int, analysed_bytes: int, started: float,
                      file_cache: cache_mod.FileCache, jsonl_path: str,
                      tool_fp: str, interrupted: bool,
                      backend_errors: int = 0,
                      backend_error_kinds: Optional[Dict[str, int]] = None
                      ) -> Dict[str, Any]:
    discovered = len(candidates)
    skipped = max(0, discovered - analysed - failed)
    top_findings = [
        {"title": title, "level": level, "count": count}
        for (title, level), count in findings.most_common(30)
    ]
    largest_sorted = sorted(largest, key=lambda x: (-x["size"], x["path"]))[:20]
    slowest_sorted = sorted(slowest, key=lambda x: -_safe_float(x.get("elapsed"))
                            )[:15]
    summary: Dict[str, Any] = {
        "target": target,
        "outdir": outdir,
        "profile": profile,
        "jobs": jobs,
        "discovered": discovered,
        "analysed": analysed,
        "cached_hits": cached_hits,
        "failed": failed,
        "skipped": skipped,
        "formats": dict(formats.most_common()),
        "total_bytes": sum(c.size for c in candidates),
        "analysed_bytes": analysed_bytes,
        "ignored_files": ignored_total,
        "elapsed": round(time.time() - started, 3),
        "top_findings": top_findings,
        "largest_objects": largest_sorted,
        "slowest_objects": slowest_sorted,
        "errors": errors[:50],
        "error_count": failed,
        "item_errors": failed,
        "backend_errors": backend_errors,
        "backend_error_kinds": dict((backend_error_kinds or {}).items())
        if backend_error_kinds else {},
        "budget_notes": list(notes),
        "skipped_reasons": dict(skipped_reasons.most_common()),
        "queue": len(queue),
        "jsonl_path": jsonl_path,
        "cache": file_cache.stats(),
        "tool_fingerprint": tool_fp,
        "revdec_version": __version__,
        "interrupted": interrupted,
    }
    return summary


# --------------------------------------------------------------------- render
def render_summary(summary: Dict[str, Any]) -> str:
    """Markdown/text rendering of a scan summary (used for stdout + index.md)."""
    lines: List[str] = []
    add = lines.append
    add(f"# revdec scan summary: `{os.path.basename(str(summary.get('target', '')))}`")
    add("")
    add(f"* target: `{summary.get('target', '')}`")
    add(f"* outdir: `{summary.get('outdir', '')}`")
    add(f"* profile: **{summary.get('profile', '')}** "
        f"({summary.get('jobs', '?')} workers)")
    add(f"* elapsed: **{_safe_float(summary.get('elapsed')):.1f}s**")
    if summary.get("interrupted"):
        add("* **interrupted**: partial results (summary is incomplete)")
    add("")
    add("## Counters")
    add("")
    add("| metric | value |")
    add("| --- | ---: |")
    add(f"| discovered | {summary.get('discovered', 0)} |")
    add(f"| analysed | {summary.get('analysed', 0)} |")
    add(f"| cached hits | {summary.get('cached_hits', 0)} |")
    add(f"| failed | {summary.get('failed', 0)} |")
    add(f"| backend/tool errors inside reports | "
        f"{summary.get('backend_errors', 0)} |")
    add(f"| skipped | {summary.get('skipped', 0)} |")
    add(f"| uninteresting files ignored | {summary.get('ignored_files', 0)} |")
    add(f"| analysed bytes | {human_size(int(
        summary.get('analysed_bytes', 0) or 0))} |")
    add(f"| discovered bytes | {human_size(int(
        summary.get('total_bytes', 0) or 0))} |")
    add("")
    formats = summary.get("formats") or {}
    if formats:
        add("## Formats (analysed)")
        add("")
        add("| format | count |")
        add("| --- | ---: |")
        for fmt, count in formats.items():
            add(f"| {fmt} | {count} |")
        add("")
    skipped_reasons = summary.get("skipped_reasons") or {}
    if skipped_reasons:
        add("## Skipped")
        add("")
        for reason, count in skipped_reasons.items():
            add(f"* {reason}: {count}")
        add("")
    findings = summary.get("top_findings") or []
    if findings:
        add("## Top findings")
        add("")
        add("| level | finding | count |")
        add("| --- | --- | ---: |")
        for finding in findings[:20]:
            add(f"| {finding.get('level', '')} | {finding.get('title', '')} "
                f"| {finding.get('count', 0)} |")
        add("")
    largest = summary.get("largest_objects") or []
    if largest:
        add("## Largest analysed objects")
        add("")
        add("| object | size | format | functions | findings |")
        add("| --- | ---: | --- | ---: | ---: |")
        for obj in largest[:15]:
            add(f"| {obj.get('path', '')} | {human_size(int(
                obj.get('size', 0) or 0))} | {obj.get('format', '')} "
                f"| {obj.get('functions', 0)} | {obj.get('findings', 0)} |")
        add("")
    slowest = summary.get("slowest_objects") or []
    if slowest:
        add("## Slowest objects")
        add("")
        add("| object | seconds | size | format |")
        add("| --- | ---: | ---: | --- |")
        for obj in slowest[:10]:
            add(f"| {obj.get('path', '')} | {_safe_float(
                obj.get('elapsed')):.2f} | {human_size(int(
                obj.get('size', 0) or 0))} | {obj.get('format', '')} |")
        add("")
    notes = summary.get("budget_notes") or []
    if notes:
        add("## Budget notes")
        add("")
        for note in notes:
            add(f"* {note}")
        add("")
    errors = summary.get("errors") or []
    if errors:
        add(f"## Errors ({summary.get('error_count', len(errors))} failed "
            f"object(s), {summary.get('backend_errors', 0)} backend/tool "
            f"error(s) inside reports)")
        add("")
        for err in errors[:20]:
            add(f"* `{err.get('path', '')}`: {err.get('error', '')}")
        if len(errors) > 20:
            add(f"* ... {len(errors) - 20} more (see summary.json)")
        kinds = summary.get("backend_error_kinds") or {}
        if kinds:
            add("")
            add("Backend errors by tool: " + ", ".join(
                f"{name} x{count}" for name, count in kinds.items()))
        add("")
    cache = summary.get("cache") or {}
    if cache:
        add("## Cache")
        add("")
        add(f"* root: `{cache.get('root', '')}`")
        add(f"* entries: {cache.get('entries', 0)} "
            f"({human_size(int(cache.get('bytes', 0) or 0))})")
        add(f"* this run: {cache.get('hits', 0)} hits / "
            f"{cache.get('misses', 0)} misses / {cache.get('stores', 0)} stores")
    return "\n".join(lines) + "\n"
