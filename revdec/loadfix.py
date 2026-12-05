"""Loadability repair + verification for rebuilt / unpacked PE images.

Forced unpacking of strong protectors (Themida, VMProtect, ...) produces PE
files that parse but cannot really be *loaded*: the entry point points at a
packer boot stub, the import directory is a Themida dummy (or was destroyed by
the packer), the security/TLS/exception data directories point into the
virtual-machine section, section permissions are RWX and checksums are stale.

This module turns such an artifact into something a loader / debugger / static
loader-simulation accepts, **without touching the section payloads** unless a
repair requires it:

1. **Entry scoring / selection** - every plausible entry point (image header
   entry, snapshot/stage metadata candidates, function-prologue scan,
   protection-section starts, ``.pdata`` function starts) is scored on
   executable section, prologue shape, ``.pdata`` coverage, decrypted /
   low-entropy region, pointer / jump-target references and provenance.  The
   best candidate wins only when it clears a confidence threshold; otherwise
   the original header entry is kept and the result is marked ``partial``.
2. **Import repair** - tolerant ``IMAGE_IMPORT_DESCRIPTOR`` parsing, slot
   resolution through the dumped emulator fake-API table, snapshot import
   candidates and hint/name strings; a fresh import directory (module names,
   hint/name table, INT per module, rewritten IAT slots) is built into a new
   ``.idat`` section.  Without a source the original table is kept and the
   candidates are reported with confidence.
3. **Image structure repair** - section/header alignment validation,
   ``SizeOfImage`` / ``SizeOfHeaders`` fixups, truncation padding, RWX section
   permission split (permission-only: executable payloads lose write),
   checksum recomputation, and repairing / zeroing stale ``SECURITY``,
   ``EXCEPTION``, ``TLS``, ``RESOURCE``, ``DEBUG``, ``BASERELOC``, ``DELAY``
   and ``LOAD_CONFIG`` directories.  Base relocations are preserved.
4. **Three-layer load validation** - ``pefile``, ``LIEF`` and a built-in
   static loader simulation (map the image by PE rules, validate header /
   section bounds / entry, ``.pdata``, imports, IAT, relocations, TLS,
   resources, debug directory, stack/heap header fields), producing an issue
   list and a ``load_score`` (0-100, weighted issue penalties).

Public API
----------
``fix_image(path: str, outdir: str) -> dict``
    Repair one PE image (or report why it cannot be repaired) and write
    ``outdir/artifacts/<name>.fixed.exe``.  Returns the JSON-safe
    ``tool_results["loadfix"]`` payload.  Never raises.
``analyze_dump_dir(path: str, outdir: str) -> dict``
    Analyse a dump / snapshot directory (revdec intermediate, PE-sieve, Scylla,
    raw memory image), recover import + entry candidates from the memory image
    and repair a rebuilt artifact found nearby.  Never raises.
``validate_image(path: str) -> dict``
    Three-layer load validation only (no repair).  Never raises.
"""
from __future__ import annotations

import bisect
import json
import os
import re
import struct
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .unpack.peinfo import (DIR_BASERELOC, DIR_BOUND_IMPORT, DIR_CLR,
                            DIR_DEBUG, DIR_DELAY_IMPORT, DIR_EXCEPTION,
                            DIR_EXPORT, DIR_GLOBALPTR, DIR_IAT, DIR_IMPORT,
                            DIR_LOAD_CONFIG, DIR_RESOURCE, DIR_SECURITY,
                            DIR_TLS, MACHINE_X64, MACHINE_X86, PE32_MAGIC,
                            PE32P_MAGIC, SCN_CNT_CODE, SCN_CNT_INITIALIZED_DATA,
                            SCN_CNT_UNINITIALIZED_DATA, SCN_MEM_DISCARDABLE,
                            SCN_MEM_EXECUTE, SCN_MEM_READ, SCN_MEM_WRITE,
                            PEImage, align_up)
from .util import entropy as _entropy
from .util import human_size, safe_name, write_json

__all__ = ["fix_image", "analyze_dump_dir", "validate_image"]

# ---------------------------------------------------------------------------
# limits
# ---------------------------------------------------------------------------
MAX_IMAGE = 1024 * 1024 * 1024          # refuse absurd images outright
MAX_AUX_JSON = 64 * 1024 * 1024         # aux JSON (unpack_stats/memory_map/...)
MAX_AUX_TEXT = 8 * 1024 * 1024          # Scylla-style import text
MAX_WALK_FILES = 8000                   # bounded aux search
MAX_PROLOGUE_CANDIDATES = 90
MAX_ENTRY_CANDIDATES = 160
MAX_IMPORT_MODULES = 256
MAX_IMPORT_FUNCTIONS = 4000
MAX_PDATA_ENTRIES = 200000
MAX_RELOC_ENTRIES = 400000
MAX_MAPPED = 512 * 1024 * 1024          # static loader simulation cap
MAX_PAD_BYTES = 256 * 1024 * 1024       # truncation padding cap

SEC_DATA_RW = (SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ | SCN_MEM_WRITE)
SEC_CODE_RX = SCN_CNT_CODE | SCN_MEM_EXECUTE | SCN_MEM_READ

# a candidate must reach this score to replace the image-header entry
ENTRY_THRESHOLD = 85
# candidate families that can never be *proven* to be the real entry point
ENTRY_CAP_GUESS = 80
ENTRY_CAP_META = 84

ISSUE_WEIGHT = {"fatal": 40, "error": 22, "warn": 8, "info": 2, "hint": 0}

# x86-64 MSVC function prologues seen at function starts
STRONG_PROLOGUES = (
    b"\x48\x89\x5c\x24",      # mov [rsp+x], rbx
    b"\x55\x48\x89\xe5",      # push rbp; mov rbp, rsp
    b"\x48\x83\xec",          # sub rsp, imm8
    b"\x48\x81\xec",          # sub rsp, imm32
    b"\x40\x53",              # push rbx (REX)
    b"\x40\x55",              # push rbp (REX)
    b"\x40\x56",              # push rsi (REX)
    b"\x40\x57",              # push rdi (REX)
    b"\x48\x89\x4c\x24",      # mov [rsp+x], rcx
    b"\x48\x89\x54\x24",      # mov [rsp+x], rdx
    b"\x48\x8d\x6c\x24",      # lea rbp, [rsp+x]
    b"\x48\x8b\xc4",          # mov rax, rsp
)
WEAK_PROLOGUE_BYTES = frozenset((0x55, 0x53, 0x56, 0x57, 0x40, 0x48, 0x44))

PROTECT_SECTION_MARKERS = (
    ".themida", "themida", ".vmp", "vmp0", "vmp1", ".boot", ".fptable",
    ".bandish", ".enigma", ".aspack", ".mpress", ".petite", ".packed",
    ".nsp", ".perplex", ".pec", ".tmd", ".obsidium", ".svkp", ".safengine",
)

_SKIP_DIRS = frozenset((
    "__pycache__", ".git", ".hg", ".svn", "node_modules", "ghidra", "jdk",
    "jdk25", "radare2", "tools", "dotnet", "dotnet-tools", "downloads",
    "llvm-mingw", "zig", "pycdc-src", "upx-5.3.0-src", ".venv",
))

_AUX_JSON_NAMES = (
    "unpack_stats.json", "memory_map.json", "stage_dumps.json",
    "import_candidates.json", "dump-import-map.json", "snapshot_analysis.json",
    "snapshot_metrics.json", "emulation_stages.json", "extra_map.json",
)

_HEX_RE = re.compile(r"^0x[0-9a-fA-F]+$")


# ===========================================================================
# small helpers
# ===========================================================================
def _hex(v: Optional[int]) -> Optional[str]:
    return None if v is None else hex(v)


def _to_int(value: Any, default: int = 0) -> int:
    try:
        if isinstance(value, bool):
            return int(value)
        if isinstance(value, int):
            return value
        if isinstance(value, float):
            return int(value)
        if isinstance(value, str):
            s = value.strip()
            if not s:
                return default
            return int(s, 16) if _HEX_RE.match(s) else int(s, 10)
    except (TypeError, ValueError, AttributeError):
        return default
    return default


def _read_file(path: str, limit: int = MAX_IMAGE) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(limit + 1)[:limit]
    except OSError:
        return b""


def _read_json(path: str) -> Any:
    try:
        if os.path.getsize(path) > MAX_AUX_JSON:
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return json.load(fh)
    except (OSError, ValueError, TypeError):
        return None


def _read_text(path: str) -> str:
    try:
        if os.path.getsize(path) > MAX_AUX_TEXT:
            return ""
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(MAX_AUX_TEXT)
    except OSError:
        return ""


def _parse_pe(path: str) -> Optional[PEImage]:
    try:
        return PEImage(path)
    except Exception:  # noqa: BLE001 - defensive: never raise to callers
        return None


def _ptr_size(bits: int) -> int:
    return 8 if bits == 64 else 4


def _ptr_fmt(bits: int) -> str:
    return "<Q" if bits == 64 else "<I"


def _read_ptr(data: bytes, off: int, ptr: int) -> int:
    if off < 0 or off + ptr > len(data):
        return 0
    try:
        return struct.unpack_from("<Q" if ptr == 8 else "<I", data, off)[0]
    except struct.error:
        return 0


def _write_ptr(data: bytearray, off: int, value: int, ptr: int) -> bool:
    if off < 0 or off + ptr > len(data):
        return False
    try:
        struct.pack_into("<Q" if ptr == 8 else "<I", data, off, value & ((1 << (ptr * 8)) - 1))
    except struct.error:
        return False
    return True


def _cstr_buf(buf: Any, off: int, limit: int = 260) -> str:
    if off < 0 or off >= len(buf):
        return ""
    raw = bytes(buf[off:off + limit]).split(b"\x00", 1)[0]
    try:
        return raw.decode("latin-1")
    except Exception:  # noqa: BLE001
        return ""


def _cstr_rva(pe: PEImage, data: bytes, rva: int, limit: int = 260) -> str:
    off = pe.rva_to_offset(rva)
    if off is None:
        return ""
    return _cstr_buf(data, off, limit)


def _printable_name(text: str) -> bool:
    if not (2 <= len(text) <= 255):
        return False
    return all(32 <= ord(ch) < 127 for ch in text)


def _valid_module_name(name: str) -> bool:
    if not _printable_name(name):
        return False
    low = name.lower()
    return low.endswith((".dll", ".drv", ".ocx", ".sys", ".exe", ".cpl"))


def _section_span(sec) -> int:
    return max(int(sec.vsize or 0), int(sec.raw_size or 0))


def _section_for_rva(pe: PEImage, rva: int):
    for sec in pe.sections:
        if sec.va <= rva < sec.va + max(1, sec.vsize):
            return sec
    return None


def _is_protect_section(name: str) -> bool:
    low = (name or "").strip("\x00 ").lower()
    return any(marker in low for marker in PROTECT_SECTION_MARKERS)


def _section_prologue_hits(pe: PEImage, data: bytes, sec, limit: int = 4000) -> int:
    """Number of strong-prologue matches in a section (bounded scan)."""
    if not sec.raw_size or sec.raw_offset >= len(data):
        return 0
    blob = data[sec.raw_offset:min(len(data), sec.raw_offset + sec.raw_size)]
    hits = 0
    used = 0
    for pattern in STRONG_PROLOGUES:
        start = 0
        while hits < limit:
            idx = blob.find(pattern, start)
            if idx < 0:
                break
            hits += 1
            used += 1
            start = idx + 4
    return hits


def _pe_checksum(data: bytes, checksum_off: int) -> int:
    """Standard PE (Microsoft) checksum."""
    try:
        import array
    except Exception:  # noqa: BLE001 - pragma: no cover
        return 0
    if checksum_off <= 0 or checksum_off + 4 > len(data):
        return 0
    buf = bytearray(data)
    buf[checksum_off:checksum_off + 4] = b"\x00\x00\x00\x00"
    total = 0
    try:
        if len(buf) & 1:
            arr = array.array("H")
            arr.frombytes(bytes(buf[:-1]))
            total = sum(arr) + buf[-1]
        else:
            arr = array.array("H")
            arr.frombytes(bytes(buf))
            total = sum(arr)
    except Exception:  # noqa: BLE001
        return 0
    total = (total & 0xFFFFFFFF) + (total >> 32)
    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + len(data)) & 0xFFFFFFFF


def _write_json(path: str, obj: Any) -> bool:
    try:
        write_json(path, obj)
        return True
    except Exception:  # noqa: BLE001
        return False


# ===========================================================================
# aux data discovery (dump / snapshot metadata near the image)
# ===========================================================================
def _parse_fake_entries(stats: Dict[str, Any]) -> Dict[int, Dict[str, Any]]:
    out: Dict[int, Dict[str, Any]] = {}
    for item in stats.get("fake_api_entries") or []:
        if not isinstance(item, dict):
            continue
        try:
            addr = _to_int(item.get("addr"))
        except Exception:  # noqa: BLE001
            continue
        if not addr:
            continue
        out[addr] = {
            "module": str(item.get("module") or ""),
            "name": str(item.get("name") or ""),
            "ordinal": _to_int(item.get("ordinal")) if item.get("ordinal") is not None else None,
            "called": int(item.get("called") or 0),
        }
    return out


def _parse_stage_meta(stage: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {"oep_candidates": [], "decrypted_sections": [],
                           "best": {}}
    if not isinstance(stage, dict):
        return out
    best = stage.get("best") or {}
    if isinstance(best, dict):
        out["best"] = best
        cand = _to_int(best.get("oep_candidate"))
        if cand:
            out["oep_candidates"].append(cand)
        for name in best.get("decrypted_sections") or []:
            if isinstance(name, str):
                out["decrypted_sections"].append(name)
    for item in stage.get("dumps") or []:
        if not isinstance(item, dict):
            continue
        cand = _to_int(item.get("oep_candidate"))
        if cand and cand not in out["oep_candidates"]:
            out["oep_candidates"].append(cand)
        for name in item.get("decrypted_sections") or []:
            if isinstance(name, str) and name not in out["decrypted_sections"]:
                out["decrypted_sections"].append(name)
    return out


def _parse_import_candidates(obj: Any) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(obj, dict):
        return out
    for item in obj.get("recovered") or []:
        if not isinstance(item, dict):
            continue
        module = str(item.get("module") or "")
        name = str(item.get("name") or "")
        ordinal = item.get("ordinal")
        try:
            iat = _to_int(item.get("iat_va"))
        except Exception:  # noqa: BLE001
            iat = 0
        if not (module or name or ordinal is not None):
            continue
        out.append({"module": module, "name": name,
                    "ordinal": _to_int(ordinal) if ordinal is not None else None,
                    "va": iat,
                    "source": "dump-import-candidates",
                    "confidence": float(item.get("confidence") or 0.7)})
    return out


def _parse_module_bases(obj: Any) -> Dict[str, int]:
    """Tolerant module-base extraction from memory-map style JSON."""
    out: Dict[str, int] = {}

    def visit(node: Any, depth: int = 0) -> None:
        if depth > 3:
            return
        if isinstance(node, dict):
            name = node.get("module") or node.get("name") or node.get("image")
            base = (node.get("base") or node.get("base_address")
                    or node.get("image_base") or node.get("addr"))
            if isinstance(name, str) and base is not None:
                b = _to_int(base)
                if b and name and (name.lower().endswith((".dll", ".exe", ".drv"))):
                    out.setdefault(name.lower(), b)
            for key in ("modules", "module_list", "mapped_modules", "images"):
                if key in node:
                    visit(node[key], depth + 1)
            for key in ("regions", "memory", "map"):
                if key in node and not out:
                    visit(node[key], depth + 1)
        elif isinstance(node, list):
            for item in node:
                visit(item, depth + 1)

    visit(obj)
    return out


def _parse_import_text(text: str) -> List[Dict[str, Any]]:
    """Parse Scylla-style import text (``module;function`` / ``module function``)."""
    out: List[Dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith((";", "#", "//", "[")):
            continue
        module = ""
        func = ""
        if "|" in line:
            parts = [p.strip() for p in line.split("|")]
            bits = [p for p in parts if p]
            if len(bits) >= 2:
                module, func = bits[0], bits[1]
        elif ";" in line:
            parts = [p.strip() for p in line.split(";")]
            if len(parts) >= 2:
                module, func = parts[0], parts[1]
        else:
            parts = line.split()
            if len(parts) >= 2:
                # "000001 0x7ff... kernel32.dll GetProcAddress" or
                # "kernel32.dll GetProcAddress"
                cand = [p for p in parts if not _HEX_RE.match(p)
                        and not p.isdigit()]
                if len(cand) >= 2 and _valid_module_name(cand[-2]):
                    module, func = cand[-2], cand[-1]
                elif _valid_module_name(parts[0]):
                    module, func = parts[0], parts[1]
        if not module and func:
            continue
        if not _valid_module_name(module) and not module.lower().endswith(".dll"):
            continue
        ordinal = None
        name = func
        if func.lower().startswith("ordinal"):
            digits = re.findall(r"\d+", func)
            if digits:
                ordinal = int(digits[0])
            name = ""
        if not name and ordinal is None:
            continue
        out.append({"module": module, "name": name, "ordinal": ordinal,
                    "va": 0, "source": "scylla-import-text",
                    "confidence": 0.8})
        if len(out) >= MAX_IMPORT_FUNCTIONS:
            break
    return out


def _looks_like_analysis_root(path: str) -> bool:
    """A directory that plausibly belongs to the same analysis case."""
    try:
        entries = os.listdir(path)
    except OSError:
        return False
    low = {str(e).lower() for e in entries}
    if low & {"report.json", "memory_map.json", "stage_dumps.json",
              "unpack_stats.json", "intermediate", "artifacts"}:
        return True
    return bool(low & {name.lower() for name in _AUX_JSON_NAMES})


def _discover_aux(image_path: str) -> Dict[str, Any]:
    """Locate dump/snapshot metadata that can help repair ``image_path``.

    Only directories that belong to the same analysis case are searched (a
    sibling ``report.json`` / dump marker), never a whole temp tree: import
    candidates from an unrelated dump must not leak into this image.
    """
    out: Dict[str, Any] = {
        "fake": {}, "stage": {}, "oep": [], "import_candidates": [],
        "module_bases": {}, "memory_map": {}, "paths": [], "notes": [],
        "fake_refs": 0, "stats": {},
    }
    image_path = os.path.abspath(image_path)
    ancestors: List[str] = []
    d = os.path.dirname(image_path)
    for _ in range(4):
        if not d or d in ancestors:
            break
        ancestors.append(d)
        nd = os.path.dirname(d)
        if nd == d:
            break
        d = nd

    # sibling reports tell us where the actual dump directory is
    extra_roots: List[str] = []
    for root in ancestors[:3]:
        report_path = os.path.join(root, "report.json")
        if not os.path.isfile(report_path) or os.path.getsize(report_path) > MAX_AUX_JSON:
            continue
        rep = _read_json(report_path)
        if not isinstance(rep, dict):
            continue
        out["paths"].append(report_path)
        tr = rep.get("tool_results") or {}
        for key in ("dump_import", "snapshot_analysis"):
            info = tr.get(key) or {}
            if not isinstance(info, dict):
                continue
            for p in info.get("input_paths") or []:
                if isinstance(p, str) and p:
                    extra_roots.append(p if os.path.isdir(p) else os.path.dirname(p))
            for field in ("path", "rebuilt_path", "outdir"):
                p = info.get(field)
                if isinstance(p, str) and p:
                    extra_roots.append(p if os.path.isdir(p) else os.path.dirname(p))
        for art in rep.get("artifacts") or []:
            p = str((art or {}).get("path") or "")
            if p:
                extra_roots.append(os.path.dirname(p))
    image_dir = os.path.dirname(image_path)
    aux_roots = [r for r in ancestors[:3]
                 if os.path.isdir(r) and (r == image_dir
                                          or _looks_like_analysis_root(r))]
    walk_roots = list(dict.fromkeys(
        aux_roots + [r for r in extra_roots
                     if r and os.path.isdir(r) and _looks_like_analysis_root(r)]))
    found: Dict[str, str] = {}
    budget = MAX_WALK_FILES
    for root in walk_roots:
        base_depth = os.path.abspath(root).count(os.sep)
        for dirpath, dirnames, filenames in os.walk(root):
            depth = os.path.abspath(dirpath).count(os.sep) - base_depth
            if depth > 4:
                dirnames[:] = []
                continue
            dirnames[:] = [x for x in dirnames
                           if x.lower() not in _SKIP_DIRS and not x.startswith("stage_")]
            for fn in filenames:
                budget -= 1
                low = fn.lower()
                if (low in _AUX_JSON_NAMES or "scylla" in low
                        or low.endswith(".map")):
                    found.setdefault(low, os.path.join(dirpath, fn))
            if budget <= 0:
                break
        if budget <= 0:
            break

    # JSON metadata (fake API table is the most valuable source)
    for name in ("unpack_stats.json", "stage_dumps.json",
                 "import_candidates.json", "memory_map.json",
                 "dump-import-map.json", "snapshot_analysis.json",
                 "emulation_stages.json"):
        path = found.get(name)
        if not path:
            continue
        obj = _read_json(path)
        if obj is None:
            continue
        out["paths"].append(path)
        if name == "unpack_stats.json" and isinstance(obj, dict):
            out["fake"] = _parse_fake_entries(obj)
            out["stats"] = obj
            oep = _to_int(obj.get("oep_va"))
            if oep:
                out["oep"].append({"va": oep, "source": "unpack_stats.oep_va",
                                   "real": True, "confidence": 0.95})
            for name_ in obj.get("decrypted_sections") or []:
                if isinstance(name_, str):
                    out["stage"].setdefault("decrypted_sections", []).append(name_)
        elif name == "stage_dumps.json":
            meta = _parse_stage_meta(obj)
            out["stage"].update({k: v for k, v in meta.items() if v})
            for cand in meta.get("oep_candidates") or []:
                out["oep"].append({
                    "va": cand, "source": "stage_dumps.oep_candidate",
                    "real": False, "confidence": 0.4})
        elif name == "import_candidates.json":
            out["import_candidates"].extend(_parse_import_candidates(obj))
        elif name == "memory_map.json" and isinstance(obj, dict):
            out["memory_map"] = obj
            bases = _parse_module_bases(obj)
            out["module_bases"].update(bases)
            oep = _to_int(obj.get("oep_va") or obj.get("entry_va"))
            if oep:
                out["oep"].append({"va": oep, "source": "memory_map.entry",
                                   "real": False, "confidence": 0.35})
        elif name == "dump-import-map.json" and isinstance(obj, dict):
            entry = obj.get("entry") or {}
            va = _to_int(entry.get("va"))
            if va:
                out["oep"].append({"va": va, "source": "dump-import-map.entry",
                                   "real": False, "confidence": 0.2})
        elif name == "snapshot_analysis.json" and isinstance(obj, dict):
            cand = obj.get("oep_candidate") or {}
            if isinstance(cand, dict) and _to_int(cand.get("va")):
                out["oep"].append({"va": _to_int(cand.get("va")),
                                   "source": "snapshot_analysis.oep_candidate",
                                   "real": False, "confidence": 0.4})

    # Scylla / import text
    for low, path in found.items():
        if low in _AUX_JSON_NAMES:
            continue
        if "scylla" in low or low.endswith(".map"):
            text = _read_text(path)
            items = _parse_import_text(text)
            if items:
                out["paths"].append(path)
                out["import_candidates"].extend(items)
                break

    # module bases: a first API can be mapped to a module by pointer range
    if out["module_bases"]:
        out["notes"].append(
            f"{len(out['module_bases'])} module base address(es) from memory map")
    return out


# ===========================================================================
# import directory analysis / repair
# ===========================================================================
def _read_thunks(pe: PEImage, data: bytes, rva: int, ptr: int,
                 limit: int = MAX_IMPORT_FUNCTIONS) -> List[Dict[str, int]]:
    """Reads a null-terminated pointer array; returns [{rva, value}]."""
    if not rva:
        return []
    off = pe.rva_to_offset(rva)
    if off is None:
        return []
    out: List[Dict[str, int]] = []
    for i in range(limit):
        pos = off + i * ptr
        if pos + ptr > len(data):
            break
        value = _read_ptr(data, pos, ptr)
        if value == 0:
            break
        out.append({"rva": rva + i * ptr, "value": value})
    return out


def _thunk_name(pe: PEImage, data: bytes, value: int, ptr: int) -> str:
    flag = 1 << (ptr * 8 - 1)
    if value & flag:
        return ""
    rva = value & (flag - 1)
    if not rva or rva >= pe.size_of_image:
        return ""
    name = _cstr_rva(pe, data, rva + 2, 260)
    return name if _printable_name(name) else ""


def _parse_descriptors(pe: PEImage, data: bytes,
                       cand_map: Dict[int, Dict[str, Any]],
                       skipped: Optional[List[int]] = None
                       ) -> List[Dict[str, Any]]:
    """Tolerant IMAGE_IMPORT_DESCRIPTOR parsing (keeps broken thunks).

    Descriptors that cannot be turned into a module+thunk pair are counted in
    ``skipped`` when the caller passes a list.
    """
    rva, size = pe.dir(DIR_IMPORT)
    modules: List[Dict[str, Any]] = []
    if not rva:
        return modules
    off = pe.rva_to_offset(rva)
    if off is None:
        return modules
    ptr = _ptr_size(pe.bits)
    limit = min(512, max(1, (size or 0x1000) // 20 + 2))
    for i in range(limit):
        pos = off + i * 20
        if pos + 20 > len(data):
            break
        try:
            oft, _ts, _fc, name_rva, ft = struct.unpack_from("<IIIII", data, pos)
        except struct.error:
            break
        if not (oft or _ts or _fc or name_rva or ft):
            break
        module = _cstr_rva(pe, data, name_rva, 260)
        if not _valid_module_name(module):
            # a single broken descriptor may still be followed by valid ones
            if i == 0:
                break
            if skipped is not None:
                skipped.append(i)
            continue
        int_rva = oft or ft
        iat_rva = ft
        name_thunks = _read_thunks(pe, data, int_rva, ptr)
        iat_thunks = _read_thunks(pe, data, iat_rva, ptr) if iat_rva and iat_rva != int_rva else name_thunks
        slots = iat_thunks or name_thunks
        if not slots:
            if skipped is not None:
                skipped.append(i)
            continue
        modules.append({
            "name": module, "name_rva": name_rva, "int_rva": int_rva,
            "oft": oft, "iat_rva": iat_rva, "slots": slots,
            "name_thunks": name_thunks,
        })
    return modules


def _analyse_imports(pe: PEImage, data: bytes,
                     aux: Dict[str, Any]) -> Dict[str, Any]:
    """Work out which imports exist, whether the directory is loadable and how
    to rebuild it."""
    ptr = _ptr_size(pe.bits)
    flag = 1 << (ptr * 8 - 1)
    fake: Dict[int, Dict[str, Any]] = aux.get("fake") or {}
    cand_map: Dict[int, Dict[str, Any]] = {}
    for item in aux.get("import_candidates") or []:
        va = _to_int(item.get("va"))
        if va:
            cand_map[va] = item
    modules = _parse_descriptors(pe, data, cand_map)
    existing_functions = len(pe.imports)
    resolved_modules: List[Dict[str, Any]] = []
    unresolved = 0
    fake_refs = 0
    remaining_fake = 0
    for mod in modules:
        entries: List[Dict[str, Any]] = []
        unresolved_here = 0
        for slot in mod["slots"]:
            value = slot["value"]
            entry: Optional[Dict[str, Any]] = None
            via = ""
            if value & flag:
                entry = {"name": "", "ordinal": value & 0xFFFF}
                via = "ordinal-thunk"
            if entry is None:
                info = fake.get(value)
                if info is not None:
                    fake_refs += 1
                    entry = {"name": info.get("name") or "",
                             "ordinal": info.get("ordinal")}
                    via = "emulator-fake-API-table"
                    if not entry["name"] and entry["ordinal"] is None:
                        entry = None
                if entry is None:
                    cand = cand_map.get(slot["rva"])
                    if cand is not None:
                        entry = {"name": cand.get("name") or "",
                                 "ordinal": cand.get("ordinal")}
                        via = cand.get("source") or "import-candidate"
                if entry is None:
                    name = _thunk_name(pe, data, value, ptr)
                    if name:
                        entry = {"name": name, "ordinal": None}
                        via = "hint/name-string"
            if entry is None:
                unresolved += 1
                unresolved_here += 1
                if value in fake:
                    remaining_fake += 1
                continue
            if not entry.get("name") and entry.get("ordinal") is None:
                unresolved += 1
                unresolved_here += 1
                continue
            entry.update({"slot_rva": slot["rva"], "value": value, "via": via})
            entries.append(entry)
        if entries:
            resolved_modules.append({
                "name": mod["name"], "iat_rva": mod["iat_rva"],
                "int_rva": mod["int_rva"], "entries": entries,
                "unresolved": unresolved_here,
            })

    # imports with no descriptor at all: only fall back to external candidate
    # lists when the image itself no longer carries a descriptor table (extra
    # VM references to emulator fake pages are not real imports).
    extra_modules: Dict[str, Dict[str, Any]] = {}
    for item in ([] if modules else (aux.get("import_candidates") or [])):
        module = str(item.get("module") or "")
        name = str(item.get("name") or "")
        ordinal = item.get("ordinal")
        if not module or not (name or ordinal is not None):
            continue
        key = module.lower()
        bucket = extra_modules.setdefault(key, {
            "name": module, "iat_rva": 0, "int_rva": 0, "entries": [],
            "unresolved": 0, "_seen": set()})
        sig = (name, ordinal)
        if sig in bucket["_seen"]:
            continue
        bucket["_seen"].add(sig)
        bucket["entries"].append({"name": name, "ordinal": ordinal,
                                  "slot_rva": 0, "value": 0,
                                  "via": item.get("source") or "import-candidate"})

    for bucket in extra_modules.values():
        bucket.pop("_seen", None)
        if bucket["entries"]:
            resolved_modules.append(bucket)

    functions = sum(len(m["entries"]) for m in resolved_modules)
    existing_ok = (existing_functions > 0 and unresolved == 0)
    rebuildable = functions > 0 and not existing_ok
    source = ""
    if modules:
        source = "image-import-descriptors"
        if fake_refs:
            source += "+emulator-fake-API-table"
        elif any(e["via"] == "dump-import-candidates" for m in resolved_modules
                 for e in m["entries"]):
            source += "+snapshot-import-candidates"
    elif functions:
        source = "dump-import-candidates"

    notes: List[str] = []
    if modules and unresolved:
        notes.append(
            f"{unresolved} IAT slot(s) have no name/ordinal source "
            f"({remaining_fake} still hold emulator fake-API addresses)")
    if existing_ok:
        notes.append(
            f"existing import directory is loadable: {len(pe.imports_by_module())} "
            f"module(s)/{existing_functions} function(s)")
    # confidence
    confidence = 0.0
    if functions:
        confidence = 0.9 if fake_refs or all(
            e["via"] in ("hint/name-string", "ordinal-thunk")
            for m in resolved_modules for e in m["entries"]) else 0.7
    return {
        "modules": resolved_modules, "module_count": len(resolved_modules),
        "functions": functions, "existing_functions": existing_functions,
        "existing_ok": existing_ok, "rebuildable": rebuildable,
        "unresolved": unresolved, "fake_refs": fake_refs,
        "remaining_fake": remaining_fake, "source": source,
        "confidence": round(confidence, 2), "notes": notes,
        "descriptors": modules,
        "candidates": [{"module": m["name"],
                        "functions": [e.get("name") or f"#{e.get('ordinal')}"
                                      for e in m["entries"]],
                        "confidence": 0.9 if m.get("iat_rva") else 0.5}
                       for m in resolved_modules][:40],
    }


def _build_import_dir(modules: List[Dict[str, Any]], new_rva: int,
                      bits: int) -> Dict[str, Any]:
    """Serialise a complete import directory (names, INT, optional IAT)."""
    ptr = _ptr_size(bits)
    fmt = _ptr_fmt(bits)
    flag = 1 << (ptr * 8 - 1)
    null = b"\x00" * ptr
    ndesc = len(modules) + 1
    blob = bytearray(ndesc * 20)
    name_off: Dict[int, int] = {}
    hint_off: Dict[Tuple[int, str], int] = {}
    int_off: Dict[int, int] = {}
    new_iat_off: Dict[int, int] = {}
    slot_values: Dict[int, int] = {}

    for i, mod in enumerate(modules):
        name_off[i] = len(blob)
        blob.extend(mod["name"].encode("latin-1", "replace") + b"\x00")
    for i, mod in enumerate(modules):
        for entry in mod["entries"]:
            name = entry.get("name") or ""
            if not name:
                continue
            hint_off[(i, name)] = len(blob)
            blob.extend(struct.pack("<H", int(entry.get("hint") or 0)))
            blob.extend(name.encode("latin-1", "replace") + b"\x00")
            if len(blob) & 1:
                blob.append(0)
    for i, mod in enumerate(modules):
        int_off[i] = len(blob)
        blob.extend(null * len(mod["entries"]))
        blob.extend(null)
    for i, mod in enumerate(modules):
        if not mod.get("iat_rva"):
            new_iat_off[i] = len(blob)
            blob.extend(null * len(mod["entries"]))
            blob.extend(null)

    def entry_value(i: int, entry: Dict[str, Any]) -> int:
        name = entry.get("name") or ""
        if name:
            return new_rva + hint_off[(i, name)]
        return flag | (int(entry.get("ordinal") or 0) & 0xFFFF)

    for i, mod in enumerate(modules):
        ft = int(mod.get("iat_rva") or 0)
        if not ft:
            ft = new_rva + new_iat_off[i]
        struct.pack_into("<IIIII", blob, i * 20,
                         new_rva + int_off[i], 0, 0,
                         new_rva + name_off[i], ft)
    struct.pack_into("<IIIII", blob, len(modules) * 20, 0, 0, 0, 0, 0)

    for i, mod in enumerate(modules):
        pos = int_off[i]
        iat_pos = new_iat_off.get(i, -1)
        for entry in mod["entries"]:
            value = entry_value(i, entry)
            struct.pack_into(fmt, blob, pos, value)
            pos += ptr
            slot_rva = int(entry.get("slot_rva") or 0)
            if slot_rva:
                slot_values[slot_rva] = value
            if iat_pos >= 0:
                struct.pack_into(fmt, blob, iat_pos, value)
                iat_pos += ptr

    old_slots = sorted(slot_values)
    iat_dir = None
    if old_slots:
        lo, hi = old_slots[0], old_slots[-1]
        iat_dir = (lo, hi + ptr - lo)
    elif new_iat_off:
        first = min(new_iat_off.values())
        total = sum((len(m["entries"]) + 1) * ptr for m in modules
                    if not m.get("iat_rva"))
        iat_dir = (new_rva + first, total)
    return {
        "blob": bytes(blob),
        "import_dir": (new_rva, ndesc * 20),
        "iat_dir": iat_dir,
        "slot_values": slot_values,
    }


# ===========================================================================
# section table / image structure helpers
# ===========================================================================
def _read_sections(data: bytes, table_off: int, count: int) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for i in range(min(count, 96)):
        base = table_off + i * 40
        if base + 40 > len(data):
            break
        name = bytes(data[base:base + 8]).split(b"\x00", 1)[0].decode("latin-1", "replace")
        try:
            vsize, va, raw_size, raw_off, _pr, _pl, _nr, _nl, ch = \
                struct.unpack_from("<IIIIIIHHI", data, base + 8)
        except struct.error:
            break
        out.append({"index": i, "name": name, "va": va, "vsize": vsize,
                    "raw_offset": raw_off, "raw_size": raw_size,
                    "characteristics": ch})
    return out


def _append_section(data: bytearray, pe: PEImage, name: str,
                    blob: bytes, characteristics: int) -> Optional[Dict[str, Any]]:
    """Append a new section (VA after the last one, raw data at EOF)."""
    fa = pe.file_alignment or 0x200
    sa = pe.section_alignment or 0x1000
    table_off = pe.section_table_offset
    nsections = struct.unpack_from("<H", data, pe.e_lfanew + 6)[0]
    if nsections >= 96:
        return None
    sections = _read_sections(data, table_off, nsections)
    if not sections:
        return None
    table_end = table_off + (nsections + 1) * 40
    soh = struct.unpack_from("<I", data, pe.opt_offset + 60)[0]
    min_raw = min((s["raw_offset"] for s in sections if s["raw_size"] > 0),
                  default=len(data))
    new_soh = max(soh, align_up(table_end, fa))
    if new_soh > min_raw or new_soh > len(data):
        return None  # no room for another section header
    max_end = max(s["va"] + max(s["vsize"], s["raw_size"]) for s in sections)
    new_va = align_up(max_end, sa)
    raw_off = align_up(len(data), fa)
    raw_size = align_up(max(len(blob), 1), fa)
    out = bytearray(data)
    if len(out) < raw_off:
        out.extend(b"\x00" * (raw_off - len(out)))
    out.extend(blob)
    out.extend(b"\x00" * (raw_off + raw_size - len(out)))
    hdr = struct.pack("<8sIIIIIIHHI",
                      (name.encode("latin-1", "replace") + b"\x00" * 8)[:8],
                      max(len(blob), 1), new_va, raw_size, raw_off,
                      0, 0, 0, 0, characteristics | SCN_MEM_READ)
    out[table_off + nsections * 40:table_off + (nsections + 1) * 40] = hdr
    struct.pack_into("<H", out, pe.e_lfanew + 6, nsections + 1)
    struct.pack_into("<I", out, pe.opt_offset + 60, new_soh)
    size_of_image = align_up(new_va + max(len(blob), 1), sa)
    struct.pack_into("<I", out, pe.opt_offset + 56, size_of_image)
    return {"data": out, "va": new_va, "raw_offset": raw_off,
            "raw_size": raw_size, "vsize": max(len(blob), 1),
            "size_of_image": size_of_image, "name": name}


def _patch_dir(data: bytearray, pe: PEImage, index: int,
               rva: int, size: int) -> None:
    dir_off = pe.opt_offset + (112 if pe.bits == 64 else 96)
    pos = dir_off + index * 8
    if pos + 8 <= len(data):
        struct.pack_into("<II", data, pos, rva & 0xFFFFFFFF, size & 0xFFFFFFFF)


# --------------------------------------------------------------------------
# data directory validators
# --------------------------------------------------------------------------
def _pdata_scan(mapped: bytes, rva: int, size: int) -> Optional[List[Tuple[int, int, int]]]:
    """Parse a RUNTIME_FUNCTION array; None when structurally invalid."""
    if not rva or size <= 0 or rva >= len(mapped):
        return None
    if rva + size > len(mapped):
        size = len(mapped) - rva
    n = min(size // 12, MAX_PDATA_ENTRIES)
    entries: List[Tuple[int, int, int]] = []
    for i in range(n):
        pos = rva + i * 12
        if pos + 12 > len(mapped):
            return None
        begin, end, unwind = struct.unpack_from("<III", mapped, pos)
        if begin == 0 and end == 0 and unwind == 0:
            continue
        if not (0 < begin < end):
            return None
        if end > len(mapped):
            return None
        if not (0 < unwind < len(mapped)):
            return None
        entries.append((begin, end, unwind))
    return entries


def _valid_pdata_section(mapped: bytes,
                         sec: Dict[str, Any]) -> Optional[Tuple[int, int, List]]:
    """Try a section as a .pdata table; returns (rva, size, entries)."""
    entries = _pdata_scan(mapped, sec["va"], sec["vsize"])
    if not entries:
        return None
    # directory size covers the non-zero records (zero padding allowed after)
    size = min(sec["vsize"], len(entries) * 12)
    return sec["va"], size, entries


def _valid_reloc(mapped: bytes, rva: int, size: int) -> Optional[Dict[str, Any]]:
    if not rva or size <= 0 or rva >= len(mapped):
        return None
    if size % 4 != 0 or rva + size > len(mapped):
        return None
    pos = rva
    end = rva + size
    blocks = 0
    entries = 0
    while pos + 8 <= end:
        try:
            page, block_size = struct.unpack_from("<II", mapped, pos)
        except struct.error:
            return None
        if block_size == 0:
            break
        if block_size < 8 or block_size % 4 != 0 or pos + block_size > end:
            return None
        pairs = (block_size - 8) // 2
        entries += pairs
        if entries > MAX_RELOC_ENTRIES:
            return None
        for i in range(pairs):
            word = struct.unpack_from("<H", mapped, pos + 8 + i * 2)[0]
            typ = word >> 12
            off = word & 0x0FFF
            if typ == 0:
                continue
            if typ not in (1, 2, 3, 4, 5, 7, 9, 10):
                return None
            if page + off >= len(mapped):
                return None
        blocks += 1
        pos += block_size
    return {"blocks": blocks, "entries": entries}


def _valid_rsrc(mapped: bytes, rva: int, size: int) -> Optional[int]:
    if not rva or size <= 0 or rva >= len(mapped):
        return None
    if rva + size > len(mapped):
        return None
    count = [0]

    def walk(base: int, depth: int) -> bool:
        if depth > 8 or count[0] > 4096:
            return False
        if base + 16 > rva + size:
            return False
        try:
            _c, _t, maj, _mn, nnamed, nid = struct.unpack_from("<IIHHHH", mapped, base)
        except struct.error:
            return False
        if maj not in (0, 4) and maj > 16:
            return False
        total = nnamed + nid
        if total > 4096:
            return False
        count[0] += 1
        for i in range(total):
            pos = base + 16 + i * 8
            if pos + 8 > rva + size:
                return False
            try:
                _name, offset = struct.unpack_from("<II", mapped, pos)
            except struct.error:
                return False
            if offset & 0x80000000:
                if not walk(rva + (offset & 0x7FFFFFFF), depth + 1):
                    return False
        return True

    try:
        if not walk(rva, 0):
            return None
    except (struct.error, ValueError):
        return None
    return count[0]


def _valid_debug(mapped: bytes, file_data: bytes, rva: int,
                 size: int) -> Optional[int]:
    if not rva or size <= 0 or size % 28 != 0:
        return None
    if rva + size > len(mapped):
        return None
    n = size // 28
    for i in range(n):
        pos = rva + i * 28
        try:
            _ch, _ts, _maj, _mn, typ, data_size, data_rva, data_ptr = \
                struct.unpack_from("<IIHHIIII", mapped, pos)
        except struct.error:
            return None
        if typ == 0:
            continue
        if data_size and data_rva and data_rva + data_size > len(mapped):
            return None
        if data_size and data_ptr and data_ptr + data_size > len(file_data):
            return None
    return n


def _valid_tls(mapped: bytes, bits: int, rva: int,
               image_base: int = 0) -> Optional[Dict[str, int]]:
    """Validate a TLS directory; TLS fields are VAs (image_base + RVA)."""
    if not rva:
        return None
    need = 40 if bits == 64 else 24
    if rva + need > len(mapped):
        return None
    try:
        if bits == 64:
            start, end, index, callbacks = struct.unpack_from("<QQQQ", mapped, rva)
        else:
            start, end, index, callbacks = struct.unpack_from("<IIII", mapped, rva)
    except struct.error:
        return None
    size = len(mapped)
    lo = image_base if image_base else 0

    def in_image(value: int) -> bool:
        if not value:
            return True
        if lo:
            return lo <= value < lo + size
        return 0 < value < size

    for value in (start, end, index):
        if not in_image(value):
            return None
    if end and start and end < start:
        return None
    n_callbacks = 0
    if callbacks:
        if not in_image(callbacks) or callbacks < lo:
            return None
        pos = callbacks - lo
        for _ in range(64):
            if pos + _ptr_size(bits) > size:
                return None
            value = _read_ptr(mapped, pos, _ptr_size(bits))
            if value == 0:
                break
            n_callbacks += 1
            if not in_image(value):
                return None
            pos += _ptr_size(bits)
    return {"callbacks": n_callbacks}


def _valid_delay_import(mapped: bytes, bits: int,
                        rva: int, size: int) -> Optional[Dict[str, int]]:
    if not rva:
        return None
    ptr = _ptr_size(bits)
    flag = 1 << (ptr * 8 - 1)
    pos = rva
    end = min(rva + (size or 0x1000), len(mapped))
    modules = 0
    functions = 0
    while pos + 32 <= end:
        try:
            attrs, name_rva, _hmod, iat_rva, int_rva, _bound, _unload, _ts = \
                struct.unpack_from("<8I", mapped, pos)
        except struct.error:
            return None
        if not (attrs or name_rva or iat_rva or int_rva):
            break
        module = _cstr_buf(mapped, name_rva, 260)
        if not _valid_module_name(module):
            return None
        thunk_rva = int_rva or iat_rva
        off = thunk_rva
        if off >= len(mapped):
            return None
        for _ in range(4096):
            if off + ptr > len(mapped):
                return None
            value = _read_ptr(mapped, off, ptr)
            if value == 0:
                break
            if not value & flag:
                nrva = value & (flag - 1)
                if nrva + 2 >= len(mapped):
                    return None
                nm = _cstr_buf(mapped, nrva + 2, 260)
                if not _printable_name(nm):
                    return None
            functions += 1
            off += ptr
        modules += 1
        pos += 32
        if modules > 256:
            return None
    return {"modules": modules, "functions": functions}


# ===========================================================================
# entry candidate scoring
# ===========================================================================
def _pdata_index(pe: PEImage, mapped: bytes) -> Tuple[List[Tuple[int, int]], Optional[Dict[str, Any]]]:
    """Return sorted (begin,end) ranges from the best available .pdata."""
    best: Optional[Tuple[int, int, List]] = None
    exc_rva, exc_size = pe.dir(DIR_EXCEPTION)
    if exc_rva and exc_size:
        entries = _pdata_scan(mapped, exc_rva, exc_size)
        if entries:
            best = (exc_rva, exc_size, entries)
    for sec in pe.sections:
        name = (sec.name or "").strip("\x00 ").lower()
        if name != ".pdata":
            continue
        cand = _valid_pdata_section(mapped, {"va": sec.va, "vsize": sec.vsize})
        if cand and (best is None or len(cand[2]) > len(best[2])):
            best = cand
    if not best:
        return [], None
    ranges = sorted((b, e) for b, e, _u in best[2])
    return ranges, {"rva": best[0], "size": best[1], "count": len(best[2])}


def _collect_jump_targets(pe: PEImage, data: bytes,
                          limit: int = 300000) -> set:
    """Set of RVAs that are direct call/jmp targets inside executable sections."""
    targets: set = set()
    pattern = re.compile(rb"[\xe8\xe9]|\xff[\x15\x25]")
    for sec in pe.sections:
        if not sec.is_exec or not sec.raw_size:
            continue
        blob = data[sec.raw_offset:min(len(data), sec.raw_offset + sec.raw_size)]
        if not blob:
            continue
        for match in pattern.finditer(blob):
            pos = match.start()
            try:
                if blob[pos] in (0xE8, 0xE9):
                    if pos + 5 > len(blob):
                        continue
                    rel = struct.unpack_from("<i", blob, pos + 1)[0]
                    target = sec.va + pos + 5 + rel
                else:
                    if pos + 6 > len(blob):
                        continue
                    disp = struct.unpack_from("<i", blob, pos + 2)[0]
                    target = sec.va + pos + 6 + disp
            except struct.error:
                continue
            if 0 <= target < pe.size_of_image:
                targets.add(target)
                if len(targets) >= limit:
                    return targets
    return targets


def _pointer_refs(pe: PEImage, data: bytes,
                  candidates: Sequence[int]) -> Dict[int, int]:
    """Count 8/4-byte aligned absolute VAs pointing at each candidate RVA."""
    counts: Dict[int, int] = {}
    if not candidates:
        return counts
    ptr = _ptr_size(pe.bits)
    start_va = pe.image_base
    wanted = {start_va + rva: rva for rva in candidates}
    limit = len(data) - (len(data) % ptr)
    try:
        for (value,) in struct.iter_unpack("<Q" if ptr == 8 else "<I",
                                           data[:limit]):
            if value in wanted:
                rva = wanted[value]
                counts[rva] = counts.get(rva, 0) + 1
    except Exception:  # noqa: BLE001 - defensive
        return counts
    return counts


def _entry_candidates(pe: PEImage, data: bytes, aux: Dict[str, Any],
                      mapped: bytes) -> List[Dict[str, Any]]:
    cands: List[Dict[str, Any]] = []
    seen: set = set()

    def add(rva: int, source: str, **extra: Any) -> None:
        if len(cands) >= MAX_ENTRY_CANDIDATES:
            return
        rva = int(rva)
        key = (rva, source)
        if rva < 0 or rva >= max(1, pe.size_of_image) or key in seen:
            return
        seen.add(key)
        cands.append({"rva": rva, "va": pe.image_base + rva,
                      "source": source, **extra})

    # 1. image header entry
    add(pe.entry_rva, "image-header")
    # 2. snapshot / stage metadata
    for item in aux.get("oep") or []:
        va = _to_int(item.get("va"))
        if va < pe.image_base:
            continue
        add(va - pe.image_base, str(item.get("source") or "snapshot-meta"),
            real=bool(item.get("real")), confidence=item.get("confidence"))
    # 3. protection / RWX section starts
    for sec in pe.sections:
        name = (sec.name or "").strip("\x00 ")
        if not sec.is_exec:
            continue
        if _is_protect_section(name) or (sec.is_write and sec.is_exec):
            add(sec.va, "protect-section-start", section=name)
    # 4. strong-prologue scan in executable sections
    prologue_hits = 0
    for sec in pe.sections:
        if not sec.is_exec or not sec.raw_size:
            continue
        blob = data[sec.raw_offset:min(len(data), sec.raw_offset + sec.raw_size)]
        for pattern in STRONG_PROLOGUES:
            start = 0
            while prologue_hits < MAX_PROLOGUE_CANDIDATES:
                idx = blob.find(pattern, start)
                if idx < 0:
                    break
                add(sec.va + idx, "prologue-scan", pattern=pattern.hex())
                prologue_hits += 1
                start = idx + 1
            if prologue_hits >= MAX_PROLOGUE_CANDIDATES:
                break
        if prologue_hits >= MAX_PROLOGUE_CANDIDATES:
            break
    # 5. .pdata function starts (strongest code evidence available offline)
    _ranges, table = _pdata_index(pe, mapped)
    if table:
        entries = _pdata_scan(mapped, table["rva"], table["size"]) or []
        for begin, _end, _unwind in entries[:24]:
            add(begin, "pdata-function")
    # 6. decrypted-section starts (stage metadata says these got written)
    decrypted = {str(n).lower() for n in (aux.get("stage") or {}).get(
        "decrypted_sections") or []}
    for sec in pe.sections:
        name = (sec.name or "").strip("\x00 ").lower()
        if name in decrypted:
            add(sec.va, "decrypted-section-start", section=sec.name)
    return cands


def _score_entry(pe: PEImage, data: bytes, cand: Dict[str, Any],
                 ctx: Dict[str, Any]) -> Dict[str, Any]:
    rva = int(cand["rva"])
    reasons: List[str] = []
    score = 0
    sec = _section_for_rva(pe, rva)
    in_image = 0 <= rva < max(1, pe.size_of_image)
    if in_image:
        score += 18
        reasons.append("inside image")
    else:
        score -= 40
        reasons.append("outside SizeOfImage")
    if sec is None:
        score -= 25
        reasons.append("not covered by any section")
    else:
        if sec.is_exec:
            score += 22
            reasons.append("executable section")
        else:
            score -= 25
            reasons.append("section is not executable")
        ent = ctx["entropy"].get(sec.va)
        if ent is not None and ent < 7.0:
            score += 10
            reasons.append(f"low-entropy/decrypted section ({ent:.2f})")
        elif ent is not None and ent >= 7.5:
            score -= 6
            reasons.append(f"high-entropy section ({ent:.2f})")
        if _is_protect_section(sec.name):
            if ent is not None and ent < 7.0:
                score -= 8
                reasons.append("protection section (partially decrypted)")
            else:
                score -= 20
                reasons.append("protection section")
    head = data[_off_for(pe, rva):_off_for(pe, rva) + 16] if in_image else b""
    prologue = ""
    for pattern in STRONG_PROLOGUES:
        if head.startswith(pattern):
            prologue = pattern.hex()
            break
    if prologue:
        score += 14
        reasons.append(f"strong function prologue 0x{prologue}")
    elif head and head[0] in WEAK_PROLOGUE_BYTES:
        score += 4
        reasons.append("weak prologue/branch bytes")
    if head:
        if all(byte == 0 for byte in head):
            score -= 30
            reasons.append("entry bytes are zero padding")
        elif len(set(head)) == 1:
            score -= 20
            reasons.append(f"entry bytes are repeated 0x{head[0]:02x} padding")
    ranges = ctx["pdata_ranges"]
    pdata_hit = False
    if ranges:
        idx = bisect.bisect_right(ranges, (rva, float("inf"))) - 1
        if idx >= 0 and ranges[idx][0] <= rva < ranges[idx][1]:
            pdata_hit = True
            score += 14
            reasons.append(".pdata RUNTIME_FUNCTION covers this address")
    refs = ctx["pointer_refs"].get(rva, 0)
    if refs:
        score += 8
        reasons.append(f"{refs} absolute pointer reference(s)")
    jump_hit = rva in ctx["jump_targets"]
    if jump_hit:
        score += 8
        reasons.append("direct call/jmp target")
    strong_evidence = bool(prologue)
    if cand["source"] in ("image-header",):
        score += 10
        reasons.append("current image-header entry")
    if cand.get("real"):
        score += 45
        reasons.append("emulator-recovered real OEP")
    elif cand["source"].startswith(("stage_dumps", "snapshot_analysis",
                                    "memory_map", "unpack_stats",
                                    "dump-import-map")):
        score += 16
        reasons.append("snapshot/stage metadata candidate")
    # cap heuristic families: they prove "a function", not "the entry point"
    cap = None
    if cand["source"] in ("prologue-scan", "pdata-function",
                          "protect-section-start", "decrypted-section-start"):
        cap = ENTRY_CAP_GUESS
    elif cand["source"].startswith(("stage_dumps", "snapshot_analysis",
                                    "memory_map", "dump-import-map")):
        cap = ENTRY_CAP_META
    if cap is not None and score > cap:
        score = cap
        reasons.append(f"capped at {cap}: heuristic candidate, not a proven OEP")
    return {"rva": rva, "va": pe.image_base + rva,
            "score": max(0, min(100, score)), "reasons": reasons,
            "source": cand["source"], "section": sec.name if sec else "",
            "executable": bool(sec and sec.is_exec), "prologue": prologue,
            "in_image": in_image,
            "evidence": bool(prologue or pdata_hit or jump_hit or refs)}


def _off_for(pe: PEImage, rva: int) -> int:
    off = pe.rva_to_offset(rva)
    return off if off is not None else 0


def _choose_entry(pe: PEImage, data: bytes, aux: Dict[str, Any],
                  mapped: bytes) -> Dict[str, Any]:
    cands = _entry_candidates(pe, data, aux, mapped)
    ranges, table = _pdata_index(pe, mapped)
    entropy_by_va: Dict[int, float] = {}
    for sec in pe.sections:
        if sec.raw_size:
            blob = data[sec.raw_offset:min(len(data), sec.raw_offset + sec.raw_size)]
            entropy_by_va[sec.va] = _entropy(blob[: min(len(blob), 1 << 20)])
    ctx = {
        "pdata_ranges": ranges,
        "jump_targets": _collect_jump_targets(pe, data),
        "pointer_refs": _pointer_refs(pe, data, [c["rva"] for c in cands]),
        "entropy": entropy_by_va,
    }
    scored = [_score_entry(pe, data, cand, ctx) for cand in cands]
    scored.sort(key=lambda c: (-c["score"], c["rva"]))
    header = next((c for c in scored if c["source"] == "image-header"), None)
    best = scored[0] if scored else None
    threshold = ENTRY_THRESHOLD
    chosen = header
    kept_original = True
    reason = ""
    if header is None:
        chosen = best if best and best["score"] >= 50 else None
        kept_original = chosen is not None and chosen["source"] == "image-header"
        reason = ("no usable image-header entry; took the highest-scoring "
                  "candidate" if chosen else "no candidate entry point found")
    else:
        header_ok = bool(header["executable"] and header["in_image"])
        better = (best is not None and best["source"] != "image-header"
                  and best["score"] >= threshold
                  and (not header_ok or best["score"] >= header["score"] + 15))
        if better:
            chosen = best
            kept_original = False
            reason = (f"replaced header entry 0x{pe.entry_rva:x} "
                      f"(score {header['score']}) with a candidate scoring "
                      f"{best['score']} from {best['source']}")
        elif best is not None and best["source"] != "image-header":
            reason = (f"kept image-header entry 0x{pe.entry_rva:x} "
                      f"(score {header['score']}); best candidate "
                      f"0x{best['rva']:x} scored {best['score']} < threshold "
                      f"{threshold}; no better entry point found")
        else:
            reason = f"kept image-header entry 0x{pe.entry_rva:x}"
    if chosen is None:
        chosen = {"rva": pe.entry_rva, "va": pe.image_base + pe.entry_rva,
                  "score": 0, "reasons": ["fallback"], "source": "image-header",
                  "section": "", "executable": False, "prologue": "",
                  "in_image": False, "evidence": False}
        kept_original = True
    trusted = bool(chosen.get("executable") and chosen.get("in_image")
                   and (chosen.get("score", 0) >= 50
                        or chosen.get("evidence")))
    return {
        "chosen": _hex(chosen["va"]),
        "chosen_rva": chosen["rva"],
        "chosen_va": chosen["va"],
        "score": chosen["score"],
        "kept_original": kept_original,
        "trusted": trusted,
        "threshold": threshold,
        "reason": reason,
        "candidates": [
            {"va": _hex(c["va"]), "rva": _hex(c["rva"]), "score": c["score"],
             "source": c["source"], "section": c["section"],
             "executable": c["executable"], "prologue": c["prologue"],
             "reasons": c["reasons"]}
            for c in scored[:24]
        ],
        "pdata": table,
    }


# ===========================================================================
# image structure repair
# ===========================================================================
def _repair_structure(pe: PEImage, data: bytes, aux: Dict[str, Any],
                      mapped: bytes) -> Dict[str, Any]:
    """Fix header fields / data directories / section permissions in place."""
    out = bytearray(data)
    fixes: List[str] = []
    split: List[Dict[str, Any]] = []
    issues: List[str] = []
    notes: List[str] = []
    fa = pe.file_alignment or 0x200
    sa = pe.section_alignment or 0x1000

    # ---- alignment sanity ------------------------------------------------
    def _pow2(v: int) -> bool:
        return v > 0 and (v & (v - 1)) == 0

    if not _pow2(fa) or fa < 0x200 or fa > 0x10000:
        struct.pack_into("<I", out, pe.opt_offset + 36, 0x200)
        fixes.append(f"FileAlignment 0x{fa:x} -> 0x200")
        fa = 0x200
    if not _pow2(sa) or sa < fa or sa > 0x1000000:
        struct.pack_into("<I", out, pe.opt_offset + 32, 0x1000)
        fixes.append(f"SectionAlignment 0x{sa:x} -> 0x1000")
        sa = 0x1000

    # ---- SizeOfHeaders ---------------------------------------------------
    table_end = pe.section_table_offset + pe.nsections * 40
    soh = pe.size_of_headers
    min_raw = min((s.raw_offset for s in pe.sections if s.raw_size > 0),
                  default=len(out))
    need_soh = align_up(max(table_end, 1), fa)
    if soh <= 0 or soh % fa != 0 or soh < table_end:
        target = align_up(soh if soh > 0 else need_soh, fa)
        target = max(target, need_soh)
        if target <= min_raw and target <= max(len(out), target):
            if len(out) < target:
                out.extend(b"\x00" * (target - len(out)))
            struct.pack_into("<I", out, pe.opt_offset + 60, target)
            fixes.append(f"SizeOfHeaders 0x{soh:x} -> 0x{target:x}")
            soh = target
        else:
            issues.append(f"SizeOfHeaders 0x{soh:x} too small and no header room")

    # ---- truncation padding ---------------------------------------------
    max_raw_end = max((s.raw_offset + s.raw_size for s in pe.sections),
                      default=soh)
    max_raw_end = max(max_raw_end, soh)
    if len(out) < max_raw_end:
        missing = max_raw_end - len(out)
        if missing <= MAX_PAD_BYTES:
            out.extend(b"\x00" * missing)
            if len(out) % fa:
                out.extend(b"\x00" * (align_up(len(out), fa) - len(out)))
            fixes.append(f"padded truncated image with {human_size(missing)} of zeros")
            notes.append("missing section bytes were zero-filled; data there is lost")
        else:
            issues.append(f"file is truncated by {human_size(missing)} (too large to pad)")

    # ---- SizeOfImage -----------------------------------------------------
    needed = max((s.va + max(s.vsize, s.raw_size) for s in pe.sections),
                 default=soh)
    needed = align_up(needed, sa)
    if pe.size_of_image < needed:
        struct.pack_into("<I", out, pe.opt_offset + 56, needed)
        fixes.append(f"SizeOfImage 0x{pe.size_of_image:x} -> 0x{needed:x} "
                     f"(sections extend past image)")
    elif pe.size_of_image > needed + sa and pe.size_of_image > 4 * sa:
        notes.append(f"SizeOfImage 0x{pe.size_of_image:x} larger than the last "
                     f"section (0x{needed:x}); loaders tolerate the padding")

    # ---- section permissions: split RWX (permission-only) ----------------
    table_off = pe.section_table_offset
    for sec in pe.sections:
        ch = sec.characteristics
        if not (ch & SCN_MEM_EXECUTE and ch & SCN_MEM_WRITE):
            continue
        entropy_sec = 0.0
        if sec.raw_size:
            blob = data[sec.raw_offset:min(len(data), sec.raw_offset + sec.raw_size)]
            entropy_sec = _entropy(blob[: min(len(blob), 1 << 20)])
        hits = _section_prologue_hits(pe, data, sec)
        is_entry = bool(sec.va <= pe.entry_rva < sec.va + max(1, sec.vsize))
        code_like = (is_entry or hits > 0 or entropy_sec < 7.0)
        new_ch = ch
        target = ""
        if code_like:
            new_ch = ch & ~SCN_MEM_WRITE
            target = "r-x"
        else:
            new_ch = ch & ~SCN_MEM_EXECUTE
            target = "rw-"
        pos = table_off + sec._index * 40 + 36
        if pos + 4 <= len(out):
            struct.pack_into("<I", out, pos, new_ch & 0xFFFFFFFF)
            fixes.append(f"section {sec.name or '?'} permission "
                         f"{sec.perms} -> {target}")
            if is_entry:
                why = "contains the entry point"
            elif hits >= 4000:
                why = "many function-prologue-like byte patterns (>=4000)"
            elif hits:
                why = f"{hits} function prologue(s) found"
            elif entropy_sec < 7.0:
                why = f"decrypted/low-entropy code ({entropy_sec:.2f})"
            else:
                why = "data-like payload"
            split.append({"name": sec.name, "va": _hex(pe.image_base + sec.va),
                          "from": sec.perms, "to": target,
                          "method": "permission-only", "reason": why})

    # ---- data directories ------------------------------------------------
    def get_dir(index: int) -> Tuple[int, int]:
        return pe.dir(index)

    # SECURITY: RVA is a file offset and must point at a WIN_CERTIFICATE
    rva, size = get_dir(DIR_SECURITY)
    if rva or size:
        cert_ok = False
        if 0 < rva and rva + 8 <= len(out) and size >= 8:
            try:
                length, revision, ctype = struct.unpack_from("<IHH", out, rva)
            except struct.error:
                length = 0
            if (length >= 8 and length <= max(size, 0x10000)
                    and revision in (0x0100, 0x0200) and ctype in (1, 2, 3, 4)
                    and rva + min(length, size) <= len(out)):
                cert_ok = True
        if not cert_ok:
            _patch_dir(out, pe, DIR_SECURITY, 0, 0)
            fixes.append("cleared stale SECURITY directory (invalid certificate)")
        # bound imports are always stale after unpacking
    rva, size = get_dir(DIR_BOUND_IMPORT)
    if rva or size:
        _patch_dir(out, pe, DIR_BOUND_IMPORT, 0, 0)
        fixes.append("cleared stale BOUND_IMPORT directory")

    # EXCEPTION: repoint to the .pdata section when the current table lives in
    # a protection/RWX section and a valid .pdata alternative exists
    rva, size = get_dir(DIR_EXCEPTION)
    pdata_alt = None
    for sec in pe.sections:
        if (sec.name or "").strip("\x00 ").lower() != ".pdata":
            continue
        cand = _valid_pdata_section(mapped, {"va": sec.va, "vsize": sec.vsize})
        if cand:
            pdata_alt = cand
            break
    current_ok = bool(rva and _pdata_scan(mapped, rva, size))
    sec = _section_for_rva(pe, rva) if rva else None
    in_protect = bool(sec is not None and (
        _is_protect_section(sec.name) or (sec.is_exec and sec.is_write)))
    if pdata_alt and (not current_ok or in_protect):
        alt_rva, alt_size, alt_entries = pdata_alt
        _patch_dir(out, pe, DIR_EXCEPTION, alt_rva, alt_size)
        fixes.append(
            f"EXCEPTION directory 0x{rva:x}/0x{size:x} -> .pdata "
            f"0x{alt_rva:x} ({len(alt_entries)} RUNTIME_FUNCTIONs)")
    elif rva and not current_ok:
        _patch_dir(out, pe, DIR_EXCEPTION, 0, 0)
        fixes.append("cleared invalid EXCEPTION directory (no valid .pdata)")
    else:
        notes.append(f"EXCEPTION directory kept at 0x{rva:x} "
                     f"({len(_pdata_scan(mapped, rva, size) or [])} entries valid)")

    # TLS
    rva, size = get_dir(DIR_TLS)
    if rva:
        tls = _valid_tls(mapped, pe.bits, rva, pe.image_base)
        if tls is None:
            _patch_dir(out, pe, DIR_TLS, 0, 0)
            fixes.append("cleared invalid TLS directory")
        else:
            notes.append(f"TLS directory kept (rva 0x{rva:x}, "
                         f"{tls['callbacks']} callback(s))")

    # RESOURCE
    rva, size = get_dir(DIR_RESOURCE)
    if rva:
        count = _valid_rsrc(mapped, rva, size)
        if count is None:
            _patch_dir(out, pe, DIR_RESOURCE, 0, 0)
            fixes.append("cleared invalid RESOURCE directory")
        else:
            notes.append(f"RESOURCE directory kept ({count} nodes)")

    # DEBUG
    rva, size = get_dir(DIR_DEBUG)
    if rva:
        count = _valid_debug(mapped, data, rva, size)
        if count is None:
            _patch_dir(out, pe, DIR_DEBUG, 0, 0)
            fixes.append("cleared invalid DEBUG directory")
        else:
            notes.append(f"DEBUG directory kept ({count} entries)")

    # BASERELOC: keep a valid table; try another .reloc-looking section
    rva, size = get_dir(DIR_BASERELOC)
    reloc = _valid_reloc(mapped, rva, size) if rva else None
    if rva and reloc is None:
        alt = None
        for sec in pe.sections:
            if (sec.name or "").strip("\x00 ").lower() != ".reloc":
                continue
            cand = _valid_reloc(mapped, sec.va, min(sec.vsize, sec.raw_size))
            if cand and (alt is None or cand["entries"] > alt[2]["entries"]):
                alt = (sec.va, min(sec.vsize, sec.raw_size), cand)
        if alt:
            _patch_dir(out, pe, DIR_BASERELOC, alt[0], alt[1])
            fixes.append(f"BASERELOC -> valid .reloc section 0x{alt[0]:x} "
                         f"({alt[2]['entries']} entries)")
        else:
            _patch_dir(out, pe, DIR_BASERELOC, 0, 0)
            fixes.append("cleared invalid BASERELOC directory (image is fixed-base)")
    elif rva and reloc:
        # a bigger valid table may still exist in .reloc; keep the referenced one
        biggest = reloc["entries"]
        for sec in pe.sections:
            if (sec.name or "").strip("\x00 ").lower() != ".reloc":
                continue
            cand = _valid_reloc(mapped, sec.va, min(sec.vsize, sec.raw_size))
            if cand and cand["entries"] > biggest * 4 and biggest < 4096:
                notes.append(
                    f"BASERELOC directory has {biggest} entries; a larger valid "
                    f"table exists at 0x{sec.va:x} ({cand['entries']} entries) "
                    f"and was not referenced (kept loadable table)")
                break

    # DELAY_IMPORT
    rva, size = get_dir(DIR_DELAY_IMPORT)
    if rva:
        delay = _valid_delay_import(mapped, pe.bits, rva, size)
        if delay is None:
            _patch_dir(out, pe, DIR_DELAY_IMPORT, 0, 0)
            fixes.append("cleared invalid DELAY_IMPORT directory")
        else:
            notes.append(f"DELAY_IMPORT kept ({delay['modules']} modules/"
                         f"{delay['functions']} functions)")

    # LOAD_CONFIG
    rva, size = get_dir(DIR_LOAD_CONFIG)
    if rva:
        if rva + size > len(mapped) or size < 4:
            _patch_dir(out, pe, DIR_LOAD_CONFIG, 0, 0)
            fixes.append("cleared invalid LOAD_CONFIG directory")
        elif size < 40:
            notes.append(f"LOAD_CONFIG is minimal ({size} bytes)")

    # IAT directory: must stay inside the image (import repair may reset it)
    rva, size = get_dir(DIR_IAT)
    if (rva or size) and (not rva or rva + size > len(mapped)):
        _patch_dir(out, pe, DIR_IAT, 0, 0)
        fixes.append("cleared invalid IAT directory")

    # EXPORT / CLR / ARCHITECTURE in images that clearly are not DLLs/CLR
    rva, size = get_dir(DIR_EXPORT)
    if rva and rva >= len(mapped):
        _patch_dir(out, pe, DIR_EXPORT, 0, 0)
        fixes.append("cleared invalid EXPORT directory")
    rva, size = get_dir(DIR_CLR)
    if rva and rva >= len(mapped):
        _patch_dir(out, pe, DIR_CLR, 0, 0)
        fixes.append("cleared invalid CLR directory")

    return {"data": out, "fixes": fixes, "split": split, "issues": issues,
            "notes": notes, "file_alignment": fa, "section_alignment": sa,
            "size_of_headers": soh}


# ===========================================================================
# static loader simulation + validation layers
# ===========================================================================
def _map_image(pe: PEImage, data: bytes) -> Tuple[bytearray, List[str]]:
    issues: List[str] = []
    size = max(0, min(int(pe.size_of_image or 0), MAX_MAPPED))
    if size <= 0:
        return bytearray(), ["fatal: SizeOfImage is zero"]
    mapped = bytearray(size)
    hdr = min(pe.size_of_headers, len(data), size)
    mapped[:hdr] = data[:hdr]
    for sec in pe.sections:
        if sec.va >= size:
            continue
        span = min(max(sec.vsize, sec.raw_size), size - sec.va)
        if span <= 0:
            continue
        src = data[sec.raw_offset:min(len(data), sec.raw_offset + sec.raw_size)]
        chunk = bytes(src[:span])
        mapped[sec.va:sec.va + len(chunk)] = chunk
    if pe.size_of_image > MAX_MAPPED:
        issues.append(f"error: image is too large to simulate "
                      f"({human_size(pe.size_of_image)})")
    return mapped, issues


def _simulate_load(pe: PEImage, data: bytes) -> Dict[str, Any]:
    """Map the image by PE rules and validate what a real loader would need."""
    issues: List[Tuple[str, str]] = []
    info: Dict[str, Any] = {}

    def add(sev: str, text: str) -> None:
        issues.append((sev, text))

    if pe.bits not in (32, 64):
        add("fatal", f"unsupported optional header magic (bits={pe.bits})")
        return {"ok": False, "issues": issues, "mapped_size": 0}
    if pe.machine not in (MACHINE_X64, MACHINE_X86):
        add("warn", f"unusual machine 0x{pe.machine:x}")
    if not pe.sections:
        add("fatal", "no sections")
        return {"ok": False, "issues": issues, "mapped_size": 0}

    mapped, map_issues = _map_image(pe, data)
    for text in map_issues:
        sev, _, msg = text.partition(": ")
        add(sev, msg)
    info["mapped_size"] = len(mapped)
    info["size_of_image"] = pe.size_of_image
    info["size_of_headers"] = pe.size_of_headers
    fa, sa = pe.file_alignment, pe.section_alignment
    if fa <= 0 or (fa & (fa - 1)) or fa < 0x200 or fa > 0x10000:
        add("error", f"invalid FileAlignment 0x{fa:x}")
    if sa <= 0 or (sa & (sa - 1)) or sa < max(fa, 0x200) or sa > 0x1000000:
        add("error", f"invalid SectionAlignment 0x{sa:x}")
    table_end = pe.section_table_offset + pe.nsections * 40
    if pe.size_of_headers < table_end:
        add("error", f"SizeOfHeaders 0x{pe.size_of_headers:x} < section table end "
                     f"0x{table_end:x}")
    if pe.size_of_headers % max(fa, 1):
        add("warn", f"SizeOfHeaders 0x{pe.size_of_headers:x} is not "
                    f"FileAlignment aligned")
    if pe.size_of_headers > len(data):
        add("error", "SizeOfHeaders exceeds the file size")
    if pe.size_of_image % max(sa, 1):
        add("warn", f"SizeOfImage 0x{pe.size_of_image:x} is not "
                    f"SectionAlignment aligned")
    max_end = max(s.va + max(s.vsize, s.raw_size) for s in pe.sections)
    if pe.size_of_image < max_end:
        add("error", f"SizeOfImage 0x{pe.size_of_image:x} does not cover the "
                     f"last section end 0x{max_end:x}")
    info["section_count"] = len(pe.sections)

    # ---- sections
    last_end = 0
    raw_ranges: List[Tuple[int, int]] = []
    for sec in pe.sections:
        label = sec.name or f"#{sec._index}"
        if sec.vsize == 0 and sec.raw_size == 0:
            add("warn", f"section {label} is empty")
        if sec.va % max(sa, 1):
            add("error", f"section {label} VA 0x{sec.va:x} is not "
                         f"SectionAlignment aligned")
        if sec.va < last_end:
            add("error", f"section {label} VA 0x{sec.va:x} overlaps the previous "
                         f"section (end 0x{last_end:x})")
        last_end = max(last_end, sec.va + max(sec.vsize, sec.raw_size))
        if sec.vsize and sec.vsize > pe.size_of_image:
            add("error", f"section {label} VirtualSize exceeds SizeOfImage")
        if sec.raw_size:
            if sec.raw_offset % max(fa, 1):
                add("error", f"section {label} raw offset 0x{sec.raw_offset:x} "
                             f"is not FileAlignment aligned")
            if sec.raw_offset < pe.size_of_headers:
                add("error", f"section {label} raw data overlaps the headers")
            if sec.raw_offset + sec.raw_size > len(data):
                add("error", f"section {label} raw data extends past EOF "
                             f"(0x{sec.raw_offset + sec.raw_size:x} > "
                             f"0x{len(data):x})")
            raw_ranges.append((sec.raw_offset, sec.raw_offset + sec.raw_size))
    raw_ranges.sort()
    for i in range(1, len(raw_ranges)):
        if raw_ranges[i][0] < raw_ranges[i - 1][1]:
            add("warn", "section raw data overlaps on disk")
            break

    # ---- entry point
    entry = pe.entry_rva
    info["entry_rva"] = entry
    if entry == 0:
        add("warn", "AddressOfEntryPoint is zero (no entry point)")
    elif entry >= len(mapped):
        add("fatal", f"entry point 0x{entry:x} is outside the image")
    else:
        sec = _section_for_rva(pe, entry)
        if sec is None:
            add("error", f"entry point 0x{entry:x} is not inside any section")
        elif not sec.is_exec:
            add("error", f"entry point 0x{entry:x} is in non-executable "
                         f"section {sec.name!r}")
        head = bytes(mapped[entry:entry + 16])
        if head and all(b == 0 for b in head):
            add("error", f"entry point 0x{entry:x} points at zero padding")
        elif len(set(head)) <= 2 and head[0] in (0xCC, 0x90):
            add("warn", f"entry point 0x{entry:x} points at int3/nop padding")
        info["entry_section"] = sec.name if sec else ""

    # ---- stack / heap header fields
    if pe.bits == 64:
        stack_reserve, stack_commit = struct.unpack_from("<QQ", data, pe.opt_offset + 72)
        heap_reserve, heap_commit = struct.unpack_from("<QQ", data, pe.opt_offset + 88)
    else:
        stack_reserve, stack_commit = struct.unpack_from("<II", data, pe.opt_offset + 72)
        heap_reserve, heap_commit = struct.unpack_from("<II", data, pe.opt_offset + 88)
    if stack_reserve == 0:
        add("warn", "SizeOfStackReserve is zero")
    elif stack_reserve > 0x40000000:
        add("warn", f"SizeOfStackReserve 0x{stack_reserve:x} is implausible")
    if stack_commit > stack_reserve and stack_reserve:
        add("warn", "SizeOfStackCommit > SizeOfStackReserve")
    if heap_reserve == 0:
        add("warn", "SizeOfHeapReserve is zero")
    if heap_commit > heap_reserve and heap_reserve:
        add("warn", "SizeOfHeapCommit > SizeOfHeapReserve")

    # ---- exception directory / .pdata
    pdata_entries = 0
    exc_rva, exc_size = pe.dir(DIR_EXCEPTION)
    if exc_rva:
        if exc_size % 12:
            add("error", f"EXCEPTION directory size 0x{exc_size:x} is not a "
                         f"multiple of 12")
        entries = _pdata_scan(mapped, exc_rva, exc_size)
        if entries is None:
            add("error", f"EXCEPTION directory at 0x{exc_rva:x} is not a valid "
                         f"RUNTIME_FUNCTION table")
        else:
            pdata_entries = len(entries)
            info["pdata_entries"] = pdata_entries
            for begin, end, unwind in entries[:MAX_PDATA_ENTRIES]:
                unw_off = unwind
                if unw_off + 4 > len(mapped):
                    add("error", f"UNWIND_INFO 0x{unwind:x} is outside the image")
                    break
                header = mapped[unw_off]
                version = header & 0x07
                if version not in (1, 2):
                    add("warn", f"UNWIND_INFO 0x{unwind:x} has unknown version "
                                f"{version}")
                    break
            sec = _section_for_rva(pe, exc_rva)
            if sec is not None and _is_protect_section(sec.name):
                add("warn", f"EXCEPTION directory points inside protection "
                            f"section {sec.name!r}")
    info["pdata_entries"] = pdata_entries

    # ---- imports
    import_modules = 0
    import_functions = 0
    imp_rva, imp_size = pe.dir(DIR_IMPORT)
    if not imp_rva:
        add("info", "no import directory (image imports nothing)")
    else:
        # descriptors live in the file image; thunk/naming RVAs are resolved
        # against the mapped image below
        skipped_desc: List[int] = []
        modules = _parse_descriptors(pe, data, {}, skipped_desc)
        if not modules:
            add("error", f"IMPORT directory at 0x{imp_rva:x} cannot be parsed")
        elif skipped_desc:
            add("warn", f"{len(skipped_desc)} import descriptor(s) are "
                        f"unparsable (truncated or overwritten)")
        ptr = _ptr_size(pe.bits)
        flag = 1 << (ptr * 8 - 1)
        bad_thunks = 0
        bad_example = ""
        for mod in modules[:MAX_IMPORT_MODULES]:
            import_modules += 1
            thunks = mod["name_thunks"] or mod["slots"]
            if not thunks:
                add("warn", f"import module {mod['name']!r} has no thunks")
            for slot in thunks[:MAX_IMPORT_FUNCTIONS]:
                value = slot["value"]
                if value & flag:
                    import_functions += 1
                    continue
                rva = value & (flag - 1)
                if not rva or rva >= len(mapped):
                    bad_thunks += 1
                    if not bad_example:
                        bad_example = (f"0x{value:x} in {mod['name']!r} "
                                       f"does not point into the image")
                    continue
                name = _cstr_buf(mapped, rva + 2, 260)
                if not _printable_name(name):
                    bad_thunks += 1
                    if not bad_example:
                        bad_example = (f"0x{value:x} in {mod['name']!r} does "
                                       f"not point at a hint/name string")
                    continue
                import_functions += 1
        if bad_thunks:
            add("error", f"{bad_thunks} import thunk(s) cannot be resolved "
                         f"({bad_example})")
    info["import_modules"] = import_modules
    info["import_functions"] = import_functions

    # ---- IAT directory
    iat_rva, iat_size = pe.dir(DIR_IAT)
    if iat_rva:
        if iat_rva + iat_size > len(mapped) or iat_size <= 0:
            add("error", f"IAT directory 0x{iat_rva:x}+0x{iat_size:x} is outside "
                         f"the image")
        else:
            sec = _section_for_rva(pe, iat_rva)
            if sec is not None and not sec.is_write:
                add("info", f"IAT lives in non-writable section {sec.name!r} "
                            f"(loaders make it writable while resolving)")

    # ---- base relocations
    reloc_rva, reloc_size = pe.dir(DIR_BASERELOC)
    reloc_entries = 0
    if reloc_rva:
        reloc = _valid_reloc(mapped, reloc_rva, reloc_size)
        if reloc is None:
            add("error", f"BASERELOC directory at 0x{reloc_rva:x} is invalid")
        else:
            reloc_entries = reloc["entries"]
    info["reloc_entries"] = reloc_entries

    # ---- TLS
    tls_rva, tls_size = pe.dir(DIR_TLS)
    if tls_rva:
        tls = _valid_tls(mapped, pe.bits, tls_rva, pe.image_base)
        if tls is None:
            add("error", f"TLS directory at 0x{tls_rva:x} is invalid")
        else:
            info["tls_callbacks"] = tls["callbacks"]

    # ---- resources
    rsrc_rva, rsrc_size = pe.dir(DIR_RESOURCE)
    if rsrc_rva:
        count = _valid_rsrc(mapped, rsrc_rva, rsrc_size)
        if count is None:
            add("error", f"RESOURCE directory at 0x{rsrc_rva:x} is invalid")

    # ---- debug
    dbg_rva, dbg_size = pe.dir(DIR_DEBUG)
    if dbg_rva:
        count = _valid_debug(mapped, data, dbg_rva, dbg_size)
        if count is None:
            add("warn", f"DEBUG directory at 0x{dbg_rva:x} is invalid")

    # ---- delay imports
    delay_rva, delay_size = pe.dir(DIR_DELAY_IMPORT)
    if delay_rva:
        delay = _valid_delay_import(mapped, pe.bits, delay_rva, delay_size)
        if delay is None:
            add("error", f"DELAY_IMPORT directory at 0x{delay_rva:x} is invalid")
        else:
            info["delay_imports"] = delay

    # ---- load config
    lc_rva, lc_size = pe.dir(DIR_LOAD_CONFIG)
    if lc_rva:
        if lc_rva + lc_size > len(mapped):
            add("warn", "LOAD_CONFIG directory extends past the image")

    # ---- security
    sec_rva, sec_size = pe.dir(DIR_SECURITY)
    if sec_rva:
        ok = False
        if sec_size >= 8 and sec_rva + 8 <= len(data):
            try:
                length, revision, ctype = struct.unpack_from("<IHH", data, sec_rva)
            except struct.error:
                length = 0
            ok = (length >= 8 and revision in (0x0100, 0x0200)
                  and ctype in (1, 2, 3, 4) and sec_rva + min(length, sec_size) <= len(data))
        if not ok:
            add("warn", "SECURITY directory does not point at a valid certificate")

    # ---- checksum
    stored = struct.unpack_from("<I", data, pe.checksum_offset)[0] \
        if pe.checksum_offset and pe.checksum_offset + 4 <= len(data) else 0
    computed = _pe_checksum(data, pe.checksum_offset)
    info["checksum"] = {"stored": stored, "computed": computed,
                        "ok": stored == computed}
    if stored and stored != computed:
        add("warn", "PE checksum mismatch")
    elif stored == 0:
        add("hint", "PE checksum is zero (loaders accept it)")

    # ---- RWX sections (hardening hint)
    for sec in pe.sections:
        if sec.is_exec and sec.is_write:
            add("warn", f"section {sec.name or '?'} is RWX")
            break

    ok = not any(sev in ("fatal", "error") for sev, _ in issues)
    return {"ok": ok, "issues": issues, "mapped_size": len(mapped),
            "info": info}


def _validate_pefile(path: str) -> Dict[str, Any]:
    info: Dict[str, Any] = {"ok": None, "error": "", "warnings": [],
                            "imports": 0, "sections": 0}
    try:
        import pefile  # type: ignore
    except Exception:  # noqa: BLE001
        info["error"] = "pefile not installed"
        return info
    try:
        pe = pefile.PE(path, fast_load=False)
        try:
            pe.parse_data_directories()
        except Exception:  # noqa: BLE001
            pass
        info["ok"] = True
        info["sections"] = len(pe.sections)
        info["imports"] = sum(len(entry.imports)
                              for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or [])
        try:
            info["warnings"] = [str(w) for w in pe.get_warnings()][:16]
        except Exception:  # noqa: BLE001
            pass
        info["entrypoint"] = hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        info["image_base"] = hex(pe.OPTIONAL_HEADER.ImageBase)
        try:
            pe.close()
        except Exception:  # noqa: BLE001
            pass
    except Exception as exc:  # noqa: BLE001
        info["error"] = f"{type(exc).__name__}: {exc}"
    return info


def _validate_lief(path: str) -> Dict[str, Any]:
    info: Dict[str, Any] = {"ok": None, "error": "", "imports": 0,
                            "sections": 0}
    try:
        import lief  # type: ignore
    except Exception:  # noqa: BLE001
        info["error"] = "lief not installed"
        return info
    try:
        binary = lief.PE.parse(path)
        if binary is None:
            info["error"] = "lief returned None"
            return info
        info["ok"] = True
        info["sections"] = len(binary.sections)
        info["imports"] = sum(len(entry.entries) for entry in binary.imports)
        info["entrypoint"] = hex(binary.optional_header.addressof_entrypoint)
        info["image_base"] = hex(binary.optional_header.imagebase)
    except Exception as exc:  # noqa: BLE001
        info["error"] = f"{type(exc).__name__}: {exc}"
    return info


def _classify_pefile_warning(text: str) -> Tuple[str, str, str]:
    """Map a pefile warning to (severity, category, aggregated label)."""
    low = text.lower()
    if "import" in low:
        return "error", "import", "import directory cannot be parsed"
    if "reloc" in low:
        return "warn", "reloc", "invalid relocation data"
    if "unwind" in low:
        return ("info", "unwind",
                "chained UNWIND_INFO entries (pefile parser limitation, "
                "normal for x64 chained unwind data)")
    if "suspicious flags" in low:
        return "info", "rwx", "section has RWX flags"
    if "debug" in low:
        return "info", "debug", "debug directory warning"
    return "info", "other", "<" + text[:300] + ">"


def validate_image(path: str) -> Dict[str, Any]:
    """Three-layer load validation (pefile + LIEF + static loader simulation).

    Returns a JSON-safe dict with ``ok``, an ``issues`` string list, per-layer
    flags, ``issue_counts`` and ``load_score`` (0-100).  Never raises.
    """
    started = time.time()
    result: Dict[str, Any] = {
        "path": os.path.abspath(path) if path else "",
        "ok": False, "issues": [], "issue_counts": {},
        "pefile_ok": None, "lief_ok": None, "loader_ok": False,
        "load_score": 0, "checks": {}, "elapsed": 0.0,
    }
    pe = _parse_pe(path) if path and os.path.isfile(path) else None
    if pe is None:
        result["issues"].append("fatal: file is not readable")
        result["issue_counts"] = {"fatal": 1}
        result["elapsed"] = round(time.time() - started, 3)
        return result
    if pe.error:
        result["issues"].append(f"fatal: PE parse error: {pe.error}")
        result["issue_counts"] = {"fatal": 1}
        result["elapsed"] = round(time.time() - started, 3)
        result["checks"] = {"size": len(pe.data)}
        return result
    data = pe.data
    if len(data) > MAX_IMAGE:
        result["issues"].append("fatal: image exceeds the analysis size limit")
        result["issue_counts"] = {"fatal": 1}
        result["elapsed"] = round(time.time() - started, 3)
        return result

    collected: List[Tuple[str, str]] = []
    try:
        loader = _simulate_load(pe, data)
    except Exception as exc:  # noqa: BLE001 - defensive
        loader = {"ok": False,
                  "issues": [("fatal", f"loader simulation crashed: "
                                       f"{type(exc).__name__}: {exc}")],
                  "mapped_size": 0, "info": {}}
    result["loader_ok"] = bool(loader.get("ok"))
    collected.extend(loader.get("issues") or [])
    result["checks"] = dict(loader.get("info") or {})

    pefile_info = _validate_pefile(path)
    result["pefile_ok"] = pefile_info.get("ok")
    result["checks"].update({
        "pefile_sections": pefile_info.get("sections", 0),
        "pefile_imports": pefile_info.get("imports", 0),
        "pefile_error": pefile_info.get("error", ""),
    })
    if pefile_info.get("ok") is None:
        collected.append(("hint", f"pefile layer unavailable: "
                                  f"{pefile_info.get('error')}"))
    elif not pefile_info.get("ok"):
        collected.append(("error", "pefile cannot parse the image: "
                                   f"{pefile_info.get('error')}"))
    grouped: Dict[Tuple[str, str, str], List[str]] = {}
    for warning in pefile_info.get("warnings") or []:
        sev, category, label = _classify_pefile_warning(warning)
        grouped.setdefault((sev, category, label), []).append(warning)
    pefile_notes: List[str] = []
    for (sev, category, label), warnings in grouped.items():
        if category == "unwind":
            # normal for x64 chained unwind data; pefile cannot re-encode it.
            # Not a loadability problem: our own .pdata/UNWIND_INFO checks pass.
            pefile_notes.append(f"{len(warnings)}x {label}")
            continue
        if len(warnings) == 1 and label.startswith("<"):
            collected.append((sev, f"pefile: {warnings[0][:300]}"))
        else:
            collected.append((sev, f"pefile: {len(warnings)}x {label}"))
    result["checks"]["pefile_notes"] = pefile_notes

    lief_info = _validate_lief(path)
    result["lief_ok"] = lief_info.get("ok")
    result["checks"].update({
        "lief_sections": lief_info.get("sections", 0),
        "lief_imports": lief_info.get("imports", 0),
        "lief_error": lief_info.get("error", ""),
    })
    if lief_info.get("ok") is None:
        collected.append(("hint", f"lief layer unavailable: "
                                  f"{lief_info.get('error')}"))
    elif not lief_info.get("ok"):
        collected.append(("warn", "LIEF cannot parse the image: "
                                  f"{lief_info.get('error')}"))

    # cross-check layer agreement
    checks = result["checks"]
    loader_imports = checks.get("import_functions")
    if (pefile_info.get("ok") and loader_imports is not None
            and pefile_info.get("imports") != loader_imports):
        collected.append(("info", f"import count differs between layers "
                                  f"(pefile {pefile_info.get('imports')} vs "
                                  f"loader {loader_imports})"))
    if (lief_info.get("ok") and loader_imports is not None
            and lief_info.get("imports") != loader_imports
            and lief_info.get("imports") is not None):
        collected.append(("info", f"import count differs from LIEF "
                                  f"({lief_info.get('imports')} vs "
                                  f"{loader_imports})"))

    # dedupe identical issue strings while keeping the strongest severity
    order = {"fatal": 0, "error": 1, "warn": 2, "info": 3, "hint": 4}
    merged: Dict[str, str] = {}
    for sev, text in collected:
        text = str(text)[:400]
        prev = merged.get(text)
        if prev is None or order[sev] < order[prev]:
            merged[text] = sev
    issues = sorted(merged.items(), key=lambda kv: (order[kv[1]], kv[0]))
    result["issues"] = [f"{sev}: {text}" for text, sev in issues][:60]
    counts: Dict[str, int] = {}
    penalty = 0
    for _text, sev in issues:
        counts[sev] = counts.get(sev, 0) + 1
        penalty += ISSUE_WEIGHT.get(sev, 0)
    result["issue_counts"] = counts
    result["load_score"] = max(0, min(100, 100 - penalty))
    result["ok"] = bool(loader.get("ok")
                        and pefile_info.get("ok") is not False
                        and lief_info.get("ok") is not False
                        and counts.get("fatal", 0) == 0
                        and counts.get("error", 0) == 0)
    result["elapsed"] = round(time.time() - started, 3)
    return result


# ===========================================================================
# import repair application
# ===========================================================================
def _apply_import_repair(pe: PEImage, data: bytearray, aux: Dict[str, Any],
                         planned: Dict[str, Any]) -> Dict[str, Any]:
    """Build the import directory into a new section and rewrite IAT slots."""
    out: Dict[str, Any] = {"applied": False, "section": None,
                           "notes": [], "rewritten": 0}
    model = planned
    if not model.get("rebuildable"):
        return out
    modules = model["modules"]
    if not modules:
        return out
    if len(modules) > MAX_IMPORT_MODULES:
        modules = modules[:MAX_IMPORT_MODULES]
    # new section VA after the current last section
    sa = pe.section_alignment or 0x1000
    max_end = max((s.va + max(s.vsize, s.raw_size) for s in pe.sections),
                  default=pe.size_of_headers)
    new_va = align_up(max_end, sa)
    built = _build_import_dir(modules, new_va, pe.bits)
    appended = _append_section(data, pe, ".idat", built["blob"], SEC_DATA_RW)
    if appended is None:
        out["notes"].append("cannot append .idat section (no header/table room); "
                            "import directory left untouched")
        return out
    out["data"] = appended["data"]
    out["section"] = {"name": ".idat", "va": new_va,
                      "vsize": appended["vsize"],
                      "raw_offset": appended["raw_offset"],
                      "raw_size": appended["raw_size"]}
    # patch import/IAT/bound/delay directories
    import_rva, import_size = built["import_dir"]
    _patch_dir(out["data"], pe, DIR_IMPORT, import_rva, import_size)
    _patch_dir(out["data"], pe, DIR_BOUND_IMPORT, 0, 0)
    _patch_dir(out["data"], pe, DIR_DELAY_IMPORT, 0, 0)
    if built.get("iat_dir"):
        _patch_dir(out["data"], pe, DIR_IAT, built["iat_dir"][0],
                   built["iat_dir"][1])
    # write thunk values back into the original IAT slots
    ptr = _ptr_size(pe.bits)
    rewritten = 0
    failed = 0
    for slot_rva, value in built["slot_values"].items():
        off = pe.rva_to_offset(slot_rva)
        if off is None or not _write_ptr(out["data"], off, value, ptr):
            failed += 1
            continue
        rewritten += 1
    out["rewritten"] = rewritten
    out["failed_slots"] = failed
    if failed:
        out["notes"].append(f"{failed} IAT slot(s) could not be rewritten")
    out["applied"] = True
    return out


# ===========================================================================
# public API: fix_image
# ===========================================================================
def _artifact_path(outdir: str, source_path: str) -> str:
    base = os.path.basename(source_path or "image.exe")
    stem = re.sub(r"\.(exe|dll|sys|bin)$", "", base, flags=re.IGNORECASE)
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", stem)[:80] or "image"
    return os.path.join(outdir, "artifacts", f"{stem}.fixed.exe")


def _section_hashes(pe: PEImage, data: bytes) -> Dict[str, str]:
    import hashlib
    out: Dict[str, str] = {}
    for sec in pe.sections:
        key = f"{sec.name}@0x{sec.va:x}"
        blob = data[sec.raw_offset:min(len(data), sec.raw_offset + sec.raw_size)]
        out[key] = hashlib.sha256(blob).hexdigest() if blob else ""
    return out


def _roundtrip(before: Dict[str, str], after: Dict[str, str]) -> Dict[str, Any]:
    checked = 0
    unchanged = 0
    changed: List[str] = []
    for key, digest in before.items():
        if key not in after:
            continue
        checked += 1
        if after[key] == digest:
            unchanged += 1
        else:
            changed.append(key)
    return {"sections_checked": checked, "sections_unchanged": unchanged,
            "changed_sections": changed}


def _before_summary(validation: Dict[str, Any], pe: Optional[PEImage]) -> Dict[str, Any]:
    return {
        "entry": _hex(pe.entry_rva) if pe is not None else None,
        "load_score": validation.get("load_score", 0),
        "ok": validation.get("ok", False),
        "issues": len(validation.get("issues") or []),
        "issue_counts": dict(validation.get("issue_counts") or {}),
        "imports": (validation.get("checks") or {}).get("import_functions", 0),
        "sections": (validation.get("checks") or {}).get("section_count", 0),
        "issues_list": list(validation.get("issues") or [])[:20],
    }


def fix_image(path: str, outdir: str = "") -> Dict[str, Any]:
    """Repair the loadability of one PE image and write a fixed copy.

    Parameters
    ----------
    path:
        PE image to repair (typically an unpacker / dump-import rebuilt image).
    outdir:
        Output directory; the fixed image is written to
        ``outdir/artifacts/<name>.fixed.exe`` and a JSON report next to it.

    Returns
    -------
    dict
        JSON-safe ``tool_results["loadfix"]`` payload with ``entry``,
        ``imports``, ``sections``, ``validation``, ``load_score``,
        ``partial``, ``notes`` and ``artifacts``.  Never raises.
    """
    started = time.time()
    path = os.path.abspath(path) if path else ""
    if not outdir:
        outdir = os.path.join(os.path.dirname(path) or ".", "loadfix-out")
    outdir = os.path.abspath(outdir)
    result: Dict[str, Any] = {
        "ok": False, "input": path, "input_size": 0, "path": "", "size": 0,
        "entry": {}, "imports": {},
        "sections": {"fixed": 0, "fixed_items": [], "split": [],
                     "added": [], "rwx": []},
        "validation": {"ok": False, "issues": [], "pefile_ok": None,
                       "lief_ok": None, "loader_ok": False},
        "load_score": 0, "partial": True, "reason": "",
        "notes": [], "artifacts": [], "aux": {}, "roundtrip": {},
        "before": {}, "elapsed": 0.0,
    }
    try:
        os.makedirs(os.path.join(outdir, "artifacts"), exist_ok=True)
    except OSError as exc:
        result["reason"] = f"cannot create output directory: {exc}"
        result["elapsed"] = round(time.time() - started, 3)
        return result
    if not path or not os.path.isfile(path):
        result["reason"] = "input is not a readable file"
        result["elapsed"] = round(time.time() - started, 3)
        return result
    try:
        result["input_size"] = os.path.getsize(path)
    except OSError:
        pass
    pe = _parse_pe(path)
    if pe is None or pe.error or not pe.data:
        before = validate_image(path) if pe is not None else {}
        result["before"] = _before_summary(before, pe)
        result["validation"] = {
            "ok": False,
            "issues": (before.get("issues") if before else
                       [f"fatal: cannot read {os.path.basename(path)}"]),
            "pefile_ok": before.get("pefile_ok") if before else None,
            "lief_ok": before.get("lief_ok") if before else None,
            "loader_ok": False,
            "issue_counts": (before.get("issue_counts") if before else {}),
        }
        result["reason"] = ("not a parsable PE: "
                            f"{getattr(pe, 'error', '') or 'unreadable file'}")
        result["notes"].append("no repair attempted; see validation issues")
        result["load_score"] = before.get("load_score", 0) if before else 0
        result["elapsed"] = round(time.time() - started, 3)
        return result

    data = pe.data
    if len(data) > MAX_IMAGE:
        result["reason"] = "image exceeds the analysis size limit"
        result["elapsed"] = round(time.time() - started, 3)
        return result

    before = validate_image(path)
    result["before"] = _before_summary(before, pe)
    before_hashes = _section_hashes(pe, data)

    mapped, _map_issues = _map_image(pe, data)
    aux = _discover_aux(path)
    result["aux"] = {
        "sources": [os.path.basename(p) for p in aux.get("paths") or []][:12],
        "fake_api_entries": len(aux.get("fake") or {}),
        "stage_candidates": len(aux.get("oep") or []),
        "import_candidates": len(aux.get("import_candidates") or []),
        "module_bases": len(aux.get("module_bases") or {}),
        "notes": aux.get("notes") or [],
    }

    # ---- 1. entry scoring / selection
    entry = _choose_entry(pe, data, aux, mapped)
    result["entry"] = entry

    # ---- 2. import analysis (+ repair plan)
    try:
        import_model = _analyse_imports(pe, data, aux)
    except Exception as exc:  # noqa: BLE001 - never fail the whole repair
        import_model = {"rebuildable": False, "notes": [
            f"import analysis failed: {type(exc).__name__}: {exc}"],
            "modules": [], "functions": 0, "existing_functions": 0,
            "existing_ok": False, "unresolved": 0, "source": "",
            "confidence": 0.0, "fake_refs": 0, "candidates": []}
    result["imports"] = {
        "modules": import_model.get("module_count", 0),
        "functions": import_model.get("functions", 0),
        "rewritten": 0,
        "source": import_model.get("source") or "none",
        "confidence": import_model.get("confidence", 0.0),
        "existing_functions": import_model.get("existing_functions", 0),
        "unresolved": import_model.get("unresolved", 0),
        "candidates": import_model.get("candidates") or [],
        "notes": import_model.get("notes") or [],
    }

    # ---- 3. structure repair (header fields, dirs, section permissions)
    try:
        structure = _repair_structure(pe, data, aux, mapped)
    except Exception as exc:  # noqa: BLE001
        structure = {"data": bytearray(data), "fixes": [], "split": [],
                     "issues": [f"structure repair failed: "
                                f"{type(exc).__name__}: {exc}"], "notes": []}
        result["notes"].append(structure["issues"][0])
    fixed = structure["data"]

    # write the chosen entry point
    if entry.get("chosen_rva") is not None and \
            int(entry["chosen_rva"]) != pe.entry_rva:
        struct.pack_into("<I", fixed, pe.opt_offset + 16,
                         int(entry["chosen_rva"]) & 0xFFFFFFFF)
        structure["fixes"].append(
            f"AddressOfEntryPoint 0x{pe.entry_rva:x} -> "
            f"0x{int(entry['chosen_rva']):x}")

    # ---- 4. import directory repair (may append a .idat section)
    import_repair = {"applied": False}
    if import_model.get("rebuildable"):
        try:
            import_repair = _apply_import_repair(pe, fixed, aux, import_model)
        except Exception as exc:  # noqa: BLE001
            result["notes"].append(f"import repair failed: "
                                   f"{type(exc).__name__}: {exc}")
    if import_repair.get("applied"):
        fixed = import_repair["data"]
        result["imports"]["rewritten"] = import_repair.get("rewritten", 0)
        result["imports"]["source"] = import_model.get("source") or "rebuilt"
        result["imports"]["modules"] = min(
            len(import_model.get("modules") or []), MAX_IMPORT_MODULES)
        result["sections"]["added"].append(import_repair["section"])
        structure["fixes"].append(
            f"rebuilt import directory in .idat @ 0x{import_repair['section']['va']:x} "
            f"({result['imports']['modules']} modules/"
            f"{result['imports']['functions']} functions, "
            f"{import_repair.get('rewritten', 0)} IAT slots rewritten)")
        for note in import_repair.get("notes") or []:
            result["notes"].append(note)

    # ---- 5. recompute checksum
    if pe.checksum_offset and pe.checksum_offset + 4 <= len(fixed):
        stored = struct.unpack_from("<I", fixed, pe.checksum_offset)[0]
        checksum = _pe_checksum(bytes(fixed), pe.checksum_offset)
        if checksum != stored:
            struct.pack_into("<I", fixed, pe.checksum_offset, checksum)
            structure["fixes"].append(
                f"checksum recomputed (0x{stored:08x} -> 0x{checksum:08x})")

    # ---- 6. write the fixed image
    out_path = _artifact_path(outdir, path)
    try:
        with open(out_path, "wb") as fh:
            fh.write(fixed)
    except OSError as exc:
        result["reason"] = f"cannot write fixed image: {exc}"
        result["elapsed"] = round(time.time() - started, 3)
        return result
    result["path"] = out_path
    result["size"] = len(fixed)
    result["ok"] = True
    result["artifacts"].append({
        "kind": "loadfixed_pe", "path": out_path,
        "detail": f"{human_size(len(fixed))}; entry "
                  f"{entry.get('chosen')} (score {entry.get('score')}); "
                  f"imports {result['imports']['functions']}"})

    # ---- 7. after validation + payload round-trip
    after_pe = _parse_pe(out_path)
    after = validate_image(out_path)
    result["validation"] = {
        "ok": bool(after.get("ok")),
        "issues": list(after.get("issues") or []),
        "pefile_ok": after.get("pefile_ok"),
        "lief_ok": after.get("lief_ok"),
        "loader_ok": bool(after.get("loader_ok")),
        "issue_counts": dict(after.get("issue_counts") or {}),
    }
    result["load_score"] = int(after.get("load_score") or 0)
    if after_pe is not None and not after_pe.error:
        result["roundtrip"] = _roundtrip(before_hashes,
                                         _section_hashes(after_pe, after_pe.data))
    else:
        result["roundtrip"] = {"error": "fixed image not parsable"}
    result["sections"]["fixed"] = len(structure.get("fixes") or [])
    result["sections"]["fixed_items"] = list(structure.get("fixes") or [])
    result["sections"]["split"] = list(structure.get("split") or [])
    result["notes"].extend(structure.get("notes") or [])

    # ---- 8. honest partial assessment
    encrypted: List[str] = []
    for sec in pe.sections:
        if not sec.raw_size or _section_span(sec) < 0x1000:
            continue
        blob = data[sec.raw_offset:min(len(data), sec.raw_offset + sec.raw_size)]
        ent = _entropy(blob[: min(len(blob), 1 << 20)])
        nonzero = sum(1 for byte in blob[:8192] if byte) / 8192
        if ent >= 7.2 and nonzero > 0.005:
            encrypted.append(f"{sec.name or '?'}({ent:.2f})")
    reasons: List[str] = []
    stats = result["aux"] or {}
    entry_sec = (after.get("checks") or {}).get("entry_section", "") or ""
    trusted = bool(entry.get("trusted"))
    entry_suspect = bool(entry.get("kept_original") and not trusted)
    if not entry.get("kept_original"):
        reasons.append(f"entry replaced by {entry.get('source')}")
    elif entry_suspect:
        where = (f"packer boot section {entry_sec!r}"
                 if _is_protect_section(entry_sec) else "an unverified address")
        reasons.append("no real OEP recovered; kept the original entry "
                       f"{entry.get('chosen')} in {where} (partial)")
    if import_model.get("unresolved"):
        reasons.append(f"{import_model['unresolved']} import slot(s) unresolved")
    if result["imports"]["functions"] == 0:
        reasons.append("no importable functions recovered")
    if encrypted and (entry_suspect or not trusted):
        reasons.append("still high-entropy/encrypted sections: "
                       + ", ".join(encrypted[:6]))
    if (after.get("issue_counts") or {}).get("error") or \
            (after.get("issue_counts") or {}).get("fatal"):
        reasons.append("post-fix validation still reports load errors")
    partial = bool(reasons)
    result["partial"] = partial
    result["reason"] = "; ".join(reasons) if reasons else \
        "image is loadable; entry point and import directory are intact"
    if stats.get("fake_api_entries") and not aux.get("fake"):
        result["notes"].append("fake-API table found but no slot referenced it")
    result["success"] = bool(result["validation"]["ok"])
    result["note"] = result["reason"]
    result["elapsed"] = round(time.time() - started, 3)

    # ---- 9. report artifact
    report_path = os.path.join(outdir, "artifacts",
                               os.path.basename(out_path) + ".loadfix.json")
    if _write_json(report_path, result):
        result["artifacts"].append({"kind": "loadfix_report",
                                    "path": report_path,
                                    "detail": "loadability repair report (JSON)"})
    return result


# ===========================================================================
# public API: analyze_dump_dir
# ===========================================================================
def _is_rebuilt_name(path: str) -> bool:
    low = os.path.basename(path).lower()
    return any(tag in low for tag in ("rebuilt", "unpacked", "fixed")) and \
        low.endswith((".exe", ".dll"))


def _nearby_rebuilt_from_reports(start: str) -> List[str]:
    """Rebuilt artifact paths referenced by report.json files above ``start``."""
    out: List[str] = []
    d = os.path.abspath(start)
    if os.path.isfile(d):
        d = os.path.dirname(d)
    seen: set = set()
    for _ in range(4):
        if not d or d in seen:
            break
        seen.add(d)
        report_path = os.path.join(d, "report.json")
        if os.path.isfile(report_path) and \
                os.path.getsize(report_path) <= MAX_AUX_JSON:
            rep = _read_json(report_path)
            if isinstance(rep, dict):
                tr = rep.get("tool_results") or {}
                candidates: List[str] = []
                di = tr.get("dump_import") or {}
                if isinstance(di, dict) and di.get("rebuilt_path"):
                    candidates.append(str(di["rebuilt_path"]))
                sa = tr.get("snapshot_analysis") or {}
                if isinstance(sa, dict):
                    rebuild = sa.get("rebuild") or {}
                    if isinstance(rebuild, dict) and rebuild.get("path"):
                        candidates.append(str(rebuild["path"]))
                for art in rep.get("artifacts") or []:
                    path = str((art or {}).get("path") or "")
                    if path and _is_rebuilt_name(path):
                        candidates.append(path)
                for path in candidates:
                    if os.path.isfile(path) and path not in out:
                        out.append(path)
        nd = os.path.dirname(d)
        if nd == d:
            break
        d = nd
    return out


def _find_rebuilt_artifacts(root: str, depth: int = 4) -> List[str]:
    out: List[str] = list(_nearby_rebuilt_from_reports(root))
    root = os.path.abspath(root)
    if os.path.isdir(root):
        base_depth = root.count(os.sep)
        for dirpath, dirnames, filenames in os.walk(root):
            d = dirpath.count(os.sep) - base_depth
            if d > depth:
                dirnames[:] = []
                continue
            dirnames[:] = [x for x in dirnames if x.lower() not in _SKIP_DIRS]
            for fn in filenames:
                if _is_rebuilt_name(fn):
                    path = os.path.join(dirpath, fn)
                    if path not in out:
                        out.append(path)
    def rank(path: str) -> Tuple[int, int, int]:
        low = path.lower()
        return (0 if "artifacts" in low else 1,
                0 if "rebuilt" in low else 1,
                -os.path.getsize(path) if os.path.isfile(path) else 0)
    out.sort(key=rank)
    return out


def analyze_dump_dir(path: str, outdir: str = "") -> Dict[str, Any]:
    """Analyse a dump / snapshot directory and repair a rebuilt artifact.

    ``path`` may be a revdec intermediate dump directory (``memory_dump.bin``
    + ``memory_map.json``), a staged-snapshot directory, a PE-sieve / Scylla
    style directory or a lone dumped image.  Import and entry candidates are
    recovered from the memory image; when a rebuilt ``*.exe`` artifact is found
    it is repaired with :func:`fix_image`.

    Returns a JSON-safe dict (``tool_results["loadfix"]`` payload for dump
    directories).  Never raises.
    """
    started = time.time()
    path = os.path.abspath(path) if path else ""
    result: Dict[str, Any] = {
        "ok": False, "path": path, "kind": "unknown", "image_base": None,
        "image_size": 0, "entry": {}, "imports": {},
        "stage": {}, "rebuild_candidates": [], "fixed": None,
        "artifacts": [], "notes": [], "partial": True, "load_score": 0,
        "elapsed": 0.0,
    }
    if not path or not os.path.exists(path):
        result["notes"].append("input does not exist")
        result["elapsed"] = round(time.time() - started, 3)
        return result
    if outdir:
        try:
            os.makedirs(os.path.join(os.path.abspath(outdir), "artifacts"),
                        exist_ok=True)
        except OSError:
            pass

    ds = None
    try:
        from .snapshot import load_dump_dir  # lazy import (avoids a cycle)
        ds = load_dump_dir(path)
    except Exception as exc:  # noqa: BLE001
        result["notes"].append(f"not a revdec dump directory: "
                               f"{type(exc).__name__}: {exc}")
    if ds is not None:
        result["ok"] = True
        result["kind"] = ds.kind
        result["image_base"] = _hex(ds.image_base)
        result["image_size"] = ds.image_size
        result["partial"] = True
        image = b""
        image_path = ds.memory_dump_path or (
            ds.stage_entries[0].get("path") if ds.stage_entries else "")
        try:
            image = ds.load_image({"path": image_path}) if image_path else b""
        except OSError as exc:
            result["notes"].append(f"cannot read dump image: {exc}")
        stage = _parse_stage_meta(ds.stage_dumps or {})
        stats = ds.stats or {}
        result["stage"] = {
            "kind": ds.kind,
            "stage_count": len(ds.stage_entries),
            "best": stage.get("best"),
            "decrypted_sections": stage.get("decrypted_sections")
            or stats.get("decrypted_sections") or [],
            "oep_va": _hex(_to_int(stats.get("oep_va")) or 0),
            "stop_reason": stats.get("stop_reason") or "",
            "fake_api_entries": len(stats.get("fake_api_entries") or []),
        }
        aux = {
            "fake": _parse_fake_entries(stats),
            "stage": stage,
            "import_candidates": [],
            "module_bases": _parse_module_bases(ds.memory_map or {}),
            "oep": [],
        }
        oep = _to_int(stats.get("oep_va"))
        if oep:
            aux["oep"].append({"va": oep, "source": "unpack_stats.oep_va",
                               "real": True, "confidence": 0.95})
        for cand in stage.get("oep_candidates") or []:
            aux["oep"].append({"va": cand, "source": "stage_dumps.oep_candidate",
                               "real": False, "confidence": 0.4})
        imports_recovered: Dict[str, Any] = {}
        try:
            from .snapshot import recover_imports
            if image and ds.image_base:
                imports_recovered = recover_imports(image, ds)
        except Exception as exc:  # noqa: BLE001
            result["notes"].append(f"import recovery failed: "
                                   f"{type(exc).__name__}: {exc}")
        recovered = imports_recovered.get("recovered") or []
        aux["import_candidates"] = [
            {"module": item.get("module") or "",
             "name": item.get("name") or "",
             "ordinal": item.get("ordinal"),
             "va": _to_int(item.get("iat_va")),
             "source": item.get("source") or "snapshot-import-recovery",
             "confidence": float(item.get("confidence") or 0.6)}
            for item in recovered]
        module_names = sorted({str(i.get("module") or "")
                               for i in recovered if i.get("module")})
        result["imports"] = {
            "recovered": len(recovered),
            "modules": len(module_names),
            "module_list": module_names,
            "functions": len(recovered),
            "source": "snapshot-import-recovery",
            "sources": imports_recovered.get("notes") or [],
            "candidates": recovered[:60],
            "fake_api_table": imports_recovered.get("fake_api_table", 0),
            "confidence": imports_recovered.get("confidence", 0.0),
        }
        # entry candidates (VA -> RVA) for the rebuilt image
        entry_candidates: List[Dict[str, Any]] = []
        for item in aux["oep"]:
            va = _to_int(item.get("va"))
            if not va or not ds.image_base:
                continue
            entry_candidates.append({
                "va": _hex(va), "rva": _hex(va - ds.image_base),
                "source": item.get("source"), "real": bool(item.get("real")),
                "confidence": item.get("confidence")})
        best = stage.get("best") or {}
        if isinstance(best, dict) and best.get("oep_candidate"):
            va = _to_int(best.get("oep_candidate"))
            if va and ds.image_base:
                entry_candidates.append({
                    "va": _hex(va), "rva": _hex(va - ds.image_base),
                    "source": "stage_dumps.best.oep_candidate", "real": False,
                    "confidence": 0.4})
        result["entry"] = {"candidates": entry_candidates,
                           "real_oep": bool(stats.get("oep_va")),
                           "note": ("real OEP known from unpack stats"
                                    if stats.get("oep_va") else
                                    "no real OEP in unpack stats; staged "
                                    "candidates only (partial)")}
        if image:
            result["image"] = {"size": len(image),
                               "entropy": round(_entropy(image[:1 << 20]), 3)}

    # ---- find + repair rebuilt artifacts near the dump
    candidates = _find_rebuilt_artifacts(path)
    result["rebuild_candidates"] = candidates[:12]
    fix_target = ""
    if candidates:
        fix_target = candidates[0]
    elif os.path.isfile(path) and path.lower().endswith((".exe", ".dll")):
        fix_target = path
    if fix_target and outdir:
        try:
            fixed = fix_image(fix_target, outdir)
        except Exception as exc:  # noqa: BLE001
            fixed = {"ok": False,
                     "reason": f"{type(exc).__name__}: {exc}"}
        result["fixed"] = {k: v for k, v in fixed.items()
                           if k not in ("aux",)}
        result["load_score"] = fixed.get("load_score", 0)
        result["ok"] = True
        result["partial"] = bool(fixed.get("partial", True))
        result["artifacts"].extend(fixed.get("artifacts") or [])
        result["entry"]["fixed"] = fixed.get("entry")
        fixed_entry = fixed.get("entry") or {}
        for key in ("chosen", "score", "kept_original", "reason"):
            if key in fixed_entry and key not in result["entry"]:
                result["entry"][key] = fixed_entry[key]
        fixed_imports = fixed.get("imports") or {}
        if fixed_imports:
            result["imports"] = dict(result["imports"] or {})
            result["imports"].update(fixed_imports)
        result["validation"] = fixed.get("validation") or {}
        result["sections"] = fixed.get("sections") or {}
        result["note"] = fixed.get("reason") or ""
    elif not candidates:
        result["notes"].append("no rebuilt artifact found to repair; dump "
                               "analysis returned only")
    if not result.get("note"):
        result["note"] = (result.get("entry") or {}).get("note") or \
            "; ".join(result["notes"][:3])

    if outdir:
        try:
            os.makedirs(os.path.join(outdir, "artifacts"), exist_ok=True)
            report_path = os.path.join(outdir, "artifacts",
                                       "loadfix_dump_analysis.json")
            if _write_json(report_path, result):
                result["artifacts"].append({
                    "kind": "loadfix_dump_analysis", "path": report_path,
                    "detail": "dump directory loadability analysis (JSON)"})
        except OSError:
            pass
    result["elapsed"] = round(time.time() - started, 3)
    return result
