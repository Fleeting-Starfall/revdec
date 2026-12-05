"""Dynamic memory-dump import: turn a Windows-side dump back into a PE the
static pipeline can analyse.

Background
----------
revdec's forced unpacker *produces* memory snapshots (``memory_dump.bin`` +
``memory_map.json`` + ``extra_memory.bin``).  Analysts also receive snapshots
from other tools.  This module closes the loop: it consumes those artifacts
(raw memory image + mapping description, PE-sieve style output directories and
Scylla style dump + IAT text) and reconstructs an executable that can be
parsed by pefile/LIEF, disassembled by r2/Ghidra and inspected like any other
sample.

Pipeline implemented here
-------------------------
1. **Detect** the input shape (directory or file, tolerant field names).
2. **Normalise** the memory map: ``regions[{addr,size,perms,origin,...}]`` +
   ``extra_memory`` and common aliases (``base``/``address``/``rva``/
   ``file_offset``/``mem_size`` ...).
3. **Assemble** a byte-exact VA image from the dump.  Two physical layouts are
   supported and discriminated by size against the PE headers embedded in the
   dump: *VA-contiguous* memory images (``len == SizeOfImage``) and *file
   offset* layouts (``len == SizeOfHeaders + sum(aligned section raw sizes)``,
   or regions carrying explicit file offsets).
4. **Rebuild a PE**: sections are copied from the VA image (reusing
   :mod:`revdec.unpack.pe_rebuild`), ``SizeOfImage``/entry point are fixed, and
   - optionally - extra memory (heap/allocations) is appended as ``.unp``/
   ``.extra`` sections.  A synthetic header is generated when the dumped image
   no longer carries a usable MZ/PE header.
5. **Repair imports**: Scylla text / PE-sieve JSON import lists are used to
   build a fresh import directory (hint/name table + ``IMAGE_IMPORT_DESCRIPTOR``
   per module + IAT) and the old IAT slots are rewritten to point at the new
   table; without import metadata the original import directory is kept and the
   result is marked ``partial`` when it is unusable.
6. **Recurse** into the rebuilt PE through the normal pipeline
   (``ctx.analyze_child``) and report the decompiled child summary.

Public API
----------
``ingest(path: str, outdir: str, opts=None, tc=None, ctx=None) -> dict``
    Detect, rebuild, validate and optionally decompile.  Returns the
    ``tool_results["dump_import"]`` dictionary (JSON-safe except the in-process
    ``child_report`` key, which the caller should pop/attach to
    ``report.children``; use :func:`public_result` for a clean copy).
``detect(path: str) -> dict | None``
    Cheap input probe used by :class:`revdec.backends.dump_backend`.
"""
from __future__ import annotations

import json
import os
import re
import struct
import tempfile
import time
from collections import OrderedDict
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .unpack import pe_rebuild
from .unpack.peinfo import (DIR_BOUND_IMPORT, DIR_DELAY_IMPORT, DIR_IAT,
                            DIR_IMPORT, MACHINE_X64, MACHINE_X86,
                            SCN_CNT_CODE, SCN_CNT_INITIALIZED_DATA,
                            SCN_MEM_EXECUTE, SCN_MEM_READ, SCN_MEM_WRITE,
                            ImportRef, PEImage, Section, align_up)
from .util import human_size, safe_name

__all__ = ["detect", "ingest", "public_result"]

# ---------------------------------------------------------------------------
# limits / kept small on purpose (dumps can be gigantic)
# ---------------------------------------------------------------------------
MAX_DUMP_BYTES = 768 * 1024 * 1024      # refuse to load bigger dumps
MAX_HEADER_PROBE = 0x40000              # bytes needed to parse headers + table
MAX_TEXT_BYTES = 8 * 1024 * 1024        # sibling .map/.txt scan
MAX_EXTRA_SECTION = 32 * 1024 * 1024    # never append an insane heap region
MAX_REGIONS = 4096                      # normalize at most this many regions
MAX_IMPORT_FUNCTIONS = 20000            # sanity cap for import reconstruction
MAX_JSON_PROBE = 32 * 1024 * 1024

SEC_DATA_RW = SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ | SCN_MEM_WRITE
SEC_CODE_RWX = (SCN_CNT_CODE | SCN_CNT_INITIALIZED_DATA | SCN_MEM_EXECUTE
                | SCN_MEM_READ | SCN_MEM_WRITE)

EXEC_EXTS = (".exe", ".dll", ".sys", ".ocx", ".cpl", ".scr", ".drv")
RAW_EXTS = (".dmp", ".dump", ".raw", ".mem", ".img", ".bin", ".vmem")
IMAGE_NAMES = ("memory_dump.bin", "dump.bin", "dump.dmp", "dumped.bin",
               "image.bin", "image_dump.bin", "process_dump.bin",
               "snapshot.bin", "memory.bin", "dump.raw", "dump.mem",
               "dump.exe", "dumped.exe", "memory.dmp")

# alias tables (normalised: lower-case, '_' instead of '-'/' ')
ADDR_KEYS = ("addr", "address", "start", "start_address", "va",
             "virtual_address", "virtualaddress", "region_start",
             "address_start", "base")
RVA_KEYS = ("rva", "rva_start", "relative_address", "offset_rva")
SIZE_KEYS = ("size", "mem_size", "memsize", "region_size", "length", "bytes",
             "size_bytes", "size_of_region", "vsize", "buffer_size")
END_KEYS = ("end", "end_address", "region_end", "addr_end", "endaddress")
PERM_KEYS = ("perms", "protection", "prot", "permissions", "protect",
             "access", "state")
ORIGIN_KEYS = ("origin", "kind", "type", "tag", "comment")
OFFSET_KEYS = ("file_offset", "offset", "data_offset", "in_file_offset",
               "fileoffset", "dump_offset", "in_file_offset")
DATA_KEYS = ("data", "bytes_hex", "hex", "hexdata", "raw")
IMAGE_BASE_KEYS = ("image_base", "imagebase", "base", "module_base",
                   "base_address", "load_base", "preferred_base",
                   "image_address")
REGION_KEYS = ("regions", "memory_regions", "mappings", "memory_map",
               "memory", "map", "segments", "pages", "memory_ranges")
EXTRA_KEYS = ("extra_memory", "extra_regions", "extras", "allocations",
              "dynamic_memory", "heap_regions", "additional_regions")
BITS_KEYS = ("bits", "is64", "is_64", "is64bit", "is_64_bit", "arch",
             "architecture", "machine", "pe_type")
OEP_KEYS = ("oep_va", "oep", "entry_point_va", "entry_va", "entrypoint",
            "entry_point", "address_of_entry_point", "ep", "start_address",
            "start_ip", "pc", "context_pc", "crash_pc", "rip", "eip")
IAT_KEYS = ("iat_start", "iat_va", "iat_address", "iat_base", "iat_rva")
MODULE_KEYS = ("module", "module_name", "name", "image_name", "process_name",
               "dll_name", "file")

_MODULE_NAME_RE = re.compile(
    r"^[A-Za-z0-9_.\-]+\.(?:dll|exe|sys|ocx|drv|cpl|so)$", re.I)
_SCYLLA_LINE_RE = re.compile(
    r"^(?P<module>[A-Za-z0-9_.\-]+\.(?:dll|exe|sys|ocx|drv|cpl))"
    r"(?:\s*[:!]\s*|\.)(?P<func>.+)$", re.I)
_IMPORT_LINE_RE = re.compile(
    r"^(?:0x[0-9a-fA-F]+\s+)?(?:[0-9a-fA-F]{6,16}\s+)?"
    r"[A-Za-z0-9_.\-]+\.(?:dll|exe|sys|ocx|drv|cpl)\s*[:!.]\s*\S+", re.I)
_SECTION_LINE_RES = (
    # <start> <size> <name>          e.g. "0x1000 0x2000 .text"
    re.compile(r"^\s*(?:0x)?([0-9a-fA-F]{3,16})\s+(?:0x)?([0-9a-fA-F]{3,16})"
               r"\s+(\S+)\s*$"),
    # <name>: <start> - <end>        e.g. ".text: 0x1000 - 0x3000"
    re.compile(r"^\s*([^\s:=]+)\s*[:=]\s*(?:0x)?([0-9a-fA-F]{3,16})"
               r"\s*(?:-|–|~|,|to)\s*(?:0x)?([0-9a-fA-F]{3,16})\s*$", re.I),
    # <start> - <end> <name>
    re.compile(r"^\s*(?:0x)?([0-9a-fA-F]{3,16})\s*(?:-|–|~|,)\s*"
               r"(?:0x)?([0-9a-fA-F]{3,16})\s+(\S+)\s*$"),
    # <name> va <start> size <size>
    re.compile(r"^\s*([^\s:=]+)\s+(?:va|rva)\s*[:=]\s*(?:0x)?([0-9a-fA-F]+)"
               r"\s+(?:size|len)\s*[:=]\s*(?:0x)?([0-9a-fA-F]+)\s*$", re.I),
)


# ---------------------------------------------------------------------------
# tiny helpers
# ---------------------------------------------------------------------------
def _as_int(value: Any, default: Optional[int] = None) -> Optional[int]:
    """Parse ints from ints / hex or decimal strings / floats (tolerant)."""
    if value is None or value is False:
        return default
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return default
        try:
            return int(text, 0)
        except ValueError:
            try:
                return int(text, 16)
            except ValueError:
                return default
    return default


def _keyize(mapping: Dict[Any, Any]) -> Dict[str, Any]:
    return {str(k).strip().lower().replace("-", "_").replace(" ", "_"): v
            for k, v in mapping.items()}


def _pick(mapping: Any, keys: Iterable[str], default: Any = None) -> Any:
    if not isinstance(mapping, dict):
        return default
    norm = _keyize(mapping)
    for key in keys:
        norm_key = key.lower().replace("-", "_").replace(" ", "_")
        if norm_key in norm and norm[norm_key] not in (None, "", [], {}):
            return norm[norm_key]
    return default


def _pick_any(obj: Any, keys: Iterable[str], depth: int = 2) -> Any:
    """Look for ``keys`` in a dict and (bounded) nested dicts/lists."""
    value = _pick(obj, keys)
    if value is not None or depth <= 0:
        return value
    if isinstance(obj, dict):
        for child in obj.values():
            if isinstance(child, (dict, list)):
                value = _pick_any(child, keys, depth - 1)
                if value is not None:
                    return value
    elif isinstance(obj, list):
        for child in obj[:64]:
            if isinstance(child, (dict, list)):
                value = _pick_any(child, keys, depth - 1)
                if value is not None:
                    return value
    return None


def _parse_bits(value: Any) -> int:
    if isinstance(value, bool):
        return 64 if value else 32
    if isinstance(value, (int, float)):
        return 64 if int(value) == 64 else (32 if int(value) == 32 else 0)
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("64", "x64", "x86_64", "amd64", "x86-64", "ia64", "arm64",
                   "aarch64", "pe32+", "64bit", "64-bit", "true"):
            return 64
        if low in ("32", "x86", "i386", "i686", "pe32", "32bit", "32-bit",
                   "false", "x86_32"):
            return 32
        parsed = _as_int(low)
        if parsed in (32, 64):
            return parsed
    return 0


def _hex(value: Optional[int]) -> Optional[str]:
    return hex(value) if value else None


def _read_file(path: str, limit: int) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(limit)
    except OSError:
        return b""


def _read_text(path: str, limit: int = MAX_TEXT_BYTES) -> str:
    try:
        if os.path.getsize(path) > limit:
            return ""
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(limit)
    except OSError:
        return ""


def _load_json(path: str) -> Any:
    try:
        if os.path.getsize(path) > MAX_JSON_PROBE:
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def _norm_key(value: Any) -> Optional[str]:
    """Normalise a module/function name for case-insensitive matching."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    return text.lower()


def _trim_zeros(blob: bytes, minimum: int = 0x200) -> bytes:
    return pe_rebuild._trim_trailing_zeros(blob, minimum=minimum)  # noqa: SLF001


def _is_pe_header(data: bytes) -> bool:
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    try:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    except struct.error:
        return False
    return (0 < e_lfanew < len(data) - 4
            and data[e_lfanew:e_lfanew + 4] == b"PE\x00\x00")


# ---------------------------------------------------------------------------
# format detection
_MODULE_EXTS = (".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".efi")


def _is_module_file(path: str) -> bool:
    """重建出来的模块文件不是“内存转储”，不能被 raw-image 分支抓走。"""
    return path.lower().endswith(_MODULE_EXTS)


# ---------------------------------------------------------------------------
def detect(path: str) -> Optional[Dict[str, Any]]:
    """Cheap probe: is ``path`` a supported dump input, and of which shape?

    Returns ``None`` for anything that is not a dump (so the backend never
    hijacks regular executables/archives), otherwise a description dict::

        {"format": "memory-dump" | "revdec-dump" | "pesieve" | "scylla"
                   | "raw-image",
         "dump_path": str, "map_path": str, "report_path": str,
         "extra_path": str, "import_paths": [str], "section_paths": [str],
         "input_paths": [str], "notes": [str]}
    """
    try:
        if not path or not os.path.exists(path):
            return None
        if os.path.isdir(path):
            return _detect_dir(path)
        return _detect_file(os.path.abspath(path))
    except Exception:          # detection must never raise to the pipeline
        return None


def _files_in_dir(directory: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    try:
        names = sorted(os.listdir(directory))[:4000]
    except OSError:
        return out
    for name in names:
        full = os.path.join(directory, name)
        if os.path.isfile(full):
            out[name.lower()] = full
    return out


def _pick_dump_file(files: Dict[str, str]) -> str:
    for name in IMAGE_NAMES:
        if name in files:
            return files[name]
    ranked = []
    for low, full in files.items():
        if not low.endswith(RAW_EXTS):
            continue
        if low.startswith(("extra_memory", "stage_", "api_")) or low.endswith(
                (".json", ".txt", ".map", ".log")):
            continue
        hint = 0
        if "dump" in low or "memory" in low or "snapshot" in low:
            hint = 2
        elif low.endswith((".dmp", ".dump", ".raw", ".mem", ".vmem")):
            hint = 1
        try:
            size = os.path.getsize(full)
        except OSError:
            size = 0
        ranked.append((hint, size, full))
    if not ranked:
        return ""
    ranked.sort(key=lambda item: (-item[0], -item[1]))
    return ranked[0][2]


def _pe_candidates(files: Dict[str, str]) -> List[str]:
    out: List[str] = []
    for low, full in files.items():
        if not low.endswith(EXEC_EXTS) or _is_rebuilt_artifact(low):
            continue
        head = _read_file(full, 0x400)
        if _is_pe_header(head) or head[:2] == b"MZ":
            out.append(full)
    out.sort(key=lambda p: -_safe_size(p))
    return out


def _safe_size(path: str) -> int:
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def _is_own_artifact(low_name: str) -> bool:
    """True for files written by dumpimport itself (prevents recursion)."""
    low = (low_name or "").lower()
    return ("dump-import-map" in low or "-dump-import" in low
            or low.endswith(".normalized.json")
            or low.endswith((".rebuilt.exe", ".rebuilt.dll", ".rebuilt.sys")))


def _is_rebuilt_artifact(low_name: str) -> bool:
    low = (low_name or "").lower()
    return low.endswith((".rebuilt.exe", ".rebuilt.dll", ".rebuilt.sys"))


def _dedupe_regions(regions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen = set()
    out = []
    for region in regions:
        key = (region.get("addr"), region.get("size"), region.get("origin"))
        if key in seen:
            continue
        seen.add(key)
        out.append(region)
    return out


def _has_region_keys(obj: Any, depth: int = 2) -> bool:
    if depth < 0:
        return False
    if isinstance(obj, dict):
        norm = _keyize(obj)
        for key in ("regions", "memory_regions", "mappings", "memory_map",
                    "extra_memory", "segments", "memory_ranges", "image_base",
                    "memory"):
            if key in norm:
                return True
        for child in obj.values():
            if isinstance(child, (dict, list)) and _has_region_keys(
                    child, depth - 1):
                return True
    elif isinstance(obj, list):
        for child in obj[:8]:
            if _has_region_keys(child, depth - 1):
                return True
    return False


def _scan_text_files(files: Dict[str, str], dump_path: str
                     ) -> Tuple[List[str], List[str]]:
    """Classify sibling ``.map``/``.txt`` files into import / section maps."""
    import_paths: List[str] = []
    section_paths: List[str] = []
    dump_stem = os.path.splitext(os.path.basename(dump_path))[0].lower()
    for low, full in files.items():
        if not low.endswith((".map", ".txt", ".log", ".lst", ".iat",
                             ".imports", ".import")):
            continue
        if _safe_size(full) > MAX_TEXT_BYTES:
            continue
        text = _read_text(full)
        if not text:
            continue
        import_lines = sum(1 for line in text.splitlines()
                           if _IMPORT_LINE_RE.match(line.strip()))
        section_lines = 0
        for line in text.splitlines():
            stripped = line.strip()
            if stripped and any(rx.match(stripped) for rx in _SECTION_LINE_RES):
                section_lines += 1
        if import_lines >= 2:
            import_paths.append(full)
        if section_lines >= 1 and import_lines < 2:
            section_paths.append(full)
        elif section_lines >= 2:
            # mixed file: useful as both
            if full not in section_paths:
                section_paths.append(full)
    # explicit dump-named files first
    import_paths.sort(key=lambda p: (0 if os.path.splitext(
        os.path.basename(p))[0].lower() == dump_stem else 1,
        os.path.basename(p).lower()))
    section_paths.sort(key=lambda p: (0 if os.path.splitext(
        os.path.basename(p))[0].lower() == dump_stem else 1,
        os.path.basename(p).lower()))
    return import_paths, section_paths


def _find_pesieve_report(files: Dict[str, str],
                         pe_files: List[str]) -> str:
    stems = {os.path.splitext(os.path.basename(p))[0].lower()
             for p in pe_files}
    best = ""
    for low, full in files.items():
        if not low.endswith(".json"):
            continue
        if _safe_size(full) > MAX_JSON_PROBE:
            continue
        obj = _load_json(full)
        if obj is None or not _has_region_keys(obj, depth=3):
            # PE-sieve reports describe modules (base/entry) rather than regions
            if not (_has_module_entries(obj)):
                continue
        stem = os.path.splitext(low)[0]
        if any(hint in low for hint in ("report", "pesieve", "sieve", "scan",
                                        "modules", "dump")):
            return full
        if stem in stems:
            best = best or full
    return best


def _has_module_entries(obj: Any, depth: int = 3) -> bool:
    if depth < 0:
        return False
    if isinstance(obj, dict):
        name = _pick(obj, ("name", "module", "module_name", "image_name"))
        base = _pick(obj, ("base", "image_base", "base_address", "entry",
                           "oep", "entry_point"))
        if isinstance(name, str) and (_MODULE_NAME_RE.match(name)
                                      or name.lower().endswith(EXEC_EXTS)) \
                and base is not None:
            return True
        for child in obj.values():
            if isinstance(child, (dict, list)) and _has_module_entries(
                    child, depth - 1):
                return True
    elif isinstance(obj, list):
        for child in obj[:64]:
            if _has_module_entries(child, depth - 1):
                return True
    return False


def _choose_pesieve_target(pe_files: List[str], report_path: str) -> str:
    report = _load_json(report_path) if report_path else None
    names: List[str] = []
    if report is not None:
        for mod in _extract_pesieve_modules(report):
            name = mod.get("name") or ""
            if name:
                names.append(os.path.basename(name).lower())
    for preferred in names:
        for path in pe_files:
            if os.path.basename(path).lower() == preferred:
                return path
    for path in pe_files:
        if path.lower().endswith(".exe") and "uninstall" not in path.lower():
            return path
    return pe_files[0] if pe_files else ""


def _detect_dir(directory: str) -> Optional[Dict[str, Any]]:
    files = _files_in_dir(directory)
    if not files:
        return None
    notes: List[str] = []
    map_path = ""
    for cand in ("memory_map.json", "dump_map.json", "mapping.json",
                 "map.json", "regions.json", "dump_manifest.json",
                 "memory.json"):
        if cand in files:
            map_path = files[cand]
            break
    if not map_path:
        for low, full in files.items():
            if not low.endswith(".json") or _safe_size(full) > MAX_JSON_PROBE:
                continue
            if _is_own_artifact(low):
                continue
            if not any(hint in low for hint in ("map", "memory", "region")):
                continue
            obj = _load_json(full)
            if obj is not None and _has_region_keys(obj, depth=2):
                map_path = full
                break
    dump_path = _pick_dump_file(files)
    extra_path = files.get("extra_memory.bin", "")
    import_paths, section_paths = _scan_text_files(files, dump_path)
    input_paths = [directory]

    if map_path:
        obj = _load_json(map_path)
        if obj is None:
            notes.append(f"mapping JSON unreadable: {os.path.basename(map_path)}")
        else:
            if not dump_path:
                dump_path = _dump_from_manifest(obj)
            fmt = "memory-dump"
            if (os.path.basename(map_path).lower() == "memory_map.json"
                    and os.path.basename(dump_path).lower()
                    in ("memory_dump.bin", "dump.bin")):
                fmt = "revdec-dump"
            if not dump_path:
                return None
            return {
                "format": fmt, "dump_path": dump_path, "map_path": map_path,
                "report_path": "", "extra_path": extra_path,
                "import_paths": import_paths, "section_paths": section_paths,
                "input_paths": input_paths + [dump_path, map_path]
                + ([extra_path] if extra_path else []),
                "notes": notes,
            }

    pe_files = _pe_candidates(files)
    if (import_paths or section_paths) and (dump_path or pe_files):
        target = dump_path or pe_files[0]
        # a sibling text map *is* Scylla's section/import description
        return {
            "format": "scylla", "dump_path": target, "map_path": "",
            "report_path": "", "extra_path": extra_path,
            "import_paths": import_paths, "section_paths": section_paths,
            "input_paths": input_paths + [target] + import_paths
            + section_paths, "notes": notes,
        }

    if pe_files:
        report_path = _find_pesieve_report(files, pe_files)
        hint = any(any(k in os.path.basename(p).lower()
                       for k in ("dump", "pesieve", "sieve", "hollow", "pid"))
                   for p in pe_files)
        if report_path or hint:
            target = _choose_pesieve_target(pe_files, report_path)
            return {
                "format": "pesieve", "dump_path": target,
                "map_path": "", "report_path": report_path,
                "extra_path": extra_path, "import_paths": import_paths,
                "section_paths": section_paths,
                "input_paths": input_paths + [target]
                + ([report_path] if report_path else []),
                "notes": notes,
            }

    # last resort: a lone image dump in a directory
    if (dump_path and not _is_module_file(dump_path)
            and any(hint in os.path.basename(dump_path).lower()
                    for hint in ("dump", "memory", "snapshot"))):
        head = _read_file(dump_path, 0x400)
        if _is_pe_header(head) or head[:2] == b"MZ":
            return {
                "format": "raw-image", "dump_path": dump_path,
                "map_path": "", "report_path": "", "extra_path": extra_path,
                "import_paths": import_paths, "section_paths": section_paths,
                "input_paths": input_paths + [dump_path], "notes": notes,
            }
    return None


def _dump_from_manifest(obj: Any) -> str:
    """A map JSON may itself reference the dump file."""
    if not isinstance(obj, dict):
        return ""
    for key in ("dump_file", "dump_path", "image_file", "file", "filename",
                "dump"):
        value = _pick(obj, (key,))
        if isinstance(value, str) and value and os.path.isfile(value):
            return value
    return ""


def _detect_file(path: str) -> Optional[Dict[str, Any]]:
    directory = os.path.dirname(path) or "."
    files = _files_in_dir(directory)
    low_name = os.path.basename(path).lower()
    if _is_rebuilt_artifact(low_name):
        return None                      # never re-import our own rebuilt PE
    stem = os.path.splitext(low_name)[0]
    notes: List[str] = []

    # 1) raw memory image + sibling mapping JSON
    map_path = ""
    candidates = ["memory_map.json", f"{stem}.json", f"{stem}_map.json",
                  f"{stem}.map.json", f"{stem}_memory_map.json",
                  f"{stem}_map.json", "dump_map.json", "map.json"]
    for cand in candidates:
        if cand == low_name:
            continue
        if cand in files:
            full = files[cand]
            obj = _load_json(full)
            if obj is None:
                continue
            if _has_region_keys(obj, depth=2) or "map" in cand or \
                    "memory" in cand:
                map_path = full
                break
    if not map_path:
        for low, full in files.items():
            if low == low_name or not low.endswith(".json"):
                continue
            if _safe_size(full) > MAX_JSON_PROBE or _is_own_artifact(low):
                continue
            if not any(hint in low for hint in ("map", "memory", "region")):
                continue
            obj = _load_json(full)
            if obj is not None and _has_region_keys(obj, depth=2):
                map_path = full
                break
    import_paths, section_paths = _scan_text_files(files, path)
    extra_path = files.get("extra_memory.bin", "")
    if map_path:
        obj = _load_json(map_path)
        if obj is not None:
            fmt = "memory-dump"
            if os.path.basename(map_path).lower() == "memory_map.json":
                fmt = "revdec-dump"
            return {
                "format": fmt, "dump_path": path, "map_path": map_path,
                "report_path": "", "extra_path": extra_path,
                "import_paths": import_paths, "section_paths": section_paths,
                "input_paths": [path, map_path]
                + ([extra_path] if extra_path else []),
                "notes": notes,
            }

    is_dump_like = (low_name.endswith(RAW_EXTS)
                    or any(hint in low_name for hint in
                           ("dump", "memory", "snapshot", "minidump", "vad")))
    # 2) Scylla style: dump file + .map/.txt description / import text
    if is_dump_like and (import_paths or section_paths):
        return {
            "format": "scylla", "dump_path": path, "map_path": "",
            "report_path": "", "extra_path": extra_path,
            "import_paths": import_paths, "section_paths": section_paths,
            "input_paths": [path] + import_paths + section_paths,
            "notes": notes,
        }

    # 3) raw memory image, no mapping: implicit single region
    #    ``.bin`` alone is not enough (carved payloads are often PE files with
    #    a .bin suffix): require an explicit dump extension, a dump-ish name,
    #    or a size typical of a process image.
    try:
        _size = os.path.getsize(path)
    except OSError:
        _size = 0
    _explicit_ext = low_name.endswith((".dmp", ".dump", ".mdmp", ".raw", ".mem"))
    _named_dump = any(hint in low_name for hint in
                      ("dump", "memory", "snapshot", "minidump", "vad"))
    _big_image = _size >= (4 << 20)
    if is_dump_like and (_explicit_ext or _named_dump or _big_image) \
            and not _is_module_file(path):
        head = _read_file(path, 0x400)
        if _is_pe_header(head):
            return {
                "format": "raw-image", "dump_path": path, "map_path": "",
                "report_path": "", "extra_path": extra_path,
                "import_paths": import_paths, "section_paths": section_paths,
                "input_paths": [path], "notes": notes,
            }
    return None


# ---------------------------------------------------------------------------
# mapping normalisation
# ---------------------------------------------------------------------------
def _new_meta() -> Dict[str, Any]:
    return {
        "image_base": 0, "bits": 0, "oep": 0, "oep_kind": "",
        "regions": [], "extra": [], "imports": OrderedDict(),
        "imports_source": "", "iat_start": 0, "iat_size": 0,
        "module": "", "modules": [], "notes": [],
        "dump_size": 0,
    }


def _decode_region_data(value: Any) -> Optional[bytes]:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        text = "".join(value.split())
        if len(text) >= 8 and len(text) % 2 == 0 and re.fullmatch(
                r"[0-9a-fA-F]+", text):
            try:
                return bytes.fromhex(text)
            except ValueError:
                return None
    return None


def _normalize_region(item: Any) -> Optional[Dict[str, Any]]:
    if isinstance(item, str):
        match = re.match(
            r"^\s*(0x[0-9a-fA-F]+|\d+)\s*[-:]\s*(0x[0-9a-fA-F]+|\d+)"
            r"\s*(.*)$", item)
        if not match:
            return None
        start = _as_int(match.group(1), 0) or 0
        end = _as_int(match.group(2), 0) or 0
        return {"addr": start, "size": max(0, end - start), "end": end,
                "perms": match.group(3).strip(), "origin": "",
                "written": False, "entropy": 0.0, "file_offset": None,
                "data": None}
    if not isinstance(item, dict):
        return None
    addr = _as_int(_pick(item, ADDR_KEYS))
    rva = _as_int(_pick(item, RVA_KEYS))
    size = _as_int(_pick(item, SIZE_KEYS))
    end = _as_int(_pick(item, END_KEYS))
    if addr is None and rva is not None:
        addr = rva
    if addr is None:
        return None
    if size is None and end is not None:
        size = max(0, end - addr)
    if size is None:
        return None
    if size < 0:
        return None
    perms = str(_pick(item, PERM_KEYS) or "")
    origin = str(_pick(item, ORIGIN_KEYS) or "")
    try:
        entropy_value = float(_pick(item, ("entropy",), 0.0) or 0.0)
    except (TypeError, ValueError):
        entropy_value = 0.0
    file_offset = _as_int(_pick(item, OFFSET_KEYS))
    data = _decode_region_data(_pick(item, DATA_KEYS))
    return {
        "addr": int(addr), "size": int(size), "end": int(addr) + int(size),
        "perms": perms, "origin": origin,
        "written": bool(_pick(item, ("written", "is_written", "modified",
                                     "dirty"), False)),
        "entropy": entropy_value, "file_offset": file_offset, "data": data,
    }


def _normalize_regions(value: Any) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if isinstance(value, dict):
        for key, entry in list(value.items())[:MAX_REGIONS]:
            addr = _as_int(key)
            if addr is None:
                continue
            if isinstance(entry, (int, float)):
                out.append({"addr": addr, "size": int(entry), "end":
                            addr + int(entry), "perms": "", "origin": "",
                            "written": False, "entropy": 0.0,
                            "file_offset": None, "data": None})
            elif isinstance(entry, dict):
                item = dict(entry)
                if _pick(item, ADDR_KEYS) is None:
                    item["addr"] = addr
                region = _normalize_region(item)
                if region is not None:
                    out.append(region)
    elif isinstance(value, list):
        for entry in value[:MAX_REGIONS]:
            region = _normalize_region(entry)
            if region is not None:
                out.append(region)
    return out


def _merge_imports(dest: "OrderedDict[str, List[Tuple[str, Optional[int]]]]",
                   src: Any) -> None:
    for module, funcs in (src or {}).items():
        if not isinstance(module, str) or not module:
            continue
        key = module
        existing = dest.setdefault(key, [])
        seen = {(name, ordinal) for name, ordinal in existing}
        for item in funcs:
            if isinstance(item, str):
                name, ordinal = item, None
            elif isinstance(item, (tuple, list)) and len(item) == 2:
                name, ordinal = item[0], item[1]
            elif isinstance(item, dict):
                name = _pick(item, ("name", "function", "proc", "api",
                                    "symbol", "original"))
                ordinal = _as_int(_pick(item, ("ordinal", "ord", "hint")))
                if name is None and ordinal is None:
                    continue
            else:
                continue
            name = "" if name is None else str(name).strip()
            if ordinal is not None:
                try:
                    ordinal = int(ordinal)
                except (TypeError, ValueError):
                    ordinal = None
            if not name and ordinal is None:
                continue
            if len(existing) >= MAX_IMPORT_FUNCTIONS:
                break
            if (name, ordinal) not in seen:
                seen.add((name, ordinal))
                existing.append((name, ordinal))


def _normalize_map_obj(obj: Any, meta: Dict[str, Any]) -> None:
    if isinstance(obj, list):
        obj = {"regions": obj}
    if not isinstance(obj, dict):
        return
    base = _as_int(_pick(obj, IMAGE_BASE_KEYS))
    if base is None:
        for key in ("image", "module", "pe", "header", "headers", "info",
                    "target", "process"):
            sub = _pick(obj, (key,))
            if isinstance(sub, dict):
                base = _as_int(_pick(sub, IMAGE_BASE_KEYS))
                if base is not None:
                    break
    if base is not None and base:
        meta["image_base"] = int(base)
    bits = _parse_bits(_pick(obj, BITS_KEYS))
    if not bits:
        for key in ("image", "module", "header", "info"):
            sub = _pick(obj, (key,))
            if isinstance(sub, dict):
                bits = _parse_bits(_pick(sub, BITS_KEYS))
                if bits:
                    break
    if bits:
        meta["bits"] = bits

    # -- entry point (VA or RVA depending on field name / magnitude)
    for key in OEP_KEYS:
        raw = _as_int(_pick(obj, (key,)))
        if raw:
            meta["oep_raw"] = raw
            meta["oep_kind"] = key
            break

    regions = _normalize_regions(_pick(obj, REGION_KEYS))
    if regions:
        meta["regions"].extend(regions)
    extras = _normalize_regions(_pick(obj, EXTRA_KEYS))
    for region in extras:
        region["extra"] = True
        meta["extra"].append(region)

    iat = _pick(obj, IAT_KEYS)
    if isinstance(iat, (list, tuple)) and iat:
        meta["iat_start"] = _as_int(iat[0], 0) or 0
        if len(iat) > 1:
            meta["iat_size"] = _as_int(iat[1], 0) or 0
    elif iat is not None:
        meta["iat_start"] = _as_int(iat, 0) or 0
    iat_end = _as_int(_pick(obj, ("iat_end", "iat_end_address")))
    if iat_end and meta["iat_start"] and not meta["iat_size"]:
        meta["iat_size"] = max(0, iat_end - meta["iat_start"])

    # -- module name
    module = _pick(obj, MODULE_KEYS)
    if isinstance(module, str) and _MODULE_NAME_RE.match(module.strip()):
        meta["module"] = module.strip()

    # -- imports living in the same JSON
    imports_raw = _pick(obj, ("imports", "import_table", "iat_functions",
                              "imports_list"))
    if imports_raw is not None:
        found = _extract_imports_json(imports_raw)
        if found:
            _merge_imports(meta["imports"], found)
            meta["imports_source"] = meta["imports_source"] or "json"

    if _safe_size(meta.get("_map_path") or "") and not regions:
        meta["notes"].append("mapping JSON has no recognisable regions")


def _finalize_oep(meta: Dict[str, Any]) -> None:
    raw = meta.pop("oep_raw", 0) or 0
    kind = meta.get("oep_kind", "")
    if not raw:
        return
    base = meta.get("image_base") or 0
    if base and raw < base:
        meta["oep"] = base + raw          # field carried an RVA
    elif "rva" in kind and base:
        meta["oep"] = base + raw
    else:
        meta["oep"] = raw


# ---------------------------------------------------------------------------
# Scylla style text parsing
# ---------------------------------------------------------------------------
def _parse_scylla_sections(text: str, image_base: int
                           ) -> Tuple[List[Dict[str, Any]], int,
                                      Dict[str, int]]:
    """Parse a Scylla style section map (``.map``/``.txt``).

    Accepts several common column styles (start/size/name, name/start/end,
    start-end-name, name VA size); addresses may be RVAs or VAs - the image
    base decides.  Also picks up an ``OEP:`` line and an ``IAT: start-size``
    hint when present.
    """
    regions: List[Dict[str, Any]] = []
    oep = 0
    iat: Dict[str, int] = {}
    seen_names: Dict[str, int] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        if _IMPORT_LINE_RE.match(line):
            continue
        match = re.search(r"\b(?:oep|entry(?:_point)?|start(?:_ip)?)\b\s*"
                          r"[:=]\s*(0x[0-9a-fA-F]+|[0-9a-fA-F]+)", line, re.I)
        if match:
            value = _as_int(match.group(1), 0) or 0
            if value:
                oep = (image_base + value
                       if image_base and value < image_base else value)
        match = re.search(r"\biat\b[^:=\n]*[:=]?\s*"
                          r"(0x[0-9a-fA-F]+|[0-9a-fA-F]+)"
                          r"(?:\s*(?:-|–|,|size\s*[:=])\s*"
                          r"(0x[0-9a-fA-F]+|[0-9a-fA-F]+))?", line, re.I)
        if match:
            start_va = _as_int(match.group(1), 0) or 0
            if start_va:
                if image_base and start_va < image_base:
                    start_va = image_base + start_va
                iat["start"] = start_va
                if match.group(2):
                    end_va = _as_int(match.group(2), 0) or 0
                    if end_va:
                        if image_base and end_va < image_base:
                            end_va = image_base + end_va
                        iat["size"] = max(0, end_va - start_va)
        found = None
        matched_index = -1
        for index, rx in enumerate(_SECTION_LINE_RES):
            found = rx.match(line)
            if found:
                matched_index = index
                break
        if not found:
            continue
        groups = found.groups()
        name = ""
        addr = 0
        size = 0
        if matched_index == 0:                 # start size name
            name = groups[2]
            addr = _as_int(groups[0], 0) or 0
            size = _as_int(groups[1], 0) or 0
        elif matched_index == 1:               # name start end
            name = groups[0]
            addr = _as_int(groups[1], 0) or 0
            end = _as_int(groups[2], 0) or 0
            size = abs(end - addr)
        elif matched_index == 2:               # start end name
            name = groups[2]
            addr = _as_int(groups[0], 0) or 0
            end = _as_int(groups[1], 0) or 0
            size = abs(end - addr)
        else:                                  # name va X size Y
            name = groups[0]
            addr = _as_int(groups[1], 0) or 0
            size = _as_int(groups[2], 0) or 0
        name = (name or "").strip()
        if not name or size <= 0 or addr <= 0:
            continue
        if image_base and addr < image_base:
            addr = image_base + addr
        if name in seen_names:
            seen_names[name] += 1
            name = f"{name[:6]}_{seen_names[name]}"
        else:
            seen_names[name] = 1
        regions.append({"addr": addr, "size": size, "end": addr + size,
                        "perms": "", "origin": name, "written": False,
                        "entropy": 0.0, "file_offset": None, "data": None})
    return regions, oep, iat


def _norm_func(func: str) -> Tuple[str, Optional[int]]:
    text = func.strip().strip("()[]{}")
    text = re.sub(r"\(.*?\)", "", text).strip()      # drop "(0x401000)"
    text = re.sub(r"\s*(?:0x[0-9a-fA-F]+)\s*$", "", text).strip()
    text = re.sub(r"\+0x[0-9a-fA-F]+$", "", text).strip()
    match = re.match(r"^(?:ord(?:inal)?[_:=\s]*|#|@|\[)(\d+)\]?$", text, re.I)
    if match:
        return "", int(match.group(1))
    return text, None


def _parse_import_text(text: str
                       ) -> "OrderedDict[str, List[Tuple[str, Optional[int]]]]":
    modules: "OrderedDict[str, List[Tuple[str, Optional[int]]]]" = \
        OrderedDict()
    current = ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";", "//", "--")):
            continue
        header = re.match(r"^\[([^\]]+)\]$", line)
        if header and _MODULE_NAME_RE.match(header.group(1).strip()):
            current = header.group(1).strip()
            modules.setdefault(current, [])
            continue
        # strip a leading VA/RVA column: "0x401000 kernel32.dll:..."/"401000 ..."
        line = re.sub(r"^(?:0x[0-9a-fA-F]+|[0-9a-fA-F]{6,16})\s+", "", line)
        line = re.sub(r"\s*(?://|;|#)\s.*$", "", line).strip()
        match = _SCYLLA_LINE_RE.match(line)
        if match:
            module = match.group("module").strip()
            name, ordinal = _norm_func(match.group("func"))
            if not name and ordinal is None:
                continue
            modules.setdefault(module, [])
            if (name, ordinal) not in modules[module]:
                modules[module].append((name, ordinal))
            continue
        if current and re.fullmatch(r"[A-Za-z_@?$][\w@?$.]*", line):
            if (line, None) not in modules[current]:
                modules[current].append((line, None))
    return OrderedDict((k, v) for k, v in modules.items() if v)


def _extract_imports_json(obj: Any, depth: int = 0
                          ) -> "OrderedDict[str, List[Tuple[str, Optional[int]]]]":
    found: "OrderedDict[str, List[Tuple[str, Optional[int]]]]" = \
        OrderedDict()
    if depth > 6 or obj is None:
        return found

    def add(module: Any, funcs: Any) -> None:
        if not isinstance(module, str):
            return
        module = module.strip()
        if not module or (not _MODULE_NAME_RE.match(module)
                          and not module.lower().endswith(EXEC_EXTS)):
            return
        if not isinstance(funcs, (list, tuple, dict)):
            return
        items = list(funcs.keys()) if isinstance(funcs, dict) else list(funcs)
        entries: List[Tuple[str, Optional[int]]] = []
        for item in items[:MAX_IMPORT_FUNCTIONS]:
            if isinstance(item, str):
                entries.append(_norm_func(item))
            elif isinstance(item, dict):
                name = _pick(item, ("name", "function", "proc", "api",
                                    "original"))
                ordinal = _as_int(_pick(item, ("ordinal", "ord", "hint")))
                if name is None and ordinal is None:
                    continue
                entries.append(("" if name is None else str(name), ordinal))
        if entries:
            _merge_imports(found, {module: entries})

    if isinstance(obj, dict):
        module = _pick(obj, ("module", "module_name", "dll", "library",
                             "moduleName"))
        funcs = _pick(obj, ("functions", "imports", "apis", "procs", "names",
                            "entries", "symbols"))
        if isinstance(module, str) and funcs is not None:
            add(module, funcs)
        # "module.dll:Func" style string maps
        for key, value in obj.items():
            if isinstance(key, str) and _MODULE_NAME_RE.match(key) and \
                    isinstance(value, (list, tuple, dict)):
                add(key, value)
        for child in obj.values():
            if isinstance(child, (dict, list)):
                sub = _extract_imports_json(child, depth + 1)
                for key, entries in sub.items():
                    _merge_imports(found, {key: entries})
    elif isinstance(obj, list):
        for child in obj[:MAX_IMPORT_FUNCTIONS]:
            if isinstance(child, (dict, list)):
                sub = _extract_imports_json(child, depth + 1)
                for key, entries in sub.items():
                    _merge_imports(found, {key: entries})
            elif isinstance(child, str):
                modules = _parse_import_text(child)
                for key, entries in modules.items():
                    _merge_imports(found, {key: entries})
    return found


def _extract_pesieve_modules(obj: Any) -> List[Dict[str, Any]]:
    """Find module descriptors (name/base/entry/bits/size) in a JSON report."""
    modules: List[Dict[str, Any]] = []
    seen: set = set()

    def walk(node: Any, depth: int = 0) -> None:
        if depth > 8 or node is None or len(modules) > 512:
            return
        if isinstance(node, dict):
            name = _pick(node, ("name", "module", "module_name", "image_name",
                                "image", "file", "path", "dll_name"))
            base = _as_int(_pick(node, ("base", "image_base", "base_address",
                                        "load_address", "address")))
            entry = _as_int(_pick(node, ("entry", "oep", "entry_point",
                                         "entrypoint", "ep")))
            size = _as_int(_pick(node, ("size", "image_size", "region_size",
                                        "module_size")))
            bits = _parse_bits(_pick(node, BITS_KEYS))
            if isinstance(name, str) and name.strip() and (base or entry
                                                           or size):
                clean = os.path.basename(name.strip())
                key = (clean.lower(), base, entry, size)
                if key not in seen and (_MODULE_NAME_RE.match(clean)
                                        or clean.lower().endswith(EXEC_EXTS)
                                        or base):
                    seen.add(key)
                    sections = _normalize_regions(
                        _pick(node, ("sections", "regions")))
                    modules.append({
                        "name": clean, "base": base or 0,
                        "entry": entry or 0, "size": size or 0,
                        "bits": bits, "sections": sections,
                    })
            for child in node.values():
                if isinstance(child, (dict, list)):
                    walk(child, depth + 1)
        elif isinstance(node, list):
            for child in node[:512]:
                if isinstance(child, (dict, list)):
                    walk(child, depth + 1)

    walk(obj)
    return modules


# ---------------------------------------------------------------------------
# metadata loading
# ---------------------------------------------------------------------------
def _load_meta(det: Dict[str, Any], workdir: str) -> Dict[str, Any]:
    meta = _new_meta()
    dump_path = det.get("dump_path") or ""
    meta["_map_path"] = det.get("map_path") or ""
    input_paths = list(det.get("input_paths") or [])
    meta["notes"].extend(det.get("notes") or [])

    # 1) mapping JSON
    if det.get("map_path"):
        obj = _load_json(det["map_path"])
        if obj is None:
            meta["notes"].append(
                f"mapping JSON unreadable: {os.path.basename(det['map_path'])}")
        else:
            _normalize_map_obj(obj, meta)
    # an explicit manifest may point at the real dump file
    if not dump_path and meta.get("_map_path"):
        dump_path = _dump_from_manifest(_load_json(meta["_map_path"]))

    # 2) header sniff from the dump itself (base / bits / preferred entry)
    dump_head = _read_file(dump_path, MAX_HEADER_PROBE) if dump_path else b""
    pe_head = _parse_pe_bytes(dump_head, workdir) if dump_head else None
    if pe_head is not None:
        if not meta["image_base"]:
            meta["image_base"] = pe_head.image_base
        if not meta["bits"]:
            meta["bits"] = pe_head.bits
        meta["header_entry_rva"] = pe_head.entry_rva
        meta["header_size_of_image"] = pe_head.size_of_image
    elif dump_path:
        meta["notes"].append("dump does not start with a valid MZ/PE header")

    # 3) PE-sieve report (module base/OEP/bits)
    report_path = det.get("report_path") or ""
    if report_path:
        report = _load_json(report_path)
        modules = _extract_pesieve_modules(report) if report is not None else []
        if modules:
            meta["modules"] = modules
            target = _match_module(modules, os.path.basename(dump_path))
            if target:
                if not meta["image_base"] and target["base"]:
                    meta["image_base"] = target["base"]
                if not meta["bits"] and target["bits"]:
                    meta["bits"] = target["bits"]
                if not meta["oep"] and target["entry"]:
                    base = meta["image_base"] or 0
                    entry = target["entry"]
                    meta["oep"] = base + entry if (base and entry < base) \
                        else entry
                if target["name"]:
                    meta["module"] = meta["module"] or target["name"]
                if target["sections"] and not meta["regions"]:
                    meta["regions"] = list(target["sections"])
        imports = _extract_imports_json(report) if report is not None else \
            OrderedDict()
        if imports:
            _merge_imports(meta["imports"], imports)
            meta["imports_source"] = "pesieve"
        elif report is None:
            meta["notes"].append(
                f"PE-sieve report unreadable: {os.path.basename(report_path)}")
    # per-dump sibling JSON for PE-sieve (/imp style dumps)
    if det.get("format") == "pesieve" and dump_path:
        sibling = os.path.splitext(dump_path)[0] + ".json"
        if os.path.isfile(sibling):
            obj = _load_json(sibling)
            mods = _extract_pesieve_modules(obj) if obj is not None else []
            for mod in mods:
                if not meta["image_base"] and mod["base"]:
                    meta["image_base"] = mod["base"]
                if not meta["bits"] and mod["bits"]:
                    meta["bits"] = mod["bits"]
                if not meta["oep"] and mod["entry"]:
                    base = meta["image_base"] or 0
                    meta["oep"] = base + mod["entry"] if (
                        base and mod["entry"] < base) else mod["entry"]
            if not meta["imports"]:
                imports = _extract_imports_json(obj) if obj is not None else \
                    OrderedDict()
                if imports:
                    _merge_imports(meta["imports"], imports)
                    meta["imports_source"] = "pesieve"

    # 4) Scylla section map text (only if the JSON had no usable regions)
    for path in det.get("section_paths") or []:
        text = _read_text(path)
        if not text:
            continue
        regions, oep, iat = _parse_scylla_sections(
            text, meta.get("image_base") or 0)
        if regions and not meta["regions"]:
            meta["regions"] = regions
            if oep and not meta["oep"]:
                meta["oep"] = oep
            if iat.get("start"):
                meta["iat_start"] = iat["start"]
                meta["iat_size"] = iat.get("size", 0) or 0
        elif regions:
            meta["notes"].append(
                f"section map ignored (mapping JSON already has regions): "
                f"{os.path.basename(path)}")
        if not meta["image_base"]:
            base = _as_int(_pick_any(_parse_map_text_pairs(text),
                                     IMAGE_BASE_KEYS))
            if base:
                meta["image_base"] = base

    # 5) Scylla / PE-sieve import text files
    for path in det.get("import_paths") or []:
        text = _read_text(path)
        if not text:
            continue
        imports = _parse_import_text(text)
        if imports:
            _merge_imports(meta["imports"], imports)
            if not meta["imports_source"]:
                meta["imports_source"] = "scylla"

    # 6) raw image without mapping: implicit single region over the dump
    if not meta["regions"] and dump_path:
        if pe_head is not None or _is_pe_header(dump_head):
            meta["regions"] = [{
                "addr": meta["image_base"], "size": _safe_size(dump_path),
                "end": meta["image_base"] + _safe_size(dump_path),
                "perms": "rwx", "origin": "image:whole", "written": False,
                "entropy": 0.0, "file_offset": None, "data": None,
            }]
            meta["notes"].append(
                "no mapping description: implicit single region over the dump")

    _finalize_oep(meta)
    # PE-sieve reports list *module sections as RVAs*: rebase them onto the
    # image base once it is known.  Raw memory maps keep absolute VAs (a real
    # process can map the stack/heap below the image base, as revdec's Bandicam
    # snapshot does), so they must never be rebased here.
    base = meta.get("image_base") or 0
    if base and det.get("format") == "pesieve":
        for region in list(meta["regions"]) + list(meta["extra"]):
            if region["addr"] and region["addr"] < base:
                region["addr"] += base
                region["end"] = region["addr"] + region["size"]
    if not meta["module"] and dump_path:
        meta["module"] = os.path.basename(dump_path)
    if not meta["bits"]:
        base = meta["image_base"] or 0
        meta["bits"] = 64 if base > 0xFFFFFFFF else 32
    if dump_path:
        meta["dump_size"] = _safe_size(dump_path)
    meta["_dump_path"] = dump_path
    meta["_input_paths"] = input_paths
    return meta


def _parse_map_text_pairs(text: str) -> Dict[str, Any]:
    pairs: Dict[str, Any] = {}
    for line in text.splitlines():
        match = re.match(r"^\s*([A-Za-z][\w ]{1,30})\s*[:=]\s*"
                         r"(0x[0-9a-fA-F]+|\d+)\s*$", line)
        if match:
            pairs[match.group(1).strip().lower().replace(" ", "_")] = \
                match.group(2)
    return pairs


def _match_module(modules: List[Dict[str, Any]], dump_name: str
                  ) -> Optional[Dict[str, Any]]:
    low = os.path.basename(dump_name or "").lower()
    if low:
        for module in modules:
            if module.get("name", "").lower() == low:
                return module
        stem = os.path.splitext(low)[0]
        for module in modules:
            name = module.get("name", "").lower()
            if name and (stem in name or name in stem):
                return module
    return modules[0] if modules else None


# ---------------------------------------------------------------------------
# PE parsing helpers
# ---------------------------------------------------------------------------
def _parse_pe_bytes(data: bytes, workdir: str) -> Optional[PEImage]:
    """Parse a PE header out of an in-memory blob (temp file, cleaned up)."""
    if not data:
        return None
    path = ""
    try:
        os.makedirs(workdir, exist_ok=True)
        fd, path = tempfile.mkstemp(prefix="revdec-pe-", suffix=".bin",
                                    dir=workdir)
        os.close(fd)
        with open(path, "wb") as fh:
            fh.write(data[:min(len(data), MAX_HEADER_PROBE)])
        pe = PEImage(path)
        if pe.error and len(data) > MAX_HEADER_PROBE:
            with open(path, "wb") as fh:
                fh.write(data)
            pe = PEImage(path)
        if pe.error or not pe.sections:
            return None
        return pe
    except Exception:
        return None
    finally:
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# layout detection + image assembly
# ---------------------------------------------------------------------------
def _detect_layout(dump: bytes, meta: Dict[str, Any],
                   pe_head: Optional[PEImage],
                   format_hint: str = "") -> str:
    for region in meta["regions"]:
        if region.get("file_offset") is not None:
            return "file"
    if format_hint in ("memory-dump", "revdec-dump") and meta["regions"]:
        # a memory map without explicit file offsets describes a VA image
        return "va"
    if pe_head is not None:
        section_align = pe_head.section_alignment or 0x1000
        file_align = pe_head.file_alignment or 0x200
        va_span = align_up(max(pe_head.size_of_image,
                               pe_head.max_section_end,
                               pe_head.size_of_headers), section_align)
        file_est = max(pe_head.size_of_headers, 0)
        for section in pe_head.sections:
            file_est += align_up(max(section.raw_size, 0), file_align)
        size = len(dump)
        va_gap = abs(size - va_span)
        file_gap = abs(size - file_est)
        tolerance = max(section_align, 0x2000)
        if va_gap <= tolerance and va_gap <= file_gap:
            return "va"
        if file_gap <= max(file_align * 4, 0x1000) and file_gap < va_gap:
            return "file"
        # PE-sieve dumps modules back to *reconstructed PE files* (file layout,
        # possibly with an overlay) - trust the report format over geometry.
        if format_hint == "pesieve" and size != pe_head.size_of_image:
            return "file"
        # a modest overlay (debug data / installer tail) still means file layout
        if file_gap * 2 < va_gap and file_gap <= max(0x10000, size // 8):
            return "file"
        if size == pe_head.size_of_image:
            return "va"
        return "va"
    base = meta.get("image_base") or 0
    regions = meta["regions"]
    if regions:
        max_end = max(r["addr"] + r["size"] for r in regions)
        min_addr = min(r["addr"] for r in regions)
        span_va = max_end - base if base and max_end > base else max_end - min_addr
        span_seq = sum(r["size"] for r in regions)
        if span_va > 0 and abs(len(dump) - span_va) <= max(0x2000, span_va // 100):
            return "va"
        if abs(len(dump) - span_seq) <= 0x1000:
            return "sequential"
        if base and len(dump) >= span_va - 0x1000:
            return "va"
    return "va"


def _region_blob(region: Dict[str, Any], dump: bytes, base: int,
                 layout: str) -> bytes:
    if region.get("data"):
        return bytes(region["data"])
    size = region["size"]
    file_offset = region.get("file_offset")
    if file_offset is not None and 0 <= file_offset <= len(dump):
        return dump[file_offset:file_offset + size]
    if layout in ("va", "unknown"):
        offset = region["addr"] - base
        if 0 <= offset < len(dump):
            return dump[offset:offset + size]
    if layout == "file":
        offset = region["addr"] - base
        if 0 <= offset < len(dump):
            return dump[offset:offset + size]
    return b""


def _region_name(region: Dict[str, Any], index: int) -> str:
    origin = (region.get("origin") or "").strip()
    if origin.startswith("image:"):
        name = origin.split(":", 1)[1] or ".image"
    elif origin:
        name = "." + safe_name(origin.replace(":", "_").lower())[:7]
    else:
        name = f".r{index}"
    if not name.startswith("."):
        name = "." + name
    return name[:8]


def _assemble_image(dump: bytes, meta: Dict[str, Any], workdir: str,
                    format_hint: str = "") -> Dict[str, Any]:
    """Return ``{image, base, layout, span, extras, notes, truncated}``."""
    notes: List[str] = []
    pe_head = _parse_pe_bytes(dump, workdir) if dump else None
    layout = _detect_layout(dump, meta, pe_head, format_hint)
    base = meta.get("image_base") or 0
    if not base and pe_head is not None:
        base = pe_head.image_base
    if not base and meta["regions"]:
        base = min(r["addr"] for r in meta["regions"])
    meta["image_base"] = base
    if not base:
        return {"image": b"", "base": 0, "layout": layout, "span": 0,
                "extras": [], "notes": ["no image base could be determined"],
                "truncated": False}

    section_align = (pe_head.section_alignment if pe_head is not None
                     else 0x1000) or 0x1000
    max_end = max((r["addr"] + r["size"] for r in meta["regions"]),
                  default=0)
    intended = max(pe_head.size_of_image if pe_head is not None else 0,
                   max_end - base if max_end > base else 0,
                   (pe_head.size_of_headers if pe_head is not None else 0),
                   0x1000)
    span = align_up(intended, section_align)
    truncated = False
    if layout in ("va", "unknown") and len(dump) < span:
        truncated = True
        span = align_up(max(len(dump), 0x1000), section_align)
        notes.append(
            f"dump is shorter than the mapped image "
            f"({human_size(len(dump))} < {human_size(intended)}): "
            f"image truncated to {human_size(span)}")
    image = bytearray(span)

    if layout == "file" and pe_head is not None:
        header_size = min(int(pe_head.size_of_headers or 0), len(dump))
        image[:header_size] = dump[:header_size]
        copied = 0
        for section in pe_head.sections:
            if section.raw_size <= 0 or section.raw_offset >= len(dump):
                continue
            blob = dump[section.raw_offset:
                        min(section.raw_offset + section.raw_size, len(dump))]
            offset = section.va
            if offset >= span or not blob:
                continue
            count = min(len(blob), span - offset)
            image[offset:offset + count] = blob[:count]
            copied += count
        notes.append(
            f"file-offset layout: mapped {human_size(copied)} through the PE "
            f"section table")
        # overlay only regions that carry explicit file offsets / inline data:
        # plain region lists were already mapped through the section table above
        for index, region in enumerate(meta["regions"]):
            if region.get("file_offset") is None and not region.get("data"):
                continue
            blob = _region_blob(region, dump, base, "file")
            offset = region["addr"] - base
            if offset < 0 or offset >= span or not blob:
                continue
            count = min(len(blob), span - offset)
            image[offset:offset + count] = blob[:count]
    else:
        # the mapping description may only list sections (Scylla .map), so copy
        # the DOS/NT headers from the dump itself before overlaying regions
        if pe_head is not None and _is_pe_header(dump):
            header_size = min(int(pe_head.size_of_headers or 0), len(dump), span)
            if header_size > 0:
                image[:header_size] = dump[:header_size]
        for index, region in enumerate(meta["regions"]):
            blob = _region_blob(region, dump, base, layout)
            offset = region["addr"] - base
            if offset < 0 or not blob:
                continue
            if offset >= span:
                continue
            count = min(len(blob), span - offset)
            image[offset:offset + count] = blob[:count]
        if layout == "sequential":
            cursor = 0
            for region in meta["regions"]:
                offset = region["addr"] - base
                chunk = dump[cursor:cursor + region["size"]]
                cursor += region["size"]
                if 0 <= offset < span and chunk:
                    count = min(len(chunk), span - offset)
                    image[offset:offset + count] = chunk[:count]
            notes.append("sequential layout: regions are concatenated in order")

    # ---- extra memory (stack/heap/allocations) outside the image
    extras: List[Dict[str, Any]] = []
    extra_file = meta.get("_extra_path") or ""
    extra_blob = _read_file(extra_file, MAX_DUMP_BYTES) if extra_file else b""
    covered = []
    for region in meta["extra"]:
        offset = region["addr"] - base
        inside = 0 <= offset < span
        if inside:
            covered.append("inside image")
            continue
        blob = b""
        if region.get("file_offset") is not None and extra_blob:
            start = region["file_offset"]
            if 0 <= start <= len(extra_blob):
                blob = extra_blob[start:start + region["size"]]
        if not blob:
            blob = _region_blob(region, dump, base, layout)
        if not blob:
            continue
        blob = blob[:MAX_EXTRA_SECTION]
        perms = region.get("perms") or ""
        exec_region = "x" in perms or "exec" in (region.get("origin") or "")
        name = ".unp" if exec_region else ".extra"
        characteristics = (SEC_CODE_RWX if exec_region else SEC_DATA_RW)
        extras.append({"name": name, "blob": blob,
                       "characteristics": characteristics,
                       "addr": region["addr"], "exec": exec_region})
        covered.append(f"extra {hex(region['addr'])}")
    if covered:
        notes.append("extra memory: " + ", ".join(sorted(set(covered))[:6]))

    return {"image": bytes(image), "base": base, "layout": layout,
            "span": span, "extras": extras, "notes": notes,
            "truncated": truncated, "pe_head": pe_head}


# ---------------------------------------------------------------------------
# in-memory image helpers (RVA == direct index because image is VA based)
# ---------------------------------------------------------------------------
def _read_ptr(image: bytes, offset: int, ptr: int) -> int:
    if offset < 0 or offset + ptr > len(image):
        return 0
    return struct.unpack_from("<Q" if ptr == 8 else "<I", image, offset)[0]


def _write_ptr(image: bytearray, offset: int, value: int, ptr: int) -> bool:
    if offset < 0 or offset + ptr > len(image):
        return False
    struct.pack_into("<Q" if ptr == 8 else "<I", image, offset, value)
    return True


def _read_cstr(image: bytes, offset: int, limit: int = 260) -> str:
    if offset < 0 or offset >= len(image):
        return ""
    end = image.find(b"\x00", offset, min(offset + limit, len(image)))
    if end < 0:
        end = min(offset + limit, len(image))
    return image[offset:end].decode("latin-1", "replace")


def _memory_imports(image: bytes, pe: PEImage, notes: List[str]
                    ) -> List[ImportRef]:
    """Parse the import descriptors directly out of the VA image."""
    rva, size = pe.dir(DIR_IMPORT)
    if not rva:
        return []
    ptr = 8 if pe.bits == 64 else 4
    flag_bit = 1 << (ptr * 8 - 1)
    mask = flag_bit - 1
    out: List[ImportRef] = []
    position = rva
    seen_modules = 0
    limit = min(max(size or 0x1000, 0x1000), 0x10000)
    while position + 20 <= len(image) and seen_modules < 512 and \
            position - rva < limit:
        try:
            oft, _timestamp, _forward, name_rva, ft = struct.unpack_from(
                "<IIIII", image, position)
        except struct.error:
            break
        if not (oft or name_rva or ft):
            break
        module = _read_cstr(image, name_rva, 260) or \
            f"module_{seen_modules}"
        int_rva = oft or ft
        iat_rva = ft
        if int_rva:
            for index in range(4096):
                slot = int_rva + index * ptr
                if slot + ptr > len(image):
                    break
                value = _read_ptr(image, slot, ptr)
                if value == 0:
                    break
                ordinal: Optional[int] = None
                name = ""
                if value & flag_bit:
                    ordinal = value & 0xFFFF
                else:
                    name = _read_cstr(image, (value & mask) + 2, 260)
                    if not name:
                        continue
                out.append(ImportRef(
                    module=module, name=name, ordinal=ordinal,
                    iat_rva=(iat_rva + index * ptr) if iat_rva else 0,
                    int_rva=int_rva, thunk_index=index))
        position += 20
        seen_modules += 1
    if out:
        notes.append(f"parsed {len(out)} original import(s) from the dump")
    return out


def _harvest_fake_entries(image: bytes, base: int,
                          imports: List[ImportRef], bits: int
                          ) -> Dict[int, ImportRef]:
    """Map currently stored IAT values -> import descriptors.

    In a live process dump the IAT slots hold resolved API addresses; using
    them as synthetic "fake entries" lets :func:`pe_rebuild.rebuild` rebuild a
    real import directory and rewrite every pointer to the new IAT slot.
    """
    entries: Dict[int, ImportRef] = {}
    ptr = 8 if bits == 64 else 4
    for imp in imports:
        if not imp.iat_rva:
            continue
        value = _read_ptr(image, imp.iat_rva, ptr)
        if value:
            entries.setdefault(value, imp)
    return entries


def _fabricate_from_iat(image: bytes, base: int,
                        imports: List[ImportRef],
                        iat_start: int, iat_size: int, bits: int
                        ) -> Dict[int, ImportRef]:
    """Scylla knows the IAT range; map its slots to the provided import list."""
    if not iat_start:
        return {}
    offset = iat_start - base if iat_start >= base else iat_start
    if offset < 0 or offset >= len(image):
        return {}
    ptr = 8 if bits == 64 else 4
    entries: Dict[int, ImportRef] = {}
    slots = iat_size // ptr if iat_size else 0
    ordered = list(imports)
    index = 0
    while index < len(ordered) and (not slots or index < slots):
        value = _read_ptr(image, offset + index * ptr, ptr)
        if value:
            entries.setdefault(value, ordered[index])
        index += 1
    return entries


def _merge_import_lists(memory_imports: List[ImportRef],
                        ext: "OrderedDict[str, List[Tuple[str, Optional[int]]]]",
                        source: str) -> Tuple[List[ImportRef], str]:
    """External (Scylla/PE-sieve) import info wins; original entries are kept
    for modules the external list does not cover."""
    if not ext:
        if memory_imports:
            return list(memory_imports), "original"
        return [], "none"
    lookup = {(imp.module.lower(), imp.name or "", imp.ordinal): imp
              for imp in memory_imports}
    out: List[ImportRef] = []
    covered: set = set()
    for module, funcs in ext.items():
        covered.add(module.lower())
        for name, ordinal in funcs:
            matched = lookup.get((module.lower(), name or "", ordinal))
            out.append(ImportRef(
                module=module, name=name, ordinal=ordinal,
                iat_rva=matched.iat_rva if matched else 0,
                int_rva=matched.int_rva if matched else 0,
                thunk_index=matched.thunk_index if matched else 0))
    for imp in memory_imports:
        if imp.module.lower() not in covered:
            out.append(imp)
    return out, (source or "external")


def _pick_oep(meta: Dict[str, Any], pe: PEImage, base: int
              ) -> Tuple[int, str]:
    oep = meta.get("oep") or 0
    if oep:
        return oep, "metadata"
    entry_rva = meta.get("header_entry_rva") or 0
    if not entry_rva and pe is not None:
        entry_rva = pe.entry_rva
    if entry_rva:
        return base + entry_rva, "header"
    if pe is not None:
        for section in pe.sections:
            if section.is_exec and section.va:
                return base + section.va, "first-exec-section"
    return 0, "none"


# ---------------------------------------------------------------------------
# synthetic header (dump lost its PE header)
# ---------------------------------------------------------------------------
def _synthesize_pe(image: bytes, meta: Dict[str, Any], base: int,
                   workdir: str, notes: List[str]) -> Optional[PEImage]:
    if not image or not base:
        return None
    bits = meta.get("bits") or (64 if base > 0xFFFFFFFF else 32)
    machine = MACHINE_X64 if bits == 64 else MACHINE_X86
    section_align = 0x1000
    file_align = 0x200
    sections: List[Section] = []
    seen: set = set()
    for index, region in enumerate(meta.get("regions") or []):
        offset = region["addr"] - base
        size = region["size"]
        if offset < 0 or size <= 0 or offset >= len(image):
            continue
        size = min(size, len(image) - offset)
        if size <= 0:
            continue
        name = _region_name(region, index)
        suffix = 0
        while name in seen:
            suffix += 1
            name = f"{name[:6]}_{suffix}"
        seen.add(name)
        perms = region.get("perms") or "rwx"
        characteristics = SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ
        if "w" in perms:
            characteristics |= SCN_MEM_WRITE
        if "x" in perms:
            characteristics |= SCN_MEM_EXECUTE | SCN_CNT_CODE
        sections.append(Section(name=name, va=offset, vsize=size,
                                raw_offset=0, raw_size=0,
                                characteristics=characteristics))
    if not sections:
        sections = [Section(name=".image", va=0, vsize=len(image),
                            raw_offset=0, raw_size=0,
                            characteristics=SEC_CODE_RWX)]
    sections.sort(key=lambda section: section.va)
    nsections = len(sections)
    opt_size = 240 if bits == 64 else 224
    e_lfanew = 0x80
    table_offset = e_lfanew + 24 + opt_size
    header_end = table_offset + nsections * 40
    size_of_headers = align_up(max(header_end, 0x400), file_align)
    size_of_image = align_up(max(len(image),
                                 max(s.va + s.vsize for s in sections)),
                             section_align)
    entry_rva = meta.get("oep") or 0
    if entry_rva:
        entry_rva = entry_rva - base if entry_rva >= base else entry_rva
    if not entry_rva:
        for section in sections:
            if section.characteristics & SCN_MEM_EXECUTE:
                entry_rva = section.va
                break
        entry_rva = entry_rva or sections[0].va

    header = bytearray(size_of_headers)
    header[0:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, e_lfanew)
    header[e_lfanew:e_lfanew + 4] = b"PE\x00\x00"
    coff = e_lfanew + 4
    struct.pack_into("<HHIIIHH", header, coff, machine, nsections, 0, 0, 0,
                     opt_size, 0x0102)
    opt = coff + 20
    if bits == 64:
        struct.pack_into("<HBBIIIII", header, opt, 0x20B, 14, 0, 0, 0, 0,
                         entry_rva, sections[0].va)
        struct.pack_into("<Q", header, opt + 24, base)
        struct.pack_into("<II", header, opt + 32, section_align, file_align)
        struct.pack_into("<HHHHHH", header, opt + 40, 6, 0, 0, 0, 6, 0)
        struct.pack_into("<IIIIHH", header, opt + 52, 0,
                         size_of_image, size_of_headers, 0, 3, 0)
        struct.pack_into("<QQQQ", header, opt + 72, 0x100000, 0x1000,
                         0x100000, 0x1000)
        struct.pack_into("<I", header, opt + 108, 16)
    else:
        struct.pack_into("<HBBIIIIII", header, opt, 0x10B, 14, 0, 0, 0, 0,
                         entry_rva, sections[0].va, sections[0].va)
        struct.pack_into("<I", header, opt + 28, base)
        struct.pack_into("<II", header, opt + 32, section_align, file_align)
        struct.pack_into("<HHHHHH", header, opt + 40, 6, 0, 0, 0, 6, 0)
        struct.pack_into("<IIIIHH", header, opt + 52, 0,
                         size_of_image, size_of_headers, 0, 3, 0)
        struct.pack_into("<IIII", header, opt + 72, 0x100000, 0x1000,
                         0x100000, 0x1000)
        struct.pack_into("<I", header, opt + 92, 16)
    for index, section in enumerate(sections):
        name = (section.name.encode("latin-1", "replace") + b"\x00" * 8)[:8]
        struct.pack_into("<8sIIIIIIHHI", header, table_offset + index * 40,
                         name, section.vsize, section.va, 0, 0, 0, 0, 0, 0,
                         section.characteristics)
    pe = _parse_pe_bytes(bytes(header), workdir)
    if pe is None:
        notes.append("could not synthesise a PE header from the mapping")
        return None
    notes.append(
        f"dump had no usable MZ/PE header: synthesised {bits}-bit PE headers "
        f"with {len(sections)} section(s)")
    return pe


# ---------------------------------------------------------------------------
# rebuild
# ---------------------------------------------------------------------------
class _RebuildInput:
    """Adapter exposing a dump image through the ``UnpackResult`` interface
    :func:`revdec.unpack.pe_rebuild.rebuild` consumes."""

    def __init__(self, pe: PEImage, image: bytes, base: int,
                 fake_entries: Dict[int, ImportRef],
                 allocations: List[Dict[str, Any]], oep_va: int) -> None:
        self.pe = pe
        self.image = image
        self._base = base
        self.fake_entries = fake_entries
        self.allocations = allocations
        self.oep_va = oep_va
        self.regions: List[Any] = []

    def read_va(self, va: int, size: int) -> bytes:
        if size <= 0:
            return b""
        offset = va - self._base
        if 0 <= offset < len(self.image):
            chunk = self.image[offset:offset + size]
            if len(chunk) < size:
                chunk += b"\x00" * (size - len(chunk))
            return chunk
        for region in self.regions:
            if region.addr <= va < region.addr + region.size:
                relative = va - region.addr
                chunk = region.data[relative:relative + size]
                if len(chunk) < size:
                    chunk += b"\x00" * (size - len(chunk))
                return chunk
        return b"\x00" * size

    def region_at(self, va: int):
        for item in self.regions:
            if item.addr <= va < item.addr + item.size:
                return item
        return None


class _SimpleRegion:
    def __init__(self, addr: int, size: int, data: bytes) -> None:
        self.addr = addr
        self.size = size
        self.data = data


def _append_section(data: bytes, name: str, blob: bytes, characteristics: int,
                    workdir: str, notes: List[str]
                    ) -> Tuple[bytes, Optional[int], Optional[PEImage]]:
    """Append one section to a rebuilt PE, patching headers/SizeOfImage."""
    pe = _parse_pe_bytes(data, workdir)
    if pe is None or not pe.sections:
        notes.append(f"cannot append {name}: rebuilt PE unparsable")
        return data, None, None
    file_align = pe.file_alignment or 0x200
    section_align = pe.section_alignment or 0x1000
    header_pos = pe.section_table_offset + pe.nsections * 40
    if header_pos + 40 > pe.size_of_headers:
        notes.append(f"cannot append {name}: no room in the section table")
        return data, None, None
    va = align_up(max(pe.size_of_image, pe.max_section_end,
                      pe.size_of_headers), section_align)
    trimmed = _trim_zeros(blob, minimum=0x200)
    if not trimmed:
        trimmed = b"\x00" * min(len(blob), file_align) or b"\x00"
    raw_size = align_up(len(trimmed), file_align)
    out = bytearray(data)
    raw_offset = align_up(len(out), file_align)
    if raw_offset > len(out):
        out.extend(b"\x00" * (raw_offset - len(out)))
    out.extend(trimmed + b"\x00" * (raw_size - len(trimmed)))
    header_name = (name.encode("latin-1", "replace") + b"\x00" * 8)[:8]
    struct.pack_into("<8sIIIIIIHHI", out, header_pos, header_name,
                     max(len(blob), 1), va, raw_size, raw_offset, 0, 0, 0, 0,
                     characteristics)
    struct.pack_into("<H", out, pe.e_lfanew + 6, pe.nsections + 1)
    struct.pack_into("<I", out, pe.opt_offset + 56,
                     align_up(va + max(len(blob), 1), section_align))
    new_pe = _parse_pe_bytes(bytes(out), workdir)
    return bytes(out), va, new_pe


def _patch_import_dirs(data: bytes, import_dir: Tuple[int, int],
                       iat_dir: Optional[Tuple[int, int]], workdir: str
                       ) -> bytes:
    pe = _parse_pe_bytes(data, workdir)
    if pe is None:
        return data
    out = bytearray(data)
    dir_offset = pe.opt_offset + (112 if pe.bits == 64 else 96)
    if import_dir:
        struct.pack_into("<II", out, dir_offset + DIR_IMPORT * 8,
                         import_dir[0], import_dir[1])
        struct.pack_into("<II", out, dir_offset + DIR_BOUND_IMPORT * 8, 0, 0)
        struct.pack_into("<II", out, dir_offset + DIR_DELAY_IMPORT * 8, 0, 0)
    if iat_dir:
        struct.pack_into("<II", out, dir_offset + DIR_IAT * 8,
                         iat_dir[0], iat_dir[1])
    return bytes(out)


def _build_import_blob(imports: List[ImportRef], bits: int, new_rva: int
                       ) -> Tuple[bytes, Dict[str, Any]]:
    """Serialise descriptors + lib names + hint/name + INT + IAT arrays."""
    ptr = 8 if bits == 64 else 4
    ptr_format = "<Q" if bits == 64 else "<I"
    flag_bit = 1 << (ptr * 8 - 1)
    modules: "OrderedDict[str, List[Tuple[str, Optional[int]]]]" = \
        OrderedDict()
    seen: Dict[str, set] = {}
    for imp in imports:
        module = imp.module or "kernel32.dll"
        values = seen.setdefault(module, set())
        signature = (imp.name or "", imp.ordinal)
        if signature in values:
            continue
        values.add(signature)
        modules.setdefault(module, []).append(signature)
    module_names = list(modules.keys())
    desc_count = len(module_names) + 1
    blob = bytearray(desc_count * 20)
    name_off: Dict[str, int] = {}
    for module in module_names:
        name_off[module] = len(blob)
        blob.extend(module.encode("latin-1", "replace") + b"\x00")
    hint_off: Dict[Tuple[str, str, Optional[int]], int] = {}
    for module in module_names:
        for name, ordinal in modules[module]:
            if ordinal is not None and not name:
                continue
            hint_off[(module, name, ordinal)] = len(blob)
            blob.extend(struct.pack("<H", 0)
                        + name.encode("latin-1", "replace") + b"\x00")
            if len(blob) & 1:
                blob.append(0)
    null_ptr = b"\x00" * ptr
    int_off: Dict[str, int] = {}
    iat_off: Dict[str, int] = {}
    for module in module_names:
        int_off[module] = len(blob)
        blob.extend(null_ptr * (len(modules[module]) + 1))
    for module in module_names:
        iat_off[module] = len(blob)
        blob.extend(null_ptr * (len(modules[module]) + 1))
    for index, module in enumerate(module_names):
        struct.pack_into("<IIIII", blob, index * 20,
                         new_rva + int_off[module], 0, 0,
                         new_rva + name_off[module], new_rva + iat_off[module])
    struct.pack_into("<IIIII", blob, len(module_names) * 20, 0, 0, 0, 0, 0)

    def entry_value(module: str, name: str,
                    ordinal: Optional[int]) -> int:
        if ordinal is not None and not name:
            return flag_bit | (ordinal & 0xFFFF)
        return new_rva + hint_off[(module, name, ordinal)]

    for module in module_names:
        position = int_off[module]
        for name, ordinal in modules[module]:
            struct.pack_into(ptr_format, blob, position,
                             entry_value(module, name, ordinal))
            position += ptr
        position = iat_off[module]
        for name, ordinal in modules[module]:
            struct.pack_into(ptr_format, blob, position,
                             entry_value(module, name, ordinal))
            position += ptr
    total_iat = sum((len(modules[m]) + 1) * ptr for m in module_names)
    first_iat = new_rva + iat_off[module_names[0]] if module_names else new_rva
    slot_map: Dict[Tuple[str, str, Optional[int]], int] = {}
    for module in module_names:
        for index, (name, ordinal) in enumerate(modules[module]):
            slot_map[(module.lower(), name or "", ordinal)] = \
                new_rva + iat_off[module] + index * ptr
    info = {
        "modules": len(module_names), "functions":
            sum(len(v) for v in modules.values()),
        "import_dir": (new_rva, len(blob)),
        "iat_dir": (first_iat, total_iat),
        "slot_map": slot_map,
        "modules_detail": {module: [name or f"#{ordinal}"
                                    for name, ordinal in funcs]
                           for module, funcs in modules.items()},
    }
    return bytes(blob), info


def _fallback_import_rebuild(data: bytes, imports: List[ImportRef],
                             memory_imports: List[ImportRef], bits: int,
                             workdir: str, notes: List[str]) -> Dict[str, Any]:
    """Used when the dumped import table was wiped: build a fresh one."""
    if not imports:
        return {}
    pe = _parse_pe_bytes(data, workdir)
    if pe is None:
        return {}
    section_align = pe.section_alignment or 0x1000
    new_rva = align_up(max(pe.size_of_image, pe.max_section_end,
                           pe.size_of_headers), section_align)
    blob, info = _build_import_blob(imports, bits, new_rva)
    data, va, new_pe = _append_section(data, ".idat", blob, SEC_DATA_RW,
                                       workdir, notes)
    if va is None or new_pe is None:
        return {}
    data = _patch_import_dirs(data, info["import_dir"], info["iat_dir"],
                              workdir)
    rewritten = 0
    pe2 = _parse_pe_bytes(data, workdir)
    if pe2 is not None:
        out = bytearray(data)
        ptr = 8 if pe2.bits == 64 else 4
        for imp in memory_imports:
            if not imp.iat_rva:
                continue
            slot = info["slot_map"].get(
                (imp.module.lower(), imp.name or "", imp.ordinal))
            if slot is None:
                continue
            offset = pe2.rva_to_offset(imp.iat_rva)
            if offset is None:
                continue
            if _write_ptr(out, offset, slot, ptr):
                rewritten += 1
        data = bytes(out)
    info["rewritten"] = rewritten
    notes.append(
        f"rebuilt import directory from external metadata: "
        f"{info['modules']} module(s), {info['functions']} function(s), "
        f"{rewritten} IAT pointer(s) re-pointed")
    return {"data": data, "info": info}


def _extra_section_blocks(extras: List[Dict[str, Any]], base: int,
                          span: int) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for index, item in enumerate(extras or []):
        addr = item.get("addr") or 0
        if base and base <= addr < base + span:
            continue
        blob = item.get("blob") or b""
        if not blob:
            continue
        name = item.get("name") or ".extra"
        if not name.startswith("."):
            name = "." + name
        if index:
            name = f"{name[:6]}_{index}"
        out.append({"name": name[:8], "blob": blob,
                    "characteristics": item.get("characteristics", SEC_DATA_RW),
                    "addr": addr})
    return out


def _repoint_iat_pointers(data: bytes, memory_imports: List[ImportRef],
                          workdir: str) -> Tuple[bytes, int]:
    """Rewrite the *original* IAT slots (dumped image) to the new IAT table.

    ``pe_rebuild.rebuild`` builds a fresh import directory but assembles the
    file from section snapshots taken before its pointer-rewrite pass, so the
    old in-image IAT slots must be re-pointed here once the new table exists.
    """
    if not data or not memory_imports:
        return data, 0
    pe = _parse_pe_bytes(data, workdir)
    if pe is None:
        return data, 0
    ptr = 8 if pe.bits == 64 else 4
    flag_bit = 1 << (ptr * 8 - 1)
    mask = flag_bit - 1
    import_rva, _import_size = pe.dir(DIR_IMPORT)
    if not import_rva:
        return data, 0
    slot_map: Dict[Tuple[str, str, Optional[int]], int] = {}
    position = pe.rva_to_offset(import_rva)
    if position is None:
        return data, 0
    seen = 0
    while position + 20 <= len(pe.data) and seen < 512:
        try:
            oft, _ts, _fwd, name_rva, ft = struct.unpack_from(
                "<IIIII", pe.data, position)
        except struct.error:
            break
        if not (oft or name_rva or ft):
            break
        module = pe._read_cstr_rva(name_rva, 260)  # noqa: SLF001
        int_rva = oft or ft
        if int_rva and ft:
            for index in range(4096):
                offset = pe.rva_to_offset(int_rva + index * ptr)
                if offset is None or offset + ptr > len(pe.data):
                    break
                value = struct.unpack_from(
                    "<Q" if ptr == 8 else "<I", pe.data, offset)[0]
                if value == 0:
                    break
                if value & flag_bit:
                    key = (module.lower(), "", value & 0xFFFF)
                else:
                    name = pe._read_cstr_rva((value & mask) + 2, 260)  # noqa: SLF001
                    key = (module.lower(), name, None)
                slot_map.setdefault(key, ft + index * ptr)
        position += 20
        seen += 1
    if not slot_map:
        return data, 0
    out = bytearray(data)
    rewritten = 0
    for imp in memory_imports:
        if not imp.iat_rva:
            continue
        key = (imp.module.lower(), imp.name or "", imp.ordinal)
        slot = slot_map.get(key)
        if slot is None:
            continue
        offset = pe.rva_to_offset(imp.iat_rva)
        if offset is None:
            continue
        if _write_ptr(out, offset, slot, ptr):
            rewritten += 1
    return bytes(out), rewritten


def _inspect_imports(path: str) -> Dict[str, Any]:
    pe = PEImage(path)
    ptr = 8 if pe.bits == 64 else 4
    flag_bit = 1 << (ptr * 8 - 1)
    modules: "OrderedDict[str, int]" = OrderedDict()
    total = 0
    valid = 0
    sample: List[Dict[str, Any]] = []
    image_module_names = []
    import_rva, import_size = pe.dir(DIR_IMPORT)
    for imp in pe.imports:
        modules[imp.module] = modules.get(imp.module, 0) + 1
        total += 1
        if len(sample) < 12:
            sample.append({"module": imp.module,
                           "function": imp.name or f"#{imp.ordinal}",
                           "iat_rva": _hex(imp.iat_rva)})
        if imp.iat_rva:
            offset = pe.rva_to_offset(imp.iat_rva)
            if offset is not None and offset + ptr <= len(pe.data):
                value = struct.unpack_from(
                    "<Q" if ptr == 8 else "<I", pe.data, offset)[0]
                if value & flag_bit:
                    valid += 1
                elif 0 < value < pe.size_of_image:
                    valid += 1
    return {
        "modules": len(modules), "functions": total,
        "iat_pointers_valid": valid,
        "sections": [section.name for section in pe.sections],
        "import_dir": _hex(import_rva), "import_dir_size": import_size,
        "sample": sample, "module_names": list(modules.keys())[:48],
        "image_module_names": image_module_names,
    }


def _validate(path: str) -> Dict[str, Any]:
    info: Dict[str, Any] = {"ok": False, "error": "", "pefile_ok": False,
                            "lief_ok": False, "sections": [],
                            "entrypoint": None, "size": _safe_size(path)}
    try:
        pefile_info = pe_rebuild.validate_pe(path)
    except Exception as exc:                       # pragma: no cover - safety
        pefile_info = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    info["pefile_ok"] = bool(pefile_info.get("ok"))
    info["sections"] = [str(item[0]) for item in
                        (pefile_info.get("sections") or [])][:32]
    info["entrypoint"] = pefile_info.get("entrypoint")
    if not pefile_info.get("ok"):
        info["error"] = str(pefile_info.get("error") or "pefile could not parse")
    try:
        import lief  # type: ignore
        binary = lief.parse(path)
        info["lief_ok"] = binary is not None
        if binary is None:
            info["error"] = info["error"] or "LIEF could not parse"
    except Exception as exc:
        info["lief_error"] = f"{type(exc).__name__}: {exc}"
    info["ok"] = bool(info["pefile_ok"] or info["lief_ok"])
    if info["ok"]:
        info["error"] = ""
    return info


def _confidence(layout: str, header_source: str, oep_source: str,
                validation_ok: bool, iat_functions: int, truncated: bool
                ) -> float:
    score = 0.50
    if header_source == "dump":
        score += 0.15
    else:
        score -= 0.20
    if layout == "va":
        score += 0.05
    elif layout == "file":
        score += 0.03
    if oep_source == "metadata":
        score += 0.10
    elif oep_source in ("header", "first-exec-section"):
        score += 0.03
    if validation_ok:
        score += 0.12
    else:
        score -= 0.15
    if iat_functions:
        score += min(0.08, 0.01 + iat_functions * 0.002)
    if truncated:
        score -= 0.10
    return round(max(0.05, min(0.98, score)), 2)


# ---------------------------------------------------------------------------
# child analysis
# ---------------------------------------------------------------------------
def _child_options(opts: Any, outdir: str) -> Any:
    from dataclasses import replace
    from .backends.base import Options
    if opts is None:
        return Options(decompile="r2", max_functions=10, unpack=False,
                       extract=False, timeout=120.0, outdir=outdir)
    changes: Dict[str, Any] = {
        "decompile": ("r2" if opts.decompile in ("auto", "") else
                      opts.decompile),
        "max_functions": min(int(opts.max_functions or 10), 10),
        "unpack": False,
        "extract": False,
    }
    try:
        return replace(opts, **changes)
    except Exception:                              # pragma: no cover - safety
        return Options(decompile="r2", max_functions=10, unpack=False,
                       extract=False, timeout=120.0, outdir=outdir)


def _analyze_child(rebuilt_path: str, outdir: str, opts: Any, tc: Any,
                   ctx: Any, parent: str) -> Any:
    if ctx is not None:
        try:
            return ctx.analyze_child(rebuilt_path)
        except Exception:
            return None
    try:
        from .pipeline import analyze
        from .tools import Toolchain
        child_out = os.path.join(outdir, "children",
                                 "01-" + os.path.basename(rebuilt_path))
        toolchain = tc or Toolchain()
        return analyze(rebuilt_path, child_out, _child_options(opts, child_out),
                       tc=toolchain, depth=1, parent=parent)
    except Exception:
        return None


def _child_summary(child: Any, report_path: str) -> Dict[str, Any]:
    if child is None:
        return {"analyzed": False, "functions": 0, "report_path": ""}
    functions = getattr(child, "functions", []) or []
    decompiled = sum(1 for function in functions
                     if getattr(function, "decompiled", None)
                     or getattr(function, "pseudocode", None)
                     or getattr(function, "code", None))
    return {
        "analyzed": True,
        "format": getattr(child, "format", ""),
        "bits": getattr(child, "bits", 0),
        "functions": len(functions),
        "functions_with_code": decompiled,
        "imports": len(getattr(child, "imports", []) or []),
        "decompile": getattr(child, "tool_results", {}).get(
            "decompile_engine", "") if isinstance(
            getattr(child, "tool_results", None), dict) else "",
        "elapsed": round(float(getattr(child, "elapsed", 0.0) or 0.0), 2),
        "report_path": report_path,
    }


# ---------------------------------------------------------------------------
# public entry point
# ---------------------------------------------------------------------------
def ingest(path: str, outdir: str, opts: Any = None, tc: Any = None,
           ctx: Any = None) -> Dict[str, Any]:
    """Import a dynamic memory dump and rebuild an analysable PE.

    Parameters
    ----------
    path:
        Dump file or dump directory (revdec intermediate, PE-sieve output,
        Scylla ``dump`` + ``.map``/import text, or a raw memory image).
    outdir:
        Output directory; artifacts and the rebuilt PE are written below it
        (``ctx.workdir``/``ctx.save_bytes`` are used when ``ctx`` is given).
    opts, tc, ctx:
        Optional pipeline ``Options`` / ``Toolchain`` / backend ``Context``.
        With ``ctx`` the rebuilt PE is recursed through
        :meth:`Context.analyze_child`, exactly like other container backends.

    Returns
    -------
    dict
        ``tool_results["dump_import"]`` payload.  JSON-safe except for the
        in-process ``child_report`` key (a :class:`revdec.model.Report`); pop
        it and append it to ``report.children``, or use
        :func:`public_result` for a stripped copy.
    """
    started = time.time()
    os.makedirs(outdir, exist_ok=True)
    result: Dict[str, Any] = {
        "format": "", "input_paths": [], "image_base": None, "bits": 0,
        "regions": [], "layout": "", "dump_size": 0, "truncated": False,
        "rebuilt_path": "", "rebuilt_size": 0, "entry": {},
        "sections": [], "rva_map": {}, "iat": {"modules": 0, "functions": 0,
                                               "recovered": False},
        "validation": {"ok": False, "error": "not attempted", "sections": [],
                       "entrypoint": None},
        "confidence": 0.0, "partial": True, "notes": [], "warnings": [],
        "artifacts": [], "findings": [], "child_analysis": {"analyzed": False},
        "child_report": None, "elapsed": 0.0,
    }
    det = detect(path)
    if det is None:
        result["notes"].append("input is not a recognised memory-dump format")
        result["findings"].append({
            "level": "risk", "title": "无法识别的转储输入",
            "detail": f"{path} 既不是带映射描述的 raw dump，也不是 "
                      f"PE-sieve / Scylla 目录"})
        result["elapsed"] = round(time.time() - started, 2)
        return result
    result["format"] = det["format"]
    result["input_paths"] = list(det.get("input_paths") or [path])

    if ctx is not None:
        workdir = ctx.workdir("dump-import")
    else:
        workdir = os.path.join(outdir, "intermediate", "00-dump-import")
        os.makedirs(workdir, exist_ok=True)

    try:
        meta = _load_meta(det, workdir)
        meta["_extra_path"] = det.get("extra_path") or ""
        assembled = _assemble_image(_read_file(det.get("dump_path") or "",
                                               MAX_DUMP_BYTES), meta, workdir,
                                    det.get("format") or "")
        result["notes"].extend(meta.get("notes") or [])
        result["notes"].extend(assembled.get("notes") or [])
        result["layout"] = assembled["layout"]
        result["image_base"] = _hex(assembled["base"])
        result["bits"] = meta.get("bits") or 0
        result["dump_size"] = _safe_size(det.get("dump_path") or "")
        if assembled.get("truncated"):
            result["truncated"] = True
        dump_path = det.get("dump_path") or ""
        result["regions"] = _region_summary(meta, assembled, dump_path)
        data, rebuild_info = _rebuild(assembled, meta, det, workdir,
                                      result["notes"])
        if data is None:
            result["notes"].append(rebuild_info.get("error") or
                                   "PE rebuild failed")
            result["findings"].append({
                "level": "risk", "title": "内存转储重建 PE 失败",
                "detail": "; ".join(result["notes"][-3:])[:400]})
            result["elapsed"] = round(time.time() - started, 2)
            return result

        # ---- persist artifacts --------------------------------------------
        base_name = safe_name(os.path.splitext(
            os.path.basename(dump_path or path.rstrip("/"))) [0] or "dump")
        rebuilt_name = f"{base_name}.rebuilt.exe"
        rebuilt_path = _write_artifact(ctx, outdir, "artifacts", rebuilt_name,
                                       data)
        result["rebuilt_path"] = rebuilt_path
        result["rebuilt_size"] = len(data)
        result["entry"] = rebuild_info["entry"]
        result["sections"] = rebuild_info["sections"]
        result["rva_map"] = rebuild_info["rva_map"]
        result["iat"] = rebuild_info["iat"]
        result["artifacts"].append({"kind": "rebuilt_pe",
                                    "path": rebuilt_path,
                                    "detail": "reconstructed PE"})
        map_dump = {
            "format": det["format"], "layout": assembled["layout"],
            "image_base": _hex(assembled["base"]),
            "entry": rebuild_info["entry"],
            "regions": result["regions"], "sections": result["sections"],
            "iat": {key: value for key, value in result["iat"].items()
                    if key not in ("sample", "modules_detail")},
            "notes": result["notes"],
        }
        map_path = _write_artifact(
            ctx, outdir, "artifacts",
            f"{base_name}.dump-import-map.json",
            json.dumps(map_dump, ensure_ascii=False, indent=2).encode("utf-8"))
        result["artifacts"].append({"kind": "dump_map", "path": map_path,
                                    "detail": "normalised mapping/layout"})

        # ---- validation ----------------------------------------------------
        result["validation"] = _validate(rebuilt_path)
        result["confidence"] = _confidence(
            assembled["layout"], rebuild_info["header_source"],
            rebuild_info["entry"].get("source", ""),
            bool(result["validation"]["ok"]), result["iat"].get("functions", 0),
            bool(result["truncated"]))
        result["partial"] = _is_partial(result, rebuild_info)

        # ---- child analysis / decompilation -------------------------------
        child = _analyze_child(rebuilt_path, outdir, opts, tc, ctx, path)
        child_report_path = ""
        if child is not None:
            child_report_path = os.path.join(workdir, "child-report.json")
            try:
                with open(child_report_path, "w", encoding="utf-8") as fh:
                    json.dump(child.to_dict(), fh, ensure_ascii=False,
                              default=str)
            except Exception:
                child_report_path = ""
        result["child_report"] = child
        result["child_analysis"] = _child_summary(child, child_report_path)
        if child is not None:
            result["artifacts"].append({"kind": "child_report",
                                        "path": child_report_path,
                                        "detail": "decompiled rebuilt PE"})

        # ---- findings ------------------------------------------------------
        result["findings"].extend(_findings(det, result, rebuild_info))
        if result["child_analysis"].get("functions"):
            result["findings"].append({
                "level": "info", "title": "转储重建镜像已自动反编译",
                "detail": f"子分析得到 "
                          f"{result['child_analysis']['functions']} 个函数 "
                          f"(r2/ghidra), 输出 "
                          f"{os.path.basename(child_report_path or '-')}"})
    except Exception as exc:                    # never raise to the pipeline
        import traceback
        result["notes"].append(f"internal error: {type(exc).__name__}: {exc}")
        result["warnings"].append(traceback.format_exc()[-1200:])
    seen_notes = set()
    unique_notes = []
    for note in result["notes"]:
        if note in seen_notes:
            continue
        seen_notes.add(note)
        unique_notes.append(note)
    result["notes"] = unique_notes
    result["elapsed"] = round(time.time() - started, 2)
    return result


def _region_summary(meta: Dict[str, Any], assembled: Dict[str, Any],
                    dump_path: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for region in (meta.get("regions") or [])[:64]:
        out.append({
            "addr": _hex(region["addr"]), "size": region["size"],
            "perms": region.get("perms", ""),
            "origin": region.get("origin", ""),
            "written": bool(region.get("written")),
            "in_image": bool(assembled.get("base") and
                             assembled.get("base") <= region["addr"]
                             < assembled.get("base") + assembled.get("span", 0)),
        })
    for region in _dedupe_regions(list(meta.get("extra") or []))[:16]:
        out.append({
            "addr": _hex(region["addr"]), "size": region["size"],
            "perms": region.get("perms", ""),
            "origin": region.get("origin", "") or "extra_memory",
            "written": bool(region.get("written")), "in_image": False,
            "extra": True,
        })
    return out


def _rebuild(assembled: Dict[str, Any], meta: Dict[str, Any],
             det: Dict[str, Any], workdir: str, notes: List[str]
             ) -> Tuple[Optional[bytes], Dict[str, Any]]:
    image = assembled.get("image") or b""
    base = assembled.get("base") or 0
    if not image or not base:
        return None, {"error": "empty image or unknown base"}
    pe = _parse_pe_bytes(image, workdir)
    header_source = "dump"
    if pe is None:
        pe = _synthesize_pe(image, meta, base, workdir, notes)
        header_source = "synthesized"
        if pe is None:
            return None, {"error": "no usable PE header in the dump image"}
    meta["image_base"] = base
    if pe.image_base != base:
        notes.append(
            f"dump is mapped at {hex(base)} but the PE header says "
            f"{hex(pe.image_base)} (relocated/ASLR dump): RVAs preserved")
        pe.image_base = base
    if not meta.get("bits"):
        meta["bits"] = pe.bits

    memory_imports = _memory_imports(image, pe, notes)
    ext = meta.get("imports") or OrderedDict()
    combined, import_source = _merge_import_lists(
        memory_imports, ext, meta.get("imports_source") or "")
    if ext:
        import_source = meta.get("imports_source") or "external"
    oep_va, oep_source = _pick_oep(meta, pe, base)
    if not oep_va:
        oep_va = base + (pe.entry_rva or 0)
        oep_source = "header" if pe.entry_rva else "none"
    fake_entries: Dict[int, ImportRef] = {}
    if import_source in ("scylla", "pesieve", "external", "json"):
        fake_entries = _harvest_fake_entries(image, base, memory_imports,
                                             pe.bits)
        if not fake_entries and meta.get("iat_start"):
            fake_entries = _fabricate_from_iat(
                image, base, combined, meta["iat_start"],
                meta.get("iat_size") or 0, pe.bits)
        if fake_entries:
            notes.append(
                f"derived {len(fake_entries)} runtime import address(es) to "
                f"rebuild the IAT")
    pe.imports = combined
    allocations = [{"addr": item["addr"], "size": item["size"]}
                   for item in meta.get("extra") or []]
    adapter = _RebuildInput(pe=pe, image=image, base=base,
                            fake_entries=fake_entries,
                            allocations=allocations, oep_va=oep_va)
    adapter.regions = [
        _SimpleRegion(item.get("addr") or 0, len(item.get("blob") or b""),
                      item.get("blob") or b"")
        for item in assembled.get("extras") or []]
    try:
        rebuild_result = pe_rebuild.rebuild(adapter)
    except Exception as exc:
        return None, {"error": f"pe_rebuild failed: {type(exc).__name__}: {exc}"}
    if not rebuild_result.data:
        return None, {"error": "pe_rebuild produced no data"}
    data = rebuild_result.data
    for note in rebuild_result.notes:
        # pe_rebuild's note counts rewrites that its section snapshot drops;
        # the effective IAT re-point count is reported in result["iat"].
        if str(note).startswith("rebuilt import directory:"):
            continue
        notes.append(note)
    sections = [dict(item) for item in rebuild_result.sections]

    # ---- append extra memory (heap / allocations / stack) ----------------
    extras = _extra_section_blocks(assembled.get("extras") or [], base,
                                   assembled.get("span") or 0)
    extra_sections = []
    for item in extras:
        data, va, _new_pe = _append_section(
            data, item["name"], item["blob"], item["characteristics"],
            workdir, notes)
        if va is not None:
            extra_sections.append({"name": name_of(item), "va": va,
                                   "vsize": len(item["blob"])})
    if extra_sections:
        notes.append(f"appended {len(extra_sections)} extra-memory section(s)")
    sections.extend({key: value for key, value in entry.items()
                     if key in ("name", "va", "vsize", "raw_size")}
                    for entry in extra_sections)

    # ---- fresh import directory if pe_rebuild did not create one ---------
    idat_built = any(str(section.get("name", "")).strip("\x00") == ".idat"
                     for section in rebuild_result.sections)
    fallback_rewritten = 0
    if combined and not idat_built:
        fallback = _fallback_import_rebuild(
            data, combined, memory_imports, pe.bits, workdir, notes)
        if fallback:
            data = fallback["data"]
            pe_after = _parse_pe_bytes(data, workdir)
            if pe_after is not None and pe_after.sections:
                sections = [{"name": section.name, "va": section.va,
                             "vsize": max(section.vsize, section.raw_size),
                             "raw_size": section.raw_size}
                            for section in pe_after.sections]
            idat_built = True
            fallback_rewritten = int(fallback["info"].get("rewritten") or 0)
            import_source = import_source + "+rebuilt"
    # re-append extras lost by the fallback rewrite (fallback keeps sections)
    _ = extra_sections

    # ---- make the *original* IAT slots point at the freshly built table ----
    if idat_built and memory_imports and not fallback_rewritten:
        data, repointed = _repoint_iat_pointers(data, memory_imports, workdir)
        fallback_rewritten += repointed
        if repointed:
            notes.append(f"re-pointed {repointed} original IAT slot(s) at the "
                         f"new import table")

    # refresh the section inventory from the final bytes (after extras/imports)
    final_pe = _parse_pe_bytes(data, workdir)
    if final_pe is not None and final_pe.sections:
        sections = [{"name": section.name, "va": section.va,
                     "vsize": max(section.vsize, section.raw_size),
                     "raw_size": section.raw_size}
                    for section in final_pe.sections]
    import_info = _inspect_imports_path(data, workdir)
    entry_rva = rebuild_result.entry_rva
    entry_va = base + entry_rva if entry_rva else 0
    iat_info = {
        "modules": import_info["modules"],
        "functions": import_info["functions"],
        "recovered": bool(import_info["functions"]),
        "source": import_source,
        "rebuilt_directory": bool(idat_built),
        "iat_pointers_valid": import_info["iat_pointers_valid"],
        "pointers_rewritten": (rebuild_result.pointers_rewritten
                               + fallback_rewritten),
        "sample": import_info["sample"],
    }
    rva_map = {
        "image_base": _hex(base),
        "layout": assembled.get("layout"),
        "sections": [{"name": item.get("name"), "rva": _hex(item.get("va")),
                      "vsize": item.get("vsize"),
                      "raw_size": item.get("raw_size")}
                     for item in sections],
        "iat": {"import_dir": import_info.get("import_dir"),
                "import_dir_size": import_info.get("import_dir_size")},
        "entry": {"va": _hex(entry_va), "rva": _hex(entry_rva),
                  "source": oep_source},
    }
    return data, {
        "header_source": header_source, "sections": sections,
        "entry": {"va": _hex(entry_va), "rva": _hex(entry_rva),
                  "source": oep_source,
                  "raw_va": _hex(oep_va)},
        "iat": iat_info, "rva_map": rva_map,
        "layout": assembled.get("layout"),
    }


def name_of(item: Dict[str, Any]) -> str:
    return item.get("name") or ".extra"


def _inspect_imports_path(data: bytes, workdir: str) -> Dict[str, Any]:
    """Parse imports straight out of the rebuilt bytes (no temp leak)."""
    path = ""
    try:
        os.makedirs(workdir, exist_ok=True)
        fd, path = tempfile.mkstemp(prefix="revdec-rebuilt-", suffix=".exe",
                                    dir=workdir)
        os.close(fd)
        with open(path, "wb") as fh:
            fh.write(data)
        return _inspect_imports(path)
    except Exception:
        return {"modules": 0, "functions": 0, "iat_pointers_valid": 0,
                "sections": [], "import_dir": None, "import_dir_size": 0,
                "sample": [], "module_names": [], "image_module_names": []}
    finally:
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass


def _write_artifact(ctx: Any, outdir: str, subdir: str, name: str,
                    data: bytes) -> str:
    if ctx is not None:
        try:
            return ctx.save_bytes(name, data, kind="dump-import")
        except Exception:
            pass
    directory = os.path.join(outdir, subdir)
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, name)
    with open(path, "wb") as fh:
        fh.write(data)
    return path


def _is_partial(result: Dict[str, Any],
                rebuild_info: Dict[str, Any]) -> bool:
    if not result.get("validation", {}).get("ok"):
        return True
    if rebuild_info.get("header_source") != "dump":
        return True
    if result.get("truncated"):
        return True
    iat = result.get("iat") or {}
    entry = (result.get("entry") or {}).get("source", "")
    if iat.get("source") == "none" and entry in ("header", "none",
                                                 "first-exec-section"):
        return True
    return False


def _findings(det: Dict[str, Any], result: Dict[str, Any],
              rebuild_info: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    base = result.get("image_base") or "?"
    findings.append({
        "level": "info", "title": f"动态内存转储导入（{det['format']}）",
        "detail": f"layout={result.get('layout')} image_base={base} "
                  f"regions={len(result.get('regions') or [])} "
                  f"dump={human_size(result.get('dump_size') or 0)} "
                  f"-> {os.path.basename(result.get('rebuilt_path') or '-')} "
                  f"({human_size(result.get('rebuilt_size') or 0)})",
    })
    validation = result.get("validation") or {}
    if validation.get("ok"):
        findings.append({
            "level": "info", "title": "重建 PE 可被静态解析",
            "detail": f"pefile/lief ok, sections={len(validation.get('sections') or [])}, "
                      f"entry={validation.get('entrypoint')}, "
                      f"confidence={result.get('confidence')}",
        })
    else:
        findings.append({
            "level": "notice", "title": "重建 PE 解析校验失败（partial）",
            "detail": str(validation.get("error") or "")[:300] or
                      "pefile/LIEF 均无法解析重建产物",
        })
    iat = result.get("iat") or {}
    if iat.get("recovered"):
        findings.append({
            "level": "notice", "title": "导入表已恢复/重建",
            "detail": f"{iat.get('modules')} 个模块 / {iat.get('functions')} "
                      f"个函数 (source={iat.get('source')}, "
                      f"IAT 指针有效={iat.get('iat_pointers_valid')}, "
                      f"新导入目录={iat.get('rebuilt_directory')})",
        })
    else:
        findings.append({
            "level": "notice", "title": "未恢复导入表",
            "detail": "转储中没有可用的导入描述，且未提供 Scylla/PE-sieve "
                      "导入文本；保留原表或标记 partial",
        })
    if result.get("partial"):
        findings.append({
            "level": "notice", "title": "转储重建为部分成功（partial）",
            "detail": f"OEP 来源={rebuild_info.get('entry', {}).get('source')}"
                      f"，头来源={rebuild_info.get('header_source')}，"
                      f"truncated={result.get('truncated')}；"
                      f"重建镜像仍可用于静态分析但入口/导入可能不完整",
        })
    return findings


def public_result(result: Dict[str, Any]) -> Dict[str, Any]:
    """JSON-safe copy of :func:`ingest` output (drops ``child_report``)."""
    if not isinstance(result, dict):
        return {}
    clean = {key: value for key, value in result.items()
             if key not in ("child_report",)}
    return clean
