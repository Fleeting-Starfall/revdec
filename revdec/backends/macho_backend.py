"""Mach-O enrichment backend (macholib + raw signature parsing).

Handles both thin and fat/universal Mach-O.  LIEF already parsed one slice;
this backend documents the container and adds the Mach-O specific security
surface:

* load-command summary, segments (``__TEXT``/``__DATA``) and rpaths
* dylibs, platform / minimum-version, UUID, PIE flag
* ``LC_CODE_SIGNATURE``: parses the embedded SuperBlob, extracts the
  entitlements plist (``CSMAGIC_EMBEDDED_ENTITLEMENTS``) and the CodeDirectory
  flags (hardened runtime), and reports unsigned binaries
* optional ObjC class names (cheap symbol scan, ``otool -ov`` as a fallback)

``macholib`` is the primary parser; if it is missing or fails, a compact raw
Mach-O header/command reader plus ``otool`` keeps the backend useful.
"""
from __future__ import annotations

import plistlib
import platform
import re
import struct
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ..model import Export, Import, Report, Section, Symbol
from .base import STAGE_FORMAT, Backend, Context

try:  # pragma: no cover - import guard
    from macholib import mach_o  # type: ignore
    from macholib.MachO import MachO  # type: ignore

    _MACHOLIB_OK = True
    _MACHOLIB_ERROR = ""
except Exception as exc:  # pragma: no cover
    mach_o = None  # type: ignore
    MachO = None  # type: ignore
    _MACHOLIB_OK = False
    _MACHOLIB_ERROR = f"{type(exc).__name__}: {exc}"

NAME = "macho"
FAT_MAGICS = {0xCAFEBABE, 0xBEBAFECA, 0xCAFEBABF, 0xBFBAFECA}
MH_MAGICS = {0xFEEDFACE, 0xFEEDFACF, 0xCEFAEDFE, 0xCFFAEDFE}
LC_CODE_SIGNATURE = 0x1D
LC_SEGMENT = 0x1
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_LOAD_DYLIB = 0xC
LC_RPATH = 0x8000001C
LC_BUILD_VERSION = 0x32
LC_MAIN = 0x80000028
LC_UNIXTHREAD = 0x5
LC_UUID = 0x1B
LC_VERSION_MIN_MACOSX = 0x24
LC_VERSION_MIN_IPHONEOS = 0x25
LC_VERSION_MIN_TVOS = 0x2F
LC_VERSION_MIN_WATCHOS = 0x30
LC_FUNCTION_STARTS = 0x26
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
CSMAGIC_EMBEDDED_DER_ENTITLEMENTS = 0xFADE7172
CSMAGIC_BLOBWRAPPER = 0xFADE0B01
CS_RUNTIME = 0x10000
CS_GET_TASK_ALLOW = 0x1
MH_PIE = 0x200000
MH_NO_HEAP_EXECUTION = 0x1000000
MAX_SYMBOLS = 5000
MAX_SECTIONS = 256
MAX_DYLIBS = 512

CPU_NAMES = {
    7: "x86", 0x01000007: "x86_64", 12: "arm", 0x0100000C: "arm64",
    0x0200000C: "arm64_32", 18: "ppc", 0x01000012: "ppc64",
}
FILETYPE_NAMES = {
    1: "object", 2: "execute", 3: "fvmlib", 4: "core", 5: "preload",
    6: "dylib", 7: "dylinker", 8: "bundle", 9: "dylib_stub", 10: "dsym",
    11: "kext_bundle",
}
PLATFORM_NAMES = {
    1: "macos", 2: "ios", 3: "tvos", 4: "watchos", 5: "bridgeos",
    6: "maccatalyst", 7: "ios-simulator", 8: "tvos-simulator",
    9: "watchos-simulator", 10: "driverkit", 11: "visionos",
}
MH_FLAGS = (
    (0x1, "NOUNDEFS"), (0x2, "INCRLINK"), (0x4, "DYLDLINK"),
    (0x8, "BINDATLOAD"), (0x10, "PREBOUND"), (0x20, "SPLIT_SEGS"),
    (0x40, "LAZY_INIT"), (0x80, "TWOLEVEL"), (0x100, "FORCE_FLAT"),
    (0x200, "NOMULTIDEFS"), (0x400, "NOFIXPREBINDING"), (0x800, "PREBINDABLE"),
    (0x1000, "ALLMODSBOUND"), (0x2000, "SUBSECTIONS_VIA_SYMBOLS"),
    (0x4000, "CANONICAL"), (0x8000, "WEAK_DEFINES"), (0x10000, "BINDS_TO_WEAK"),
    (0x20000, "ALLOW_STACK_EXECUTION"), (0x40000, "ROOT_SAFE"),
    (0x80000, "SETUID_SAFE"), (0x100000, "NO_REEXPORTED_DYLIBS"),
    (0x200000, "PIE"), (0x400000, "DEAD_STRIPPABLE_DYLIB"),
    (0x800000, "HAS_TLV_DESCRIPTORS"), (0x1000000, "NO_HEAP_EXECUTION"),
    (0x2000000, "APP_EXTENSION_SAFE"), (0x8000000, "NLIST_OUTOFSYNC_WITH_DYLDINFO"),
    (0x40000000, "SIM_SUPPORT"),
)
SECTION_FLAG_BITS = (
    (0x80000000, "PURE_INSTRUCTIONS"), (0x40000000, "NO_TOC"),
    (0x20000000, "STRIP_STATIC_SYMS"), (0x10000000, "NO_DEAD_STRIP"),
    (0x08000000, "LIVE_SUPPORT"), (0x04000000, "SELF_MODIFYING_CODE"),
    (0x02000000, "DEBUG_INFO"), (0x00000400, "SOME_INSTRUCTIONS"),
    (0x00000200, "EXT_RELOC"), (0x00000100, "LOC_RELOC"),
)
SECTION_TYPE = {1: "S_ZEROFILL", 2: "S_CSTRING_LITERALS", 3: "S_4BYTE_LITERALS",
                4: "S_8BYTE_LITERALS", 5: "S_LITERAL_POINTERS",
                6: "S_NON_LAZY_SYMBOL_POINTERS", 7: "S_LAZY_SYMBOL_POINTERS",
                8: "S_SYMBOL_STUBS", 9: "S_MOD_INIT_FUNC_POINTERS",
                10: "S_MOD_TERM_FUNC_POINTERS", 11: "S_COALESCED",
                12: "S_GB_ZEROFILL", 13: "S_INTERPOSING", 14: "S_16BYTE_LITERALS",
                15: "S_DTRACE_DOF", 16: "S_LAZY_DYLIB_SYMBOL_POINTERS",
                17: "S_THREAD_LOCAL_REGULAR", 18: "S_THREAD_LOCAL_ZEROFILL",
                19: "S_THREAD_LOCAL_VARIABLES", 20: "S_THREAD_LOCAL_VARIABLE_POINTERS",
                21: "S_THREAD_LOCAL_INIT_FUNCTION_POINTERS"}


# --------------------------------------------------------------------- helpers
def _get(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    try:
        return getattr(obj, name, default)
    except Exception:
        return default


def _decode(raw: Any) -> str:
    if raw is None:
        return ""
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw).split(b"\x00", 1)[0].decode("utf-8", "replace")
    return str(raw).split("\x00", 1)[0]


def _jsonable(value: Any, depth: int = 0) -> Any:
    if depth > 6:
        return str(value)
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    if isinstance(value, dict):
        return {str(k): _jsonable(v, depth + 1) for k, v in list(value.items())[:64]}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v, depth + 1) for v in list(value)[:64]]
    return str(value)


def _version_from_nibble(value: Any) -> str:
    try:
        value = int(value)
    except (TypeError, ValueError):
        return str(value)
    return f"{(value >> 16) & 0xFFFF}.{(value >> 8) & 0xFF}.{value & 0xFF}"


def _version_tuple(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        return ".".join(str(v) for v in value[:3])
    return _version_from_nibble(value)


def _arch_of(cpu: Any) -> str:
    try:
        return CPU_NAMES.get(int(cpu) & 0xFFFFFFFF, f"cpu-{int(cpu):x}")
    except (TypeError, ValueError):
        return ""


def _flags_names(flags: int) -> List[str]:
    return [label for bit, label in MH_FLAGS if int(flags or 0) & bit]


def _flag_names(raw: int) -> List[str]:
    names = [label for bit, label in SECTION_FLAG_BITS if raw & bit]
    section_type = SECTION_TYPE.get(raw & 0xFF)
    if section_type:
        names.append(section_type)
    return names


def _add_library(rep: Report, name: str) -> None:
    name = (name or "").strip()
    if not name:
        return
    lowered = {lib.lower() for lib in rep.libraries}
    if name.lower() not in lowered:
        rep.libraries.append(name)


def _fat_magic(head: bytes) -> Optional[int]:
    if len(head) < 8:
        return None
    big = int.from_bytes(head[:4], "big")
    little = int.from_bytes(head[:4], "little")
    for magic in (big, little):
        if magic in FAT_MAGICS:
            return magic
    return None


class MachoBackend(Backend):
    """Mach-O: load commands, dylibs, rpaths, entitlements, fat slices."""

    name = NAME
    stage = STAGE_FORMAT
    priority = 20
    description = "macholib: load commands, dylibs, rpaths, code-signature entitlements"

    # -------------------------------------------------------------- capability
    def available(self) -> bool:
        return _MACHOLIB_OK or self.tc.has("otool")

    def unavailable_reason(self) -> str:
        if _MACHOLIB_OK or self.tc.has("otool"):
            return ""
        return ("macholib is not importable and otool is missing: "
                f"{_MACHOLIB_ERROR}")

    def supports(self, rep: Report) -> bool:
        return rep.format == "macho"

    # -------------------------------------------------------------------- work
    def apply(self, rep: Report, ctx: Context) -> None:
        try:
            self._run(rep, ctx)
        except Exception as exc:
            rep.error(self.name, f"{type(exc).__name__}: {exc}")

    def _run(self, rep: Report, ctx: Context) -> None:
        summary: Dict[str, Any] = {"format": "MACHO", "fat": False}
        rep.tool_results[NAME] = summary
        headers = self._headers(rep, summary)
        if not headers:
            self._otool_fallback(rep, ctx, summary)
            self._findings(rep, summary)
            return
        primary = self._select_primary(headers)
        summary["slice_count"] = len(headers)
        if len(headers) > 1:
            summary["fat"] = True
            summary["slices"] = [self._slice_info(h) for h in headers]
            rep.add_finding("info", "universal (fat) binary",
                            ", ".join(s["arch"] for s in summary["slices"]),
                            self.name)
        self._analyze_slice(rep, ctx, primary, summary)
        self._objc_classes(rep, ctx, primary, summary)
        self._findings(rep, summary)

    # ----------------------------------------------------------------- headers
    def _headers(self, rep: Report, summary: Dict[str, Any]) -> List[Any]:
        if not _MACHOLIB_OK:
            return []
        try:
            macho = MachO(rep.path)
        except Exception as exc:
            summary["macholib_error"] = f"{type(exc).__name__}: {exc}"
            return []
        headers = list(getattr(macho, "headers", []) or [])
        # headers reference the parent MachO object; keep it alive
        self._macho_keepalive = macho
        return headers

    def _slice_info(self, header: Any) -> Dict[str, Any]:
        hdr = _get(header, "header")
        cpu = int(_get(hdr, "cputype", 0) or 0)
        return {
            "arch": _arch_of(cpu),
            "cpu_type": hex(cpu),
            "cpu_subtype": _get(hdr, "cpusubtype"),
            "file_type": FILETYPE_NAMES.get(int(_get(hdr, "filetype", 0) or 0), ""),
            "offset": _get(header, "offset", 0),
            "size": _get(header, "size", 0),
            "ncmds": len(_get(header, "commands") or []),
            "flags": hex(int(_get(hdr, "flags", 0) or 0)),
        }

    def _select_primary(self, headers: List[Any]) -> Any:
        host = platform.machine().lower()
        wanted = "arm64" if host in ("arm64", "aarch64") else "x86_64"
        for header in headers:
            if _arch_of(_get(_get(header, "header"), "cputype")) == wanted:
                return header
        return headers[0]

    # ------------------------------------------------------------ slice detail
    def _analyze_slice(self, rep: Report, ctx: Context, header: Any,
                       summary: Dict[str, Any]) -> None:
        hdr = _get(header, "header")
        endian = getattr(header, "endian", "<") or "<"
        offset = int(_get(header, "offset", 0) or 0)
        cpu = int(_get(hdr, "cputype", 0) or 0)
        flags = int(_get(hdr, "flags", 0) or 0)
        arch = _arch_of(cpu)
        is64 = int(_get(hdr, "magic", 0) or 0) in (0xFEEDFACF, 0xCFFAEDFE)
        if not rep.arch:
            rep.arch = arch
        if not rep.machine:
            rep.machine = arch
        if not rep.bits:
            rep.bits = 64 if is64 else 32
        rep.endian = "little" if endian == "<" else "big"

        command_counts: Dict[str, int] = {}
        segments: List[Dict[str, Any]] = []
        sections: List[Section] = []
        dylibs: List[str] = []
        rpaths: List[str] = []
        symtab = None
        codesig = None
        build_version: Dict[str, Any] = {}
        version_min: Dict[str, Any] = {}
        uuid = ""
        text_vmaddr = None
        image_base = None
        entry_off = None
        for command in _get(header, "commands") or []:
            base, st, payload = _command_parts(command)
            cmd = int(_get(base, "cmd", 0) or 0)
            name = _cmd_name(base, cmd)
            command_counts[name] = command_counts.get(name, 0) + 1
            if name in ("LC_SEGMENT", "LC_SEGMENT_64"):
                seg = self._segment(st, payload, name)
                if seg is not None:
                    segments.append(seg)
                    if seg["name"] == "__TEXT" and seg["vmaddr"]:
                        text_vmaddr = seg["vmaddr"]
                    if "r" in seg["initprot_rwx"] and \
                            seg["name"] not in ("__PAGEZERO",):
                        if image_base is None:
                            image_base = seg["vmaddr"]
                    for section in seg.pop("sections", []):
                        sections.append(section)
            elif name in ("LC_LOAD_DYLIB", "LC_LOAD_WEAK_DYLIB",
                          "LC_REEXPORT_DYLIB", "LC_LOAD_UPWARD_DYLIB",
                          "LC_LAZY_LOAD_DYLIB"):
                lib = _decode(payload) or ""
                if not lib:
                    try:
                        lib = _read_cstring(rep.path, offset + int(_get(st, "name", 24)))
                    except Exception:
                        lib = ""
                if lib:
                    dylibs.append(lib)
            elif name == "LC_RPATH":
                path = _decode(payload) or _read_command_string(st, "path", rep.path,
                                                                offset, fmt="<I")
                if path:
                    rpaths.append(path)
            elif name == "LC_SYMTAB":
                symtab = st
            elif name == "LC_CODE_SIGNATURE":
                codesig = st
            elif name == "LC_BUILD_VERSION":
                build_version = {
                    "platform": PLATFORM_NAMES.get(int(_get(st, "platform", 0) or 0), ""),
                    "minos": _version_from_nibble(_get(st, "minos", 0)),
                    "sdk": _version_from_nibble(_get(st, "sdk", 0)),
                    "ntools": int(_get(st, "ntools", 0) or 0),
                }
            elif name in ("LC_VERSION_MIN_MACOSX", "LC_VERSION_MIN_IPHONEOS",
                          "LC_VERSION_MIN_TVOS", "LC_VERSION_MIN_WATCHOS"):
                version_min = {
                    "platform": name.replace("LC_VERSION_MIN_", "").lower(),
                    "version": _version_from_nibble(_get(st, "version", 0)),
                    "sdk": _version_from_nibble(_get(st, "sdk", 0)),
                }
            elif name == "LC_UUID":
                raw = _get(st, "uuid")
                if raw:
                    uuid = _format_uuid(bytes(raw) if not isinstance(raw, str) else raw)
            elif name == "LC_MAIN":
                try:
                    entry_off = int(_get(st, "entryoff", 0) or 0)
                except (TypeError, ValueError):
                    entry_off = None

        # -- segments / sections fallback -----------------------------------
        if image_base is not None and not rep.image_base:
            rep.image_base = image_base
        if entry_off is not None and text_vmaddr is not None and not rep.entrypoint:
            rep.entrypoint = text_vmaddr + entry_off
        if not rep.sections and sections:
            rep.sections = sections[:MAX_SECTIONS]
        # fill missing segment information for reporting
        for seg in segments:
            if seg["name"] not in ("__TEXT", "__DATA", "__DATA_CONST",
                                   "__LINKEDIT", "__PAGEZERO"):
                continue

        # -- dylibs ----------------------------------------------------------
        for lib in dylibs:
            _add_library(rep, lib)

        # -- symbol table fallback (imports/exports/symbols) ----------------
        if symtab is not None:
            self._symbols(rep, symtab, offset, is64, endian, summary)

        # -- code signature + entitlements ----------------------------------
        signature = self._code_signature(rep, codesig, offset, summary)
        summary["code_signature"] = signature

        if not rep.compiler:
            compiler = _guess_compiler(rep)
            if compiler:
                rep.compiler = compiler

        summary.update({
            "arch": arch,
            "cpu_type": hex(cpu),
            "bits": 64 if is64 else 32,
            "endian": rep.endian,
            "file_type": FILETYPE_NAMES.get(int(_get(hdr, "filetype", 0) or 0), ""),
            "flags": hex(flags),
            "flag_names": _flags_names(flags),
            "is_pie": bool(flags & MH_PIE),
            "hardened_runtime": signature.get("hardened_runtime", False),
            "uuid": uuid,
            "platform": (build_version.get("platform") or
                         version_min.get("platform") or ""),
            "build_version": build_version or None,
            "version_min": version_min or None,
            "entrypoint": hex(int(rep.entrypoint)) if rep.entrypoint else None,
            "imagebase": hex(int(rep.image_base)) if rep.image_base else None,
            "dylibs": dylibs,
            "rpaths": rpaths,
            "segments": segments[:64],
            "load_commands": dict(sorted(command_counts.items(),
                                         key=lambda kv: -kv[1])[:40]),
            "has_symbol_table": symtab is not None,
            "n_sections": len(rep.sections),
            "function_starts": command_counts.get("LC_FUNCTION_STARTS", 0) > 0,
        })

    # ---------------------------------------------------------------- segments
    def _segment(self, st: Any, payload: Any, cmd_name: str) -> Optional[Dict[str, Any]]:
        name = _decode(_get(st, "segname", ""))
        if not name:
            return None
        raw_sections = payload if isinstance(payload, list) else []
        sections: List[Section] = []
        for sec in raw_sections[:MAX_SECTIONS]:
            sect_name = _decode(_get(sec, "sectname", ""))
            if not sect_name:
                continue
            size = int(_get(sec, "size", 0) or 0)
            raw_offset = int(_get(sec, "offset", 0) or 0)
            flags = int(_get(sec, "flags", 0) or 0)
            is_zerofill = (flags & 0xFF) in (1, 12, 18)
            sections.append(Section(
                name=sect_name,
                va=int(_get(sec, "addr", 0) or 0),
                vsize=size,
                raw_offset=0 if is_zerofill else raw_offset,
                raw_size=0 if is_zerofill else size,
                flags=_flag_names(flags),
            ))
        return {
            "name": name,
            "vmaddr": int(_get(st, "vmaddr", 0) or 0),
            "vmsize": int(_get(st, "vmsize", 0) or 0),
            "fileoff": int(_get(st, "fileoff", 0) or 0),
            "filesize": int(_get(st, "filesize", 0) or 0),
            "maxprot": int(_get(st, "maxprot", 0) or 0),
            "initprot": int(_get(st, "initprot", 0) or 0),
            "initprot_rwx": _prot_rwx(_get(st, "initprot", 0)),
            "maxprot_rwx": _prot_rwx(_get(st, "maxprot", 0)),
            "nsects": int(_get(st, "nsects", 0) or 0),
            "sections": sections,
            "is64": cmd_name == "LC_SEGMENT_64",
        }

    # ----------------------------------------------------------------- symbols
    def _symbols(self, rep: Report, symtab: Any, slice_offset: int, is64: bool,
                 endian: str, summary: Dict[str, Any]) -> None:
        symoff = int(_get(symtab, "symoff", 0) or 0)
        nsyms = int(_get(symtab, "nsyms", 0) or 0)
        stroff = int(_get(symtab, "stroff", 0) or 0)
        strsize = int(_get(symtab, "strsize", 0) or 0)
        if not symoff or not nsyms or not stroff or not strsize:
            return
        try:
            with open(rep.path, "rb") as fh:
                fh.seek(slice_offset + stroff)
                strings = fh.read(min(strsize, 4 << 20))
                fh.seek(slice_offset + symoff)
                raw = fh.read(min(nsyms, MAX_SYMBOLS) * (16 if is64 else 12))
        except OSError:
            return
        entry_size = 16 if is64 else 12
        fmt = endian + ("IBBHQ" if is64 else "IBBHI")
        seen = {(sym.name, sym.va) for sym in rep.symbols}
        export_names = {e.name for e in rep.exports}
        import_names = {i.name for i in rep.imports}
        for index in range(min(nsyms, MAX_SYMBOLS, max(1, len(raw) // entry_size))):
            try:
                strx, ntype, _nsect, _desc, value = struct.unpack_from(
                    fmt, raw, index * entry_size)
            except struct.error:
                break
            name = _cstring(strings, strx)
            if not name:
                continue
            n_type = ntype & 0x0E
            external = bool(ntype & 0x01)
            if n_type == 0x0:  # N_UNDF
                if external and name not in import_names:
                    import_names.add(name)
                    rep.imports.append(Import(module="", name=name))
            elif n_type == 0x0E and external:  # N_SECT + external -> export
                if len(rep.exports) < 4000 and name not in export_names:
                    export_names.add(name)
                    rep.exports.append(Export(name=name, va=value, kind="function"))
                key = (name, value)
                if len(rep.symbols) < MAX_SYMBOLS and key not in seen:
                    seen.add(key)
                    rep.symbols.append(Symbol(name=name, va=value, kind="function"))
            elif len(rep.symbols) < MAX_SYMBOLS and not name.startswith("ltmp"):
                key = (name, value)
                if key not in seen:
                    seen.add(key)
                    rep.symbols.append(Symbol(name=name, va=value, kind="symbol"))
        summary["symbols"] = len(rep.symbols)

    # -------------------------------------------------------- code signature
    def _code_signature(self, rep: Report, codesig: Any, slice_offset: int,
                        summary: Dict[str, Any]) -> Dict[str, Any]:
        info: Dict[str, Any] = {"present": False}
        if codesig is None:
            return info
        dataoff = int(_get(codesig, "dataoff", 0) or 0)
        datasize = int(_get(codesig, "datasize", 0) or 0)
        if not dataoff or not datasize:
            return info
        try:
            with open(rep.path, "rb") as fh:
                fh.seek(slice_offset + dataoff)
                blob = fh.read(min(datasize, 32 << 20))
        except OSError:
            return info
        info.update({"present": True, "data_offset": hex(slice_offset + dataoff),
                     "data_size": datasize})
        if len(blob) < 12:
            info["note"] = "truncated signature blob"
            return info
        magic = int.from_bytes(blob[0:4], "big")
        if magic != CSMAGIC_EMBEDDED_SIGNATURE:
            info["note"] = f"unexpected superblob magic {hex(magic)}"
            return info
        count = int.from_bytes(blob[8:12], "big")
        blobs: List[Dict[str, Any]] = []
        entitlements: Dict[str, Any] = {}
        cs_flags = 0
        cs_version = 0
        for index in range(min(count, 32)):
            base = 12 + index * 8
            if base + 8 > len(blob):
                break
            blob_type = int.from_bytes(blob[base:base + 4], "big")
            blob_offset = int.from_bytes(blob[base + 4:base + 8], "big")
            if blob_offset + 8 > len(blob):
                continue
            blob_magic = int.from_bytes(blob[blob_offset:blob_offset + 4], "big")
            blob_len = int.from_bytes(blob[blob_offset + 4:blob_offset + 8], "big")
            item = {"type": hex(blob_type), "magic": hex(blob_magic),
                    "size": blob_len}
            blobs.append(item)
            if blob_magic == CSMAGIC_CODEDIRECTORY and blob_offset + 16 <= len(blob):
                cs_version = int.from_bytes(
                    blob[blob_offset + 8:blob_offset + 12], "big")
                cs_flags = int.from_bytes(
                    blob[blob_offset + 12:blob_offset + 16], "big")
                info["codedirectory_version"] = hex(cs_version)
                info["cs_flags"] = hex(cs_flags)
                info["hardened_runtime"] = bool(cs_flags & CS_RUNTIME)
                info["get_task_allow"] = bool(cs_flags & CS_GET_TASK_ALLOW)
            elif blob_magic == CSMAGIC_EMBEDDED_ENTITLEMENTS:
                xml = blob[blob_offset + 8: blob_offset + blob_len]
                try:
                    parsed = plistlib.loads(xml)
                    if isinstance(parsed, dict):
                        entitlements = _jsonable(parsed)
                except Exception as exc:
                    item["plist_error"] = f"{type(exc).__name__}: {exc}"
            elif blob_magic == CSMAGIC_BLOBWRAPPER:
                item["kind"] = "cms-signature"
        info["blobs"] = blobs
        info["entitlements"] = entitlements
        if "hardened_runtime" not in info:
            info["hardened_runtime"] = False
        if entitlements:
            rep.tool_results["entitlements"] = entitlements
        return info

    # ------------------------------------------------------------ ObjC classes
    def _objc_classes(self, rep: Report, ctx: Context, header: Any,
                      summary: Dict[str, Any]) -> None:
        names: List[str] = []
        for symbol in rep.symbols:
            for prefix in ("_OBJC_CLASS_$_", "_OBJC_METACLASS_$_",
                           "OBJC_CLASS_$_"):
                if symbol.name.startswith(prefix):
                    cls = symbol.name[len(prefix):]
                    if cls and "." not in cls and cls not in names:
                        names.append(cls)
                    break
        if not names:
            names = _scan_objc_strings(rep.path, limit=300)
        if not names:
            names = self._otool_objc(ctx, rep)
        if names:
            summary["objc_classes"] = names[:300]
            rep.add_finding("info", "Objective-C classes",
                            f"{len(names)} class(es): " + ", ".join(sorted(names)[:12]),
                            self.name)

    def _otool_objc(self, ctx: Context, rep: Report) -> List[str]:
        otool = ctx.tc.get("otool")
        if otool is None or not otool.available:
            return []
        if not ctx.opts.deep and rep.size > 6 << 20:
            return []  # skip expensive pass on big binaries unless --deep
        try:
            result = otool.run("-ov", rep.path, timeout=min(ctx.opts.timeout, 25.0))
            text = (result.stdout or b"").decode("utf-8", "replace")
        except Exception:
            return []
        names: List[str] = []
        for match in re.finditer(r"^\s+name\s+0x[0-9a-fA-F]+\s+([A-Za-z_][\w.$]*)",
                                 text, re.MULTILINE):
            name = match.group(1)
            if name not in names:
                names.append(name)
            if len(names) >= 300:
                break
        return names

    # ------------------------------------------------------------ otool fallback
    def _otool_fallback(self, rep: Report, ctx: Context,
                        summary: Dict[str, Any]) -> None:
        otool = ctx.tc.get("otool")
        if otool is None or not otool.available:
            rep.error(self.name, "macholib failed and otool is unavailable")
            return
        try:
            head = otool.run("-hv", rep.path, timeout=min(ctx.opts.timeout, 20.0))
            header_text = (head.stdout or b"").decode("utf-8", "replace")
            loads = otool.run("-l", rep.path, timeout=min(ctx.opts.timeout, 30.0))
            load_text = (loads.stdout or b"").decode("utf-8", "replace")
            libs = otool.run("-L", rep.path, timeout=min(ctx.opts.timeout, 20.0))
            libs_text = (libs.stdout or b"").decode("utf-8", "replace")
        except Exception as exc:
            rep.error(self.name, f"otool failed: {type(exc).__name__}: {exc}")
            return
        summary["otool_fallback"] = True
        # dylibs: second and following lines are "<path> (compatibility ...)"
        dylibs = []
        for line in libs_text.splitlines()[1:]:
            path = line.split(" (compatibility", 1)[0].strip()
            if path:
                dylibs.append(path)
                _add_library(rep, path)
        summary["dylibs"] = dylibs
        # rpaths
        rpaths = re.findall(r"cmd LC_RPATH\n(?:.*\n)*?\s+path (.*?) \(offset", load_text)
        summary["rpaths"] = rpaths
        # PIE flag from -hv output
        if re.search(r"\bPIE\b", load_text):
            summary["is_pie"] = True
        # code signature dataoff/datasize
        dataoff = re.search(r"cmd LC_CODE_SIGNATURE\n(?:.*\n)*?\s+dataoff (\d+)", load_text)
        datasize = re.search(r"cmd LC_CODE_SIGNATURE\n(?:.*\n)*?\s+datasize (\d+)", load_text)
        if dataoff and datasize:
            fake = {"dataoff": int(dataoff.group(1)),
                    "datasize": int(datasize.group(1))}
            summary["code_signature"] = self._code_signature(rep, fake, 0, summary)
        # segments/sections from -l output
        if not rep.sections:
            rep.sections = _parse_otool_sections(load_text)
        header_match = re.search(r"MH_MAGIC_64", header_text)
        if header_match:
            rep.bits = rep.bits or 64
        cpu_match = re.search(r"cputype (\d+)", header_text)
        if cpu_match and not rep.arch:
            rep.arch = _arch_of(int(cpu_match.group(1)))
            rep.machine = rep.arch

    # ---------------------------------------------------------------- findings
    def _findings(self, rep: Report, summary: Dict[str, Any]) -> None:
        signature = summary.get("code_signature") or {}
        if summary.get("is_pie") is False:
            rep.add_finding("notice", "missing PIE",
                            "Mach-O header lacks MH_PIE; ASLR cannot relocate it",
                            self.name)
        if not signature.get("present"):
            rep.add_finding("notice", "unsigned binary",
                            "no LC_CODE_SIGNATURE load command", self.name)
        else:
            if signature.get("entitlements"):
                entitlements = signature["entitlements"]
                keys = list(entitlements.keys())
                sensitive = [k for k in keys if "private" in k or
                             "get-task-allow" in k or "debug" in k.lower()]
                level = "notice" if sensitive else "info"
                rep.add_finding(level, "code-signature entitlements",
                                ", ".join(keys[:16]), self.name)
            if signature.get("hardened_runtime"):
                rep.add_finding("info", "hardened runtime",
                                "CodeDirectory CS_RUNTIME flag set", self.name)
        for rpath in summary.get("rpaths") or []:
            if rpath == "." or rpath.startswith(("/tmp", "/var/tmp")):
                rep.add_finding("notice", "suspicious rpath", rpath, self.name)


# --------------------------------------------------------------------- helpers
def _command_parts(command: Any) -> Tuple[Any, Any, Any]:
    """macholib stores commands as (base_struct, specific_struct, payload)."""
    if isinstance(command, tuple):
        base = command[0] if len(command) > 0 else None
        specific = command[1] if len(command) > 1 else base
        payload = command[2] if len(command) > 2 else None
        return base, specific, payload
    return command, command, None


def _cmd_name(base: Any, cmd: int) -> str:
    try:
        name = base.get_cmd_name()
        if name:
            return str(name)
    except Exception:
        pass
    try:
        for attr, value in vars(mach_o).items():
            if attr.startswith("LC_") and isinstance(value, int) and value == cmd:
                return attr
    except Exception:
        pass
    return f"LC_{cmd:x}"


def _prot_rwx(value: Any) -> str:
    try:
        value = int(value)
    except (TypeError, ValueError):
        return ""
    if value < 0 or value > 7:
        return str(value)
    return "".join(ch for bit, ch in ((4, "r"), (2, "w"), (1, "x"))
                   if value & bit) or "-"


def _format_uuid(raw: Any) -> str:
    try:
        data = bytes(raw)
    except Exception:
        return str(raw)
    if len(data) != 16:
        return data.hex()
    text = data.hex()
    return f"{text[0:8]}-{text[8:12]}-{text[12:16]}-{text[16:20]}-{text[20:32]}"


def _read_cstring(path: str, absolute_offset: int, limit: int = 512) -> str:
    try:
        with open(path, "rb") as fh:
            fh.seek(absolute_offset)
            raw = fh.read(limit)
    except OSError:
        return ""
    return raw.split(b"\x00", 1)[0].decode("utf-8", "replace")


def _read_command_string(struct_: Any, attr: str, path: str, base: int,
                         fmt: str = "<I") -> str:
    try:
        rel = int(getattr(struct_, attr))
    except Exception:
        return ""
    return _read_cstring(path, base + rel)


def _cstring(blob: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    if end < 0:
        end = len(blob)
    return blob[offset:end].decode("utf-8", "replace")


def _guess_compiler(rep: Report) -> str:
    for symbol in rep.symbols[:3000]:
        name = symbol.name
        if name.startswith("_$s") or name.startswith("_$S") or name.startswith("__swift"):
            return "Swift"
        if "rust_begin_unwind" in name or name in ("_rust_eh_personality",
                                                   "rust_eh_personality"):
            return "Rust"
        if name in ("_runtime.main", "runtime.main", "_runtime.rt0_go"):
            return "Go"
        if name.startswith("_objc_msgSend") or name.startswith("_objc_") and False:
            return "clang/LLVM"
    return ""


def _scan_objc_strings(path: str, limit: int = 300) -> List[str]:
    """Scan the symbol/string tables for ObjC class markers (cheap fallback)."""
    names: List[str] = []
    try:
        with open(path, "rb") as fh:
            data = fh.read(8 << 20)
    except OSError:
        return names
    pattern = re.compile(rb"_OBJC_CLASS_\$_([A-Za-z_][A-Za-z0-9_.]{0,120})")
    for match in pattern.finditer(data):
        name = match.group(1).decode("utf-8", "replace")
        if name not in names:
            names.append(name)
        if len(names) >= limit:
            break
    return names


def _parse_otool_sections(text: str) -> List[Section]:
    """Extract sections from ``otool -l`` output (best effort)."""
    sections: List[Section] = []
    current: Dict[str, Any] = {}
    last_key = ""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("sectname "):
            if current.get("name"):
                sections.append(_section_from_otool(current))
            current = {"name": stripped.split(None, 1)[1],
                       "segname": last_key if False else ""}
        elif stripped.startswith("segname "):
            if current:
                current["segname"] = stripped.split(None, 1)[1]
            last_key = stripped.split(None, 1)[1]
        elif stripped.startswith("addr ") and current:
            current["addr"] = _int_hex(stripped.split(None, 1)[1])
        elif stripped.startswith("size ") and current:
            current["size"] = _int_hex(stripped.split(None, 1)[1])
        elif stripped.startswith("offset ") and current:
            current["offset"] = _int(stripped.split(None, 1)[1] or 0)
        elif stripped.startswith("flags ") and current:
            current["flags"] = _int_hex(stripped.split(None, 1)[1])
    if current.get("name"):
        sections.append(_section_from_otool(current))
    return sections[:MAX_SECTIONS]


def _section_from_otool(item: Dict[str, Any]) -> Section:
    return Section(name=item.get("name", ""), va=item.get("addr", 0),
                   vsize=item.get("size", 0),
                   raw_offset=item.get("offset", 0),
                   raw_size=item.get("size", 0),
                   flags=_flag_names(item.get("flags", 0)))


def _int_hex(value: str) -> int:
    try:
        return int(value, 16)
    except (TypeError, ValueError):
        return 0


def _int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


BACKENDS = [MachoBackend]
