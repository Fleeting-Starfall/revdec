"""ELF enrichment backend (pyelftools).

LIEF fills the basic section/symbol view; this backend adds the details that
matter for ELF hardening and linkage analysis:

* program headers (including PT_GNU_STACK / PT_GNU_RELRO)
* ``.note.gnu.build-id`` / Go build id
* ``DT_NEEDED`` libraries, RPATH/RUNPATH, BIND_NOW, SONAME
* full symbol tables capped at 5000 entries, function/object kinds
* findings for no-PIE, executable stack and unsafe RPATH/RUNPATH
"""
from __future__ import annotations

import hashlib
import os
from typing import Any, Dict, List, Optional, Tuple

from ..model import Import, Report, Section, Symbol
from ..util import entropy
from .base import STAGE_FORMAT, Backend, Context

try:  # pragma: no cover - import guard
    from elftools.elf.elffile import ELFFile  # type: ignore
    from elftools.elf.sections import SymbolTableSection  # type: ignore

    _ELFTOOLS_OK = True
    _ELFTOOLS_ERROR = ""
except Exception as exc:  # pragma: no cover
    ELFFile = None  # type: ignore
    SymbolTableSection = None  # type: ignore
    _ELFTOOLS_OK = False
    _ELFTOOLS_ERROR = f"{type(exc).__name__}: {exc}"

NAME = "elftools"
MAX_SYMBOLS = 5000
MAX_SECTIONS = 512
MAX_SEGMENTS = 128

ARCH_MAP = {
    "x64": "x86_64", "x86": "x86", "AMD64": "x86_64", "I386": "x86",
    "AArch64": "arm64", "ARM64": "arm64", "ARM": "arm", "MIPS": "mips",
    "PowerPC": "ppc", "PowerPC64": "ppc64", "S390": "s390", "S390X": "s390x",
    "RISCV": "riscv", "RISCV64": "riscv64", "LoongArch": "loongarch",
    "LoongArch64": "loongarch64", "SPARC": "sparc", "SPARCV9": "sparc64",
}
SECTION_FLAGS = (
    (0x1, "WRITE"), (0x2, "ALLOC"), (0x4, "EXECINSTR"), (0x10, "MERGE"),
    (0x20, "STRINGS"), (0x40, "INFO_LINK"), (0x80, "LINK_ORDER"),
    (0x100, "OS_NONCONFORMING"), (0x200, "GROUP"), (0x400, "TLS"),
    (0x800, "COMPRESSED"),
)
SEG_FLAGS = ((0x4, "R"), (0x2, "W"), (0x1, "X"))
NOBITS_TYPES = ("SHT_NOBITS", 8)


def _get(obj: Any, name: str, default: Any = None) -> Any:
    try:
        return getattr(obj, name, default)
    except Exception:
        return default


def _flag_names(raw: int, table: Tuple[Tuple[int, str], ...]) -> List[str]:
    try:
        raw = int(raw)
    except (TypeError, ValueError):
        return []
    return [label for bit, label in table if raw & bit]


def _seg_flags(raw: Any) -> str:
    try:
        raw = int(raw)
    except (TypeError, ValueError):
        return ""
    return "".join(ch for bit, ch in ((4, "R"), (2, "W"), (1, "X")) if raw & bit) or "-"


def _type_name(value: Any) -> str:
    text = str(value or "")
    if text.startswith("<") and text.endswith(">"):
        return ""
    return text


def _is_nobits(sh_type: Any) -> bool:
    return sh_type in NOBITS_TYPES or str(sh_type) == "SHT_NOBITS"


def _add_library(rep: Report, name: str) -> None:
    name = (name or "").strip()
    if not name:
        return
    lowered = {lib.lower() for lib in rep.libraries}
    if name.lower() not in lowered:
        rep.libraries.append(name)


def _clean_version(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace").strip("\x00")
    text = str(value or "")
    return text.strip("\x00")


class ElftoolsBackend(Backend):
    """pyelftools: program headers, notes/build-id, dyn tags, symbols."""

    name = NAME
    stage = STAGE_FORMAT
    priority = 20
    description = "pyelftools: program headers, build-id, DT_NEEDED, rpath, symbols"

    # -------------------------------------------------------------- capability
    def available(self) -> bool:
        return _ELFTOOLS_OK

    def unavailable_reason(self) -> str:
        return "" if _ELFTOOLS_OK else f"pyelftools is not importable: {_ELFTOOLS_ERROR}"

    def supports(self, rep: Report) -> bool:
        return rep.format == "elf"

    # -------------------------------------------------------------------- work
    def apply(self, rep: Report, ctx: Context) -> None:
        try:
            self._run(rep, ctx)
        except Exception as exc:
            rep.error(self.name, f"{type(exc).__name__}: {exc}")

    def _run(self, rep: Report, ctx: Context) -> None:
        summary: Dict[str, Any] = {}
        try:
            fh = open(rep.path, "rb")
        except OSError as exc:
            rep.error(self.name, f"read failed: {exc}")
            return
        try:
            with fh:
                try:
                    elf = ELFFile(fh)
                except Exception as exc:
                    rep.error(self.name, f"not a valid ELF: {type(exc).__name__}: {exc}")
                    return
                try:
                    self._identity(rep, elf, summary)
                    self._segments(rep, elf, summary)
                    self._sections(rep, elf, summary, fh)
                    self._notes(rep, elf, summary)
                    self._dynamic(rep, elf, summary)
                    self._symbols(rep, elf, summary)
                except Exception as exc:
                    rep.error(self.name, f"{type(exc).__name__}: {exc}")
        finally:
            rep.tool_results[NAME] = summary
            self._findings(rep, summary)

    # ---------------------------------------------------------------- identity
    def _identity(self, rep: Report, elf: Any, summary: Dict[str, Any]) -> None:
        header = _get(elf, "header")
        arch = ARCH_MAP.get(str(_get(elf, "get_machine_arch", lambda: "")()),
                             str(_get(elf, "get_machine_arch", lambda: "")()))
        bits = int(_get(elf, "elfclass", 0) or 0)
        little = bool(_get(elf, "little_endian", True))
        if not rep.arch and arch:
            rep.arch = arch
        if not rep.machine and arch:
            rep.machine = arch
        if not rep.bits and bits:
            rep.bits = bits
        rep.endian = "little" if little else "big"
        entry = int(_get(header, "e_entry", 0) or 0)
        if entry:
            rep.entrypoint = entry
        summary.update({
            "machine": _type_name(_get(header, "e_machine")),
            "arch": arch,
            "class": "ELF64" if bits == 64 else f"ELF{bits or '?'}",
            "endian": rep.endian,
            "type": _type_name(_get(header, "e_type")),
            "os_abi": _os_abi(header),
            "entrypoint": hex(entry) if entry else None,
            "flags": _get(header, "e_flags"),
            "header_size": _get(header, "e_ehsize"),
            "phnum": _get(header, "e_phnum"),
            "shnum": _get(header, "e_shnum"),
            "phoff": _get(header, "e_phoff"),
            "shoff": _get(header, "e_shoff"),
        })

    # ---------------------------------------------------------------- segments
    def _segments(self, rep: Report, elf: Any, summary: Dict[str, Any]) -> None:
        segments: List[Dict[str, Any]] = []
        gnu_stack = None
        relro = False
        interpreter = ""
        image_base = None
        try:
            seg_iter = list(elf.iter_segments())
        except Exception:
            seg_iter = []
        for seg in seg_iter[:MAX_SEGMENTS]:
            hdr = _get(seg, "header")
            p_type = _get(hdr, "p_type")
            p_type_name = _type_name(p_type)
            flags = _seg_flags(_get(hdr, "p_flags"))
            vaddr = int(_get(hdr, "p_vaddr", 0) or 0)
            item = {
                "type": p_type_name or (hex(p_type) if isinstance(p_type, int) else str(p_type)),
                "flags": flags,
                "vaddr": hex(vaddr),
                "memsz": _get(hdr, "p_memsz"),
                "offset": hex(int(_get(hdr, "p_offset", 0) or 0)),
                "filesz": _get(hdr, "p_filesz"),
                "align": _get(hdr, "p_align"),
            }
            segments.append(item)
            if p_type_name == "PT_GNU_STACK":
                gnu_stack = "X" in flags
            elif p_type_name == "PT_GNU_RELRO":
                relro = True
            elif p_type_name == "PT_INTERP":
                try:
                    interpreter = seg.data().decode("utf-8", "replace").strip("\x00")
                except Exception:
                    interpreter = ""
            elif p_type_name == "PT_LOAD" and image_base is None:
                image_base = vaddr
        if image_base is None:
            loads = [int(item["vaddr"], 16) for item in segments
                     if item["type"] == "PT_LOAD"]
            image_base = min(loads) if loads else 0
        if image_base and not rep.image_base:
            rep.image_base = image_base
        summary.update({
            "program_headers": segments[:64],
            "interpreter": interpreter,
            "gnu_stack_exec": gnu_stack,
            "relro": relro,
            "image_base": hex(image_base) if image_base else None,
            "statically_linked": not interpreter and not any(
                item["type"] == "PT_DYNAMIC" for item in segments),
        })

    # ---------------------------------------------------------------- sections
    def _sections(self, rep: Report, elf: Any, summary: Dict[str, Any],
                  fh: Any) -> None:
        try:
            sections = list(elf.iter_sections())
        except Exception:
            sections = []
        by_name: Dict[str, Section] = {s.name: s for s in rep.sections}
        added = 0
        for sec in sections[:MAX_SECTIONS]:
            hdr = _get(sec, "header")
            name = str(_get(sec, "name", "") or "")
            if not name:
                continue
            sh_type = _get(hdr, "sh_type")
            sh_size = int(_get(hdr, "sh_size", 0) or 0)
            sh_flags = int(_get(hdr, "sh_flags", 0) or 0)
            flags = _flag_names(sh_flags, SECTION_FLAGS)
            if not rep.sections:
                raw_size = 0 if _is_nobits(sh_type) else sh_size
                section = Section(
                    name=name,
                    va=int(_get(hdr, "sh_addr", 0) or 0),
                    vsize=sh_size,
                    raw_offset=int(_get(hdr, "sh_offset", 0) or 0),
                    raw_size=raw_size,
                    flags=flags,
                    md5="",
                )
                rep.sections.append(section)
                by_name[name] = section
                added += 1
                continue
            section = by_name.get(name)
            if section is None:
                continue
            if not section.flags and flags:
                section.flags = flags
            if _is_nobits(sh_type):
                continue
            if not section.md5 or section.entropy == 0.0:
                try:
                    data = sec.data()[: 4 << 20]
                except Exception:
                    data = b""
                if data:
                    if not section.md5:
                        section.md5 = hashlib.md5(data).hexdigest()
                    if section.entropy == 0.0:
                        section.entropy = round(entropy(data), 3)
        summary["sections"] = len(sections)
        summary["section_names"] = [s.name for s in sections[:120] if s.name]
        if added:
            summary["sections_added"] = added

    # ------------------------------------------------------------------- notes
    def _notes(self, rep: Report, elf: Any, summary: Dict[str, Any]) -> None:
        notes: List[Dict[str, Any]] = []
        build_id = ""
        go_build_id = ""
        abi_tag = ""
        for sec in _safe_sections(elf):
            hdr = _get(sec, "header")
            sh_type = _get(hdr, "sh_type")
            name = str(_get(sec, "name", "") or "")
            if str(sh_type) != "SHT_NOTE" and not name.startswith(".note"):
                continue
            if not hasattr(sec, "iter_notes"):
                continue
            try:
                raw_notes = list(sec.iter_notes())
            except Exception:
                continue
            for note in raw_notes[:32]:
                note_name = _clean_version(_get(note, "n_name", ""))
                ntype = _type_name(_get(note, "n_type", ""))
                desc = _get(note, "n_desc", "")
                desc_data = _get(note, "n_descdata", b"")
                item = {"section": name, "name": note_name, "type": ntype,
                        "desc": _clean_version(desc)[:160]}
                notes.append(item)
                if "BUILD_ID" in ntype.upper():
                    build_id = build_id or (_clean_version(desc) or
                                            bytes(desc_data or b"").hex())
                elif "GO_BUILDID" in ntype.upper() or ntype.upper().startswith("GO"):
                    go_build_id = go_build_id or _clean_version(desc)
                elif "ABI" in ntype.upper():
                    abi_tag = abi_tag or _clean_version(desc)
        summary["notes"] = notes[:32]
        if build_id:
            summary["build_id"] = build_id
            rep.tool_results.setdefault("build_id", build_id)
        if go_build_id:
            summary["go_build_id"] = go_build_id
        if abi_tag:
            summary["abi_tag"] = abi_tag

    # ----------------------------------------------------------------- dynamic
    def _dynamic(self, rep: Report, elf: Any, summary: Dict[str, Any]) -> None:
        dynamic = elf.get_section_by_name(".dynamic")
        if dynamic is None or not hasattr(dynamic, "iter_tags"):
            summary["dynamic"] = {"present": False}
            return
        needed: List[str] = []
        rpath: List[str] = []
        runpath: List[str] = []
        soname = ""
        bind_now = False
        flags = 0
        flags_1 = 0
        tags = []
        try:
            tag_iter = list(dynamic.iter_tags())
        except Exception:
            tag_iter = []
        for tag in tag_iter:
            entry = _get(tag, "entry")
            d_tag = str(_get(entry, "d_tag", ""))
            tags.append(d_tag)
            value = _get(entry, "d_val", _get(entry, "d_ptr", 0))
            if d_tag == "DT_NEEDED":
                name = _clean_version(_get(tag, "needed", "")) or _clean_version(value)
                if name:
                    needed.append(name)
                    _add_library(rep, name)
            elif d_tag == "DT_RPATH":
                path = _clean_version(_get(tag, "rpath", ""))
                if path:
                    rpath.append(path)
            elif d_tag == "DT_RUNPATH":
                path = _clean_version(_get(tag, "runpath", ""))
                if path:
                    runpath.append(path)
            elif d_tag == "DT_SONAME":
                soname = _clean_version(_get(tag, "soname", ""))
            elif d_tag == "DT_FLAGS":
                try:
                    flags = int(value)
                except (TypeError, ValueError):
                    flags = 0
            elif d_tag == "DT_FLAGS_1":
                try:
                    flags_1 = int(value)
                except (TypeError, ValueError):
                    flags_1 = 0
        bind_now = bool(flags & 0x8) or bool(flags_1 & 0x1)
        summary["dynamic"] = {
            "present": True,
            "needed": needed,
            "soname": soname,
            "rpath": rpath,
            "runpath": runpath,
            "bind_now": bind_now,
            "tags": tags[:64],
        }

    # ----------------------------------------------------------------- symbols
    def _symbols(self, rep: Report, elf: Any, summary: Dict[str, Any]) -> None:
        symtab_count = 0
        dynsym_count = 0
        seen = {(s.name, s.va) for s in rep.symbols}
        import_seen = {(i.module.lower(), i.name.lower(), i.ordinal)
                       for i in rep.imports}
        for sec in _safe_sections(elf):
            if SymbolTableSection is None or not isinstance(sec, SymbolTableSection):
                continue
            name = str(_get(sec, "name", "") or "")
            is_dynsym = name == ".dynsym"
            try:
                symbols = list(sec.iter_symbols())
            except Exception:
                continue
            for symbol in symbols[:MAX_SYMBOLS]:
                if is_dynsym:
                    dynsym_count += 1
                else:
                    symtab_count += 1
                entry = _get(symbol, "entry")
                sym_name = _clean_version(_get(symbol, "name", ""))
                if not sym_name:
                    continue
                st_value = int(_get(entry, "st_value", 0) or 0)
                st_size = int(_get(entry, "st_size", 0) or 0)
                info = _get(entry, "st_info")
                sym_type = _type_name(_get(info, "type", ""))
                bind = _type_name(_get(info, "bind", ""))
                shndx = _get(entry, "st_shndx")
                is_undefined = str(shndx) in ("SHN_UNDEF", "0")
                if is_undefined:
                    if is_dynsym:
                        key = ("", sym_name.lower(), None)
                        if key not in import_seen:
                            import_seen.add(key)
                            rep.imports.append(Import(module="", name=sym_name))
                    continue
                kind = _symbol_kind(sym_type)
                key = (sym_name, st_value)
                if key in seen:
                    continue
                seen.add(key)
                if len(rep.symbols) < MAX_SYMBOLS:
                    rep.symbols.append(Symbol(
                        name=sym_name, va=st_value, size=st_size, kind=kind,
                        module=bind.lower()))
        summary["symbols"] = {"symtab": symtab_count, "dynsym": dynsym_count,
                              "total": len(rep.symbols)}

    # ---------------------------------------------------------------- findings
    def _findings(self, rep: Report, summary: Dict[str, Any]) -> None:
        if summary.get("type") == "ET_EXEC":
            rep.add_finding(
                "notice", "no PIE",
                "ELF is ET_EXEC (fixed load address); ASLR cannot relocate it",
                self.name)
        if summary.get("gnu_stack_exec") is True:
            rep.add_finding(
                "notice", "executable stack",
                "PT_GNU_STACK requests an executable stack (missing GNU_STACK NX)",
                self.name)
        dynamic = summary.get("dynamic") or {}
        unsafe = [p for p in (dynamic.get("rpath", []) + dynamic.get("runpath", []))
                  if "." in p or "$ORIGIN" in p or "$LIB" in p]
        if unsafe:
            rep.add_finding(
                "notice", "unsafe RPATH/RUNPATH",
                "; ".join(unsafe[:6]), self.name)
        if summary.get("statically_linked"):
            rep.add_finding("info", "statically linked",
                            "no PT_INTERP / PT_DYNAMIC: libraries are linked in",
                            self.name)
        if dynamic.get("present") and not summary.get("relro"):
            rep.add_finding("info", "no RELRO",
                            "PT_GNU_RELRO missing: GOT is writable", self.name)


# --------------------------------------------------------------------- helpers
def _os_abi(header: Any) -> str:
    try:
        ident = header.e_ident
        value = ident["EI_OSABI"] if "EI_OSABI" in ident else ident.EI_OSABI
        return str(value)
    except Exception:
        return ""


def _safe_sections(elf: Any) -> List[Any]:
    try:
        return list(elf.iter_sections())
    except Exception:
        return []


def _symbol_kind(sym_type: str) -> str:
    mapping = {
        "STT_FUNC": "function", "STT_GNU_IFUNC": "function",
        "STT_OBJECT": "object", "STT_TLS": "tls", "STT_SECTION": "section",
        "STT_FILE": "file", "STT_COMMON": "object", "STT_NOTYPE": "",
    }
    return mapping.get(sym_type, sym_type.replace("STT_", "").lower())


BACKENDS = [ElftoolsBackend]
