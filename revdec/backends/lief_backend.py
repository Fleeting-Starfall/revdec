"""Universal format-stage parser built on LIEF.

LIEF gives one uniform object model over PE, ELF, Mach-O (thin and fat) and
DEX, so it runs first (priority 10) for every executable format and seeds the
report with the expensive-to-recompute facts: sections, imports, exports,
symbols, libraries, entrypoint, image base and architecture.  Format specific
backends (pefile / pyelftools / macholib / dnfile) then enrich the result and
add findings.

Everything here is defensive: LIEF's Python API drifts between releases, so
fields are read through small ``_get``/``_name`` helpers and every failure is
recorded with ``rep.error()`` rather than raised.
"""
from __future__ import annotations

import platform
from typing import Any, Dict, List, Optional

from ..model import Export, Import, Report, Section, Symbol
from .base import STAGE_FORMAT, Backend, Context

try:  # pragma: no cover - import guard
    import lief  # type: ignore

    _LIEF_OK = True
    _LIEF_ERROR = ""
except Exception as exc:  # pragma: no cover
    lief = None  # type: ignore
    _LIEF_OK = False
    _LIEF_ERROR = f"{type(exc).__name__}: {exc}"

NAME = "lief"
MAX_SECTIONS = 256
MAX_IMPORTS = 8000
MAX_EXPORTS = 4000
MAX_SYMBOLS = 5000

# --------------------------------------------------------------------- helpers
ARCH_MAP = {
    # PE MACHINE_TYPES
    "UNKNOWN": "", "I386": "x86", "X86": "x86", "AMD64": "x86_64", "X86_64": "x86_64",
    "ARM": "arm", "ARMV7": "armv7", "ARM64": "arm64", "AARCH64": "arm64",
    "ARM64EC": "arm64ec", "IA64": "ia64", "RISCV32": "riscv32", "RISCV64": "riscv64",
    "RISCV128": "riscv", "LOONGARCH32": "loongarch32", "LOONGARCH64": "loongarch64",
    "PPC": "ppc", "POWERPC": "ppc", "PPC64": "ppc64", "POWERPC64": "ppc64",
    "S390": "s390", "S390X": "s390x", "MIPS": "mips",
    # Mach-O CPU_TYPE
    "ARM64_32": "arm64_32", "POWERPC64_": "ppc64",
}
MACHO_FAT_MAGICS = {0xCAFEBABE, 0xBEBAFECA, 0xCAFEBABF, 0xBFBAFECA}
MACHO_PLATFORMS = {
    1: "macos", 2: "ios", 3: "tvos", 4: "watchos", 5: "bridgeos",
    6: "maccatalyst", 7: "ios-simulator", 8: "tvos-simulator",
    9: "watchos-simulator", 10: "driverkit", 11: "visionos",
}
PE_SUBSYSTEMS = {
    "NATIVE": "native", "WINDOWS_GUI": "gui", "WINDOWS_CUI": "console",
    "OS2_CUI": "os2", "POSIX_CUI": "posix", "NATIVE_WINDOWS": "native",
    "WINDOWS_CE_GUI": "windows-ce", "EFI_APPLICATION": "efi-app",
    "EFI_BOOT_SERVICE_DRIVER": "efi-boot", "EFI_RUNTIME_DRIVER": "efi-runtime",
    "XBOX": "xbox",
}
PE_MACHINE_MAP = {
    "AMD64": "x86_64", "I386": "x86", "ARM": "arm", "ARM64": "arm64",
    "ARM64EC": "arm64ec", "IA64": "ia64", "RISCV64": "riscv64",
    "LOONGARCH64": "loongarch64", "POWERPC": "ppc",
}


def _get(obj: Any, name: str, default: Any = None) -> Any:
    """getattr that never raises (LIEF properties can throw on odd files)."""
    try:
        return getattr(obj, name, default)
    except Exception:
        return default


def _name(value: Any) -> str:
    """Short name of a LIEF enum/bindings value, e.g. ``ARCH.X86_64`` -> X86_64."""
    if value is None:
        return ""
    text = str(value)
    if "." in text:
        text = text.rsplit(".", 1)[-1]
    return text.strip()


def _list(value: Any, limit: int = 100000) -> List[Any]:
    if value is None:
        return []
    try:
        return list(value)[:limit]
    except Exception:
        return []


def _hex(value: Any) -> Optional[str]:
    try:
        return hex(int(value))
    except (TypeError, ValueError):
        return None


def _arch_of(machine_name: str) -> str:
    return ARCH_MAP.get(machine_name.upper().replace("-", "_"), machine_name.lower())


def _save(rep: Report) -> Dict[str, Any]:
    """Return the mutable ``rep.tool_results['lief']`` summary dict."""
    return rep.tool_results.setdefault(NAME, {})


def _add_import(rep: Report, module: str, name: str, ordinal: Optional[int],
                seen: set) -> None:
    key = (module.lower(), name, ordinal)
    if key in seen:
        return
    seen.add(key)
    rep.imports.append(Import(module=module, name=name, ordinal=ordinal))


def _add_library(rep: Report, name: str) -> None:
    name = (name or "").strip()
    if not name:
        return
    lowered = {lib.lower() for lib in rep.libraries}
    if name.lower() not in lowered:
        rep.libraries.append(name)


def _is_fat_macho(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            head = fh.read(8)
    except OSError:
        return False
    if len(head) < 8:
        return False
    return (int.from_bytes(head[:4], "big") in MACHO_FAT_MAGICS) or \
        (int.from_bytes(head[:4], "little") in MACHO_FAT_MAGICS)


def _macho_arch(binary: Any) -> str:
    return _arch_of(_name(_get(_get(binary, "header", None), "cpu_type")))


def _seg_prot(value: Any) -> str:
    try:
        value = int(value)
    except (TypeError, ValueError):
        return ""
    if 0 <= value <= 7:
        return "".join(ch for bit, ch in ((4, "r"), (2, "w"), (1, "x"))
                       if value & bit) or "-"
    return str(value)



def _heavy_parse_limit(rep, ctx):
    """Multi-hundred-MB inputs: LIEF/pefile load the whole file into memory
    (>600MB RSS for the 283MB WeChat installer).  Under fast/balanced budgets
    we skip the heavy parser and rely on mmap-based funcbounds + rabin2."""
    profile = getattr(ctx.opts, "profile", "balanced")
    limit_mib = {"fast": 96, "balanced": 512, "deep": 1 << 20}.get(profile, 512)
    return rep.size > limit_mib << 20



class LiefBackend(Backend):
    """LIEF-based universal header/content parser for PE, ELF, Mach-O and DEX."""

    name = NAME
    stage = STAGE_FORMAT
    priority = 10
    description = "LIEF universal parser (PE / ELF / Mach-O fat+thin / DEX)"

    # -------------------------------------------------------------- capability
    def available(self) -> bool:
        return _LIEF_OK

    def unavailable_reason(self) -> str:
        return ("" if _LIEF_OK else f"python lief is not importable: {_LIEF_ERROR}")

    def supports(self, rep: Report) -> bool:
        return rep.format in ("pe", "elf", "macho", "dex")

    # -------------------------------------------------------------------- work
    def apply(self, rep: Report, ctx: Context) -> None:
        if _heavy_parse_limit(rep, ctx):
            rep.tool_results[self.name] = {
                "skipped": True,
                "reason": (f"large input ({rep.size/1048576:.0f}MB) with "
                           f"{getattr(ctx.opts, 'profile', 'balanced')} profile: "
                           "heavy parser skipped; using mmap/rabin2 paths"),
            }
            rep.add_finding("notice", f"{self.description}: 大文件跳过重解析",
                            f"{rep.size/1048576:.0f}MB > profile 上限；由 funcbounds/"
                            f"rabin2 提供结构信息", self.name)
            return
        try:
            self._run(rep, ctx)
        except Exception as exc:  # never let a parser bug kill the pipeline
            rep.error(self.name, f"{type(exc).__name__}: {exc}")

    def _run(self, rep: Report, ctx: Context) -> None:
        path = rep.path
        binary = None
        if rep.format == "macho" and _is_fat_macho(path):
            binary = self._parse_fat(rep, path)
        if binary is None and rep.format == "dex":
            # lief.parse() does not sniff DEX in LIEF 1.x; use the dedicated
            # parser (guarded for older bindings).
            dex_parse = _get(_get(lief, "DEX"), "parse")
            if callable(dex_parse):
                try:
                    binary = dex_parse(path)
                except Exception as exc:
                    rep.error(self.name,
                              f"lief.DEX.parse failed: {type(exc).__name__}: {exc}")
        if binary is None:
            try:
                binary = lief.parse(path)
            except Exception as exc:
                rep.error(self.name, f"lief.parse failed: {type(exc).__name__}: {exc}")
                return
        if binary is None:
            rep.error(self.name, "LIEF could not parse the file (unsupported or corrupt)")
            return

        if isinstance(binary, lief.PE.Binary):
            self._pe(rep, ctx, binary)
        elif isinstance(binary, lief.ELF.Binary):
            self._elf(rep, ctx, binary)
        elif isinstance(binary, lief.MachO.Binary):
            self._macho(rep, ctx, binary)
        elif _get(lief, "DEX") is not None and isinstance(binary, lief.DEX.File):
            self._dex(rep, binary)
        else:
            rep.error(self.name, f"unhandled LIEF object type {type(binary).__name__}")

    # -------------------------------------------------------------- Mach-O fat
    def _parse_fat(self, rep: Report, path: str) -> Any:
        """Parse a fat Mach-O and return the slice best matching the host."""
        try:
            fat = lief.MachO.parse(path)
        except Exception as exc:
            rep.error(self.name, f"lief.MachO.parse failed: {type(exc).__name__}: {exc}")
            return None
        if fat is None:
            return None
        if isinstance(fat, lief.MachO.Binary):  # thin after all
            return fat
        # The FatBinary owns the memory backing each slice: keep it alive for
        # the lifetime of this backend instance or accessing slice fields
        # segfaults after the parent is garbage collected.
        self._fat_keepalive = fat
        binaries = _list(fat, 32)
        slices: List[Dict[str, Any]] = []
        for index, binary in enumerate(binaries):
            header = _get(binary, "header", None)
            slices.append({
                "index": index,
                "arch": _macho_arch(binary),
                "cpu_type": _name(_get(header, "cpu_type")),
                "cpu_subtype": _get(header, "cpu_subtype"),
                "file_type": _name(_get(header, "file_type")),
                "fat_offset": _hex(_get(binary, "fat_offset", 0)),
                "size": _get(binary, "original_size", 0),
                "sections": len(_list(_get(binary, "sections"), 1024)),
                "libraries": [_get(lib, "name") for lib in
                              _list(_get(binary, "libraries"), 64)],
                "is_pie": bool(_get(binary, "is_pie", False)),
                "entrypoint": _hex(_get(binary, "entrypoint")),
            })
        summary = _save(rep)
        summary["fat_slices"] = slices
        summary["fat"] = True
        host = platform.machine().lower()
        wanted = "arm64" if host in ("arm64", "aarch64") else "x86_64"
        chosen = binaries[0] if binaries else None
        for binary in binaries:
            if _macho_arch(binary) == wanted:
                chosen = binary
                break
        if chosen is not None:
            summary["selected_slice"] = _macho_arch(chosen)
            # Triage only guesses from the first slice; prefer the slice we
            # actually parsed so arch/bits/machine match sections/imports.
            chosen_header = _get(chosen, "header", None)
            chosen_arch = _macho_arch(chosen)
            if chosen_arch:
                rep.arch = chosen_arch
                rep.machine = chosen_arch
                rep.bits = 64 if "64" in _name(_get(chosen_header, "magic")) else 32
        return chosen

    # --------------------------------------------------------------------- PE
    def _pe(self, rep: Report, ctx: Context, binary: Any) -> None:
        summary = _save(rep)
        header = _get(binary, "header", None)
        optional = _get(binary, "optional_header", None)
        machine = _name(_get(header, "machine"))
        image_base = int(_get(optional, "imagebase", 0) or 0)
        bits = 64 if _name(_get(optional, "magic")).endswith("PE32_PLUS") else 32

        if not rep.image_base:
            rep.image_base = image_base or None
        if not rep.arch:
            rep.arch = PE_MACHINE_MAP.get(machine, _arch_of(machine))
        if not rep.bits:
            rep.bits = bits
        rep.endian = "little"
        if not rep.machine:
            rep.machine = rep.arch or machine.lower()
        if not rep.subsystem:
            rep.subsystem = PE_SUBSYSTEMS.get(_name(_get(optional, "subsystem")),
                                              _name(_get(optional, "subsystem")).lower())
        entry_rva = int(_get(optional, "addressof_entrypoint", 0) or 0)
        entry_va = int(_get(binary, "entrypoint", 0) or 0) or (image_base + entry_rva)
        if entry_va:
            rep.entrypoint = entry_va

        # -- sections (LIEF wins: later backends only enrich) ----------------
        if not rep.sections:
            for sec in _list(_get(binary, "sections"), MAX_SECTIONS):
                va = int(_get(sec, "virtual_address", 0) or 0)
                vsize = int(_get(sec, "virtual_size", 0) or 0)
                raw_size = int(_get(sec, "sizeof_raw_data", 0) or 0)
                size = int(_get(sec, "size", 0) or 0)
                flags = [_name(f) for f in _list(_get(sec, "characteristics_lists"), 32)]
                rep.sections.append(Section(
                    name=str(_get(sec, "name", "") or ""),
                    va=image_base + va,
                    vsize=vsize or size,
                    raw_offset=int(_get(sec, "offset", 0) or 0),
                    raw_size=raw_size or size,
                    flags=[f for f in flags if f],
                ))

        # -- imports / libraries --------------------------------------------
        seen: set = {(i.module.lower(), i.name, i.ordinal) for i in rep.imports}
        import_modules = []
        for imp in _list(_get(binary, "imports"), 512):
            module = str(_get(imp, "name", "") or "")
            import_modules.append(module)
            if module:
                _add_library(rep, module)
            for entry in _list(_get(imp, "entries"), MAX_IMPORTS):
                name = str(_get(entry, "name", "") or "")
                try:
                    ordinal = int(_get(entry, "ordinal", 0) or 0)
                except (TypeError, ValueError):
                    ordinal = None
                _add_import(rep, module, name, ordinal if not name else ordinal, seen)

        # -- exports ---------------------------------------------------------
        if not rep.exports and _get(binary, "has_exports", False):
            entry_list: List[Any] = []
            try:
                exporter = binary.get_export() if hasattr(binary, "get_export") \
                    else _get(binary, "export")
                entry_list = _list(_get(exporter, "entries"), MAX_EXPORTS)
            except Exception:
                entry_list = []
            for exp in entry_list:
                addr = int(_get(exp, "address", 0) or 0)
                rep.exports.append(Export(
                    name=str(_get(exp, "name", "") or ""),
                    va=image_base + addr if addr < image_base else addr,
                    ordinal=_get(exp, "ordinal"), kind="function"))

        # -- COFF symbols (rarely present, cheap) ---------------------------
        if not rep.symbols:
            for sym in _list(_get(binary, "symbols"), MAX_SYMBOLS):
                name = str(_get(sym, "name", "") or "")
                if not name:
                    continue
                rep.symbols.append(Symbol(
                    name=name,
                    va=image_base + int(_get(sym, "value", 0) or 0),
                    size=int(_get(sym, "size", 0) or 0),
                    kind=_name(_get(sym, "type")).lower(),
                ))

        # -- compiler / toolchain hint from the Rich header -----------------
        if not rep.compiler and _get(binary, "has_rich_header", False):
            rep.compiler = "MSVC"
        elif not rep.compiler:
            compiler = _detect_compiler(ctx.path, rep)
            if compiler:
                rep.compiler = compiler

        summary.update({
            "format": "PE",
            "machine": machine,
            "bits": bits,
            "imagebase": _hex(image_base),
            "entrypoint_va": _hex(entry_va),
            "entrypoint_rva": _hex(entry_rva),
            "subsystem": _name(_get(optional, "subsystem")),
            "linker": f"{_get(optional, 'major_linker_version', 0)}."
                      f"{_get(optional, 'minor_linker_version', 0)}",
            "sizeof_headers": _get(optional, "sizeof_headers"),
            "sizeof_image": _get(optional, "sizeof_image"),
            "file_alignment": _get(optional, "file_alignment"),
            "section_alignment": _get(optional, "section_alignment"),
            "timestamp": _get(header, "time_date_stamps"),
            "characteristics": [_name(c) for c in
                                _list(_get(header, "characteristics_list"), 32)],
            "dll_characteristics": [_name(c) for c in
                                    _list(_get(optional, "dll_characteristics_lists"), 32)],
            "has_resources": bool(_get(binary, "has_resources", False)),
            "has_debug": bool(_get(binary, "has_debug", False)),
            "debug_count": len(_list(_get(binary, "debug"), 64)),
            "has_tls": bool(_get(binary, "has_tls", False)),
            "has_delay_imports": bool(_get(binary, "has_delay_imports", False)),
            "has_rich_header": bool(_get(binary, "has_rich_header", False)),
            "has_signatures": bool(_get(binary, "has_signatures", False)),
            "has_configuration": bool(_get(binary, "has_configuration", False)),
            "has_exceptions": bool(_get(binary, "has_exceptions", False)),
            "import_modules": len(import_modules),
            "n_imports": len(rep.imports),
            "n_exports": len(rep.exports),
            "n_sections": len(rep.sections),
            "overlay_size": len(bytes(_get(binary, "overlay", b"") or b"")),
        })

    # -------------------------------------------------------------------- ELF
    def _elf(self, rep: Report, ctx: Context, binary: Any) -> None:
        summary = _save(rep)
        header = _get(binary, "header", None)
        machine = _name(_get(header, "machine_type"))
        bits = 64 if _name(_get(header, "identity_class")).endswith("ELF64") else 32
        endian = "little" if _name(_get(header, "identity_data")).endswith("LSB") else "big"

        if not rep.arch:
            rep.arch = _arch_of(machine)
        if not rep.bits:
            rep.bits = bits
        rep.endian = endian
        if not rep.machine:
            rep.machine = rep.arch or machine.lower()
        image_base = int(_get(binary, "imagebase", 0) or 0)
        if not rep.image_base and image_base:
            rep.image_base = image_base
        entry = int(_get(header, "entrypoint", 0) or 0) or int(_get(binary, "entrypoint", 0) or 0)
        if entry:
            rep.entrypoint = entry

        # -- sections --------------------------------------------------------
        if not rep.sections:
            for sec in _list(_get(binary, "sections"), MAX_SECTIONS):
                name = str(_get(sec, "name", "") or "")
                if not name:
                    continue
                size = int(_get(sec, "size", 0) or 0)
                flags = [_name(f) for f in _list(_get(sec, "flags_list"), 32)]
                rep.sections.append(Section(
                    name=name,
                    va=int(_get(sec, "virtual_address", 0) or 0),
                    vsize=size,
                    raw_offset=int(_get(sec, "offset", 0) or 0),
                    raw_size=size,
                    flags=[f for f in flags if f],
                ))

        # -- imports / symbols ----------------------------------------------
        seen: set = {(i.module.lower(), i.name, i.ordinal) for i in rep.imports}
        for sym in _list(_get(binary, "imported_symbols"), MAX_IMPORTS):
            name = str(_get(sym, "name", "") or "")
            if name:
                _add_import(rep, "", name, None, seen)
        if not rep.symbols:
            for sym in _list(_get(binary, "symbols"), MAX_SYMBOLS):
                name = str(_get(sym, "name", "") or "")
                if not name:
                    continue
                kind = ""
                if _get(sym, "is_function", False):
                    kind = "function"
                elif _get(sym, "is_variable", False):
                    kind = "object"
                else:
                    kind = _name(_get(sym, "type")).lower()
                rep.symbols.append(Symbol(
                    name=name, va=int(_get(sym, "value", 0) or 0),
                    size=int(_get(sym, "size", 0) or 0), kind=kind))
        for lib in _list(_get(binary, "libraries"), 256):
            _add_library(rep, str(lib))

        notes = []
        build_id = ""
        for note in _list(_get(binary, "notes"), 128):
            kind = _name(_get(note, "type"))
            desc = _get(note, "description")
            try:
                raw = bytes(desc) if desc is not None else b""
            except Exception:
                raw = b""
            item = {"name": _name(_get(note, "name")), "type": kind,
                    "size": len(raw)}
            if "BUILD" in kind.upper() and raw:
                item["value"] = raw.hex()
                if not build_id:
                    build_id = raw.hex()
            notes.append(item)
        if build_id:
            summary["build_id"] = build_id

        if not rep.compiler:
            compiler = _detect_compiler(ctx.path, rep)
            if compiler:
                rep.compiler = compiler

        summary.update({
            "format": "ELF",
            "machine": machine,
            "bits": bits,
            "endian": endian,
            "type": _name(_get(header, "file_type")),
            "os_abi": _name(_get(header, "identity_os_abi")),
            "abi_version": _get(header, "identity_abi_version"),
            "flags": [_name(f) for f in _list(_get(header, "flags_list"), 32)],
            "entrypoint": _hex(entry),
            "imagebase": _hex(image_base),
            "has_interpreter": bool(_get(binary, "has_interpreter", False)),
            "interpreter": str(_get(binary, "interpreter", "") or "").strip("\x00"),
            "n_sections": len(_list(_get(binary, "sections"), 4096)),
            "n_segments": len(_list(_get(binary, "segments"), 1024)),
            "n_symbols": len(_list(_get(binary, "symbols"), MAX_SYMBOLS)),
            "n_dynamic_symbols": len(_list(_get(binary, "dynamic_symbols"), MAX_SYMBOLS)),
            "libraries": list(rep.libraries),
            "notes": notes,
            "is_pie": bool(_get(binary, "is_pie", False)),
            "targeting_android": bool(_get(binary, "is_targeting_android", False)),
        })

    # ----------------------------------------------------------------- Mach-O
    def _macho(self, rep: Report, ctx: Context, binary: Any) -> None:
        summary = _save(rep)
        header = _get(binary, "header", None)
        cpu = _name(_get(header, "cpu_type"))
        bits = 64 if "64" in _name(_get(header, "magic")) else 32
        arch = _arch_of(cpu)
        if not rep.arch:
            rep.arch = arch
        if not rep.bits:
            rep.bits = bits
        rep.endian = "little"
        if not rep.machine:
            rep.machine = arch
        image_base = int(_get(binary, "imagebase", 0) or 0)
        if not rep.image_base and image_base:
            rep.image_base = image_base
        if _get(binary, "has_entrypoint", False):
            entry = int(_get(binary, "entrypoint", 0) or 0)
            if entry:
                rep.entrypoint = entry

        # -- sections --------------------------------------------------------
        if not rep.sections:
            for sec in _list(_get(binary, "sections"), MAX_SECTIONS):
                name = str(_get(sec, "name", "") or "")
                if not name:
                    continue
                size = int(_get(sec, "size", 0) or 0)
                flags = [_name(f) for f in _list(_get(sec, "flags_list"), 16)]
                rep.sections.append(Section(
                    name=name, va=int(_get(sec, "virtual_address", 0) or 0),
                    vsize=size, raw_offset=int(_get(sec, "offset", 0) or 0),
                    raw_size=size, flags=[f for f in flags if f]))

        # -- libraries / imports / exports / symbols -------------------------
        for lib in _list(_get(binary, "libraries"), 512):
            _add_library(rep, str(_get(lib, "name", "") or ""))
        seen: set = {(i.module.lower(), i.name, i.ordinal) for i in rep.imports}
        for sym in _list(_get(binary, "imported_symbols"), MAX_IMPORTS):
            name = str(_get(sym, "name", "") or "")
            if not name:
                continue
            lib = _get(sym, "library")
            module = str(_get(lib, "name", "") or "") if lib is not None else ""
            _add_import(rep, module, name, None, seen)
        for fn in _list(_get(binary, "exported_functions"), MAX_EXPORTS):
            name = str(_get(fn, "name", "") or "")
            if name:
                rep.exports.append(Export(name=name, va=int(_get(fn, "address", 0) or 0),
                                          kind="function"))
        if not rep.symbols:
            for sym in _list(_get(binary, "symbols"), MAX_SYMBOLS):
                name = str(_get(sym, "name", "") or "")
                if not name:
                    continue
                lib = _get(sym, "library")
                module = str(_get(lib, "name", "") or "") if lib is not None else ""
                rep.symbols.append(Symbol(
                    name=name, va=int(_get(sym, "value", 0) or 0),
                    size=int(_get(sym, "size", 0) or 0),
                    kind=_name(_get(sym, "category")).lower() or
                    _name(_get(sym, "type")).lower(),
                    module=module))

        # -- segments --------------------------------------------------------
        segments = []
        for seg in _list(_get(binary, "segments"), 64):
            segments.append({
                "name": str(_get(seg, "name", "") or ""),
                "va": _hex(_get(seg, "virtual_address")),
                "vsize": _get(seg, "virtual_size"),
                "fileoff": _hex(_get(seg, "file_offset")),
                "filesize": _get(seg, "file_size"),
                "initprot": _seg_prot(_get(seg, "init_protection")),
                "maxprot": _seg_prot(_get(seg, "max_protection")),
            })

        build_version: Dict[str, Any] = {}
        if _get(binary, "has_build_version", False):
            bv = _get(binary, "build_version")
            build_version = {
                "platform": _name(_get(bv, "platform")),
                "minos": _version_list(_get(bv, "minos")),
                "sdk": _version_list(_get(bv, "sdk")),
                "ntools": len(_list(_get(bv, "tools"), 32)),
            }
        version_min: Dict[str, Any] = {}
        if _get(binary, "has_version_min", False):
            vm = _get(binary, "version_min")
            version_min = {
                "version": _version_list(_get(vm, "version")),
                "sdk": _version_list(_get(vm, "sdk")),
            }
        if not rep.compiler:
            compiler = _detect_compiler(ctx.path, rep) or _macho_compiler(binary)
            if compiler:
                rep.compiler = compiler

        summary.update({
            "format": "MACHO",
            "cpu": cpu,
            "cpu_subtype": _get(header, "cpu_subtype"),
            "arch": arch,
            "bits": bits,
            "file_type": _name(_get(header, "file_type")),
            "flags": [_name(f) for f in _list(_get(header, "flags_list"), 32)],
            "nb_cmds": _get(header, "nb_cmds"),
            "sizeof_cmds": _get(header, "sizeof_cmds"),
            "is_pie": bool(_get(binary, "is_pie", False)),
            "has_code_signature": bool(_get(binary, "has_code_signature", False)),
            "has_dyld_info": bool(_get(binary, "has_dyld_info", False)),
            "has_chained_fixups": bool(_get(binary, "has_dyld_chained_fixups", False)),
            "has_function_starts": bool(_get(binary, "has_function_starts", False)),
            "entrypoint": _hex(_get(binary, "entrypoint")),
            "imagebase": _hex(image_base),
            "platform": _name(_get(binary, "platform")),
            "build_version": build_version,
            "version_min": version_min,
            "rpaths": [str(_get(r, "")) for r in _list(_get(binary, "rpaths"), 64)],
            "libraries": list(rep.libraries),
            "segments": segments,
            "n_sections": len(_list(_get(binary, "sections"), 4096)),
            "n_symbols": len(_list(_get(binary, "symbols"), MAX_SYMBOLS)),
            "n_commands": len(_list(_get(binary, "commands"), 512)),
        })

    # -------------------------------------------------------------------- DEX
    def _dex(self, rep: Report, binary: Any) -> None:
        summary = _save(rep)
        if not rep.arch:
            rep.arch = "dalvik"
        if not rep.bits:
            rep.bits = 32
        rep.endian = "little"
        classes = _list(_get(binary, "classes"), 100000)
        methods = _list(_get(binary, "methods"), 200000)
        fields = _list(_get(binary, "fields"), 200000)
        strings = [_decode(s) for s in _list(_get(binary, "strings"), 20000)]
        strings = [s for s in strings if s]
        version = _name(_get(binary, "version"))
        header = _get(binary, "header")
        header_info = {}
        for attr in ("checksum", "signature", "file_size", "header_size",
                     "map_offset", "string_ids_size", "type_ids_size",
                     "proto_ids_size", "field_ids_size", "method_ids_size",
                     "class_defs_size"):
            value = _get(header, attr)
            if value is not None:
                header_info[attr] = value.hex() if isinstance(value, bytes) else (
                    hex(value) if isinstance(value, int) else _decode(value))
        names: List[str] = []
        for cls in classes[:5000]:
            name = _decode(_get(cls, "pretty_name") or _get(cls, "name") or
                           _get(cls, "fullname"))
            name = name.strip("L;")
            if name:
                names.append(name)
        summary.update({
            "format": "DEX",
            "version": version,
            "arch": "dalvik",
            "bits": 32,
            "classes": len(classes),
            "methods": len(methods),
            "fields": len(fields),
            "strings": len(strings),
            "class_names": names[:300],
            "string_samples": strings[:80],
            "header": header_info,
        })
        rep.tool_results.setdefault("dex", {}).update({
            "version": version,
            "classes": len(classes),
            "methods": len(methods),
            "fields": len(fields),
            "strings": len(strings),
            "class_names": names[:300],
            "string_samples": strings[:80],
        })


# --------------------------------------------------------------------- helpers
def _decode(value: Any) -> str:
    """Best effort conversion of LIEF string wrappers to str."""
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    try:
        text = str(value)
    except Exception:
        return ""
    return "" if text.startswith("<") else text


def _version_list(value: Any) -> Any:
    """LIEF version objects are ints, [major, minor, patch] lists or enums."""
    if value is None:
        return None
    if isinstance(value, (list, tuple)):
        return [int(v) if isinstance(v, int) else _decode(v) for v in value]
    try:
        return int(value)
    except (TypeError, ValueError):
        return _decode(value)


def _detect_compiler(path: str, rep: Report) -> str:
    """Cheap compiler fingerprint from the first MiB of the file."""
    try:
        with open(path, "rb") as fh:
            data = fh.read(1 << 20)
    except OSError:
        return ""
    if b"Go build ID" in data or b"go1." in data or b"runtime.main" in data:
        return "Go"
    if b"rustc" in data or b"rust_begin_unwind" in data:
        return "Rust"
    if b"Microsoft Visual C++" in data or b"MSVCP" in data:
        return "MSVC"
    if b"GCC: (" in data:
        return "GCC"
    if b"clang version" in data or b"Apple LLVM" in data:
        return "clang/LLVM"
    if b"Swift version" in data:
        return "Swift"
    return ""


def _macho_compiler(binary: Any) -> str:
    """Use symbol names to identify Swift/Rust/Go Mach-O binaries."""
    try:
        for sym in _list(_get(binary, "symbols"), 2000):
            name = str(_get(sym, "name", "") or "")
            if name.startswith("_$s") or name.startswith("__swift"):
                return "Swift"
            if "rust_begin_unwind" in name or name.startswith("_ZN") and "rust" in name:
                return "Rust"
            if name in ("_runtime.main", "_runtime.rt0_go"):
                return "Go"
    except Exception:
        return ""
    return ""


BACKENDS = [LiefBackend]
