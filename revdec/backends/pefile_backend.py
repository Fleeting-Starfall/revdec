"""PE enrichment backend (pefile).

Runs right after LIEF (priority 20) for ``format == "pe"`` and fills the parts
of the report LIEF exposes poorly or not at all:

* resource tree (icons, manifests, version tables, ...)
* VS_VERSIONINFO key/value pairs
* PDB path + CodeView GUID from the debug directory
* TLS callbacks, delay imports, Rich header, overlay
* suspicious-import findings grouped by behaviour

The backend only *adds* to what LIEF produced: imports are merged and
de-duplicated, sections are enriched with MD5/entropy instead of replaced.
"""
from __future__ import annotations

import hashlib
from typing import Any, Dict, List, Optional, Tuple

from ..model import Import, Report, Resource, Section
from .base import STAGE_FORMAT, Backend, Context

try:  # pragma: no cover - import guard
    import pefile  # type: ignore

    _PEFILE_OK = True
    _PEFILE_ERROR = ""
except Exception as exc:  # pragma: no cover
    pefile = None  # type: ignore
    _PEFILE_OK = False
    _PEFILE_ERROR = f"{type(exc).__name__}: {exc}"

NAME = "pefile"
MAX_RESOURCES = 200
MAX_VERSION_ENTRIES = 60

# Machine type -> canonical arch name
PE_ARCH = {
    0x014C: "x86", 0x8664: "x86_64", 0xAA64: "arm64", 0x01C0: "arm",
    0x01C4: "armv7", 0x0200: "ia64", 0x5032: "riscv32", 0x5064: "riscv64",
    0x6264: "loongarch64", 0xA641: "arm64ec", 0x01F1: "amd64",
}
SUBSYSTEM_NAMES = {
    1: "native", 2: "gui", 3: "console", 5: "os2", 7: "posix",
    9: "windows-ce", 10: "efi-app", 11: "efi-boot", 12: "efi-runtime",
    14: "xbox",
}
SECTION_FLAGS = (
    (0x00000020, "CODE"), (0x00000040, "INITIALIZED_DATA"),
    (0x00000080, "UNINITIALIZED_DATA"), (0x02000000, "DISCARDABLE"),
    (0x04000000, "NOT_CACHED"), (0x08000000, "NOT_PAGED"),
    (0x10000000, "SHARED"), (0x20000000, "EXECUTE"),
    (0x40000000, "READ"), (0x80000000, "WRITE"),
)
# import name -> behaviour category used for findings
SUSPICIOUS_IMPORTS: Dict[str, Tuple[str, str]] = {
    # process injection / memory manipulation
    "virtualalloc": ("process-injection", "notice"),
    "virtualalloc2": ("process-injection", "notice"),
    "virtualallocex": ("process-injection", "notice"),
    "virtualprotect": ("process-injection", "notice"),
    "virtualprotectex": ("process-injection", "notice"),
    "writeprocessmemory": ("process-injection", "notice"),
    "readprocessmemory": ("process-injection", "notice"),
    "createremotethread": ("process-injection", "notice"),
    "createremotethreadex": ("process-injection", "notice"),
    "ntunmapviewofsection": ("process-injection", "notice"),
    "queueuserapc": ("process-injection", "notice"),
    "setthreadcontext": ("process-injection", "notice"),
    "resumethread": ("process-injection", "notice"),
    "openprocess": ("process-injection", "notice"),
    "mapviewoffile": ("process-injection", "notice"),
    # execution / spawning
    "winexec": ("code-execution", "notice"),
    "shellexecutea": ("code-execution", "notice"),
    "shellexecutew": ("code-execution", "notice"),
    "shellexecuteexa": ("code-execution", "notice"),
    "shellexecuteexw": ("code-execution", "notice"),
    "createprocessa": ("code-execution", "notice"),
    "createprocessw": ("code-execution", "notice"),
    "createprocessasuser": ("code-execution", "notice"),
    "createprocesswithlogonw": ("code-execution", "notice"),
    # networking
    "internetopena": ("network", "notice"),
    "internetopenurlw": ("network", "notice"),
    "internetopenw": ("network", "notice"),
    "internetreadfile": ("network", "notice"),
    "urlDownloadtofilea": ("network", "notice"),
    "urldownloadtofilew": ("network", "notice"),
    "wsastartup": ("network", "notice"),
    "wsasocketa": ("network", "notice"),
    "wsasocketw": ("network", "notice"),
    "connect": ("network", "notice"),
    "httpopenrequesta": ("network", "notice"),
    "httpopenrequestw": ("network", "notice"),
    "winhttpopen": ("network", "notice"),
    "winhttpconnect": ("network", "notice"),
    "dnsquery_a": ("network", "notice"),
    "getaddrinfo": ("network", "notice"),
    # persistence / services / registry
    "regsetvaluea": ("persistence", "notice"),
    "regsetvaluew": ("persistence", "notice"),
    "regsetvalueexa": ("persistence", "notice"),
    "regsetvalueexw": ("persistence", "notice"),
    "regcreatekeya": ("persistence", "notice"),
    "regcreatekeyw": ("persistence", "notice"),
    "regcreatekeyexa": ("persistence", "notice"),
    "regcreatekeyexw": ("persistence", "notice"),
    "createservicea": ("persistence", "notice"),
    "createservicew": ("persistence", "notice"),
    "openscmanagera": ("persistence", "notice"),
    "openscmanagerw": ("persistence", "notice"),
    "startservicea": ("persistence", "notice"),
    "startservicew": ("persistence", "notice"),
    "schtasks": ("persistence", "notice"),
    # anti-analysis / privilege / evasion
    "isdebuggerpresent": ("anti-analysis", "info"),
    "checkremotedebuggerpresent": ("anti-analysis", "info"),
    "ntqueryinformationprocess": ("anti-analysis", "info"),
    "outputdebugstringa": ("anti-analysis", "info"),
    "gettickcount": ("anti-analysis", "info"),
    "queryperformancecounter": ("anti-analysis", "info"),
    "adjusttokenprivileges": ("privilege-escalation", "notice"),
    "lookupprivilegevaluea": ("privilege-escalation", "notice"),
    "lookupprivilegevaluew": ("privilege-escalation", "notice"),
    "openscopeprocess": ("privilege-escalation", "notice"),
    # dynamic loading
    "loadlibrarya": ("dynamic-loading", "info"),
    "loadlibraryw": ("dynamic-loading", "info"),
    "loadlibraryexa": ("dynamic-loading", "info"),
    "loadlibraryexw": ("dynamic-loading", "info"),
    "getprocaddress": ("dynamic-loading", "info"),
    "ldrloaddll": ("dynamic-loading", "info"),
}
CATEGORY_LEVEL = {
    "process-injection": "notice",
    "code-execution": "notice",
    "network": "notice",
    "persistence": "notice",
    "privilege-escalation": "notice",
    "anti-analysis": "info",
    "dynamic-loading": "info",
}
CATEGORY_TITLE = {
    "process-injection": "process injection / memory manipulation APIs",
    "code-execution": "process execution APIs",
    "network": "network APIs",
    "persistence": "persistence / registry APIs",
    "privilege-escalation": "privilege / token APIs",
    "anti-analysis": "anti-analysis APIs",
    "dynamic-loading": "dynamic code loading APIs",
}


def _clean(value: Any) -> str:
    """bytes/str/None -> clean UTF-8 string (NUL stripped)."""
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        text = bytes(value).decode("utf-8", "replace")
    else:
        text = str(value)
    return text.split("\x00", 1)[0].strip()


def _get(obj: Any, name: str, default: Any = None) -> Any:
    try:
        return getattr(obj, name, default)
    except Exception:
        return default


def _res_name(entry: Any) -> str:
    name = _get(entry, "name")
    if name:
        text = _clean(_get(name, "string", name))
        if text:
            return text
    ident = _get(entry, "id")
    return str(ident) if ident is not None else ""


def _res_kind(entry: Any) -> str:
    ident = _get(entry, "id")
    if ident is not None and pefile is not None:
        table = getattr(pefile, "RESOURCE_TYPE", {}) or {}
        name = table.get(ident)
        if name:
            return name.lower().replace("rt_", "")
    return _res_name(entry).lower() or "resource"


def _section_flags(characteristics: int) -> List[str]:
    return [label for bit, label in SECTION_FLAGS if characteristics & bit]


def _add_import(rep: Report, module: str, name: str, ordinal: Optional[int],
                seen: set) -> bool:
    key = (module.lower(), name.lower(), ordinal)
    if key in seen:
        return False
    seen.add(key)
    rep.imports.append(Import(module=module, name=name, ordinal=ordinal))
    return True


def _add_library(rep: Report, name: str) -> None:
    name = (name or "").strip()
    if not name:
        return
    lowered = {lib.lower() for lib in rep.libraries}
    if name.lower() not in lowered:
        rep.libraries.append(name)



def _heavy_parse_limit(rep, ctx):
    """Multi-hundred-MB inputs: LIEF/pefile load the whole file into memory
    (>600MB RSS for the 283MB WeChat installer).  Under fast/balanced budgets
    we skip the heavy parser and rely on mmap-based funcbounds + rabin2."""
    profile = getattr(ctx.opts, "profile", "balanced")
    limit_mib = {"fast": 96, "balanced": 512, "deep": 1 << 20}.get(profile, 512)
    return rep.size > limit_mib << 20



class PefileBackend(Backend):
    """PE resources / version info / PDB / TLS / delay imports / findings."""

    name = NAME
    stage = STAGE_FORMAT
    priority = 20
    description = "pefile: resources, version info, PDB, TLS, Rich header, imports"

    # -------------------------------------------------------------- capability
    def available(self) -> bool:
        return _PEFILE_OK

    def unavailable_reason(self) -> str:
        return "" if _PEFILE_OK else f"pefile is not importable: {_PEFILE_ERROR}"

    def supports(self, rep: Report) -> bool:
        return rep.format == "pe"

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
        except Exception as exc:
            rep.error(self.name, f"{type(exc).__name__}: {exc}")

    def _run(self, rep: Report, ctx: Context) -> None:
        try:
            pe = pefile.PE(rep.path, fast_load=False)
        except Exception as exc:
            rep.error(self.name, f"pefile could not parse: {type(exc).__name__}: {exc}")
            return
        if pe is None:
            rep.error(self.name, "pefile returned no PE object")
            return

        summary: Dict[str, Any] = {}
        try:
            self._basic(rep, pe, summary)
            self._sections(rep, pe, summary)
            self._imports(rep, pe, summary)
            self._resources(rep, pe, summary)
            self._version_info(rep, pe, summary)
            self._debug(rep, pe, summary)
            self._tls(rep, pe, summary)
            self._delay_imports(rep, pe, summary)
            self._rich(rep, pe, summary)
            self._overlay(rep, pe, summary)
            self._dotnet(rep, pe, summary)
        finally:
            try:
                pe.close()
            except Exception:
                pass
        rep.tool_results[NAME] = summary
        self._findings(rep, summary)

    # ------------------------------------------------------------------ basic
    def _basic(self, rep: Report, pe: Any, summary: Dict[str, Any]) -> None:
        fh = _get(pe, "FILE_HEADER")
        oh = _get(pe, "OPTIONAL_HEADER")
        machine = int(_get(fh, "Machine", 0) or 0)
        arch = PE_ARCH.get(machine, "")
        if not rep.arch and arch:
            rep.arch = arch
        if not rep.machine and arch:
            rep.machine = arch
        magic = int(_get(oh, "Magic", 0) or 0)
        bits = 64 if magic == 0x20B else 32
        if not rep.bits:
            rep.bits = bits
        rep.endian = "little"
        image_base = int(_get(oh, "ImageBase", 0) or 0)
        if not rep.image_base and image_base:
            rep.image_base = image_base
        if not rep.subsystem:
            sub = int(_get(oh, "Subsystem", 0) or 0)
            rep.subsystem = SUBSYSTEM_NAMES.get(sub, f"subsystem-{sub}" if sub else "")
        if not rep.entrypoint:
            rva = int(_get(oh, "AddressOfEntryPoint", 0) or 0)
            if rva and image_base:
                rep.entrypoint = image_base + rva
        if not rep.compiler and hasattr(pe, "RICH_HEADER"):
            rep.compiler = "MSVC"
        summary.update({
            "machine": hex(machine),
            "arch": arch,
            "bits": bits,
            "image_base": hex(image_base),
            "entrypoint_rva": hex(int(_get(oh, "AddressOfEntryPoint", 0) or 0)),
            "subsystem": rep.subsystem,
            "linker": f"{_get(oh, 'MajorLinkerVersion', 0)}."
                      f"{_get(oh, 'MinorLinkerVersion', 0)}",
            "timestamp": _get(fh, "TimeDateStamp", 0),
            "dll_characteristics": hex(int(_get(oh, "DllCharacteristics", 0) or 0)),
            "checksum": hex(int(_get(oh, "CheckSum", 0) or 0)),
            "size_of_image": _get(oh, "SizeOfImage", 0),
            "size_of_headers": _get(oh, "SizeOfHeaders", 0),
            "is_dll": bool(_safe_call(pe, "is_dll")),
            "is_exe": bool(_safe_call(pe, "is_exe")),
            "is_driver": bool(_safe_call(pe, "is_driver")),
            "imphash": _clean(_safe_call(pe, "get_imphash")),
            "warnings": [_clean(w) for w in
                         (_get(pe, "get_warnings") or (lambda: []))()][:20],
        })

    # --------------------------------------------------------------- sections
    def _sections(self, rep: Report, pe: Any, summary: Dict[str, Any]) -> None:
        pe_sections = _get(pe, "sections") or []
        if not rep.sections:
            for sec in pe_sections[:256]:
                raw_size = int(_get(sec, "SizeOfRawData", 0) or 0)
                vsize = int(_get(sec, "Misc_VirtualSize", 0) or 0)
                rep.sections.append(Section(
                    name=_clean(_get(sec, "Name", "")),
                    va=int(rep.image_base or 0) + int(
                        _get(sec, "VirtualAddress", 0) or 0),
                    vsize=vsize or raw_size,
                    raw_offset=int(_get(sec, "PointerToRawData", 0) or 0),
                    raw_size=raw_size,
                    flags=_section_flags(int(_get(sec, "Characteristics", 0) or 0)),
                ))
        # enrich MD5/entropy using the raw file bytes
        if not pe_sections:
            return
        try:
            with open(rep.path, "rb") as fh:
                data = fh.read()
        except OSError:
            return
        by_name = {_clean(_get(s, "Name", "")).strip("\x00"): s for s in pe_sections}
        for section in rep.sections:
            source = by_name.get(section.name)
            if source is None:
                continue
            off = int(_get(source, "PointerToRawData", 0) or 0)
            size = int(_get(source, "SizeOfRawData", 0) or 0)
            raw = data[off:off + size] if size else b""
            if raw and not section.md5:
                section.md5 = hashlib.md5(raw[: 8 << 20]).hexdigest()
        summary["sections"] = len(pe_sections)

    # ---------------------------------------------------------------- imports
    def _imports(self, rep: Report, pe: Any, summary: Dict[str, Any]) -> None:
        seen = {(i.module.lower(), i.name.lower(), i.ordinal) for i in rep.imports}
        added = 0
        modules = []
        for imp in _get(pe, "DIRECTORY_ENTRY_IMPORT") or []:
            module = _clean(_get(imp, "dll", ""))
            if not module:
                continue
            modules.append(module)
            _add_library(rep, module)
            for entry in _get(imp, "imports") or []:
                name = _clean(_get(entry, "name", ""))
                ordinal = _get(entry, "ordinal")
                if added >= 8000:
                    break
                if _add_import(rep, module, name or f"ord_{ordinal}", ordinal, seen):
                    added += 1
        summary["import_modules"] = modules
        summary["imports_added"] = added
        summary["n_imports"] = len(rep.imports)

    # -------------------------------------------------------------- resources
    def _resources(self, rep: Report, pe: Any, summary: Dict[str, Any]) -> None:
        root = _get(pe, "DIRECTORY_ENTRY_RESOURCE")
        if root is None:
            return
        found: List[Resource] = []
        seen: set = set()
        for type_entry in _get(root, "entries") or []:
            if len(found) >= MAX_RESOURCES:
                break
            kind = _res_kind(type_entry)
            type_dir = _get(type_entry, "directory")
            if type_dir is None:
                continue
            for name_entry in _get(type_dir, "entries") or []:
                if len(found) >= MAX_RESOURCES:
                    break
                res_name = _res_name(name_entry) or kind
                lang_table = _get(name_entry, "directory")
                if lang_table is None:
                    self._push_resource(found, seen, pe, name_entry, res_name, kind, "")
                    continue
                for lang_entry in _get(lang_table, "entries") or []:
                    if len(found) >= MAX_RESOURCES:
                        break
                    lang = _res_name(lang_entry) or ""
                    self._push_resource(found, seen, pe, lang_entry, res_name, kind, lang)
        rep.resources = found
        summary["n_resources"] = len(found)
        summary["resource_kinds"] = sorted({r.kind for r in found})

    def _push_resource(self, out: List[Resource], seen: set, pe: Any,
                       entry: Any, name: str, kind: str, lang: str) -> None:
        data = _get(entry, "data")
        if data is None:
            return
        struct_ = _get(data, "struct")
        if struct_ is None:
            return
        size = int(_get(struct_, "Size", 0) or 0)
        rva = int(_get(struct_, "OffsetToData", 0) or 0)
        key = (name, kind, size, rva)
        if key in seen:
            return
        seen.add(key)
        try:
            offset = pe.get_offset_from_rva(rva) if rva else 0
        except Exception:
            offset = 0
        out.append(Resource(name=name, kind=kind, size=size, offset=offset or 0,
                            language=lang))

    # ------------------------------------------------------------ version info
    def _version_info(self, rep: Report, pe: Any, summary: Dict[str, Any]) -> None:
        info: Dict[str, str] = {}
        for group in _get(pe, "FileInfo") or []:
            for fileinfo in group or []:
                for table in _get(fileinfo, "StringTable") or []:
                    for key, value in (_get(table, "entries") or {}).items():
                        name = _clean(key)
                        text = _clean(value)
                        if name and text:
                            info[name] = text
        # fixed file info (numeric version)
        fixed = {}
        for block in _get(pe, "VS_FIXEDFILEINFO") or []:
            for attr in ("FileVersionMS", "FileVersionLS",
                         "ProductVersionMS", "ProductVersionLS"):
                if hasattr(block, attr):
                    fixed[attr] = getattr(block, attr)
        if fixed:
            info["_fixed"] = ".".join(_split_version(fixed.get("FileVersionMS", 0),
                                                     fixed.get("FileVersionLS", 0)))
        if not info:
            return
        summary["version_info"] = dict(list(info.items())[:MAX_VERSION_ENTRIES])
        if "_fixed" in info:
            summary["file_version"] = info["_fixed"]
        rep.tool_results["version_info"] = summary["version_info"]

    # ------------------------------------------------------------------ debug
    def _debug(self, rep: Report, pe: Any, summary: Dict[str, Any]) -> None:
        entries: List[Dict[str, Any]] = []
        for dbg in _get(pe, "DIRECTORY_ENTRY_DEBUG") or []:
            entry = _get(dbg, "entry")
            struct_ = _get(dbg, "struct")
            item = {
                "type": int(_get(struct_, "Type", 0) or 0),
                "timestamp": int(_get(struct_, "TimeDateStamp", 0) or 0),
            }
            pdb = _clean(_get(entry, "PdbFileName", "")) if entry is not None else ""
            if pdb:
                item["pdb"] = pdb
                guid = _clean(_get(entry, "Signature_String", ""))
                if guid:
                    item["guid"] = guid
                age = _get(entry, "Age")
                if age is not None:
                    item["age"] = age
                summary.setdefault("pdb_paths", []).append(pdb)
                if not rep.tool_results.get("pdb_path"):
                    rep.tool_results["pdb_path"] = pdb
            if item.get("pdb") or item["type"]:
                entries.append(item)
        if entries:
            summary["debug"] = entries[:20]
            summary["pdb_found"] = bool(summary.get("pdb_paths"))

    # -------------------------------------------------------------------- TLS
    def _tls(self, rep: Report, pe: Any, summary: Dict[str, Any]) -> None:
        directory = _get(pe, "DIRECTORY_ENTRY_TLS")
        if not directory:
            return
        tls = _get(directory, "struct")
        callbacks: List[str] = []
        image_base = int(_get(_get(pe, "OPTIONAL_HEADER"), "ImageBase", 0) or 0)
        ptr_size = 8 if int(_get(_get(pe, "OPTIONAL_HEADER"), "Magic", 0) or 0) == 0x20B else 4
        va = int(_get(tls, "AddressOfCallBacks", 0) or 0) if tls is not None else 0
        if va and image_base and va > image_base:
            rva = va - image_base
            for index in range(64):
                try:
                    raw = pe.get_data(rva + index * ptr_size, ptr_size)
                except Exception:
                    break
                if len(raw) < ptr_size:
                    break
                cb = int.from_bytes(raw, "little")
                if not cb:
                    break
                callbacks.append(hex(cb))
        summary["tls"] = {
            "callbacks": callbacks,
            "callback_count": len(callbacks),
            "index_address": hex(int(_get(tls, "AddressOfIndex", 0) or 0)) if tls else None,
        }

    # ---------------------------------------------------------- delay imports
    def _delay_imports(self, rep: Report, pe: Any, summary: Dict[str, Any]) -> None:
        modules = []
        seen = {(i.module.lower(), i.name.lower(), i.ordinal) for i in rep.imports}
        for imp in _get(pe, "DIRECTORY_ENTRY_DELAY_IMPORT") or []:
            module = _clean(_get(imp, "dll", ""))
            if not module:
                continue
            modules.append(module)
            for entry in _get(imp, "imports") or []:
                name = _clean(_get(entry, "name", ""))
                ordinal = _get(entry, "ordinal")
                _add_import(rep, module, name or f"ord_{ordinal}", ordinal, seen)
        if modules:
            summary["delay_imports"] = modules

    # ------------------------------------------------------------------ Rich
    def _rich(self, rep: Report, pe: Any, summary: Dict[str, Any]) -> None:
        rich = _get(pe, "RICH_HEADER")
        if not rich:
            summary["rich_header"] = {"present": False}
            return
        values = list(_get(rich, "values") or [])
        entries: List[Dict[str, Any]] = []
        for index in range(0, len(values) - 1, 2):
            entries.append({"product": hex(values[index]),
                            "build": values[index + 1]})
        summary["rich_header"] = {
            "present": True,
            "checksum": hex(int(_get(rich, "checksum", 0) or 0)),
            "key": bytes(_get(rich, "key", b"") or b"").hex(),
            "entries": entries[:40],
        }

    # --------------------------------------------------------------- overlay
    def _overlay(self, rep: Report, pe: Any, summary: Dict[str, Any]) -> None:
        try:
            start = pe.get_overlay_data_start_offset()
        except Exception:
            start = None
        overlay = b""
        try:
            overlay = pe.get_overlay() or b""
        except Exception:
            overlay = b""
        if start is not None:
            summary["overlay"] = {"offset": hex(int(start)),
                                  "size": len(overlay) if overlay else
                                  max(0, rep.size - int(start))}
        elif overlay:
            summary["overlay"] = {"offset": None, "size": len(overlay)}

    # ----------------------------------------------------------------- .NET
    def _dotnet(self, rep: Report, pe: Any, summary: Dict[str, Any]) -> None:
        has_clr = False
        try:
            data_dir = _get(_get(pe, "OPTIONAL_HEADER"), "DATA_DIRECTORY")
            if data_dir and len(data_dir) > 14:
                has_clr = bool(int(_get(data_dir[14], "VirtualAddress", 0) or 0))
        except Exception:
            has_clr = False
        if not has_clr:
            try:
                with open(rep.path, "rb") as fh:
                    head = fh.read(4 << 20)
                has_clr = b"BSJB" in head
            except OSError:
                has_clr = False
        summary["dotnet"] = has_clr
        if has_clr:
            if "dotnet" not in rep.subformat:
                rep.subformat = (rep.subformat + "+dotnet").lstrip("+")

    # -------------------------------------------------------------- findings
    def _findings(self, rep: Report, summary: Dict[str, Any]) -> None:
        # suspicious imports grouped by behaviour
        groups: Dict[str, List[str]] = {}
        for imp in rep.imports:
            name = (imp.name or "").lower()
            if not name:
                continue
            hit = SUSPICIOUS_IMPORTS.get(name)
            if hit is None and name.startswith("virtualalloc"):
                hit = ("process-injection", "notice")
            if hit is None and name.startswith("urlDownload"):
                hit = ("network", "notice")
            if hit is None and name.startswith("wsasocket"):
                hit = ("network", "notice")
            if hit is None and name.startswith("createremotethread"):
                hit = ("process-injection", "notice")
            if hit is None and name.startswith("regsetvalue"):
                hit = ("persistence", "notice")
            if hit is None:
                continue
            category = hit[0]
            if imp.name not in groups.setdefault(category, []):
                groups[category].append(imp.name)
        for category, names in sorted(groups.items()):
            level = CATEGORY_LEVEL.get(category, "info")
            rep.add_finding(level, CATEGORY_TITLE.get(category, f"{category} APIs"),
                            ", ".join(sorted(names)[:24]), self.name)
        # PDB path disclosure
        pdbs = summary.get("pdb_paths") or []
        if pdbs:
            rep.add_finding("info", "exposed PDB path",
                            "; ".join(pdbs[:4]), self.name)
        # TLS callbacks often mean anti-debug / runtime init
        tls = summary.get("tls") or {}
        if tls.get("callback_count"):
            rep.add_finding("info", "TLS callbacks",
                            f"{tls['callback_count']} callback(s): "
                            + ", ".join(tls.get("callbacks", [])[:8]), self.name)
        # version metadata is useful for attribution
        info = summary.get("version_info") or {}
        interesting = {k: info[k] for k in
                       ("CompanyName", "ProductName", "FileDescription",
                        "OriginalFilename", "FileVersion", "ProductVersion",
                        "LegalCopyright", "InternalName")
                       if k in info}
        if interesting:
            rep.add_finding(
                "info", "PE version metadata",
                "; ".join(f"{k}={v}" for k, v in interesting.items()), self.name)
        if summary.get("file_version"):
            rep.tool_results["file_version"] = summary["file_version"]
        # .NET assembly
        if summary.get("dotnet"):
            rep.add_finding("info", "managed .NET assembly",
                            "CLR runtime header / BSJB metadata present", self.name)
        # overlay
        overlay = summary.get("overlay") or {}
        if overlay.get("size", 0) > 512:
            rep.add_finding("info", "overlay data",
                            f"{overlay['size']} bytes appended after the last section",
                            self.name)
        # delay imports are a weak signal of deliberate import hiding
        if summary.get("delay_imports"):
            rep.add_finding("info", "delay-loaded imports",
                            ", ".join(summary["delay_imports"][:12]), self.name)


# --------------------------------------------------------------------- helpers
def _safe_call(obj: Any, method: str, *args: Any) -> Any:
    fn = _get(obj, method)
    if not callable(fn):
        return None
    try:
        return fn(*args)
    except Exception:
        return None


def _split_version(ms: int, ls: int) -> List[str]:
    try:
        return [str((ms >> 16) & 0xFFFF), str(ms & 0xFFFF),
                str((ls >> 16) & 0xFFFF), str(ls & 0xFFFF)]
    except Exception:
        return ["0", "0", "0", "0"]


BACKENDS = [PefileBackend]
