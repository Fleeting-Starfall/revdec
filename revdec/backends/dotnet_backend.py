"""Managed .NET metadata backend (dnfile).

Runs for PE files that carry a CLR runtime header (or that triage already
flagged as ``.NET``).  It enumerates the CLI metadata tables and reports what a
reverse engineer wants first:

* assembly identity (name/version/culture/MVID) and target framework
* namespaces / classes / methods / fields counts and samples
* assembly references (System.* dependencies)
* user-string (#US) samples and count
* obfuscation hints: short/garbage metadata names, unusually high user-string
  counts and known protector markers (ConfuserEx, .NET Reactor, ...)

Only a bounded slice of each table is materialised so memory stays flat on
huge (or maliciously inflated) assemblies.
"""
from __future__ import annotations

import os
import re
import struct
from collections import Counter
from typing import Any, Dict, List, Optional

from ..model import Report
from .base import STAGE_FORMAT, Backend, Context

try:  # pragma: no cover - import guard
    import dnfile  # type: ignore

    _DNFILE_OK = True
    _DNFILE_ERROR = ""
except Exception as exc:  # pragma: no cover
    dnfile = None  # type: ignore
    _DNFILE_OK = False
    _DNFILE_ERROR = f"{type(exc).__name__}: {exc}"

NAME = "dotnet"
MAX_CLASSES = 5000
MAX_METHODS = 5000
MAX_USER_STRINGS = 3000
MAX_SAMPLES = 40
TABLE_NAMES = (
    "TypeDef", "TypeRef", "MethodDef", "MemberRef", "Field", "Param",
    "Property", "Event", "Assembly", "AssemblyRef", "Module", "ModuleRef",
    "ManifestResource", "CustomAttribute", "NestedClass", "InterfaceImpl",
    "MethodImpl", "StandAloneSig", "TypeSpec", "MethodSpec", "GenericParam",
    "DeclSecurity", "ImplMap", "Constant", "ClassLayout", "FieldLayout",
    "MethodSemantics", "PropertyMap", "EventMap", "ModulRef",
)
TFM_RE = re.compile(
    rb"\.(?:NETFramework|NETCoreApp|NETStandard|NETPlatform),"
    rb"Version=v[\d.]+|(?:NETFramework|NETCoreApp|NETStandard),Version=v[\d.]+")
PROTECTOR_MARKERS = (
    "ConfuserEx", "ConfusedBy", ".NET Reactor", "Eazfuscator", "SmartAssembly",
    "Dotfuscator", "Babel Obfuscator", "Obfuscar", "Agile.NET",
    "NETGuard", "Salamander", "Phoenix Protector", "Themida",
)
SHORT_NAME_RE = re.compile(r"^(?:[A-Za-z]?\d{0,3}|[A-Za-z])$")


def _get(obj: Any, name: str, default: Any = None) -> Any:
    try:
        return getattr(obj, name, default)
    except Exception:
        return default


def _s(value: Any) -> str:
    """dnfile heap items (HeapItemString/Guid) stringify to their content."""
    if value is None:
        return ""
    try:
        text = str(value)
    except Exception:
        return ""
    return text.strip("\x00").strip()


def _count(table: Any) -> int:
    rows = _get(table, "rows")
    try:
        return len(rows) if rows is not None else 0
    except Exception:
        return 0


def _rows(table: Any, limit: int) -> List[Any]:
    rows = _get(table, "rows")
    if not rows:
        return []
    try:
        return list(rows)[:limit]
    except Exception:
        return []


def _row_of(item: Any) -> Any:
    row = getattr(item, "row", None)
    return row if row is not None else item


def _member_name(item: Any) -> str:
    return _s(_get(_row_of(item), "Name"))


def _index_row_type_name(index: Any) -> str:
    row = getattr(index, "row", None)
    if row is None:
        return ""
    ns = _s(_get(row, "TypeNamespace"))
    name = _s(_get(row, "TypeName"))
    return f"{ns}.{name}" if ns else name


def _has_clr_header(path: str) -> bool:
    """Cheap raw-header check for the CLR runtime data directory (index 14)."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
    except OSError:
        return False
    try:
        if head[:2] != b"MZ":
            return False
        pe_off = struct.unpack_from("<I", head, 0x3C)[0]
        if head[pe_off:pe_off + 4] != b"PE\x00\x00":
            return False
        coff = pe_off + 4
        opt_size = struct.unpack_from("<H", head, coff + 16)[0]
        opt = coff + 20
        magic = struct.unpack_from("<H", head, opt)[0]
        dd_off = opt + (112 if magic == 0x20B else 96)
        if dd_off + 15 * 8 > len(head):
            return False
        rva = struct.unpack_from("<I", head, dd_off + 14 * 8)[0]
        if rva:
            return True
    except struct.error:
        return False
    return False


def _parse_user_strings(heap: bytes, limit: int = MAX_USER_STRINGS) -> List[str]:
    """Walk the #US heap manually (compressed length + UTF-16 + flag byte)."""
    strings: List[str] = []
    if not heap:
        return strings
    offset = 1  # byte 0 is a lone zero terminator
    guard = 0
    while offset < len(heap) and len(strings) < limit and guard < limit * 8:
        guard += 1
        first = heap[offset]
        if first == 0:
            offset += 1
            continue
        if first & 0x80 == 0:
            length = first
            prefix = 1
        elif first & 0xC0 == 0x80:
            if offset + 1 >= len(heap):
                break
            length = ((first & 0x3F) << 8) | heap[offset + 1]
            prefix = 2
        elif first & 0xE0 == 0xC0:
            if offset + 3 >= len(heap):
                break
            length = ((first & 0x1F) << 24) | (heap[offset + 1] << 16) | \
                (heap[offset + 2] << 8) | heap[offset + 3]
            prefix = 4
        else:  # reserved/invalid lead byte
            break
        end = offset + prefix + length
        if end > len(heap) or length == 0:
            offset = end if end > offset else offset + 1
            continue
        raw = heap[offset + prefix:end - 1]  # last byte is the 0x01 flag
        try:
            text = raw.decode("utf-16-le", "replace")
        except Exception:
            text = ""
        text = text.replace("\x00", "")
        if len(text) > 1:
            strings.append(_clip(text))
        offset = end
    return strings


def _clip(text: str, limit: int = 300) -> str:
    text = "".join(ch if ch.isprintable() or ch in "\t" else " " for ch in text)
    return text[:limit]


_SIGNATURE_SCALARS = {
    0x01: "void", 0x02: "bool", 0x03: "char", 0x04: "sbyte", 0x05: "byte",
    0x06: "short", 0x07: "ushort", 0x08: "int", 0x09: "uint", 0x0A: "long",
    0x0B: "ulong", 0x0C: "float", 0x0D: "double", 0x0E: "string",
    0x18: "nint", 0x19: "nuint", 0x1C: "object",
}
_CS_ALIASES = {
    "Void": "void", "Boolean": "bool", "Char": "char", "SByte": "sbyte",
    "Byte": "byte", "Int16": "short", "UInt16": "ushort", "Int32": "int",
    "UInt32": "uint", "Int64": "long", "UInt64": "ulong", "Single": "float",
    "Double": "double", "String": "string", "Object": "object",
    "Decimal": "decimal", "IntPtr": "nint", "UIntPtr": "nuint",
}


def _read_compressed(data: bytes, pos: int) -> Tuple[int, int]:
    """Read an ECMA-335 compressed unsigned integer."""
    if pos >= len(data):
        return 0, pos
    first = data[pos]
    if first & 0x80 == 0:
        return first, pos + 1
    if first & 0xC0 == 0x80:
        if pos + 1 >= len(data):
            return 0, pos + 1
        return ((first & 0x3F) << 8) | data[pos + 1], pos + 2
    if pos + 3 < len(data):
        return (((first & 0x1F) << 24) | (data[pos + 1] << 16)
                | (data[pos + 2] << 8) | data[pos + 3]), pos + 4
    return 0, pos + 4


def _signature_blob(owner: Any) -> bytes:
    blob = _get(owner, "Signature")
    value = _get(blob, "value") if blob is not None else None
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, list):
        try:
            return bytes(value)
        except (TypeError, ValueError):
            return b""
    return b""


def _coded_type_name(value: int, tables: Any, depth: int = 0) -> str:
    tag = value & 0x3
    index = value >> 2
    if index <= 0 or depth > 8:
        return "?"
    if tag == 0:      # TypeDef
        rows = _get(_get(tables, "TypeDef"), "rows") or []
    elif tag == 1:    # TypeRef
        rows = _get(_get(tables, "TypeRef"), "rows") or []
    else:             # TypeSpec
        rows = _get(_get(tables, "TypeSpec"), "rows") or []
        if index <= len(rows):
            blob = _signature_blob(rows[index - 1])
            if blob:
                text, _pos = _sig_type(blob, 0, tables, depth + 1)
                return text
        return "?"
    if index > len(rows):
        return "?"
    row = rows[index - 1]
    namespace = _s(_get(row, "TypeNamespace"))
    name = _s(_get(row, "TypeName"))
    if namespace == "System" and name in _CS_ALIASES:
        return _CS_ALIASES[name]
    return f"{namespace}.{name}" if namespace else name


def _sig_type(data: bytes, pos: int, tables: Any,
              depth: int = 0) -> Tuple[str, int]:
    """Decode one type from an ECMA-335 signature blob."""
    if depth > 12 or pos >= len(data):
        return "?", pos
    element = data[pos]
    pos += 1
    scalar = _SIGNATURE_SCALARS.get(element)
    if scalar is not None:
        return scalar, pos
    if element in (0x11, 0x12):          # VALUETYPE / CLASS
        value, pos = _read_compressed(data, pos)
        return _coded_type_name(value, tables, depth), pos
    if element == 0x13:                  # VAR (!0)
        number, pos = _read_compressed(data, pos)
        return f"!{number}", pos
    if element == 0x1E:                  # MVAR (!!0)
        number, pos = _read_compressed(data, pos)
        return f"!!{number}", pos
    if element == 0x1D:                  # SZARRAY
        inner, pos = _sig_type(data, pos, tables, depth + 1)
        return inner + "[]", pos
    if element == 0x14:                  # ARRAY (multi-dimensional)
        inner, pos = _sig_type(data, pos, tables, depth + 1)
        rank, pos = _read_compressed(data, pos)
        sizes, pos = _read_compressed(data, pos)
        for _ in range(min(sizes, 32)):
            _, pos = _read_compressed(data, pos)
        lo_bounds, pos = _read_compressed(data, pos)
        for _ in range(min(lo_bounds, 32)):
            _, pos = _read_compressed(data, pos)
        return f"{inner}[{',' * max(0, rank - 1)}]", pos
    if element in (0x0F, 0x10):          # PTR / BYREF
        inner, pos = _sig_type(data, pos, tables, depth + 1)
        return inner + ("*" if element == 0x0F else "&"), pos
    if element == 0x15:                  # GENERICINST
        value, pos = _read_compressed(data, pos)
        base = _coded_type_name(value, tables, depth)
        argc, pos = _read_compressed(data, pos)
        args: List[str] = []
        for _ in range(min(argc, 32)):
            argument, pos = _sig_type(data, pos, tables, depth + 1)
            args.append(argument)
        return f"{base}<{', '.join(args)}>", pos
    if element in (0x1F, 0x20, 0x45):    # CMOD_REQD / CMOD_OPT / PINNED
        _value, pos = _read_compressed(data, pos) if element != 0x45 else (0, pos)
        return _sig_type(data, pos, tables, depth + 1)
    if element == 0x1B:                  # FNPTR
        _returns, _params, pos = _parse_method_signature_at(data, pos, tables,
                                                            depth + 1)
        return "method*", pos
    if element == 0x16:                  # TYPEDBYREF
        return "ref", pos
    return f"<0x{element:02x}>", pos


def _parse_method_signature_at(data: bytes, pos: int, tables: Any,
                               depth: int = 0) -> Tuple[str, List[str], int]:
    if pos >= len(data):
        return "void", [], pos
    convention = data[pos]
    pos += 1
    if convention & 0x10:                # GENERIC: generic parameter count
        _count, pos = _read_compressed(data, pos)
    param_count, pos = _read_compressed(data, pos)
    returns, pos = _sig_type(data, pos, tables, depth + 1)
    params: List[str] = []
    for _ in range(min(param_count, 256)):
        if pos < len(data) and data[pos] == 0x41:   # sentinel (...)
            pos += 1
        param_type, pos = _sig_type(data, pos, tables, depth + 1)
        params.append(param_type)
    return returns, params, pos


def _method_signature(row: Any, tables: Any, class_name: str) -> Dict[str, Any]:
    name = _s(_get(row, "Name")) or "?"
    try:
        returns, param_types, _pos = _parse_method_signature_at(
            _signature_blob(row), 0, tables)
    except Exception:
        returns, param_types = "void", []
    names: Dict[int, str] = {}
    for item in _get(row, "ParamList") or []:
        param_row = _row_of(item)
        try:
            sequence = int(_get(param_row, "Sequence") or 0)
        except (TypeError, ValueError):
            sequence = 0
        param_name = _s(_get(param_row, "Name"))
        if sequence > 0 and param_name:
            names[sequence - 1] = param_name
    rendered: List[str] = []
    for index, param_type in enumerate(param_types):
        param_name = names.get(index, "")
        rendered.append(f"{param_type} {param_name}".strip())
    flags = _get(row, "Flags")
    access = "public"
    if getattr(flags, "mdPrivate", False):
        access = "private"
    elif getattr(flags, "mdFamily", False):
        access = "protected"
    elif getattr(flags, "mdAssem", False):
        access = "internal"
    static = "static " if getattr(flags, "mdStatic", False) else ""
    display = name
    if name in (".ctor", ".cctor"):
        display = class_name.rsplit(".", 1)[-1]
    return {"name": name,
            "signature": f"{access} {static}{returns} {display}({', '.join(rendered)})",
            "returns": returns, "params": rendered}


def _field_signature(row: Any, tables: Any) -> str:
    try:
        _return, pos = _sig_type(_signature_blob(row), 1, tables)
        return _return
    except Exception:
        return "object"

class DotnetBackend(Backend):
    """dnfile: assembly identity, namespaces/classes/methods, #US, obfuscation."""

    name = NAME
    stage = STAGE_FORMAT
    priority = 25
    description = "dnfile: .NET metadata tables, user strings, obfuscation hints"

    # -------------------------------------------------------------- capability
    def available(self) -> bool:
        return _DNFILE_OK

    def unavailable_reason(self) -> str:
        return "" if _DNFILE_OK else f"dnfile is not importable: {_DNFILE_ERROR}"

    def supports(self, rep: Report) -> bool:
        if rep.format != "pe":
            return False
        if "dotnet" in (rep.subformat or "").lower():
            return True
        return _has_clr_header(rep.path)

    # -------------------------------------------------------------------- work
    def apply(self, rep: Report, ctx: Context) -> None:
        try:
            self._run(rep, ctx)
        except Exception as exc:
            rep.error(self.name, f"{type(exc).__name__}: {exc}")

    def _run(self, rep: Report, ctx: Context) -> None:
        try:
            pe = dnfile.dnPE(rep.path)
        except Exception as exc:
            rep.error(self.name, f"dnfile could not parse: {type(exc).__name__}: {exc}")
            return
        try:
            net = _get(pe, "net")
            if net is None:
                rep.tool_results[NAME] = {"present": False,
                                          "note": "no CLR metadata (BSJB) found"}
                return
            summary: Dict[str, Any] = {"present": True}
            try:
                self._assembly(rep, net, summary)
                self._tables(rep, net, summary)
                try:
                    self._dump_types(rep, net, ctx, summary)
                except Exception as exc:
                    summary["type_dump_error"] = f"{type(exc).__name__}: {exc}"
                self._user_strings(rep, net, summary)
                self._target_framework(rep, summary)
                self._obfuscation(rep, net, summary)
            finally:
                rep.tool_results[NAME] = summary
            self._findings(rep, summary)
        finally:
            try:
                pe.close()
            except Exception:
                pass

    # --------------------------------------------------------------- assembly
    def _assembly(self, rep: Report, net: Any, summary: Dict[str, Any]) -> None:
        metadata = _get(net, "metadata")
        md_struct = _get(metadata, "struct")
        version = ""
        raw_version = _get(md_struct, "Version", b"")
        if isinstance(raw_version, (bytes, bytearray)):
            version = bytes(raw_version).split(b"\x00", 1)[0].decode(
                "latin-1", "replace")
        clr_struct = _get(net, "struct")
        runtime = ""
        major = _get(clr_struct, "MajorRuntimeVersion")
        minor = _get(clr_struct, "MinorRuntimeVersion")
        if major is not None:
            runtime = f"{major}.{minor}"
        tables = _get(net, "mdtables")
        assembly = _get(tables, "Assembly")
        rows = _rows(assembly, 1)
        info: Dict[str, Any] = {"metadata_version": version,
                                "runtime_version": runtime}
        if rows:
            row = rows[0]
            info.update({
                "name": _s(_get(row, "Name")),
                "version": "{}.{}.{}.{}".format(
                    _get(row, "MajorVersion", 0), _get(row, "MinorVersion", 0),
                    _get(row, "BuildNumber", 0), _get(row, "RevisionNumber", 0)),
                "culture": _s(_get(row, "Culture")),
                "flags": _get(row, "Flags"),
                "strong_name": bool(_get(row, "PublicKey")),
            })
        module = _rows(_get(tables, "Module"), 1)
        if module:
            row = module[0]
            info["module"] = _s(_get(row, "Name"))
            mvid = _get(row, "Mvid")
            if mvid is not None:
                info["mvid"] = _s(mvid)
        info["flags"] = repr(_get(net, "Flags"))[:400]
        entry = _get(clr_struct, "EntryPointTokenOrRva")
        if entry:
            try:
                info["entrypoint"] = hex(int(entry))
            except (TypeError, ValueError):
                info["entrypoint"] = str(entry)
        summary.update(info)
        registry = _get(tables, "AssemblyRef")
        refs: List[str] = []
        for row in _rows(registry, 64):
            name = _s(_get(row, "Name"))
            if name:
                refs.append(name)
                lowered = {lib.lower() for lib in rep.libraries}
                if name.lower() not in lowered:
                    rep.libraries.append(name)
        summary["assembly_refs"] = refs
        if not rep.compiler:
            rep.compiler = ".NET"
        if "dotnet" not in (rep.subformat or "").lower():
            rep.subformat = (rep.subformat + "+dotnet").lstrip("+")

    # ----------------------------------------------------------------- tables
    def _tables(self, rep: Report, net: Any, summary: Dict[str, Any]) -> None:
        tables = _get(net, "mdtables")
        if tables is None:
            return
        counts: Dict[str, int] = {}
        for name in TABLE_NAMES:
            table = _get(tables, name)
            if table is not None:
                counts[name] = _count(table)
        summary["table_counts"] = counts

        classes = _rows(_get(tables, "TypeDef"), MAX_CLASSES)
        namespaces: Counter = Counter()
        class_names: List[str] = []
        short_names = 0
        for row in classes:
            ns = _s(_get(row, "TypeNamespace"))
            cls = _s(_get(row, "TypeName"))
            if not cls:
                continue
            if ns:
                namespaces[ns] += 1
                full = f"{ns}.{cls}"
            else:
                full = cls
            class_names.append(full)
            if SHORT_NAME_RE.match(cls):
                short_names += 1
        summary["classes"] = len(classes)
        summary["class_names"] = class_names[:300]
        summary["namespaces"] = [[ns, count] for ns, count in
                                 namespaces.most_common(120)]
        summary["uncategorized_class_count"] = len(classes) - len(class_names)

        methods = _rows(_get(tables, "MethodDef"), MAX_METHODS)
        method_names: List[str] = []
        short_methods = 0
        for row in methods:
            name = _s(_get(row, "Name"))
            if not name:
                continue
            method_names.append(name)
            if len(name) <= 2:
                short_methods += 1
        summary["methods"] = len(methods)
        summary["method_samples"] = method_names[:60]
        summary["short_names"] = {"classes": short_names,
                                  "methods": short_methods}

        type_refs = _rows(_get(tables, "TypeRef"), MAX_CLASSES)
        ref_namespaces: Counter = Counter()
        confused = False
        for row in type_refs:
            ns = _s(_get(row, "TypeNamespace"))
            cls = _s(_get(row, "TypeName"))
            if ns:
                ref_namespaces[ns] += 1
            if "confused" in cls.lower() or "obfusc" in cls.lower():
                confused = True
        summary["type_refs"] = len(type_refs)
        summary["referenced_namespaces"] = [[ns, count] for ns, count in
                                            ref_namespaces.most_common(60)]
        if confused:
            summary["obfuscator_type_marker"] = True
        summary["resources"] = _count(_get(tables, "ManifestResource"))

    # ------------------------------------------------------------ user strings
    # ------------------------------------------------------------- type dump
    def _dump_types(self, rep: Report, net: Any, ctx: Context,
                    summary: Dict[str, Any]) -> None:
        """Emit a class-dump style listing from the CLR metadata tables."""
        tables = _get(net, "mdtables")
        typedefs = _get(tables, "TypeDef") if tables is not None else None
        if typedefs is None:
            return
        property_map: Dict[int, List[str]] = {}
        event_map: Dict[int, List[str]] = {}
        for table_name, target in (("PropertyMap", property_map),
                                   ("EventMap", event_map)):
            try:
                table = _get(tables, table_name)
                for row in _rows(table, MAX_CLASSES):
                    parent = _get(row, "Parent")
                    index = getattr(parent, "row_index", None)
                    if index is None:
                        continue
                    names = [_member_name(item)
                             for item in (_get(row, "PropertyList" if table_name == "PropertyMap"
                                               else "EventList") or [])]
                    names = [n for n in names if n]
                    if names:
                        target[index] = names
            except Exception:
                continue

        entries: List[Dict[str, Any]] = []
        for index, row in enumerate(_rows(typedefs, MAX_CLASSES), start=1):
            name = _s(_get(row, "TypeName"))
            if not name or name == "<Module>":
                continue
            namespace = _s(_get(row, "TypeNamespace"))
            flags = _get(row, "Flags")
            if getattr(flags, "tdPublic", False):
                access = "public"
            elif getattr(flags, "tdNestedPublic", False):
                access = "nested public"
            elif getattr(flags, "tdNestedPrivate", False):
                access = "nested private"
            else:
                access = "internal"
            base = _index_row_type_name(_get(row, "Extends"))
            if getattr(flags, "tdInterface", False):
                kind = "interface"
            elif base == "System.Enum":
                kind = "enum"
            elif base == "System.ValueType":
                kind = "struct"
            elif base in ("System.MulticastDelegate", "System.Delegate"):
                kind = "delegate"
            else:
                kind = "class"
            methods: List[Dict[str, Any]] = []
            for item in (_get(row, "MethodList") or [])[:400]:
                member_row = _row_of(item)
                member_name = _s(_get(member_row, "Name"))
                if not member_name:
                    continue
                try:
                    methods.append(_method_signature(member_row, tables, name))
                except Exception:
                    methods.append({"name": member_name,
                                    "signature": member_name})
            fields: List[str] = []
            for item in (_get(row, "FieldList") or [])[:300]:
                field_row = _row_of(item)
                field_name = _s(_get(field_row, "Name"))
                if not field_name:
                    continue
                fields.append(f"{_field_signature(field_row, tables)} {field_name}")
            entries.append({
                "name": name,
                "namespace": namespace,
                "full_name": f"{namespace}.{name}" if namespace else name,
                "access": access,
                "kind": kind,
                "base": base,
                "methods": methods[:200],
                "fields": fields[:200],
                "properties": property_map.get(index, [])[:100],
                "events": event_map.get(index, [])[:100],
            })
        if not entries:
            return
        entries.sort(key=lambda item: (item["namespace"], item["name"]))
        entry_samples = [{
            "name": item["full_name"],
            "kind": item["kind"],
            "base": item["base"],
            "methods": len(item["methods"]),
            "fields": len(item["fields"]),
            "properties": len(item["properties"]),
        } for item in entries[:40]]
        assembly = summary.get("name") or ""
        version = summary.get("version") or ""
        runtime = summary.get("runtime_version") or ""
        lines = [f"// revdec .NET metadata: {os.path.basename(rep.path)}",
                 f"// assembly: {assembly} {version}".rstrip(),
                 f"// runtime: {runtime}".rstrip(),
                 f"// types: {len(entries)}", ""]
        current_ns = None
        for item in entries:
            namespace = item["namespace"]
            if namespace != current_ns:
                if current_ns is not None:
                    lines.append("}")
                    lines.append("")
                if namespace:
                    lines.append(f"namespace {namespace} {{")
                current_ns = namespace
            base = f" : {item['base']}" if item["base"] else ""
            indent = "    " if namespace else ""
            lines.append(f"{indent}{item['access']} {item['kind']} "
                         f"{item['name']}{base} {{")
            for method in item["methods"]:
                lines.append(f"{indent}    {method.get('signature') or method.get('name')};")
            for prop in item["properties"]:
                lines.append(f"{indent}    property {prop};")
            for field in item["fields"]:
                lines.append(f"{indent}    {field};")
            for event in item["events"]:
                lines.append(f"{indent}    event {event};")
            lines.append(f"{indent}}}")
            lines.append("")
        if current_ns:
            lines.append("}")
        text = "\n".join(lines)[:2_000_000]
        path = ctx.save_text("dotnet-types.txt", text)
        rep.add_artifact("dotnet-types", path, self.name,
                         f"{len(entries)} types from CLR metadata")
        summary["artifact"] = path
        summary["types_dumped"] = len(entries)
        summary["type_samples"] = entry_samples

    def _user_strings(self, rep: Report, net: Any, summary: Dict[str, Any]) -> None:
        heap = _get(net, "user_strings")
        data = _get(heap, "__data__")
        size = _get(heap, "_data_size", 0) or 0
        if data is None:
            return
        try:
            raw = bytes(data)[: int(size)] if size else bytes(data)
        except Exception:
            return
        strings = _parse_user_strings(raw, MAX_USER_STRINGS)
        summary["user_strings"] = len(strings)
        summary["user_string_samples"] = strings[:MAX_SAMPLES]
        if strings:
            rep.strings.extend({
                "offset": 0, "value": text, "kind": "dotnet-user-string",
            } for text in strings[:60] if not any(
                entry.get("value") == text for entry in rep.strings[:400]))

    # -------------------------------------------------------- target framework
    def _target_framework(self, rep: Report, summary: Dict[str, Any]) -> None:
        frameworks: List[str] = []
        try:
            with open(rep.path, "rb") as fh:
                data = fh.read(8 << 20)
        except OSError:
            data = b""
        for match in TFM_RE.finditer(data):
            text = match.group(0).decode("latin-1", "replace")
            if text.startswith("."):
                text = text[1:]
            if text and text not in frameworks:
                frameworks.append(text)
            if len(frameworks) >= 8:
                break
        if frameworks:
            summary["target_frameworks"] = frameworks

    # ------------------------------------------------------------- obfuscation
    def _obfuscation(self, rep: Report, net: Any, summary: Dict[str, Any]) -> None:
        hints: List[str] = []
        counts = summary.get("table_counts") or {}
        total_classes = max(1, int(counts.get("TypeDef", 0)))
        short = summary.get("short_names") or {}
        short_classes = int(short.get("classes", 0))
        short_methods = int(short.get("methods", 0))
        total_methods = max(1, int(counts.get("MethodDef", 0)))
        if total_classes >= 20 and short_classes / total_classes > 0.35:
            hints.append(f"{short_classes}/{total_classes} class names are 1-3 chars")
        if total_methods >= 20 and short_methods / total_methods > 0.35:
            hints.append(f"{short_methods}/{total_methods} method names are <=2 chars")
        if summary.get("obfuscator_type_marker"):
            hints.append("metadata references a 'ConfusedBy'/obfuscator type")
        # user string count: very high counts often mean string encryption residue
        user_strings = int(summary.get("user_strings", 0) or 0)
        if user_strings >= 2500:
            hints.append(f"large user-string heap ({user_strings} strings)")
        # known protector markers in the file / triage
        markers: List[str] = []
        for marker in PROTECTOR_MARKERS:
            if marker.lower() in {p.lower() for p in rep.packed}:
                markers.append(marker)
        try:
            with open(rep.path, "rb") as fh:
                data = fh.read(16 << 20)
        except OSError:
            data = b""
        if data:
            for marker in PROTECTOR_MARKERS:
                if marker.encode() in data and marker not in markers:
                    markers.append(marker)
                    if marker not in rep.packed:
                        rep.packed.append(marker)
        if markers:
            hints.append("protector markers: " + ", ".join(markers))
        summary["obfuscation_hints"] = hints

    # ---------------------------------------------------------------- findings
    def _findings(self, rep: Report, summary: Dict[str, Any]) -> None:
        name = summary.get("name") or summary.get("module") or "unknown"
        version = summary.get("version") or ""
        tfm = ", ".join(summary.get("target_frameworks") or [])
        detail = f"assembly={name} {version}".strip()
        if tfm:
            detail += f"; target={tfm}"
        detail += (f"; classes={summary.get('classes', 0)}"
                   f" methods={summary.get('methods', 0)}"
                   f" user_strings={summary.get('user_strings', 0)}")
        rep.add_finding("info", "managed .NET assembly identity", detail, self.name)
        hints = summary.get("obfuscation_hints") or []
        if hints:
            rep.add_finding("notice", "possible .NET obfuscation",
                            "; ".join(hints[:8]), self.name)
        refs = summary.get("assembly_refs") or []
        if refs:
            rep.add_finding("info", "assembly references",
                            ", ".join(refs[:16]), self.name)


BACKENDS = [DotnetBackend]
