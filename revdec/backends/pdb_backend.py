"""PDB debug-information backend (stage ``analysis``).

MSVC-built (and clang-cl / lld-link built) PE binaries keep their debug
information in a Program Database (``.pdb``) referenced by the CodeView entry
of the PE debug directory.  That gives the same class of information DWARF
gives on ELF/Mach-O: subprogram names + full signatures, struct/union/class
layout with member offsets, enums and typedefs.

The parsing is done through ``llvm-pdbutil dump`` (shipped by Xcode's CLT via
Homebrew LLVM, by llvm-mingw under ``tools/``, or on PATH):

* ``-types``    -> TPI stream: LF_STRUCTURE / LF_CLASS / LF_UNION / LF_ENUM /
                   LF_TYPEDEF / LF_FIELDLIST records;
* ``-symbols``  -> module stream: S_GPROC32 / S_LPROC32 with addresses and
                   resolved procedure types;
* ``-publics``  -> S_PUB32 public function symbols.

The PE's own section table (read with ``pefile``) converts PDB
``section:offset`` addresses to RVAs and then VAs, so recovered names/signature
can be written back onto the report's functions.  Decorated MSVC C++ names are
demangled with ``llvm-undname`` when it is available.

Output: ``tool_results["pdb_info"]``, a class-dump style
``artifacts/xx-pdb-types.txt``, a report section and function renames.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from typing import Any, Dict, List, Optional, Tuple

from ..model import Report, Symbol
from .base import STAGE_ANALYSIS, Backend, Context

NAME = "pdb_info"
TIMEOUT = 180.0
MAX_LINES = 3_000_000
MAX_TYPES = 4000
MAX_FUNCTIONS = 20000
MAX_PUBLICS = 20000
MAX_ARTIFACT_CHARS = 3_000_000

try:  # pragma: no cover - optional dependency guard
    import pefile  # type: ignore

    _PEFILE_OK = True
except Exception:  # pragma: no cover
    pefile = None  # type: ignore
    _PEFILE_OK = False

_RECORD_RE = re.compile(r"^\s*(0x[0-9a-fA-F]+) \| (LF_[A-Z0-9_]+) \[size = \d+\](?: `(.*)`)?\s*$")
_SECTION_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9 ()]+?)\s*$")
_PROC_RE = re.compile(r"^\s*\d+ \| (S_[GL]PROC32(?:_ID)?) \[size = \d+\] `([^`]*)`")
_PUB_RE = re.compile(r"^\s*\d+ \| S_PUB32 \[size = \d+\] `([^`]*)`")
_ADDR_RE = re.compile(r"addr = ([0-9a-fA-F]{4}):([0-9a-fA-F]+)")
_TYPE_TEXT_RE = re.compile(r"\((.*)\)\s*$")
_MEMBER_RE = re.compile(
    r"- LF_MEMBER \[name = `([^`]*)`, Type = 0x[0-9a-fA-F]+ \(([^)]*)\), "
    r"offset = (\d+)")
_ENUMERATE_RE = re.compile(r"- LF_ENUMERATE \[([^=]+?)\s*=\s*(-?\d+)")
_SIZEOF_RE = re.compile(r"sizeof (\d+)")
_FIELDLIST_RE = re.compile(r"field list: (0x[0-9a-fA-F]+)")
_UNDECORATED_RE = re.compile(r"^(?:[A-Za-z_][\w:<>~*&\s]*\s)?(?:__\w+\s+)?([~\w:<>]+(?:::\w+)*)\s*\(")

_LINE_RANGE_RE = re.compile(r"^\s*([0-9a-fA-F]{4}):([0-9a-fA-F]+)-([0-9a-fA-F]+), line/addr entries")
_LINE_PAIR_RE = re.compile(r"(\d+)\s+([0-9a-fA-F]+)")
_SOURCE_FILE_RE = re.compile(r"^(\S.*\S)\s+\(MD5:")
_LOCAL_RE = re.compile(r"^\s*\d+ \| S_LOCAL \[size = \d+\] `([^`]*)`")
_LOCAL_TYPE_RE = re.compile(r"type\s*=\s*0x[0-9a-fA-F]+ \(([^)]*)\), flags = (.*)$")


# ------------------------------------------------------------------ locate
_PDBUTIL: Optional[str] = None
_PDBUTIL_PROBED = False
_UNDNAME: Optional[str] = None
_UNDNAME_PROBED = False
_UNDNAME_CACHE: Dict[str, str] = {}


def _tool_candidates(name: str) -> List[Optional[str]]:
    workspace = os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))))
    return [
        os.environ.get(f"REVDEC_{name.upper().replace('-', '_')}"),
        shutil.which(name),
        os.path.join(workspace, "tools", "llvm-mingw", "bin", name),
        os.path.join("/opt/homebrew/opt/llvm/bin", name),
        os.path.join("/usr/local/opt/llvm/bin", name),
    ]


def _first_executable(candidates: List[Optional[str]]) -> Optional[str]:
    for candidate in candidates:
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def _pdbutil() -> Optional[str]:
    global _PDBUTIL, _PDBUTIL_PROBED
    if _PDBUTIL_PROBED:
        return _PDBUTIL
    _PDBUTIL_PROBED = True
    _PDBUTIL = _first_executable(_tool_candidates("llvm-pdbutil"))
    if _PDBUTIL is None:
        try:
            out = subprocess.run(["xcrun", "--find", "llvm-pdbutil"],
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 timeout=10, text=True)
            path = (out.stdout or "").strip()
            if out.returncode == 0 and path and os.path.isfile(path):
                _PDBUTIL = path
        except (OSError, subprocess.SubprocessError):
            pass
    return _PDBUTIL


def _undname() -> Optional[str]:
    global _UNDNAME, _UNDNAME_PROBED
    if _UNDNAME_PROBED:
        return _UNDNAME
    _UNDNAME_PROBED = True
    _UNDNAME = _first_executable(_tool_candidates("llvm-undname"))
    return _UNDNAME


def _demangle_msvc(names: List[str]) -> Dict[str, str]:
    wanted = [n for n in dict.fromkeys(names) if n and n.startswith("?")]
    if not wanted:
        return {}
    pending = [n for n in wanted if n not in _UNDNAME_CACHE]
    tool = _undname()
    if tool is None:
        return {n: n for n in wanted}
    for start in range(0, len(pending), 500):
        batch = pending[start:start + 500]
        try:
            proc = subprocess.run([tool], input="\n".join(batch) + "\n",
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  timeout=30, text=True)
            lines = (proc.stdout or "").splitlines()
        except (OSError, subprocess.SubprocessError):
            lines = []
        if len(lines) == len(batch):
            for src, dst in zip(batch, lines):
                _UNDNAME_CACHE[src] = dst.strip()
        else:
            for src in batch:
                _UNDNAME_CACHE[src] = src
    return {n: _UNDNAME_CACHE.get(n, n) for n in wanted}


_SIGNATURE_RE = re.compile(r"^(.*?)\s*\((.*)\)\s*$")


def _split_signature(signature: str) -> Tuple[str, List[str]]:
    """``"int (int, char *)"`` -> ``("int", ["int", "char *"])``."""
    text = (signature or "").strip()
    match = _SIGNATURE_RE.match(text)
    if not match:
        return text, []
    returns = match.group(1).strip()
    # llvm-pdbutil prints C++ member types as "int Widget::(int)"; the class
    # scope belongs to the function name, not the return type.
    if returns.endswith("::"):
        returns = returns[:-2].strip()
    body = match.group(2).strip()
    args = [part.strip() for part in body.split(",")] if body else []
    return returns, args


def _prototype(name: str, signature: str,
               params: Optional[List[Dict[str, str]]] = None) -> str:
    """Build a readable C/C++ prototype, using PDB ``S_LOCAL`` parameter names."""
    returns, args = _split_signature(signature)
    params = list(params or [])
    if params and str(params[0].get("name") or "") == "this":
        params = params[1:]
    if returns and args:
        last = returns.split()[-1]
        if last and name.startswith(last + "::"):
            returns = returns[: -len(last)].strip()
    if not (returns or args):
        return name
    if params and args and len(params) >= len(args):
        pieces: List[str] = []
        for index, arg_type in enumerate(args):
            param = params[index] if index < len(params) else {}
            ptype = str(param.get("type") or arg_type)
            pname = str(param.get("name") or "")
            pieces.append(f"{ptype} {pname}".strip())
        for extra in params[len(args):]:
            pieces.append(f"{extra.get('type') or '?'} "
                          f"{extra.get('name') or ''}".strip())
        args_text = ", ".join(pieces)
    else:
        args_text = ", ".join(args)
    return f"{returns} {name}({args_text})".strip()


def _short_name(demangled: str, fallback: str) -> str:
    """Extract the bare function name from an ``llvm-undname`` prototype."""
    text = (demangled or "").strip()
    if not text or text == fallback:
        return fallback
    match = _UNDECORATED_RE.match(text)
    if match:
        return match.group(1)
    return text


# --------------------------------------------------------------- PE / PDB
def _pe_info(path: str) -> Optional[Dict[str, Any]]:
    if not _PEFILE_OK or pefile is None:
        return None
    try:
        pe = pefile.PE(path, fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"]])
    except Exception:
        return None
    try:
        image_base = int(pe.OPTIONAL_HEADER.ImageBase)
        rvas = [int(section.VirtualAddress) for section in pe.sections]
        pdb_path = ""
        for entry in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []) or []:
            structure = getattr(entry, "struct", None)
            if structure is None or int(getattr(structure, "Type", -1)) != 2:
                continue
            parsed = getattr(entry, "entry", None)
            filename = getattr(parsed, "PdbFileName", "")
            if isinstance(filename, bytes):
                filename = filename.decode("utf-8", "replace")
            if filename:
                pdb_path = str(filename)
                break
    finally:
        try:
            pe.close()
        except Exception:
            pass
    return {"image_base": image_base, "section_rvas": rvas, "pdb_path": pdb_path}


def _find_pdb(pe_path: str, hinted: str) -> Optional[str]:
    directory = os.path.dirname(os.path.abspath(pe_path))
    stem = os.path.splitext(os.path.basename(pe_path))[0]
    candidates: List[str] = []
    if hinted:
        hinted = hinted.replace("\\", "/")
        candidates.append(hinted)
        candidates.append(os.path.join(directory, os.path.basename(hinted)))
    candidates.append(os.path.join(directory, stem + ".pdb"))
    for candidate in candidates:
        if candidate and os.path.isfile(candidate):
            return candidate
    # case-insensitive sibling scan (Windows-built paths often differ in case)
    try:
        lowered = {name.lower(): name for name in os.listdir(directory)}
    except OSError:
        return None
    for candidate in candidates:
        base = os.path.basename(candidate).lower()
        if base in lowered:
            full = os.path.join(directory, lowered[base])
            if os.path.isfile(full):
                return full
    return None


def _run_dump(tool: str, pdb_path: str) -> Optional[str]:
    try:
        proc = subprocess.run([tool, "dump", "-types", "-publics", "-symbols",
                               "-l", pdb_path],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=TIMEOUT)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0 or not proc.stdout:
        return None
    return proc.stdout.decode("utf-8", "replace")


# ---------------------------------------------------------------- parsers
def _split_sections(text: str) -> Dict[str, str]:
    """Split the combined dump into ``types`` / ``publics`` / ``symbols``."""
    sections: Dict[str, str] = {}
    current = ""
    buffer: List[str] = []

    def flush() -> None:
        if current and buffer:
            sections[current] = "\n".join(buffer)

    for line in text.splitlines():
        if "Types (TPI Stream)" in line:
            flush()
            current, buffer = "types", []
            continue
        if "Public Symbols" in line:
            flush()
            current, buffer = "publics", []
            continue
        if line.strip() == "Symbols":
            flush()
            current, buffer = "symbols", []
            continue
        if line.strip() == "Lines":
            flush()
            current, buffer = "lines", []
            continue
        buffer.append(line)
    flush()
    return sections


def _parse_types(text: str) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    records: Dict[str, Dict[str, Any]] = {}
    current_id = ""
    current_lines: List[str] = []

    def flush() -> None:
        if current_id:
            records[current_id] = {"lines": current_lines}

    for line in text.splitlines()[:MAX_LINES]:
        match = _RECORD_RE.match(line)
        if match:
            flush()
            current_id = match.group(1)
            current_lines = [match.group(2), match.group(3) or ""]
            continue
        if current_id:
            current_lines.append(line)
    flush()
    # second pass: classify + field lists
    field_lists: Dict[str, List[Dict[str, Any]]] = {}
    typed: Dict[str, Dict[str, Any]] = {}
    for record_id, record in records.items():
        lines = record["lines"]
        kind = lines[0]
        name = lines[1]
        if kind == "LF_FIELDLIST":
            members: List[Dict[str, Any]] = []
            for line in lines[2:]:
                member = _MEMBER_RE.search(line)
                if member:
                    members.append({"kind": "member", "name": member.group(1),
                                    "type": member.group(2).strip(),
                                    "offset": int(member.group(3))})
                    continue
                enumerator = _ENUMERATE_RE.search(line)
                if enumerator:
                    members.append({"kind": "enumerator",
                                    "name": enumerator.group(1).strip(),
                                    "value": int(enumerator.group(2))})
            field_lists[record_id] = members
            continue
        typed[record_id] = {
            "kind": kind,
            "name": name,
            "lines": lines,
            "field_list": "",
            "sizeof": 0,
            "forward": "forward ref" in "\n".join(lines),
            "underlying": "",
        }
        for line in lines[2:]:
            field = _FIELDLIST_RE.search(line)
            if field:
                typed[record_id]["field_list"] = field.group(1)
            size = _SIZEOF_RE.search(line)
            if size:
                typed[record_id]["sizeof"] = int(size.group(1))
            if "underlying type:" in line:
                type_text = _TYPE_TEXT_RE.search(line)
                if type_text:
                    typed[record_id]["underlying"] = type_text.group(1).strip()

    types: List[Dict[str, Any]] = []
    struct_kinds = {"LF_STRUCTURE": "struct", "LF_CLASS": "class",
                    "LF_UNION": "union"}
    for record in typed.values():
        kind = record["kind"]
        name = record["name"]
        if not name:
            continue
        if kind in struct_kinds:
            if record["forward"] or not record["field_list"]:
                continue
            members = [m for m in field_lists.get(record["field_list"], [])
                       if m.get("kind") == "member"]
            types.append({"kind": struct_kinds[kind], "name": name,
                          "byte_size": record["sizeof"] or None,
                          "members": members[:256]})
        elif kind == "LF_ENUM":
            enumerators = [m for m in field_lists.get(record["field_list"], [])
                           if m.get("kind") == "enumerator"]
            types.append({"kind": "enum", "name": name,
                          "underlying": record["underlying"],
                          "enumerators": enumerators[:256]})
        elif kind == "LF_TYPEDEF":
            types.append({"kind": "typedef", "name": name,
                          "type": record["underlying"]})
        if len(types) >= MAX_TYPES:
            break
    return typed, types


def _parse_publics(text: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    lines = text.splitlines()
    for index, line in enumerate(lines):
        match = _PUB_RE.match(line)
        if not match:
            continue
        name = match.group(1)
        section = offset = None
        for probe in lines[index + 1:index + 3]:
            addr = _ADDR_RE.search(probe)
            if addr:
                section, offset = int(addr.group(1), 16), int(addr.group(2), 16)
                break
        if section is None:
            continue
        out.append({"name": name, "section": section, "offset": offset})
        if len(out) >= MAX_PUBLICS:
            break
    return out


def _parse_procedures(text: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    lines = text.splitlines()
    for index, line in enumerate(lines):
        match = _PROC_RE.match(line)
        if not match:
            continue
        item: Dict[str, Any] = {"name": match.group(2), "signature": "",
                                "section": None, "offset": None}
        for probe in lines[index + 1:index + 4]:
            addr = _ADDR_RE.search(probe)
            if addr and item["section"] is None:
                item["section"] = int(addr.group(1), 16)
                item["offset"] = int(addr.group(2), 16)
            if "type = `" in probe:
                start = probe.find("type = `")
                inner = probe[start + len("type = `"):]
                close = inner.rfind("`")
                if close >= 0:
                    inner = inner[:close]
                type_text = _TYPE_TEXT_RE.search(inner)
                item["signature"] = (type_text.group(1) if type_text else inner).strip()
        params: List[Dict[str, str]] = []
        scan = index + 1
        while scan < len(lines) and scan < index + 500:
            probe_line = lines[scan]
            if _PROC_RE.match(probe_line) or probe_line.lstrip().startswith("Mod "):
                break
            local = _LOCAL_RE.match(probe_line)
            if local and scan + 1 < len(lines):
                type_match = _LOCAL_TYPE_RE.search(lines[scan + 1])
                if type_match and "param" in type_match.group(2):
                    local_name = local.group(1)
                    if local_name:
                        params.append({"name": local_name,
                                       "type": type_match.group(1).strip()})
                scan += 1
            scan += 1
        item["params"] = params
        if item["section"] is not None:
            out.append(item)
        if len(out) >= MAX_FUNCTIONS:
            break
    return out


# ---------------------------------------------------------------- artifact
def _parse_source_lines(text: str) -> Dict[Tuple[int, int], Dict[str, Any]]:
    """Map PDB ``section:offset`` entries to ``{file, line}`` from ``dump -l``."""
    mapping: Dict[Tuple[int, int], Dict[str, Any]] = {}
    current_file = ""
    current_section = 0
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("Lines"):
            continue
        if " | `" in line and stripped.startswith("Mod "):
            current_file = ""
            continue
        source = _SOURCE_FILE_RE.match(stripped)
        if source:
            current_file = source.group(1).strip()
            continue
        range_match = _LINE_RANGE_RE.match(line)
        if range_match:
            current_section = int(range_match.group(1), 16)
            continue
        if "!" not in line:
            continue
        for pair in _LINE_PAIR_RE.finditer(line):
            line_no = int(pair.group(1))
            offset = int(pair.group(2), 16)
            if line_no > 0:
                mapping[(current_section, offset)] = {"file": current_file,
                                                      "line": line_no}
    return mapping


def _lookup_source(mapping: Dict[Tuple[int, int], Dict[str, Any]],
                   section: Any, offset: Any) -> Dict[str, Any]:
    try:
        section_int, offset_int = int(section), int(offset)
    except (TypeError, ValueError):
        return {}
    exact = mapping.get((section_int, offset_int))
    if exact:
        return exact
    best: Dict[str, Any] = {}
    best_delta = 0x41
    for (candidate_section, candidate_offset), value in mapping.items():
        if candidate_section != section_int:
            continue
        delta = offset_int - candidate_offset
        if 0 <= delta < best_delta:
            best_delta = delta
            best = value
    return best


# ---------------------------------------------------------------- rendering
def _render_types(pdb_name: str, types: List[Dict[str, Any]],
                  functions: List[Dict[str, Any]]) -> str:
    lines = [f"// revdec PDB: {os.path.basename(pdb_name)}",
             f"// types: {len(types)}, functions: {len(functions)}", ""]
    for item in types:
        kind = item.get("kind")
        name = item.get("name") or "?"
        if kind in ("struct", "class", "union"):
            size = item.get("byte_size")
            lines.append(f"{kind} {name} {{" + (f"  // size {size}" if size else ""))
            for member in item.get("members") or []:
                lines.append(f"    {member.get('type') or '?'} "
                             f"{member.get('name')};  // +{member.get('offset')}")
            lines.append("};")
        elif kind == "enum":
            values = ", ".join(f"{e.get('name')} = {e.get('value')}"
                               for e in item.get("enumerators") or [])
            lines.append(f"enum {name} {{ {values} }};")
        elif kind == "typedef":
            lines.append(f"typedef {item.get('type') or '?'} {name};")
        lines.append("")
        if sum(len(x) + 1 for x in lines) > MAX_ARTIFACT_CHARS:
            lines.append("// … truncated")
            return "\n".join(lines)
    if functions:
        lines.append("// ==================== functions ====================")
        for item in functions[:4000]:
            prototype = item.get("prototype") or str(item.get("name"))
            va = item.get("va")
            where = f"  // @0x{int(va):x}" if isinstance(va, int) else ""
            if item.get("file"):
                where += f" {os.path.basename(str(item['file']))}"
                if item.get("line"):
                    where += f":{item['line']}"
            lines.append(prototype + ";" + where)
            if sum(len(x) + 1 for x in lines) > MAX_ARTIFACT_CHARS:
                lines.append("// … truncated")
                break
    return "\n".join(lines)


# ------------------------------------------------------------------ backend
class PdbBackend(Backend):
    name = NAME
    stage = STAGE_ANALYSIS
    priority = 63   # after Ghidra (60), before DWARF (64) / demanglers
    description = "PDB debug info: subprogram signatures, struct/enum layout, public symbols"

    def available(self) -> bool:
        return _pdbutil() is not None

    def unavailable_reason(self) -> str:
        return "llvm-pdbutil not found (llvm-mingw tools/, Homebrew LLVM or PATH)"

    def supports(self, rep: Report) -> bool:
        if getattr(rep, "format", "") != "pe":
            return False
        return os.path.isfile(rep.path) and rep.size > 0

    def apply(self, rep: Report, ctx: Context) -> None:
        tool = _pdbutil()
        if tool is None or not _PEFILE_OK:
            return
        if rep.size > (1 << 30):
            rep.tool_results[NAME] = {"skipped": True,
                                      "reason": "PE larger than 1 GiB"}
            return
        info = _pe_info(rep.path)
        if not info:
            rep.tool_results[NAME] = {"skipped": True, "reason": "cannot parse PE headers"}
            return
        pdb_path = _find_pdb(rep.path, str(info.get("pdb_path") or ""))
        if not pdb_path:
            rep.tool_results[NAME] = {"skipped": True,
                                      "reason": "no .pdb found (CodeView path missing "
                                                "and no sibling file)"}
            return
        text = _run_dump(tool, pdb_path)
        if not text or "Types (TPI Stream)" not in text:
            rep.tool_results[NAME] = {"skipped": True,
                                      "reason": "llvm-pdbutil failed or PDB is not "
                                                "a native MSF PDB"}
            return
        sections = _split_sections(text)
        typed, types = _parse_types(sections.get("types", ""))
        publics = _parse_publics(sections.get("publics", ""))
        procedures = _parse_procedures(sections.get("symbols", ""))

        image_base = int(info["image_base"])
        section_rvas: List[int] = list(info["section_rvas"])

        def va_of(section: int, offset: int) -> Optional[int]:
            if 1 <= section <= len(section_rvas):
                return image_base + section_rvas[section - 1] + offset
            return None

        # unify procedures and public symbols (procedures carry signatures)
        functions: Dict[int, Dict[str, Any]] = {}
        for item in procedures:
            va = va_of(int(item["section"]), int(item["offset"]))
            if va is None:
                continue
            functions.setdefault(va, {"name": item.get("name", ""),
                                      "signature": item.get("signature", ""),
                                      "params": item.get("params") or [],
                                      "section": item["section"],
                                      "offset": item["offset"],
                                      "va": va})
        for item in publics:
            va = va_of(int(item["section"]), int(item["offset"]))
            if va is None or va in functions:
                continue
            functions[va] = {"name": item.get("name", ""), "signature": "",
                             "section": item["section"],
                             "offset": item["offset"], "va": va}

        line_map = _parse_source_lines(sections.get("lines", ""))
        if line_map:
            for item in functions.values():
                source = _lookup_source(line_map, item.get("section"),
                                        item.get("offset"))
                if source:
                    item["file"] = source.get("file", "")
                    item["line"] = source.get("line")

        # MSVC C++ names are decorated: demangle them for display
        decorated = [item["name"] for item in functions.values()
                     if item.get("name", "").startswith("?")]
        if decorated:
            mapping = _demangle_msvc(decorated)
            for item in functions.values():
                raw = item.get("name", "")
                demangled = mapping.get(raw, "")
                if demangled and demangled != raw:
                    item["demangled"] = demangled
                    item["name"] = _short_name(demangled, raw)

        result: Dict[str, Any] = {
            "tool": tool,
            "pdb": pdb_path,
            "types": types[:MAX_TYPES],
            "functions": list(functions.values())[:MAX_FUNCTIONS],
            "counts": {
                "types": len(types),
                "structs": sum(1 for t in types if t.get("kind") in
                               ("struct", "class", "union")),
                "enums": sum(1 for t in types if t.get("kind") == "enum"),
                "typedefs": sum(1 for t in types if t.get("kind") == "typedef"),
                "functions": len(functions),
                "public_symbols": len(publics),
            },
        }

        for item in functions.values():
            item["prototype"] = _prototype(str(item.get("name") or ""),
                                           str(item.get("signature") or ""),
                                           item.get("params") or [])

        # ---- write names back into the report -----------------------
        import bisect
        starts = sorted(functions)
        renamed = 0
        existing_vas = {fn.va for fn in rep.functions}
        for fn in rep.functions:
            generic = (fn.name.startswith(("sub_", "fcn.", "loc.", "sym.", "func_"))
                       or len(fn.name) < 3)
            if not generic:
                continue
            item = functions.get(fn.va)
            if item is None:
                # r2/Ghidra may split a function: accept the closest start that
                # falls inside [fn.va, fn.va + fn.size]
                index = bisect.bisect_right(starts, fn.va) - 1
                if index >= 0:
                    candidate_start = starts[index]
                    span = max(int(fn.size or 0), 0x40)
                    if fn.va - candidate_start <= span:
                        item = functions.get(candidate_start)
            if item is None:
                continue
            candidate = item.get("name") or ""
            if not candidate or candidate.startswith("?"):
                continue
            fn.name = candidate
            renamed += 1
        for va, item in functions.items():
            name = item.get("name") or ""
            if va in existing_vas or not name or name.startswith("?"):
                continue
            if len(rep.symbols) < 4000:
                rep.symbols.append(Symbol(name=name, va=va, kind="pdb"))
        result["renamed_functions"] = renamed
        rep.tool_results[NAME] = result
        counts = result["counts"]
        ctx.emit(f"pdb_info: {counts['types']} types, {counts['functions']} functions, "
                 f"{renamed} renamed")
        if counts["types"] or counts["functions"]:
            rep.add_finding(
                "info", "PDB 调试信息已恢复",
                f"{counts['types']} 个类型（struct {counts['structs']} / "
                f"enum {counts['enums']} / typedef {counts['typedefs']}）、"
                f"{counts['functions']} 个子程序、{counts['public_symbols']} 个 public 符号，"
                f"{renamed} 个函数改名",
                source=f"pdb_info ({os.path.basename(pdb_path)})")
        artifact = _render_types(pdb_path, types, list(functions.values()))
        if artifact.strip():
            try:
                path = ctx.save_text("pdb-types.txt", artifact)
                rep.add_artifact("pdb-types", path, NAME,
                                 f"{counts['types']} types, {counts['functions']} functions")
                result["artifact"] = path
            except OSError:
                pass


BACKENDS = [PdbBackend]
