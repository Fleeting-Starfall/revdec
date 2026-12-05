"""DWARF debug-information backend (stage ``analysis``).

Debug builds (and MinGW/ELF binaries, Mach-O objects and dSYM bundles) keep a
full description of the program in DWARF: compile units, subprograms with
parameter types, structs/unions/enums with member offsets, typedefs and source
locations.  That information is language-agnostic -- C, C++, Rust, Go, Swift
and Zig all emit it -- so this backend gives non-Apple binaries the same
"recover real names and types" treatment that ``apple_meta`` gives Swift/ObjC.

The heavy lifting is done by ``llvm-dwarfdump --debug-info`` (Apple CLT ships
it; on Linux it comes with LLVM).  Its text output is parsed into a DIE tree,
then two things happen:

* recovered subprogram names/signatures are written back into the report
  (functions at a matching ``low_pc`` lose their ``sub_*`` names);
* a class-dump style ``artifacts/xx-dwarf-types.txt`` is produced with the
  recovered ``struct``/``union``/``enum``/``typedef`` declarations and a
  function prototype list.

For Mach-O executables DWARF usually lives in a sibling ``.dSYM``; the backend
looks for the usual layouts (``Foo.app.dSYM``, ``Foo.dylib.dSYM``,
``Foo.framework.dSYM``, ``foo.o`` embedded DWARF works as-is).
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from typing import Any, Dict, List, Optional, Tuple

from ..model import Function, Report
from .base import STAGE_ANALYSIS, Backend, Context

NAME = "debug_info"
TIMEOUT = 180.0
MAX_LINES = 3_000_000
MAX_TYPES = 4000
MAX_FUNCTIONS = 20000
MAX_ARTIFACT_CHARS = 3_000_000

_DIE_RE = re.compile(r"^0x([0-9a-f]+):(\s+)(DW_TAG_[A-Za-z0-9_]+)\s*$")
_ATTR_RE = re.compile(r"^\s{4,}(DW_AT_[A-Za-z0-9_]+)\s*(?:\((.*)\))?\s*$")
_REF_TYPE_RE = re.compile(r'^0x([0-9a-f]+)(?:\s+"(.*)")?$')
_HEX_RE = re.compile(r"^0x([0-9a-fA-F]+)$")

_LOCATION_TAGS = ("DW_TAG_subprogram", "DW_TAG_inlined_subroutine")
_TYPE_TAGS = {
    "DW_TAG_structure_type": "struct",
    "DW_TAG_class_type": "class",
    "DW_TAG_union_type": "union",
    "DW_TAG_enumeration_type": "enum",
    "DW_TAG_typedef": "typedef",
    "DW_TAG_base_type": "base",
}
_QUALIFIER_TAGS = {
    "DW_TAG_pointer_type": "*",
    "DW_TAG_reference_type": "&",
    "DW_TAG_rvalue_reference_type": "&&",
    "DW_TAG_const_type": "const",
    "DW_TAG_volatile_type": "volatile",
    "DW_TAG_restrict_type": "restrict",
    "DW_TAG_atomic_type": "atomic",
}


# ------------------------------------------------------------------ locate
_DWARFDUMP: Optional[str] = None
_DWARFDUMP_PROBED = False


def _dwarfdump() -> Optional[str]:
    global _DWARFDUMP, _DWARFDUMP_PROBED
    if _DWARFDUMP_PROBED:
        return _DWARFDUMP
    _DWARFDUMP_PROBED = True
    for candidate in (shutil.which("llvm-dwarfdump"), "/usr/bin/llvm-dwarfdump"):
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            _DWARFDUMP = candidate
            return _DWARFDUMP
    try:
        out = subprocess.run(["xcrun", "--find", "llvm-dwarfdump"],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             timeout=10, text=True)
        path = (out.stdout or "").strip()
        if out.returncode == 0 and path and os.path.isfile(path):
            _DWARFDUMP = path
    except (OSError, subprocess.SubprocessError):
        pass
    return _DWARFDUMP


def _dsym_candidates(path: str) -> List[str]:
    """Typical ``.dSYM`` locations for a Mach-O executable/dylib/framework."""
    base = os.path.basename(path)
    roots: List[str] = [path + ".dSYM"]
    for marker in (".app/", ".appex/", ".xctest/"):
        index = path.find(marker)
        if index >= 0:
            roots.append(path[:index + len(marker) - 1] + ".dSYM")
    for marker in (".framework/", ".dylib", ".bundle/"):
        index = path.find(marker)
        if index >= 0:
            roots.append(path[:index + len(marker) - 1] + ".dSYM")
    seen = set()
    for root in roots:
        if not root or root in seen:
            continue
        seen.add(root)
        dwarf = os.path.join(root, "Contents", "Resources", "DWARF", base)
        if os.path.isfile(dwarf):
            return [dwarf]
    return []


# ------------------------------------------------------------------ parser
class _Die:
    __slots__ = ("offset", "tag", "depth", "attrs", "children")

    def __init__(self, offset: int, tag: str, depth: int) -> None:
        self.offset = offset
        self.tag = tag
        self.depth = depth
        self.attrs: Dict[str, Any] = {}
        self.children: List["_Die"] = []


def _parse_attr_value(raw: Optional[str]) -> Any:
    if raw is None:
        return None
    text = raw.strip()
    if not text:
        return ""
    match = _REF_TYPE_RE.match(text)
    if match:
        name = match.group(2)
        return (int(match.group(1), 16), name) if name is not None else int(match.group(1), 16)
    if text.startswith('"') and text.endswith('"') and len(text) >= 2:
        return text[1:-1]
    if text in ("true", "false"):
        return text == "true"
    match = _HEX_RE.match(text)
    if match:
        return int(match.group(1), 16)
    if text.lstrip("-").isdigit():
        try:
            return int(text, 10)
        except ValueError:
            return text
    return text


def _parse_dwarf(text: str) -> List[_Die]:
    roots: List[_Die] = []
    stack: List[_Die] = []
    current: Optional[_Die] = None
    lines = 0
    for line in text.splitlines():
        lines += 1
        if lines > MAX_LINES:
            break
        if not line:
            continue
        match = _DIE_RE.match(line)
        if match:
            depth = max(0, (len(match.group(2)) - 1) // 2)
            die = _Die(int(match.group(1), 16), match.group(3), depth)
            while stack and stack[-1].depth >= depth:
                stack.pop()
            if stack:
                stack[-1].children.append(die)
            else:
                roots.append(die)
            stack.append(die)
            current = die
            continue
        if line.lstrip().startswith("NULL"):
            continue
        match = _ATTR_RE.match(line)
        if match and current is not None:
            attr = match.group(1)
            if attr not in current.attrs:
                current.attrs[attr] = _parse_attr_value(match.group(2))
    return roots


def _walk(dies: List[_Die]) -> List[_Die]:
    out: List[_Die] = []
    todo = list(reversed(dies))
    while todo:
        die = todo.pop()
        out.append(die)
        todo.extend(reversed(die.children))
    return out


def _attr_str(die: _Die, key: str) -> str:
    value = die.attrs.get(key)
    return value if isinstance(value, str) else ""


def _attr_int(die: _Die, key: str) -> Optional[int]:
    value = die.attrs.get(key)
    return value if isinstance(value, int) else None


class _DieIndex:
    """Offset -> DIE map plus recursive type-name resolution."""

    def __init__(self, dies: List[_Die]) -> None:
        self.all = _walk(dies)
        self.by_offset: Dict[int, _Die] = {}
        for die in self.all:
            self.by_offset.setdefault(die.offset, die)
        self._cache: Dict[int, str] = {}

    def attr(self, die: _Die, key: str, depth: int = 0) -> Any:
        """Read an attribute, following DW_AT_abstract_origin / specification.

        Optimised Go/C++ builds move names, types and source locations of
        concrete functions to an abstract DIE; the concrete DIE only carries
        the address.  Without this fallback those functions lose their
        signature entirely.
        """
        if key in die.attrs and die.attrs[key] not in (None, ""):
            return die.attrs[key]
        if depth > 6:
            return None
        for link in ("DW_AT_abstract_origin", "DW_AT_specification"):
            origin = die.attrs.get(link)
            if isinstance(origin, int):
                target = self.by_offset.get(origin)
                if target is not None:
                    value = self.attr(target, key, depth + 1)
                    if value not in (None, ""):
                        return value
        return None

    def type_ref(self, die: _Die, depth: int = 0) -> str:
        value = self.attr(die, "DW_AT_type")
        if isinstance(value, tuple):
            offset, name = value
            if name:
                return name
            if offset in self._cache:
                return self._cache[offset]
            return self._resolve(offset, depth)
        if isinstance(value, int):
            return self._resolve(value, depth)
        return ""

    def _resolve(self, offset: int, depth: int) -> str:
        if offset in self._cache:
            return self._cache[offset]
        target = self.by_offset.get(offset)
        if target is None or depth > 12:
            return ""
        tag = target.tag
        if tag in _TYPE_TAGS:
            name = self.attr(target, "DW_AT_name") or ""
            if tag == "DW_TAG_typedef" and name:
                text = name
            elif tag == "DW_TAG_base_type":
                text = name or "void"
            elif name:
                text = f"{_TYPE_TAGS[tag]} {name}"
            else:
                text = _TYPE_TAGS[tag]
        elif tag in _QUALIFIER_TAGS:
            inner = self.type_ref(target, depth + 1) or "void"
            marker = _QUALIFIER_TAGS[tag]
            if marker in ("*", "&", "&&"):
                text = f"{inner} {marker}"
            else:
                text = f"{marker} {inner}"
        elif tag == "DW_TAG_array_type":
            inner = self.type_ref(target, depth + 1) or "void"
            count = ""
            for child in target.children:
                if child.tag == "DW_TAG_subrange_type":
                    value = _attr_int(child, "DW_AT_count")
                    if value is None:
                        value = _attr_int(child, "DW_AT_upper_bound")
                        value = (value + 1) if value is not None else None
                    count = "" if value is None else str(value)
                    break
            text = f"{inner}[{count}]"
        elif tag in ("DW_TAG_subroutine_type",):
            text = "function"
        else:
            text = _attr_str(target, "DW_AT_name")
        if len(text) > 200:
            text = text[:200] + "…"
        self._cache[offset] = text
        return text


def _member_offset(die: _Die) -> Optional[int]:
    value = die.attrs.get("DW_AT_data_member_location")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        match = re.search(r"DW_OP_plus_uconst\s+(\d+)", value)
        if match:
            return int(match.group(1))
        match = re.search(r"DW_OP_constu\s+(0x[0-9a-fA-F]+|\d+)", value)
        if match:
            text = match.group(1)
            return int(text, 16) if text.startswith("0x") else int(text)
    return None


# ---------------------------------------------------------------- extraction
def _extract(dies: List[_Die]) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    index = _DieIndex(dies)
    types: List[Dict[str, Any]] = []
    functions: List[Dict[str, Any]] = []
    for die in index.all:
        tag = die.tag
        if tag in _TYPE_TAGS or tag in _QUALIFIER_TAGS:
            if tag in _TYPE_TAGS:
                kind = _TYPE_TAGS[tag]
                name = _attr_str(die, "DW_AT_name")
                if not name and kind != "base":
                    continue
                if kind != "base" and name.startswith("."):
                    continue   # compiler-synthesised (Go ".param3", etc.)
                item: Dict[str, Any] = {"kind": kind, "name": name,
                                        "byte_size": _attr_int(die, "DW_AT_byte_size")}
                if kind in ("struct", "class", "union"):
                    members: List[Dict[str, Any]] = []
                    for child in die.children:
                        if child.tag != "DW_TAG_member":
                            continue
                        member_name = index.attr(child, "DW_AT_name") or ""
                        if not member_name:
                            continue
                        members.append({
                            "name": str(member_name),
                            "type": index.type_ref(child),
                            "offset": _member_offset(child),
                        })
                        if len(members) >= 256:
                            break
                    item["members"] = members
                elif kind == "enum":
                    enumerators = []
                    for child in die.children:
                        if child.tag == "DW_TAG_enumerator":
                            enumerators.append({
                                "name": _attr_str(child, "DW_AT_name"),
                                "value": child.attrs.get("DW_AT_const_value"),
                            })
                    item["enumerators"] = enumerators
                elif kind == "typedef":
                    item["type"] = index.type_ref(die)
                item["file"] = _attr_str(die, "DW_AT_decl_file")
                item["line"] = _attr_int(die, "DW_AT_decl_line")
                if len(types) < MAX_TYPES:
                    types.append(item)
            continue
        if tag in _LOCATION_TAGS or tag == "DW_TAG_entry_point":
            name = str(index.attr(die, "DW_AT_name") or "")
            linkage = str(index.attr(die, "DW_AT_linkage_name") or "")
            low_pc = index.attr(die, "DW_AT_low_pc")
            low_pc = low_pc if isinstance(low_pc, int) else None
            if low_pc is None:
                # Abstract/declaration DIE (no address): Go and optimised C++
                # emit one of these per function before the concrete DIE.  They
                # carry no code location and would only add "void foo()" noise.
                continue
            if not (name or linkage):
                continue
            params: List[Dict[str, str]] = []
            return_types: List[str] = []
            unspecified = False
            for child in die.children:
                if child.tag == "DW_TAG_formal_parameter":
                    variable = index.attr(child, "DW_AT_variable_parameter")
                    child_type = index.type_ref(child)
                    if variable:            # Go encodes results as ~rN params
                        return_types.append(child_type or "?")
                        continue
                    params.append({"name": str(index.attr(child, "DW_AT_name") or ""),
                                   "type": child_type})
                elif child.tag == "DW_TAG_unspecified_parameters":
                    unspecified = True
            if return_types:
                returns = (return_types[0] if len(return_types) == 1
                           else "(" + ", ".join(return_types) + ")")
            else:
                returns = index.type_ref(die) or "void"
            param_text = []
            for param in params:
                piece = f"{param['type']} {param['name']}".strip()
                param_text.append(piece or "?")
            if unspecified:
                param_text.append("...")
            signature = f"{returns} {name or linkage}({', '.join(param_text)})"
            file_value = index.attr(die, "DW_AT_decl_file")
            line_value = index.attr(die, "DW_AT_decl_line")
            functions.append({
                "name": name,
                "linkage": linkage,
                "low_pc": low_pc,
                "file": file_value if isinstance(file_value, str) else "",
                "line": line_value if isinstance(line_value, int) else None,
                "signature": signature,
            })
            if len(functions) >= MAX_FUNCTIONS:
                break
    return index, types, functions


def _render_types(target: str, types: List[Dict[str, Any]],
                  functions: List[Dict[str, Any]], unit_count: int) -> str:
    lines = [f"// revdec DWARF types: {os.path.basename(target)}",
             f"// compile units: {unit_count}, types: {len(types)}, "
             f"subprograms: {len(functions)}", ""]
    for item in types:
        kind = item.get("kind")
        name = item.get("name") or "?"
        size = item.get("byte_size")
        suffix = f"  // size {size}" if size else ""
        if kind in ("struct", "class", "union"):
            lines.append(f"{kind} {name} {{{suffix}")
            for member in item.get("members") or []:
                offset = member.get("offset")
                where = f"  // +{offset}" if offset is not None else ""
                lines.append(f"    {member.get('type') or '?'} {member.get('name')};{where}")
            lines.append("};")
        elif kind == "enum":
            values = ", ".join(f"{e.get('name')} = {e.get('value')}"
                               for e in item.get("enumerators") or [])
            lines.append(f"enum {name} {{ {values} }};")
        elif kind == "typedef":
            lines.append(f"typedef {item.get('type') or '?'} {name};")
        else:
            lines.append(f"// {kind} {name}{suffix}")
        lines.append("")
        if sum(len(x) + 1 for x in lines) > MAX_ARTIFACT_CHARS:
            lines.append("// … truncated")
            break
    if functions:
        lines.append("// ==================== subprograms ====================")
        for item in functions[:4000]:
            signature = item.get("signature") or item.get("name") or "?"
            where = ""
            if item.get("file"):
                where = f"  // {os.path.basename(str(item['file']))}"
                if item.get("line"):
                    where += f":{item['line']}"
            if item.get("low_pc") is not None:
                where += f" @0x{int(item['low_pc']):x}"
            lines.append(signature + ";" + where)
            if sum(len(x) + 1 for x in lines) > MAX_ARTIFACT_CHARS:
                lines.append("// … truncated")
                break
    return "\n".join(lines)


def _has_debug_sections(rep: Report) -> bool:
    """Cheap pre-check: does the parsed image expose DWARF sections at all?"""
    names = [str(getattr(section, "name", "") or "").lower()
             for section in (rep.sections or [])]
    if not names:
        return True   # unknown (parser did not list sections): probe with dwarfdump
    return any(name.startswith((".debug_", "__debug_", ".zdebug_", "__zdebug_"))
               for name in names)


# ------------------------------------------------------------------ backend
class DebugInfoBackend(Backend):
    name = NAME
    stage = STAGE_ANALYSIS
    priority = 64   # after Ghidra (60), before the demangling passes (66/67)
    description = "DWARF debug info: subprogram signatures, struct/enum layout, source lines"

    def available(self) -> bool:
        return _dwarfdump() is not None

    def unavailable_reason(self) -> str:
        return "llvm-dwarfdump not found (Xcode CLT / LLVM)"

    def supports(self, rep: Report) -> bool:
        if getattr(rep, "format", "") not in ("elf", "pe", "macho", "unknown", ""):
            return False
        return os.path.isfile(rep.path) and rep.size > 0

    # -- helpers -----------------------------------------------------
    def _target(self, rep: Report) -> str:
        """Return the file that actually carries the DWARF sections."""
        if rep.format == "macho":
            for candidate in _dsym_candidates(rep.path):
                return candidate
        return rep.path

    # -- work ---------------------------------------------------------
    def apply(self, rep: Report, ctx: Context) -> None:
        tool = _dwarfdump()
        if tool is None:
            return
        target = self._target(rep)
        # Mach-O executables keep DWARF in a separate .dSYM; when there is
        # neither an embedded __debug_* section nor a sibling .dSYM, skip the
        # external tool entirely (this is the common App Store binary case).
        # ELF/PE are always probed: COFF section tables do not always expose
        # the DWARF section names, so a section-based pre-check can miss them.
        if (rep.format == "macho" and target == rep.path
                and not _has_debug_sections(rep)):
            rep.tool_results[NAME] = {"skipped": True,
                                      "reason": "no DWARF sections in image "
                                                "(and no sibling .dSYM)"}
            return
        if os.path.getsize(target) > 2 << 30:
            rep.tool_results[NAME] = {"skipped": True,
                                      "reason": "debug file larger than 2 GiB"}
            return
        try:
            proc = subprocess.run([tool, "--debug-info", target],
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            rep.tool_results[NAME] = {"skipped": True, "reason": "llvm-dwarfdump timed out"}
            return
        except OSError as exc:
            rep.tool_results[NAME] = {"skipped": True, "reason": f"dwarfdump failed: {exc}"}
            return
        if proc.returncode != 0 or not proc.stdout:
            rep.tool_results[NAME] = {"skipped": True,
                                      "reason": f"llvm-dwarfdump exit {proc.returncode}"}
            return
        text = proc.stdout.decode("utf-8", "replace")
        if "DW_TAG_compile_unit" not in text:
            rep.tool_results[NAME] = {"skipped": True,
                                      "reason": "no DWARF debug information in image/dSYM"}
            return
        dies = _parse_dwarf(text)
        if not dies:
            rep.tool_results[NAME] = {"skipped": True, "reason": "no DWARF DIEs parsed"}
            return
        index, types, functions = _extract(dies)
        unit_count = sum(1 for die in index.all if die.tag == "DW_TAG_compile_unit")
        result: Dict[str, Any] = {
            "tool": tool,
            "target": target,
            "compile_units": unit_count,
            "functions": functions[:MAX_FUNCTIONS],
            "types": types[:MAX_TYPES],
            "counts": {
                "compile_units": unit_count,
                "functions": len(functions),
                "types": len(types),
                "structs": sum(1 for t in types if t.get("kind") in
                               ("struct", "class", "union")),
                "enums": sum(1 for t in types if t.get("kind") == "enum"),
            },
        }
        rep.tool_results[NAME] = result
        ctx.emit(f"debug_info: {unit_count} compile units, {len(functions)} subprograms, "
                 f"{len(types)} types")

        # rename generic functions from DWARF low_pc
        by_pc: Dict[int, Dict[str, Any]] = {}
        for item in functions:
            pc = item.get("low_pc")
            if isinstance(pc, int) and pc:
                by_pc.setdefault(pc, item)
        renamed = 0
        for fn in rep.functions:
            item = by_pc.get(fn.va)
            if item is None:
                continue
            candidate = item.get("name") or item.get("linkage") or ""
            if not candidate:
                continue
            if fn.name.startswith(("sub_", "fcn.", "loc.", "sym.", "func_")) or \
                    len(fn.name) < 3:
                fn.name = candidate
                renamed += 1
        result["renamed_functions"] = renamed
        if renamed:
            ctx.emit(f"debug_info: {renamed} functions renamed from DWARF")

        artifact = _render_types(target, types, functions, unit_count)
        if artifact.strip():
            try:
                path = ctx.save_text("dwarf-types.txt", artifact)
                rep.add_artifact("debug-types", path, NAME,
                                 f"{len(types)} types, {len(functions)} subprograms")
                result["artifact"] = path
            except OSError:
                pass
        if unit_count or types:
            rep.add_finding(
                "info", "DWARF 调试信息已恢复",
                f"{unit_count} 个编译单元 / {len(functions)} 个子程序 / {len(types)} 个类型"
                f"（struct {result['counts']['structs']}、enum {result['counts']['enums']}），"
                f"{renamed} 个函数按 low_pc 改名",
                source=f"debug_info ({os.path.basename(target)})")


BACKENDS = [DebugInfoBackend]
