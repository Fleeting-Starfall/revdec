"""Markdown / JSON rendering of a report."""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List

from .model import Report
from .util import human_size


def _row(*cells: Any) -> str:
    return "| " + " | ".join("" if c is None else str(c) for c in cells) + " |"


def render(rep: Report, max_functions: int = 25, show_code: bool = True,
           max_strings: int = 60, max_imports: int = 120) -> str:
    lines: List[str] = []
    add = lines.append
    add(f"# revdec report: `{os.path.basename(rep.path)}`")
    add("")
    add(f"* {rep.path}")
    add(f"* sha256: `{rep.sha256}`")
    add(f"* size: {human_size(rep.size)} ({rep.size} bytes)")

    add("")
    add("## Triage")
    add("")
    add(_row("field", "value"))
    add(_row("---", "---"))
    fmt = rep.format + (f" / {rep.subformat}" if rep.subformat else "")
    for key, value in (
        ("format", fmt), ("arch", f"{rep.arch}" + (f" {rep.bits}-bit" if rep.bits else "")),
        ("endian", rep.endian), ("machine", rep.machine),
        ("entrypoint", hex(rep.entrypoint) if rep.entrypoint else ""),
        ("image base", hex(rep.image_base) if rep.image_base else ""),
        ("subsystem", rep.subsystem), ("compiler", rep.compiler),
        ("packed", ", ".join(sorted(set(rep.packed)))),
        ("size", human_size(rep.size)),
    ):
        if value:
            add(_row(key, value))
    if rep.tool_results.get("file"):
        add(_row("file(1)", rep.tool_results["file"]))

    sec = rep.tool_results.get("security")
    if sec:
        add("")
        add("## Security profile")
        add("")
        add(_row("feature", "state"))
        add(_row("---", "---"))
        for k, v in sec.items():
            if isinstance(v, (bool, str, int)):
                add(_row(k, v))

    if rep.sections:
        add("")
        add(f"## Sections ({len(rep.sections)})")
        add("")
        add(_row("name", "va", "vsize", "raw", "raw size", "entropy", "flags"))
        add(_row("---", "---", "---", "---", "---", "---", "---"))
        for s in rep.sections:
            add(_row(s.name, hex(s.va), s.vsize, hex(s.raw_offset), s.raw_size,
                     f"{s.entropy:.2f}", ",".join(s.flags[:4])))

    if rep.libraries:
        add("")
        add("## Libraries")
        add("")
        for lib in rep.libraries[:80]:
            add(f"* `{lib}`")

    if rep.imports:
        by_mod: Dict[str, List[str]] = {}
        for imp in rep.imports:
            by_mod.setdefault(imp.module or "-", []).append(
                imp.name or f"#{imp.ordinal}")
        add("")
        add(f"## Imports ({len(rep.imports)} across {len(by_mod)} modules)")
        add("")
        shown = 0
        for mod, names in sorted(by_mod.items()):
            if shown >= max_imports:
                add(f"* ... ({len(rep.imports) - shown} more)")
                break
            add(f"* **{mod}**: " + ", ".join(sorted(names)))
            shown += len(names)

    if rep.exports:
        add("")
        add(f"## Exports ({len(rep.exports)})")
        add("")
        names = [e.name or f"#{e.ordinal}" for e in rep.exports]
        add(", ".join(f"`{n}`" for n in names[:120]))
        if len(names) > 120:
            add(f"... ({len(names) - 120} more)")

    if rep.resources:
        add("")
        add(f"## Resources ({len(rep.resources)})")
        add("")
        for r in rep.resources[:60]:
            add(f"* {r.kind or 'resource'} `{r.name}` ({human_size(r.size)})")

    if rep.functions:
        add("")
        add(f"## Functions ({len(rep.functions)}, "
            f"{sum(1 for f in rep.functions if getattr(f, 'decompiled', ''))} "
            f"decompiled)")
        add("")
        add(_row("name", "va", "size", "instr", "decompiler"))
        add(_row("---", "---", "---", "---", "---"))
        for fn in rep.functions[:max_functions]:
            add(_row(fn.name, hex(fn.va), fn.size, fn.n_instr,
                     getattr(fn, "decompiler", "") or ""))
        if len(rep.functions) > max_functions:
            add(f"\n... ({len(rep.functions) - max_functions} more functions)")
        if show_code:
            decompiled = [f for f in rep.functions
                          if getattr(f, "decompiled", "")]
            for fn in decompiled[:max_functions]:
                add("")
                add(f"### `{fn.name}` @ {hex(fn.va)} "
                    f"({getattr(fn, 'decompiler', '')})")
                add("")
                add("```c")
                add(fn.decompiled.rstrip())
                add("```")

    if rep.strings:
        add("")
        add(f"## Strings ({len(rep.strings)})")
        add("")
        cats = rep.tool_results.get("strings_categories") or {}
        if cats:
            add("categories: " + ", ".join(f"{k}={v}" for k, v in
                                           sorted(cats.items())))
            add("")
        for s in rep.strings[:max_strings]:
            kind = f" ({s['kind']})" if s.get("kind") else ""
            add(f"* `0x{s['offset']:x}` {s['value'][:160]}{kind}")
        if len(rep.strings) > max_strings:
            add(f"... ({len(rep.strings) - max_strings} more)")

    if rep.findings:
        add("")
        add("## Findings")
        add("")
        for f in rep.findings:
            icon = {"risk": "🔴", "warn": "🟠", "notice": "🔵"}.get(f.level, "·")
            detail = f" — {f.detail}" if f.detail else ""
            add(f"* {icon} **{f.title}**{detail}  _({f.source})_")

    _render_risk(add, rep)
    _render_deep(add, rep)

    if rep.children:
        add("")
        add(f"## Nested objects ({len(rep.children)})")
        add("")
        for child in rep.children:
            add(f"* `{os.path.basename(child.path)}` — {child.format}/"
                f"{child.subformat or '-'} — "
                f"{len(child.functions)} fn, {len(child.imports)} imports, "
                f"{len(child.strings)} strings")

    if rep.artifacts:
        add("")
        add(f"## Artifacts ({len(rep.artifacts)})")
        add("")
        for a in rep.artifacts[:80]:
            add(f"* [{a.kind}] `{a.path}` ({human_size(a.size)})"
                + (f" — {a.detail}" if a.detail else ""))

    if rep.errors:
        add("")
        add("## Errors")
        add("")
        for e in rep.errors:
            add(f"* `{e['backend']}`: {e['error'].splitlines()[-1][:300]}")

    timings = rep.tool_results.get("timings") or {}
    if timings:
        add("")
        add("## Backend timings")
        add("")
        add(", ".join(f"{k}={v}s" for k, v in sorted(timings.items())))
    add("")
    add(f"_elapsed {rep.elapsed:.2f}s_")
    add("")
    return "\n".join(lines)


def _render_risk(add, rep: Report) -> None:
    risk = rep.tool_results.get("risk")
    if isinstance(risk, dict) and "score" in risk:
        add("")
        add("## 风险评分 (risk)")
        add("")
        add(_row("score", risk.get("score")))
        add(_row("band", risk.get("band")))
        reasons = risk.get("reasons") or []
        if reasons:
            add("reasons: " + "; ".join(str(r) for r in reasons[:8]))

    comps = rep.tool_results.get("components")
    if isinstance(comps, dict) and comps.get("components"):
        add("")
        add(f"## 第三方组件 (components, {comps.get('count', len(comps['components']))})")
        add("")
        add(_row("name", "version", "confidence", "evidence"))
        add(_row("---", "---", "---", "---"))
        for item in comps["components"][:40]:
            add(_row(item.get("name"), item.get("version"),
                     item.get("confidence"), str(item.get("evidence", ""))[:80]))


def _render_deep(add, rep: Report) -> None:
    """v0.2 forced-decoding stages: unpacking, installers, carve, crypto, C#."""
    uf = rep.tool_results.get("unpack_force")
    if uf:
        add("")
        add("## 强制脱壳 (emulation unpack)")
        add("")
        add(_row("field", "value"))
        add(_row("---", "---"))
        for key in ("reason", "oep", "confidence", "rebuild_mode", "insns",
                    "api_calls", "dumped_region_count", "unpacked_path", "error"):
            if uf.get(key) not in (None, "", [], {}):
                add(_row(key, uf[key]))
        val = uf.get("validation")
        if val:
            add("")
            add("validation: " + json.dumps(val, ensure_ascii=False)[:600])
        apis = uf.get("api_log") or uf.get("api_calls_detail") or []
        if apis:
            add("")
            add("API calls: " + ", ".join(str(a) for a in apis[:20]))

    ar = rep.tool_results.get("archive")
    if ar:
        add("")
        add("## 安装包/归档 (archive)")
        add("")
        add(_row("type", ar.get("type", "")))
        add(_row("entries", ar.get("entries", "")))
        add(_row("extracted", ar.get("extracted_dir", "")))
        files = ar.get("files_sample") or []
        if files:
            add("sample: " + ", ".join(str(f) for f in files[:15]))

    carve = rep.tool_results.get("carve") or {}
    carved = carve.get("candidates") or []
    if carved:
        add("")
        add(f"## 嵌入载荷 (carved, {len(carved)})")
        add("")
        for item in carved[:12]:
            add(f"* offset 0x{item.get('offset', 0):x} — {item.get('kind')} "
                f"({human_size(item.get('length', 0))}) → "
                f"`{item.get('artifact', '')}`")

    cr = rep.tool_results.get("crypto")
    if cr:
        add("")
        add("## 强制解码 (crypto)")
        add("")
        add(_row("compressed streams", cr.get("streams_count", 0)))
        add(_row("xor keys recovered", cr.get("xor_keys_count", 0)))
        for item in (cr.get("streams_found") or [])[:8]:
            add(f"* {item.get('method')} stream @ 0x{item.get('offset', 0):x}: "
                f"{item.get('input_bytes', 0)}B → {item.get('output_bytes', 0)}B "
                f"({item.get('payload', '?')}) `{item.get('artifact', '')}`")
        for item in (cr.get("xor_keys") or [])[:8]:
            add(f"* XOR key `{item.get('key')}` ({item.get('method')}) @ "
                f"0x{item.get('offset', 0):x}: {item.get('payload', '?')} "
                f"{item.get('bytes', 0)}B `{item.get('artifact', '')}`")

    il = rep.tool_results.get("ilspy")
    if il:
        add("")
        add("## .NET → C#")
        add("")
        add(_row("cs files", il.get("files", "")))
        add(_row("types", il.get("classes", "")))
        add(_row("output", il.get("outdir", "")))

    lf = rep.tool_results.get("loadfix")
    if isinstance(lf, dict):
        add("")
        add("## 可加载性修复 (load fix)")
        add("")
        add(_row("load score", lf.get("load_score")))
        entry = lf.get("entry") or {}
        if isinstance(entry, dict):
            add(_row("entry", f"{entry.get('chosen', '')} "
                              f"score={entry.get('score', '')}"))
        imports = lf.get("imports") or {}
        if isinstance(imports, dict):
            add(_row("imports", f"{imports.get('modules', 0)} 模块 / "
                                f"{imports.get('functions', 0)} 函数 "
                                f"({imports.get('source', '')})"))
        validation = lf.get("validation") or {}
        if isinstance(validation, dict):
            issues = validation.get("issues") or []
            add(_row("validation", f"ok={validation.get('ok')} "
                                   f"问题 {len(issues)} 项"))
            for issue in issues[:6]:
                add(f"* {issue}")
        if lf.get("partial"):
            add(_row("partial", lf.get("note") or "是"))

    di = rep.tool_results.get("dump_import")
    if isinstance(di, dict):
        add("")
        add("## 动态转储导入 (dump import)")
        add("")
        add(_row("format", di.get("format", "")))
        add(_row("image base", di.get("image_base", "")))
        add(_row("rebuilt", di.get("rebuilt_path", "")))
        add(_row("entry", di.get("entry", "")))
        iat = di.get("iat") or {}
        if isinstance(iat, dict):
            add(_row("IAT", f"{iat.get('modules', 0)} 模块 / "
                             f"{iat.get('functions', 0)} 函数"))
        val = di.get("validation") or {}
        if isinstance(val, dict):
            add(_row("validation", f"ok={val.get('ok')} "
                                   f"sections={val.get('sections')} "
                                   f"entry={val.get('entrypoint')}"))
        if di.get("partial"):
            add(_row("partial", di.get("note") or "是"))

    sa = rep.tool_results.get("snapshot_analysis")
    if isinstance(sa, dict):
        add("")
        add("## 脱壳快照分析 (snapshot analysis)")
        add("")
        add(_row("snapshots", sa.get("snapshot_count", "")))
        best = sa.get("best") or {}
        if isinstance(best, dict):
            add(_row("best snapshot", f"{best.get('tag', '')} "
                                      f"insn={best.get('insn', '')} "
                                      f"score={best.get('score', '')}"))
        add(_row("decrypted regions", sa.get("decrypted_regions", "")))
        add(_row("new PE headers", sa.get("new_pe_headers", "")))
        add(_row("recovered strings", sa.get("recovered_strings", "")))
        add(_row("import candidates", sa.get("import_candidates", "")))
        rebuilt = sa.get("rebuilt") or {}
        if isinstance(rebuilt, dict):
            add(_row("rebuilt", f"{rebuilt.get('path', '')} "
                                f"ok={rebuilt.get('ok')}"))
        if sa.get("partial"):
            add(_row("partial", sa.get("note") or "是"))
        for item in (sa.get("highlights") or [])[:8]:
            add(f"* {item}")

    vm = rep.tool_results.get("vm_shell")
    if vm and (vm.get("detected") or vm.get("protections")):
        add("")
        add("## VM 壳检测 (VM shell)")
        add("")
        for prot in (vm.get("protections") or [])[:6]:
            add(f"* **{prot.get('product')}** conf={prot.get('confidence')} "
                + ", ".join(prot.get("evidence", [])[:4]))
        if vm.get("vm_entry"):
            add(_row("vm entry", vm.get("vm_entry")))
        if vm.get("stage_dumps"):
            add(_row("stage dumps", len(vm["stage_dumps"])))

    dv = rep.tool_results.get("vm_devirt")
    if dv:
        add("")
        add("## VM 反虚拟化 (devirtualization)")
        add("")
        disp = dv.get("dispatcher") or {}
        if isinstance(disp, dict):
            disp = f"{disp.get('va', '')} (dispatches={disp.get('dispatches', '')}, targets={disp.get('target_count', '')})"
        add(_row("dispatcher", disp))
        add(_row("handlers", dv.get("handler_count", 0)))
        add(_row("bytecode bytes", dv.get("bytecode_bytes", 0)))
        add(_row("recovered ops", dv.get("ops_count", 0)))
        ops = dv.get("recovered_ops") or []
        if ops:
            add("```")
            for op in ops[:40]:
                add(str(op))
            add("```")

    raw = rep.tool_results.get("raw")
    if raw:
        add("")
        add("## Raw / shellcode")
        add("")
        add(_row("arch", f"{raw.get('arch', '')}/{raw.get('bits', '')}"))
        add(_row("instructions", raw.get("instructions", "")))
        add(_row("functions", raw.get("functions", "")))
        ev = raw.get("shellcode_evidence") or []
        if ev:
            add("evidence: " + ", ".join(str(e) for e in ev[:10]))

    dbg = rep.tool_results.get("debug_info")
    if isinstance(dbg, dict) and not dbg.get("skipped"):
        counts = dbg.get("counts") or {}
        add("")
        add("## 调试信息 (DWARF)")
        add("")
        add(_row("target", os.path.basename(str(dbg.get("target") or ""))))
        add(_row("compile units", counts.get("compile_units", 0)))
        add(_row("subprograms", counts.get("functions", 0)))
        add(_row("types", counts.get("types", 0)))
        add(_row("struct/union", counts.get("structs", 0)))
        add(_row("enums", counts.get("enums", 0)))
        if dbg.get("renamed_functions"):
            add(_row("renamed functions", dbg["renamed_functions"]))
        if dbg.get("artifact"):
            add(_row("types artifact", dbg["artifact"]))
        types = dbg.get("types") or []
        structs = [t for t in types
                   if t.get("kind") in ("struct", "class", "union") and t.get("members")][:10]
        if structs:
            add("")
            add("### 结构体 (sample)")
            add("")
            add(_row("type", "members"))
            add(_row("---", "---"))
            for item in structs:
                rendered = ", ".join(
                    f"{member.get('name')}: {member.get('type')}"
                    for member in (item.get("members") or [])[:8])
                add(_row(f"{item.get('kind')} {item.get('name')}", rendered))
        functions = dbg.get("functions") or []
        if functions:
            add("")
            add("### 子程序 (sample)")
            add("")
            for item in functions[:15]:
                location = ""
                if item.get("file"):
                    location = " — " + os.path.basename(str(item["file"]))
                    if item.get("line"):
                        location += f":{item['line']}"
                add(f"* `{item.get('signature')}`{location}")

    pdb = rep.tool_results.get("pdb_info")
    if isinstance(pdb, dict) and not pdb.get("skipped"):
        counts = pdb.get("counts") or {}
        add("")
        add("## PDB 调试信息 (Windows)")
        add("")
        add(_row("pdb", os.path.basename(str(pdb.get("pdb") or ""))))
        add(_row("types", counts.get("types", 0)))
        add(_row("struct/union", counts.get("structs", 0)))
        add(_row("enums", counts.get("enums", 0)))
        add(_row("typedefs", counts.get("typedefs", 0)))
        add(_row("functions", counts.get("functions", 0)))
        add(_row("public symbols", counts.get("public_symbols", 0)))
        if pdb.get("renamed_functions"):
            add(_row("renamed functions", pdb["renamed_functions"]))
        if pdb.get("artifact"):
            add(_row("types artifact", pdb["artifact"]))
        types = pdb.get("types") or []
        structs = [t for t in types
                   if t.get("kind") in ("struct", "class", "union") and t.get("members")][:10]
        if structs:
            add("")
            add("### 结构体 (sample)")
            add("")
            add(_row("type", "members"))
            add(_row("---", "---"))
            for item in structs:
                rendered = ", ".join(
                    f"{member.get('name')}: {member.get('type')}"
                    for member in (item.get("members") or [])[:8])
                add(_row(f"{item.get('kind')} {item.get('name')}", rendered))
        enums = [t for t in types if t.get("kind") == "enum"][:10]
        if enums:
            add("")
            add("### 枚举 (sample)")
            add("")
            for item in enums:
                values = ", ".join(f"{e.get('name')} = {e.get('value')}"
                                   for e in item.get("enumerators") or [])
                add(f"* `enum {item.get('name')}` — {values}")
        functions = pdb.get("functions") or []
        if functions:
            add("")
            add("### 子程序 (sample)")
            add("")
            for item in functions[:15]:
                text = item.get("prototype") or str(item.get("name"))
                location = ""
                if item.get("va") is not None:
                    location = f" — @0x{int(item['va']):x}"
                if item.get("file"):
                    location += f" {os.path.basename(str(item['file']))}"
                    if item.get("line"):
                        location += f":{item['line']}"
                add(f"* `{text}`{location}")

    rn = rep.tool_results.get("rust_names")
    if isinstance(rn, dict) and (rn.get("demangled_functions") or rn.get("demangled_symbols")):
        add("")
        add("## Rust 符号 demangle (rustfilt)")
        add("")
        add(_row("functions renamed", rn.get("demangled_functions", 0)))
        add(_row("symbols renamed", rn.get("demangled_symbols", 0)))

    net = rep.tool_results.get("dotnet")
    if isinstance(net, dict) and net.get("present") and net.get("types_dumped"):
        add("")
        add("## 托管元数据 (.NET)")
        add("")
        if net.get("name"):
            add(_row("assembly", f"{net.get('name')} {net.get('version') or ''}".strip()))
        if net.get("runtime_version"):
            add(_row("runtime", net.get("runtime_version")))
        add(_row("classes", net.get("classes", 0)))
        add(_row("methods", net.get("methods", 0)))
        add(_row("types dumped", net.get("types_dumped", 0)))
        if net.get("artifact"):
            add(_row("types artifact", net.get("artifact")))
        samples = net.get("type_samples") or []
        if samples:
            add("")
            add("### 类型 (sample)")
            add("")
            add(_row("type", "kind", "base", "methods", "fields"))
            add(_row("---", "---", "---", "---", "---"))
            for item in samples[:20]:
                add(_row(item.get("name"), item.get("kind"),
                         item.get("base") or "",
                         item.get("methods", 0), item.get("fields", 0)))

    apk = rep.tool_results.get("apk")
    jadx = (apk or {}).get("jadx") if isinstance(apk, dict) else None
    if isinstance(jadx, dict) and jadx.get("class_dump"):
        add("")
        add("## Java 类清单")
        add("")
        add(_row("java classes", jadx.get("java_classes", 0)))
        add(_row("packages", ", ".join(jadx.get("packages") or [])[:300]))
        add(_row("artifact", jadx.get("class_dump")))
        samples = jadx.get("class_samples") or []
        if samples:
            add("")
            add("### 类 (sample)")
            add("")
            for name in samples[:20]:
                add(f"* `{name}`")

    cxx = rep.tool_results.get("cxx_names")
    if isinstance(cxx, dict) and (cxx.get("demangled_functions") or cxx.get("demangled_symbols")):
        add("")
        add("## C++ 符号 demangle (c++filt)")
        add("")
        add(_row("functions renamed", cxx.get("demangled_functions", 0)))
        add(_row("symbols renamed", cxx.get("demangled_symbols", 0)))

    _render_apple_meta(add, rep)


def _render_apple_meta(add, rep: Report) -> None:
    """Swift 5 / Objective-C runtime metadata recovered from the Mach-O image."""
    meta = rep.tool_results.get("apple_meta")
    if not isinstance(meta, dict) or meta.get("skipped"):
        return
    swift = meta.get("swift") or {}
    objc = meta.get("objc") or {}
    counts = meta.get("counts") or {}
    types = swift.get("types") or []
    classes = objc.get("classes") or []
    if not (types or classes or swift.get("protocols") or objc.get("protocols")):
        return
    add("")
    add(f"## Apple 元数据 (Swift/ObjC, {meta.get('arch', '?')})")
    add("")
    add(_row("swift types", counts.get("swift_types", len(types))))
    add(_row("swift protocols", counts.get("swift_protocols",
                                            len(swift.get("protocols") or []))))
    add(_row("swift fields", counts.get("swift_fields", "")))
    add(_row("swift conformances", counts.get("swift_conformances", "")))
    add(_row("swift members", counts.get("swift_members", "")))
    add(_row("objc classes", counts.get("objc_classes", len(classes))))
    add(_row("objc categories", counts.get("objc_categories", "")))
    add(_row("objc methods", counts.get("objc_methods", "")))
    add(_row("objc protocol methods", counts.get("objc_protocol_methods", "")))
    add(_row("objc IMP names", counts.get("objc_method_names", "")))
    add(_row("demangled symbols", counts.get("swift_symbols_demangled", "")))
    if meta.get("renamed_functions") or meta.get("demangled_symbols"):
        add(_row("renamed functions", meta.get("renamed_functions", 0)))
    if meta.get("class_dump"):
        add(_row("class dump", meta.get("class_dump")))
    add("")

    if types:
        add(f"### Swift 类型 ({len(types)})")
        add("")
        add(_row("kind", "name", "conforms", "fields"))
        add(_row("---", "---", "---", "---"))
        for item in types[:30]:
            fields = item.get("fields") or []
            rendered = ", ".join(
                f"{f.get('name')}: {f.get('type')}" if f.get("type") else str(f.get("name"))
                for f in fields[:6])
            if len(fields) > 6:
                rendered += f", … (+{len(fields) - 6})"
            conforms = ", ".join(item.get("conforms_to") or [])
            add(_row(item.get("kind"), item.get("name"), conforms, rendered or ""))
        if len(types) > 30:
            add("")
            add(f"*… {len(types) - 30} more types in report.json*")
        add("")

    if classes:
        add(f"### ObjC 类 ({len(classes)})")
        add("")
        add(_row("class", "superclass", "methods", "sample selectors"))
        add(_row("---", "---", "---", "---"))
        for cls in classes[:30]:
            methods = cls.get("methods") or []
            selectors = ", ".join(str(m.get("selector")) for m in methods[:5])
            total = len(methods) + len(cls.get("class_methods") or [])
            add(_row(cls.get("name"), cls.get("superclass") or "",
                     total, selectors))
        if len(classes) > 30:
            add("")
            add(f"*… {len(classes) - 30} more classes in report.json*")
        add("")

    categories = objc.get("categories") or []
    if categories:
        add(f"### ObjC 分类 ({len(categories)})")
        add("")
        add(_row("class(category)", "methods", "sample selectors"))
        add(_row("---", "---", "---"))
        for cat in categories[:20]:
            methods = cat.get("methods") or []
            selectors = ", ".join(str(m.get("selector")) for m in methods[:5])
            total = len(methods) + len(cat.get("class_methods") or [])
            add(_row(f"{cat.get('class') or '?'}({cat.get('name')})", total, selectors))
        add("")

    protocols = (swift.get("protocols") or []) + (objc.get("protocols") or [])
    if protocols:
        add("protocols: " + ", ".join(protocols[:40])
            + (f" (+{len(protocols) - 40})" if len(protocols) > 40 else ""))


def render_index(reports: List[Report]) -> str:
    lines = ["# revdec batch index", "",
             _row("file", "format", "arch", "functions", "imports", "findings"),
             _row("---", "---", "---", "---", "---", "---")]
    for rep in reports:
        lines.append(_row(os.path.basename(rep.path),
                          rep.format + (f"/{rep.subformat}" if rep.subformat else ""),
                          rep.arch, len(rep.functions), len(rep.imports),
                          len(rep.findings)))
    return "\n".join(lines) + "\n"


def dumps(rep: Report) -> str:
    return json.dumps(rep.to_dict(), ensure_ascii=False, indent=2, default=str)
