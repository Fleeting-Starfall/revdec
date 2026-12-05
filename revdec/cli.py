"""Command line interface for revdec."""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from . import __version__, report as report_mod
from .backends.base import Options
from .model import Report
from .pipeline import analyze
from .tools import Toolchain
from .triage import detect


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="revdec",
        description="revdec - 强制解码 / force-decode toolkit for EXE, APP, APK, "
                    "Mach-O, ELF, .NET, JAR and more.",
    )
    p.add_argument("--version", action="version", version=f"revdec {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    # tools ----------------------------------------------------------------
    st = sub.add_parser("tools", help="show status of every external backend tool")
    st.add_argument("--json", action="store_true")

    # doctor ---------------------------------------------------------------
    dr = sub.add_parser("doctor", help="environment / toolchain health check (production)")
    dr.add_argument("--json", action="store_true")
    dr.add_argument("--strict", action="store_true",
                    help="exit non-zero when a non-optional tool is missing")

    # triage ---------------------------------------------------------------
    tr = sub.add_parser("triage", help="fast format identification")
    tr.add_argument("files", nargs="+")
    tr.add_argument("--json", metavar="PATH", nargs="?", const="-")

    # analyze --------------------------------------------------------------
    an = sub.add_parser("analyze", help="full analysis: parse, unpack, decompile, extract")
    an.add_argument("files", nargs="+")
    an.add_argument("-o", "--out", default="", help="output directory")
    an.add_argument("--json", metavar="PATH", nargs="?", const="",
                    help="write JSON report (default: <out>/report.json)")
    an.add_argument("--decompile", choices=["auto", "ghidra", "r2", "none"],
                    default="auto")
    an.add_argument("--max-functions", type=int, default=25)
    an.add_argument("--timeout", type=float, default=240.0,
                    help="per-backend timeout in seconds")
    an.add_argument("--strings", type=int, default=300, help="max strings to collect")
    an.add_argument("--deep", action="store_true",
                    help="more aggressive analysis (slower)")
    an.add_argument("--profile", choices=["fast", "balanced", "deep"],
                    default="balanced", help="budget preset (default balanced)")
    an.add_argument("--force", action="store_true",
                    help="force emulation-based unpacking of non-UPX packers")
    an.add_argument("--raw", action="store_true",
                    help="treat the input as raw code / shellcode (no container headers)")
    an.add_argument("--arch", default="",
                    choices=["", "x86", "x86_64", "arm64", "arm", "mips"],
                    help="raw mode architecture (default: guess)")
    an.add_argument("--all-functions", action="store_true",
                    help="decompile every function (no top-N limit)")
    an.add_argument("--vm-trace", action="store_true",
                    help="trace VM dispatchers and attempt VM devirtualization")
    an.add_argument("--no-extract", action="store_true", help="do not extract containers")
    an.add_argument("--no-unpack", action="store_true", help="do not unpack UPX")
    an.add_argument("--quiet", action="store_true")
    an.add_argument("--verbose", action="store_true")
    an.add_argument("--no-code", action="store_true", help="hide decompiled code")

    # decompile ------------------------------------------------------------
    dc = sub.add_parser("decompile", help="decompile to C-like pseudocode")
    dc.add_argument("file")
    dc.add_argument("-o", "--out", default="")
    dc.add_argument("-f", "--function", default="",
                    help="name or hex address of a single function")
    dc.add_argument("--max-functions", type=int, default=20)
    dc.add_argument("--decompiler", choices=["auto", "ghidra", "r2"], default="auto")
    dc.add_argument("--all-functions", action="store_true",
                    help="decompile every function (no top-N limit)")
    dc.add_argument("--json", metavar="PATH", nargs="?", const="")

    # extract --------------------------------------------------------------
    ex = sub.add_parser("extract", help="extract containers/archives and nested code")
    ex.add_argument("file")
    ex.add_argument("-o", "--out", default="")
    ex.add_argument("--json", metavar="PATH", nargs="?", const="")

    # diff -----------------------------------------------------------------
    df = sub.add_parser("diff", help="compare two report.json files (version analysis)")
    df.add_argument("old")
    df.add_argument("new")
    df.add_argument("-o", "--out", default="", help="write markdown to file")
    df.add_argument("--json", metavar="PATH", nargs="?", const="")

    # report ---------------------------------------------------------------
    rp = sub.add_parser("report", help="render report.json as HTML/Markdown")
    rp.add_argument("file", help="report.json produced by analyze/scan")
    rp.add_argument("-o", "--out", default="", help="output file (default: <input>.html)")
    rp.add_argument("--format", choices=["html", "md", "json"], default="html")
    rp.add_argument("--title", default="")

    # gui -------------------------------------------------------------------
    gui = sub.add_parser("gui", help="launch the local web GUI (graphical界面)")
    gui.add_argument("--port", type=int, default=8765)
    gui.add_argument("--no-browser", action="store_true",
                     help="do not open the browser automatically")

    # hardcase --------------------------------------------------------------
    hc = sub.add_parser("hardcase",
                        help="one-shot strong-protector pipeline: harden emulation "
                             "→ snapshot diff → dump import → load-fix")
    hc.add_argument("target")
    hc.add_argument("-o", "--out", default="")
    hc.add_argument("--profile", choices=["fast", "balanced", "deep"],
                    default="balanced")
    hc.add_argument("--timeout", type=float, default=300.0)
    hc.add_argument("--json", metavar="PATH", nargs="?", const="")
    hc.add_argument("--quiet", action="store_true")

    # ingest-dump -----------------------------------------------------------
    ing = sub.add_parser("ingest-dump",
                         help="import a dynamic memory dump (PE-sieve/Scylla/raw) "
                              "and rebuild an analysable PE")
    ing.add_argument("path")
    ing.add_argument("-o", "--out", default="")
    ing.add_argument("--json", metavar="PATH", nargs="?", const="")
    ing.add_argument("--profile", choices=["fast", "balanced", "deep"],
                     default="balanced")

    # snapshot --------------------------------------------------------------
    snap = sub.add_parser("snapshot",
                          help="analyse unpack-stage memory snapshots and rebuild "
                               "a candidate image")
    snap.add_argument("path")
    snap.add_argument("-o", "--out", default="")
    snap.add_argument("--json", metavar="PATH", nargs="?", const="")
    snap.add_argument("--profile", choices=["fast", "balanced", "deep"],
                      default="balanced")

    # scan -----------------------------------------------------------------
    sc = sub.add_parser("scan", help="scan a directory / .app bundle / installer at scale")
    sc.add_argument("target")
    sc.add_argument("-o", "--out", default="")
    sc.add_argument("--jobs", type=int, default=0, help="parallel workers (0=auto)")
    sc.add_argument("--profile", choices=["fast", "balanced", "deep"],
                    default="balanced")
    sc.add_argument("--cache", default="", help="analysis cache directory")
    sc.add_argument("--jsonl", default="", help="write one JSON line per analysed file")
    sc.add_argument("--max-files", type=int, default=0)
    sc.add_argument("--timeout", type=float, default=240.0)
    sc.add_argument("--quiet", action="store_true")

    # unpack ---------------------------------------------------------------
    un = sub.add_parser("unpack", help="force-unpack a packed binary (emulation + UPX)")
    un.add_argument("file")
    un.add_argument("-o", "--out", default="")
    un.add_argument("--force", action="store_true", default=True,
                    help="force emulation-based unpacking (default on)")
    un.add_argument("--no-force", dest="force", action="store_false")
    un.add_argument("--timeout", type=float, default=300.0)
    un.add_argument("--json", metavar="PATH", nargs="?", const="")

    # batch ----------------------------------------------------------------
    ba = sub.add_parser("batch", help="analyze every file in a directory")
    ba.add_argument("directory")
    ba.add_argument("-o", "--out", default="")
    ba.add_argument("--json", metavar="PATH", nargs="?", const="")
    ba.add_argument("--decompile", choices=["auto", "ghidra", "r2", "none"],
                    default="none")
    ba.add_argument("--recursive", action="store_true")
    ba.add_argument("--quiet", action="store_true")
    ba.add_argument("--max-functions", type=int, default=10)
    return p


def _opts(args: argparse.Namespace, outdir: str) -> Options:
    opts = Options(
        decompile=getattr(args, "decompile", "auto"),
        max_functions=getattr(args, "max_functions", 25),
        timeout=getattr(args, "timeout", 240.0),
        deep=getattr(args, "deep", False),
        extract=not getattr(args, "no_extract", False),
        unpack=not getattr(args, "no_unpack", False),
        strings_limit=getattr(args, "strings", 300),
        outdir=outdir,
        verbose=getattr(args, "verbose", False),
        force_unpack=getattr(args, "force", False),
        raw=getattr(args, "raw", False),
        arch=getattr(args, "arch", "") or "",
        all_functions=getattr(args, "all_functions", False),
        vm_trace=getattr(args, "vm_trace", False),
        profile=getattr(args, "profile", "balanced"),
    )
    # Explicit CLI flags must beat the profile preset (profiles are defaults).
    explicit_decompile = getattr(args, "decompile", "auto")
    explicit_max = getattr(args, "max_functions", 25)
    explicit_timeout = getattr(args, "timeout", 240.0)
    explicit_strings = getattr(args, "strings", 300)
    opts = _apply_profile(opts, opts.profile)
    if explicit_decompile and explicit_decompile != "auto":
        opts.decompile = explicit_decompile
    if explicit_max != 25:
        opts.max_functions = explicit_max
    if explicit_timeout != 240.0:
        opts.timeout = explicit_timeout
    if explicit_strings != 300:
        opts.strings_limit = explicit_strings
    if getattr(args, "deep", False):
        opts.deep = True
    return opts


PROFILES = {
    # budget presets for real-world (hundreds of MB) targets
    "fast": {"decompile": "r2", "max_functions": 8, "timeout": 60.0,
             "deep": False, "strings_limit": 150},
    "balanced": {"decompile": "auto", "max_functions": 25, "timeout": 240.0,
                 "deep": False, "strings_limit": 300},
    "deep": {"decompile": "ghidra", "max_functions": 80, "timeout": 900.0,
             "deep": True, "strings_limit": 800},
}


def _apply_profile(opts: Options, profile: str) -> Options:
    preset = PROFILES.get(profile or "balanced", PROFILES["balanced"])
    for key, value in preset.items():
        setattr(opts, key, value)
    opts.profile = profile or "balanced"
    return opts


def _default_out(file_path: str) -> str:
    name = os.path.basename(file_path.rstrip("/")) or "sample"
    return os.path.join("out", name)


def _write(rep: Report, json_path: Optional[str], outdir: str) -> None:
    if json_path is None:
        return
    if json_path == "":
        json_path = os.path.join(outdir, "report.json")
    os.makedirs(os.path.dirname(os.path.abspath(json_path)) or ".", exist_ok=True)
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(rep.to_dict(), fh, ensure_ascii=False, indent=2, default=str)


def cmd_tools(args: argparse.Namespace) -> int:
    tc = Toolchain()
    status = tc.status()
    if args.json:
        print(json.dumps(status, ensure_ascii=False, indent=2))
        return 0
    print(f"{'tool':10s} {'status':6s} {'version':46s} description")
    print("-" * 100)
    for name, info in status.items():
        print(f"{name:10s} {info['available']:6s} {info['version'][:46]:46s} "
              f"{info['description']}")
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    import shutil as _shutil
    import sys as _sys
    from .model import host_info
    tc = Toolchain()
    status = tc.status()
    required = ["r2", "rabin2", "upx", "7z", "java", "ghidra", "pycdc", "jadx", "apktool"]
    recommended = ["rabin2", "gore", "ilspycmd", "dotnet", "otool", "codesign"]
    available = [n for n, v in status.items() if v["available"] == "yes"]
    missing_required = [n for n in required if not tc.has(n)]
    missing_recommended = [n for n in recommended if not tc.has(n)]
    python_exe = tc.python()
    ok_python = "3.12" in os.popen(f'"{python_exe}" -c "import sys;print(sys.version)"').read()
    disk = _shutil.disk_usage(tc.workspace)
    cache_dir = os.path.join("out", ".cache")
    report = {
        "revdec_version": __version__,
        "host": host_info(),
        "workspace": tc.workspace,
        "python": python_exe,
        "python_ok": ok_python,
        "tools_available": len(available),
        "tools_total": len(status),
        "missing_required": missing_required,
        "missing_recommended": missing_recommended,
        "disk_free_gb": round(disk.free / 1e9, 1),
        "cache_dir": os.path.abspath(cache_dir),
        "checks": {
            "toolchain": "ok" if not missing_required else "degraded",
            "python312": "ok" if ok_python else "warn",
            "disk": "ok" if disk.free > 5e9 else "warn",
        },
    }
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(f"revdec {__version__}  ({tc.workspace})")
        print(f"python : {python_exe}  {'OK (3.12)' if ok_python else 'WARN: expected brew 3.12'}")
        print(f"host   : {report['host']['system']} / {report['host']['machine']}")
        print(f"tools  : {len(available)}/{len(status)} available")
        if missing_required:
            print(f"  MISSING (required): {', '.join(missing_required)}")
        if missing_recommended:
            print(f"  missing (optional): {', '.join(missing_recommended)}")
        print(f"disk   : {report['disk_free_gb']} GB free")
        print(f"cache  : {report['cache_dir']}")
        print()
        if missing_required:
            print("=> DEGRADED: install missing tools (see scripts/bootstrap.sh) or set REVDEC_* paths")
        else:
            print("=> OK: toolchain ready for production use")
    if missing_required and args.strict:
        return 3
    return 0


def cmd_triage(args: argparse.Namespace) -> int:
    results = []
    for path in args.files:
        tri = detect(path)
        results.append({"path": os.path.abspath(path), **tri.to_dict()})
        if args.json is None:
            print(f"{path}\n  format : {tri.format}"
                  + (f"/{tri.subformat}" if tri.subformat else ""))
            arch = tri.arch or "-"
            if tri.bits:
                arch += f" {tri.bits}-bit"
            print(f"  arch   : {arch}")
            if tri.packed_hint:
                print(f"  packed : {tri.packed_hint}")
            if tri.notes:
                print("  notes  : " + "; ".join(tri.notes))
    if args.json is not None:
        text = json.dumps(results, ensure_ascii=False, indent=2)
        if args.json == "-":
            print(text)
        else:
            with open(args.json, "w", encoding="utf-8") as fh:
                fh.write(text)
    return 0


def cmd_analyze(args: argparse.Namespace) -> int:
    tc = Toolchain()
    failures = 0
    for path in args.files:
        outdir = args.out or _default_out(path)
        opts = _opts(args, outdir)
        rep = analyze(path, outdir, opts, tc=tc)
        _write(rep, args.json, outdir)
        if not args.quiet:
            print(report_mod.render(rep, max_functions=args.max_functions,
                                    show_code=not args.no_code))
        failures += 0 if rep.format != "unknown" else 1
    return 0 if failures == 0 else 2


def cmd_decompile(args: argparse.Namespace) -> int:
    tc = Toolchain()
    outdir = args.out or _default_out(args.file)
    opts = _opts(args, outdir)
    opts.decompile = args.decompiler
    opts.max_functions = max(args.max_functions, 1)
    rep = analyze(args.file, outdir, opts, tc=tc)
    _write(rep, args.json, outdir)
    funcs = rep.functions
    needle = (args.function or "").lower().lstrip("0x")
    if needle:
        funcs = [f for f in funcs
                 if needle in f.name.lower() or needle == format(f.va, "x")]
    shown = 0
    for fn in funcs:
        if not fn.decompiled:
            continue
        print(f"/* {fn.name} @ {fn.va:#x} ({fn.decompiler}) */")
        print(fn.decompiled)
        print()
        shown += 1
        if shown >= args.max_functions:
            break
    if shown == 0:
        print("no decompiled functions available; run `revdec tools` to check "
              "ghidra/radare2 availability, or `revdec analyze` for the report",
              file=sys.stderr)
        return 3
    return 0


def cmd_extract(args: argparse.Namespace) -> int:
    tc = Toolchain()
    outdir = args.out or _default_out(args.file)
    opts = _opts(args, outdir)
    rep = analyze(args.file, outdir, opts, tc=tc)
    _write(rep, args.json, outdir)
    for artifact in rep.artifacts:
        print(artifact.path)
    for child in rep.children:
        print(child.path)
    return 0


_HEX_FIELDS = {"entrypoint", "image_base", "va", "vsize", "raw_offset",
               "raw_size", "offset"}


def _hex_to_int(node):
    """report.json serialises addresses as "0x..." strings; the markdown
    renderer expects ints, so coerce them back on load."""
    if isinstance(node, dict):
        out = {}
        for key, value in node.items():
            if (key in _HEX_FIELDS and isinstance(value, str)
                    and value.startswith("0x")):
                try:
                    out[key] = int(value, 16)
                    continue
                except ValueError:
                    pass
            out[key] = _hex_to_int(value)
        return out
    if isinstance(node, list):
        return [_hex_to_int(v) for v in node]
    return node


def _obj(data):
    """dict -> attribute object tree (for rendering a saved report.json)."""
    from types import SimpleNamespace
    if isinstance(data, dict):
        return SimpleNamespace(**{k: _obj(v) for k, v in data.items()})
    if isinstance(data, list):
        return [_obj(v) for v in data]
    return data


def _render_saved_report(data) -> str:
    from . import report as _report
    data = _hex_to_int(data)
    rep = _obj(data)
    # these are consumed with dict-style access by the renderer
    rep.tool_results = data.get("tool_results") or {}
    rep.strings = data.get("strings") or []
    # fields the renderer expects but that old reports may lack
    for attr, default in (("sections", []), ("imports", []), ("exports", []),
                          ("symbols", []), ("functions", []), ("libraries", []),
                          ("resources", []), ("strings", []), ("findings", []),
                          ("artifacts", []), ("children", []), ("errors", []),
                          ("packed", []), ("tool_results", {}), ("elapsed", 0.0),
                          ("subformat", ""), ("arch", ""), ("bits", 0),
                          ("endian", ""), ("machine", ""), ("entrypoint", None),
                          ("image_base", None), ("subsystem", ""), ("compiler", ""),
                          ("size", 0), ("sha256", ""), ("path", ""), ("format", "")):
        if not hasattr(rep, attr):
            setattr(rep, attr, default)
    return _report.render(rep)


def cmd_diff(args: argparse.Namespace) -> int:
    from . import diff as diff_mod
    result = diff_mod.diff_files(args.old, args.new)
    md = diff_mod.render_markdown(result)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(md)
    print(md)
    if args.json is not None:
        text = diff_mod.render_json(result)
        if args.json == "":
            pass
        elif args.json == "-":
            print(text)
        else:
            with open(args.json, "w", encoding="utf-8") as fh:
                fh.write(text)
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    import json as _json
    with open(args.file, "r", encoding="utf-8") as fh:
        data = _json.load(fh)
    out = args.out
    if not out:
        base, _ext = os.path.splitext(args.file)
        out = base + {"html": ".html", "md": ".md", "json": ".json"}[args.format]
    if args.format == "html":
        from .htmlreport import write_html
        write_html(data, out, title=args.title or "")
    elif args.format == "md":
        text = _render_saved_report(data)
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        with open(out, "w", encoding="utf-8") as fh:
            _json.dump(data, fh, ensure_ascii=False, indent=2)
    print(out)
    return 0


def _run_dump_like(args: argparse.Namespace, label: str) -> int:
    from .pipeline import analyze as _analyze
    tc = Toolchain()
    outdir = args.out or os.path.join("out", label + "-" + (
        os.path.basename(os.path.abspath(args.path.rstrip("/"))) or "dump"))
    opts = _opts(args, outdir)
    _apply_profile(opts, args.profile)
    rep = _analyze(args.path, outdir, opts, tc=tc)
    _write(rep, args.json if args.json is not None else "", outdir)
    print(f"input   : {rep.path}")
    print(f"format  : {rep.format}/{rep.subformat or '-'}")
    tr = rep.tool_results
    if args.command == "ingest-dump":
        info = tr.get("dump_import") or {}
    else:
        info = tr.get("snapshot_analysis") or {}
    print(f"result  : {json.dumps(info, ensure_ascii=False, default=str)[:1500]}")
    print(f"artifacts: {len(rep.artifacts)}  children: {len(rep.children)}")
    for child in rep.children:
        print(f"  child: {child.format} functions={len(child.functions)} "
              f"{child.path}")
    return 0 if not rep.errors else 2


def cmd_gui(args: argparse.Namespace) -> int:
    try:
        from .gui.server import run as gui_run
    except Exception:
        try:
            from .gui.server import serve
        except Exception as exc:
            print(f"图形界面尚未安装或加载失败: {type(exc).__name__}: {exc}",
                  file=sys.stderr)
            return 3
        serve(port=args.port, open_browser=not args.no_browser)
        return 0
    argv = ["--port", str(args.port)]
    if args.no_browser:
        argv.append("--no-browser")
    return gui_run(argv) or 0


def cmd_hardcase(args: argparse.Namespace) -> int:
    from .hardcase import run_hardcase
    from . import report as _report_mod
    from .model import Report as _Report
    tc = Toolchain()
    outdir = args.out or os.path.join("out", "hardcase-" + (
        os.path.basename(os.path.abspath(args.target.rstrip("/"))) or "target"))
    opts = _opts(args, outdir)
    _apply_profile(opts, args.profile)
    opts.outdir = outdir
    opts.timeout = args.timeout
    try:
        summary = run_hardcase(args.target, outdir=outdir, opts=opts, tc=tc,
                               quiet=args.quiet)
    except Exception as exc:
        print(f"hardcase 失败: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 3
    if args.json is not None:
        target = args.json or os.path.join(outdir, "hardcase.json")
        with open(target, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, ensure_ascii=False, indent=2, default=str)
    if not args.quiet:
        stages = summary.get("stages") or {}
        print(f"目标: {summary.get('target')}")
        print(f"输出: {summary.get('outdir')}")
        for name, info in stages.items():
            if isinstance(info, dict):
                print(f"  {name}: {info.get('status', '?')} "
                      f"{info.get('reason', '')} "
                      f"({info.get('elapsed', 0)}s)")
        metrics = summary.get("metrics") or {}
        for key in ("insns", "api_calls", "exceptions", "decrypted_regions",
                    "snapshot_count", "rebuilt_size", "load_score", "partial"):
            if metrics.get(key) is not None:
                print(f"  {key}: {metrics[key]}")
        print(f"总耗时: {summary.get('elapsed')}s")
    return 0


def cmd_ingest_dump(args: argparse.Namespace) -> int:
    return _run_dump_like(args, "dump")


def cmd_snapshot(args: argparse.Namespace) -> int:
    return _run_dump_like(args, "snapshot")


def cmd_scan(args: argparse.Namespace) -> int:
    from . import scan as scan_mod
    outdir = args.out or os.path.join("out", "scan-" + (os.path.basename(
        args.target.rstrip("/")) or "target"))
    opts = _opts(args, outdir)
    opts.profile = args.profile
    _apply_profile(opts, args.profile)
    opts.outdir = outdir
    summary = scan_mod.run_scan(
        args.target,
        outdir=outdir,
        opts=opts,
        jobs=args.jobs,
        cache_dir=args.cache or os.path.join(outdir, ".cache"),
        jsonl_path=args.jsonl or os.path.join(outdir, "scan.jsonl"),
        max_files=args.max_files,
        quiet=args.quiet,
        timeout=args.timeout,
    )
    if not args.quiet:
        print()
        print(scan_mod.render_summary(summary))
    return 0 if summary.get("failed", 0) == 0 else 2


def cmd_unpack(args: argparse.Namespace) -> int:
    tc = Toolchain()
    outdir = args.out or _default_out(args.file)
    opts = _opts(args, outdir)
    opts.force_unpack = args.force
    opts.timeout = args.timeout
    rep = analyze(args.file, outdir, opts, tc=tc)
    _write(rep, args.json if args.json is not None else "", outdir)
    info = rep.tool_results.get("unpack_force") or {}
    upx = rep.tool_results.get("upx") or {}
    print(f"file          : {rep.path}")
    print(f"format        : {rep.format}/{rep.subformat or '-'}")
    print(f"packed        : {', '.join(rep.packed) or 'unknown'}")
    if upx.get("unpacked_path"):
        print(f"UPX unpacked  : {upx['unpacked_path']}")
    if info:
        print(f"force unpack  : reason={info.get('reason')} "
              f"oep={info.get('oep')} confidence={info.get('confidence')}")
        print(f"unpacked file : {info.get('unpacked_path') or '(failed)'}")
        print(f"stats         : insns={info.get('insns')} api_calls={info.get('api_calls')}")
    print("artifacts:")
    for art in rep.artifacts:
        print(f"  [{art.kind}] {art.path}")
    for child in rep.children:
        print(f"child: {child.format} functions={len(child.functions)} "
              f"path={child.path}")
    if not rep.artifacts and not rep.children:
        print("nothing unpacked; see report.json for emulation diagnostics",
              file=sys.stderr)
        return 3
    return 0


def cmd_batch(args: argparse.Namespace) -> int:
    tc = Toolchain()
    root = args.directory
    files: List[str] = []
    if args.recursive:
        for dirpath, _dirs, names in os.walk(root):
            files.extend(os.path.join(dirpath, n) for n in names)
    else:
        files = [os.path.join(root, n) for n in sorted(os.listdir(root))
                 if os.path.isfile(os.path.join(root, n))]
    reports = []
    for path in files:
        outdir = os.path.join(args.out or os.path.join("out", "batch"),
                              os.path.basename(path))
        opts = _opts(args, outdir)
        opts.decompile = args.decompile
        opts.max_functions = args.max_functions
        rep = analyze(path, outdir, opts, tc=tc)
        reports.append(rep)
        if not args.quiet:
            print(f"{os.path.basename(path):40s} {rep.format:8s} "
                  f"fn={len(rep.functions):4d} imports={len(rep.imports):4d} "
                  f"findings={len(rep.findings)}")
    summary = report_mod.render_index(reports)
    print()
    print(summary)
    outdir = args.out or os.path.join("out", "batch")
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "index.md"), "w", encoding="utf-8") as fh:
        fh.write(summary)
    if args.json is not None:
        target = args.json or os.path.join(outdir, "index.json")
        with open(target, "w", encoding="utf-8") as fh:
            json.dump([r.to_dict() for r in reports], fh, ensure_ascii=False,
                      indent=2, default=str)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    handlers = {
        "tools": cmd_tools,
        "doctor": cmd_doctor,
        "triage": cmd_triage,
        "analyze": cmd_analyze,
        "decompile": cmd_decompile,
        "extract": cmd_extract,
        "unpack": cmd_unpack,
        "scan": cmd_scan,
        "ingest-dump": cmd_ingest_dump,
        "hardcase": cmd_hardcase,
        "gui": cmd_gui,
        "snapshot": cmd_snapshot,
        "diff": cmd_diff,
        "report": cmd_report,
        "batch": cmd_batch,
    }
    try:
        return handlers[args.command](args)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
