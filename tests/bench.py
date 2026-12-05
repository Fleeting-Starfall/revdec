#!/usr/bin/env python3
"""Performance / resource benchmark for revdec on real-world targets.

Runs ``revdec analyze`` on the machine's real applications (WeChat developer
tools, Google Chrome, the mounted WeChat macOS app, the WeChat Windows
installer) under the ``fast`` and ``balanced`` profiles, and measures for every
run:

  * wall time (python monotonic clock around the child process),
  * peak resident memory (``/usr/bin/time -l`` on macOS: "maximum resident set
    size"; on other platforms a ``resource.getrusage(RUSAGE_CHILDREN)`` wrapper
    is used when available),
  * artifact size produced under the report directory,
  * report facts: root format, total functions, strings, children, findings,
    backend errors and wall-clock rc.

It also measures ``revdec scan`` throughput (files/s, MB/s) on the WeChat
developer tools bundle (the v1.0 production scan path) and can optionally run
the scan a second time to quantify the analysis-cache speed-up.

All outputs go to a throw-away directory under ``/tmp`` (``--keep`` keeps it);
the script never writes to ``tests/out``, so it cannot corrupt a concurrently
running acceptance suite.  Still: run one benchmark / test suite at a time for
trustworthy numbers (CPU contention skews wall times).

Usage::

    .venv/bin/python tests/bench.py                       # all existing targets
    .venv/bin/python tests/bench.py --profiles fast       # fast only
    .venv/bin/python tests/bench.py --target chrome --target wechat_devtools
    .venv/bin/python tests/bench.py --out bench.md        # write Markdown table
    .venv/bin/python tests/bench.py --skip-scan --json bench.json
    .venv/bin/python tests/bench.py --target /some/App.app --profiles fast,deep

Environment: the same ``REVDEC_V4_*`` overrides as the acceptance harness are
honoured (see tests/run_tests.py) for the default targets.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))            # tests/
WS = os.path.dirname(HERE)                                  # workspace root
VENV_PY = os.path.join(WS, ".venv", "bin", "python")
CLI = [VENV_PY, "-m", "revdec"]

# Keep these in sync with tests/run_tests.py (v4 targets).
DEFAULT_TARGETS: List[Tuple[str, str]] = [
    ("wechat_devtools",
     os.environ.get("REVDEC_V4_WECHAT_DEVTOOLS")
     or "/Applications/wechatwebdevtools.app"),
    ("chrome",
     os.environ.get("REVDEC_V4_CHROME")
     or "/Applications/Google Chrome.app"),
    ("wechat_mac",
     os.environ.get("REVDEC_V4_WECHAT_MAC")
     or "/tmp/wechat_mnt/WeChat.app"),
    ("wechat_installer",
     os.environ.get("REVDEC_V4_WECHAT_INSTALLER")
     or os.path.join(WS, "tools", "downloads", "WeChatSetup.exe")),
]

SCAN_DEFAULT = "wechat_devtools"

RSS_RE = re.compile(r"(\d+)\s+maximum resident set size")
PEAK_FOOTPRINT_RE = re.compile(r"(\d+)\s+peak memory footprint")


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("_") or "item"


def human_size(num_bytes: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if abs(num_bytes) < 1024.0 or unit == "GB":
            return f"{num_bytes:.1f} {unit}"
        num_bytes /= 1024.0
    return f"{num_bytes:.1f} GB"


def dir_size(root: str) -> int:
    total = 0
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            try:
                total += os.path.getsize(os.path.join(dirpath, name))
            except OSError:
                continue
    return total


def parse_peak_rss(stderr: str) -> Optional[int]:
    """Peak RSS in bytes from macOS `/usr/bin/time -l` (or Linux `time -v`)."""
    match = RSS_RE.search(stderr or "")
    if match:
        return int(match.group(1))
    match = PEAK_FOOTPRINT_RE.search(stderr or "")
    if match:
        return int(match.group(1))
    # GNU time -v style ("Maximum resident set size (kbytes): N")
    match = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", stderr or "")
    if match:
        return int(match.group(1)) * 1024
    return None


def report_stats(report: Dict[str, Any]) -> Dict[str, Any]:
    """Counts over the whole report tree (root + nested children)."""
    stats = {"format": str(report.get("format") or ""),
             "sections": 0, "imports": 0, "functions": 0, "strings": 0,
             "children": 0, "findings": 0, "errors": 0}
    stack = [report]
    while stack:
        node = stack.pop()
        if not isinstance(node, dict):
            continue
        stats["sections"] += len(node.get("sections") or [])
        stats["imports"] += len(node.get("imports") or [])
        stats["functions"] += len(node.get("functions") or [])
        stats["strings"] += len(node.get("strings") or [])
        stats["findings"] += len(node.get("findings") or [])
        stats["errors"] += len(node.get("errors") or [])
        children = node.get("children") or []
        stats["children"] += len(children)
        stack.extend(c for c in children if isinstance(c, dict))
    return stats


def revdec_version() -> str:
    try:
        proc = subprocess.run(CLI + ["--version"], cwd=WS, capture_output=True,
                              text=True, timeout=60)
        return (proc.stdout or proc.stderr or "").strip()
    except (OSError, subprocess.SubprocessError):
        return "?"


def host_summary() -> str:
    bits = [platform.platform()]
    try:
        mem = subprocess.run(["sysctl", "-n", "hw.memsize"], capture_output=True,
                             text=True, timeout=10)
        if mem.returncode == 0 and mem.stdout.strip().isdigit():
            bits.append(f"{int(mem.stdout.strip()) / 1e9:.0f} GB RAM")
    except (OSError, subprocess.SubprocessError):
        pass
    bits.append(f"{os.cpu_count()} CPUs")
    return ", ".join(bits)


# --------------------------------------------------------------------------
# analyze benchmark
# --------------------------------------------------------------------------
def run_analyze(target: str, profile: str, outdir: str,
                timeout: float) -> Dict[str, Any]:
    """Run one `revdec analyze` and collect timing/resource/report facts."""
    shutil.rmtree(outdir, ignore_errors=True)
    os.makedirs(outdir, exist_ok=True)
    argv = CLI + ["analyze", target, "-o", outdir, "--profile", profile,
                  "--json", "--quiet"]
    timed_out = False
    peak_rss: Optional[int] = None
    stderr_text = ""
    rc = -1
    started = time.monotonic()
    use_time_l = os.path.isfile("/usr/bin/time")
    try:
        if use_time_l:
            proc = subprocess.run(["/usr/bin/time", "-l"] + argv, cwd=WS,
                                  capture_output=True, text=True,
                                  timeout=timeout)
            rc = proc.returncode
            stderr_text = proc.stderr or ""
            peak_rss = parse_peak_rss(stderr_text)
        else:
            proc = subprocess.run(argv, cwd=WS, capture_output=True,
                                  text=True, timeout=timeout)
            rc = proc.returncode
            stderr_text = proc.stderr or ""
    except subprocess.TimeoutExpired:
        timed_out = True
        rc = 124
    elapsed = time.monotonic() - started

    report_path = os.path.join(outdir, "report.json")
    report: Dict[str, Any] = {}
    parse_error = ""
    if os.path.isfile(report_path):
        try:
            with open(report_path, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
            if isinstance(loaded, dict):
                report = loaded
        except (OSError, ValueError) as exc:
            parse_error = f"cannot parse report.json: {exc}"
    stats = report_stats(report) if report else {
        "format": "", "sections": 0, "imports": 0, "functions": 0,
        "strings": 0, "children": 0, "findings": 0, "errors": 0}
    return {
        "target": target,
        "profile": profile,
        "rc": rc,
        "timed_out": timed_out,
        "elapsed": round(elapsed, 3),
        "peak_rss_bytes": peak_rss,
        "artifacts_bytes": dir_size(outdir),
        "report": stats,
        "report_present": bool(report),
        "parse_error": parse_error,
        "stderr_tail": "\n".join((stderr_text or "").strip().splitlines()[-3:]),
    }


# --------------------------------------------------------------------------
# scan benchmark
# --------------------------------------------------------------------------
def run_scan(target: str, outdir: str, profile: str, jobs: int,
             max_files: int, timeout: float) -> Dict[str, Any]:
    """Run `revdec scan` once (or again, for cache) and read summary.json."""
    argv = CLI + ["scan", target, "-o", outdir, "--profile", profile,
                  "--jobs", str(jobs), "--max-files", str(max_files)]
    timed_out = False
    rc = -1
    stderr_text = ""
    started = time.monotonic()
    try:
        proc = subprocess.run(argv, cwd=WS, capture_output=True, text=True,
                              timeout=timeout)
        rc = proc.returncode
        stderr_text = proc.stderr or ""
    except subprocess.TimeoutExpired:
        timed_out = True
        rc = 124
    elapsed = time.monotonic() - started
    summary: Dict[str, Any] = {}
    summary_path = os.path.join(outdir, "summary.json")
    if os.path.isfile(summary_path):
        try:
            with open(summary_path, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
            if isinstance(loaded, dict):
                summary = loaded
        except (OSError, ValueError):
            summary = {}
    analysed = int(summary.get("analysed") or 0)
    total_bytes = summary.get("total_bytes")
    if total_bytes is None:
        total_bytes = dir_size(os.path.join(outdir, "items"))
    result = {
        "target": target,
        "profile": profile,
        "jobs": jobs,
        "max_files": max_files,
        "rc": rc,
        "timed_out": timed_out,
        "elapsed": round(elapsed, 3),
        "summary_present": bool(summary),
        "discovered": int(summary.get("discovered") or 0),
        "analysed": analysed,
        "failed": int(summary.get("failed") or 0),
        "skipped": int(summary.get("skipped") or 0),
        "cached_hits": int(summary.get("cached_hits") or 0),
        "backend_errors": int(summary.get("backend_errors") or 0),
        "error_count": int(summary.get("error_count") or 0),
        "total_bytes": int(total_bytes or 0),
        "formats": summary.get("formats") or {},
        "files_per_sec": round(analysed / elapsed, 3) if elapsed > 0 else 0.0,
        "mb_per_sec": (round((total_bytes or 0) / elapsed / 1e6, 3)
                       if elapsed > 0 else 0.0),
        "stderr_tail": "\n".join((stderr_text or "").strip().splitlines()[-3:]),
    }
    return result


# --------------------------------------------------------------------------
# rendering
# --------------------------------------------------------------------------
def _fmt_rss(value: Optional[int]) -> str:
    return "-" if value is None else f"{value / 1024 / 1024:.1f}"


def render_markdown(analyze_rows: Sequence[Dict[str, Any]],
                    scan_rows: Sequence[Dict[str, Any]],
                    targets: Sequence[Tuple[str, str]],
                    profiles: Sequence[str],
                    scan_meta: Dict[str, Any]) -> str:
    lines: List[str] = []
    lines.append("# revdec benchmark — real-world targets")
    lines.append("")
    lines.append(f"- generated: {time.strftime('%Y-%m-%dT%H:%M:%S%z')}")
    lines.append(f"- host: {host_summary()}")
    lines.append(f"- python: `{VENV_PY}`")
    lines.append(f"- revdec: {revdec_version()}")
    lines.append(f"- workspace: `{WS}`")
    lines.append("")
    lines.append("Targets:")
    for name, path in targets:
        lines.append(f"- `{name}`: `{path}`")
    lines.append("")
    lines.append("## `revdec analyze` — wall time / peak RSS / report facts")
    lines.append("")
    lines.append("| target | profile | wall (s) | peak RSS (MB) | artifacts (MB) "
                 "| format | functions | strings | children | findings | errors "
                 "| rc |")
    lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|")
    for row in analyze_rows:
        stats = row["report"]
        rc = "timeout" if row["timed_out"] else str(row["rc"])
        format_name = stats.get("format") or "-"
        lines.append(
            f"| {slug(row['target'])} | {row['profile']} | "
            f"{row['elapsed']:.2f} | {_fmt_rss(row['peak_rss_bytes'])} | "
            f"{row['artifacts_bytes'] / 1024 / 1024:.2f} | {format_name or '-'} "
            f"| {stats.get('functions', 0)} | {stats.get('strings', 0)} "
            f"| {stats.get('children', 0)} | {stats.get('findings', 0)} "
            f"| {stats.get('errors', 0)} | {rc} |")
    lines.append("")
    notes = [row for row in analyze_rows
             if row["timed_out"] or not row["report_present"]]
    if notes:
        lines.append("Notes:")
        for row in notes:
            reason = ("timed out" if row["timed_out"]
                      else "no report.json produced")
            lines.append(f"- `{slug(row['target'])}` / {row['profile']}: "
                         f"{reason}; rc={row['rc']}.")
        lines.append("")
    lines.append("_Peak RSS from `/usr/bin/time -l` (maximum resident set "
                 "size, bytes) when available; artifacts = report dir size; "
                 "functions/strings/children/findings/errors are summed over "
                 "the whole report tree._")
    lines.append("")

    lines.append("## `revdec scan` — throughput")
    lines.append("")
    if not scan_rows:
        lines.append(f"_skipped ({scan_meta.get('reason') or 'no scan target'})_")
        lines.append("")
    else:
        lines.append("| target | profile | jobs | max-files | discovered "
                     "| analysed | failed | skipped | backend errs "
                     "| cached hits | wall (s) | files/s | MB/s |")
        lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|")
        for row in scan_rows:
            lines.append(
                f"| {slug(row['target'])} | {row['profile']} | {row['jobs']} "
                f"| {row['max_files']} | {row['discovered']} "
                f"| {row['analysed']} | {row['failed']} | {row['skipped']} "
                f"| {row.get('backend_errors', 0)} "
                f"| {row['cached_hits']} | {row['elapsed']:.2f} "
                f"| {row['files_per_sec']:.2f} | {row['mb_per_sec']:.2f} |")
        lines.append("")
        lines.append("_files/s = analysed / wall; MB/s = analysed bytes / wall; "
                     "cold cache unless a `cached` row is shown._")
        lines.append("")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------
def _resolve_targets(names: Sequence[str]) -> Tuple[List[Tuple[str, str]],
                                                    List[str]]:
    """Map --target values (default names or paths) to (name, path)."""
    resolved: List[Tuple[str, str]] = []
    missing: List[str] = []
    if not names:
        for default_name, default_path in DEFAULT_TARGETS:
            if os.path.exists(default_path):
                resolved.append((default_name, default_path))
            else:
                missing.append(default_name)
        return resolved, missing
    known = dict(DEFAULT_TARGETS)
    for value in names:
        if value in known:
            path = known[value]
            if not os.path.exists(path):
                missing.append(f"{value} ({path})")
                continue
            resolved.append((value, path))
        else:
            if not os.path.exists(value):
                missing.append(value)
                continue
            resolved.append((slug(os.path.basename(value.rstrip("/"))), value))
    return resolved, missing


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Benchmark revdec on real-world application targets")
    parser.add_argument("--target", action="append", default=[],
                        metavar="NAME_OR_PATH",
                        help="default target name (wechat_devtools, chrome, "
                             "wechat_mac, wechat_installer) or an arbitrary "
                             "path; repeatable (default: all existing)")
    parser.add_argument("--profiles", default="fast,balanced",
                        help="comma-separated profiles (default: fast,balanced)")
    parser.add_argument("--timeout", type=float, default=600.0,
                        help="per-run timeout in seconds (default 600)")
    parser.add_argument("--scan-target", default="",
                        help="target for the scan throughput benchmark "
                             f"(default: {SCAN_DEFAULT} when it exists)")
    parser.add_argument("--scan-max-files", type=int, default=80,
                        help="--max-files for the scan benchmark (default 80)")
    parser.add_argument("--scan-jobs", type=int, default=4,
                        help="--jobs for the scan benchmark (default 4)")
    parser.add_argument("--scan-timeout", type=float, default=600.0,
                        help="scan benchmark timeout in seconds (default 600)")
    parser.add_argument("--cached-scan", action="store_true",
                        help="also time a second scan to measure cache speed-up")
    parser.add_argument("--skip-scan", action="store_true",
                        help="skip the scan throughput benchmark")
    parser.add_argument("--out", default="",
                        help="write the Markdown table to this path "
                             "(e.g. bench.md)")
    parser.add_argument("--json", default="",
                        help="write raw benchmark data as JSON to this path")
    parser.add_argument("--keep", action="store_true",
                        help="keep the /tmp benchmark output directory")
    parser.add_argument("--quiet", action="store_true",
                        help="only write --out/--json, no stdout table")
    args = parser.parse_args(argv)

    profiles = [p.strip() for p in args.profiles.split(",") if p.strip()]
    if not profiles:
        parser.error("--profiles must not be empty")

    targets, missing = _resolve_targets(args.target)
    if not targets:
        print("no benchmark targets exist on this machine; pass --target PATH",
              file=sys.stderr)
        for name in missing:
            print(f"  missing: {name}", file=sys.stderr)
        return 2

    tmpdir = tempfile.mkdtemp(prefix="revdec-bench-")
    analyze_rows: List[Dict[str, Any]] = []
    scan_rows: List[Dict[str, Any]] = []
    scan_meta: Dict[str, Any] = {}
    try:
        print(f"revdec benchmark — workspace {WS}")
        print(f"  host    : {host_summary()}")
        print(f"  revdec  : {revdec_version()}")
        print(f"  profiles: {', '.join(profiles)}")
        if missing:
            print(f"  skipped (missing): {', '.join(missing)}")
        print(f"  tmp out : {tmpdir}")
        print()

        for name, path in targets:
            for profile in profiles:
                outdir = os.path.join(tmpdir, f"{slug(name)}-{slug(profile)}")
                print(f"[analyze] {name} / {profile} ...", flush=True)
                row = run_analyze(path, profile, outdir, args.timeout)
                row["target"] = name
                analyze_rows.append(row)
                if row["timed_out"]:
                    status = f"TIMEOUT after {row['elapsed']:.1f}s"
                elif row["rc"] not in (0, 2) or not row["report_present"]:
                    status = f"FAILED rc={row['rc']}"
                else:
                    status = (f"{row['elapsed']:.2f}s, "
                              f"RSS={_fmt_rss(row['peak_rss_bytes'])} MB, "
                              f"format={row['report'].get('format') or '?'}, "
                              f"functions={row['report'].get('functions', 0)}, "
                              f"children={row['report'].get('children', 0)}")
                print(f"           {status}", flush=True)

        # ---------------------------------------------------------- scan
        if args.skip_scan:
            scan_meta["reason"] = "--skip-scan"
        else:
            scan_target: Optional[Tuple[str, str]] = None
            if args.scan_target:
                if os.path.exists(args.scan_target):
                    scan_target = (slug(os.path.basename(
                        args.scan_target.rstrip("/"))), args.scan_target)
                else:
                    scan_meta["reason"] = (f"scan target missing: "
                                           f"{args.scan_target}")
            else:
                for name, path in targets:
                    if name == SCAN_DEFAULT:
                        scan_target = (name, path)
                        break
                if scan_target is None:
                    known = dict(DEFAULT_TARGETS)
                    default_path = known[SCAN_DEFAULT]
                    if os.path.exists(default_path):
                        scan_target = (SCAN_DEFAULT, default_path)
                    else:
                        scan_meta["reason"] = (f"{SCAN_DEFAULT} not available")
            if scan_target is not None:
                name, path = scan_target
                scan_out = os.path.join(tmpdir, "scan-" + slug(name))
                print(f"[scan] {name} / fast jobs={args.scan_jobs} "
                      f"max-files={args.scan_max_files} ...", flush=True)
                row = run_scan(path, scan_out, "fast", args.scan_jobs,
                               args.scan_max_files, args.scan_timeout)
                row["target"] = name
                scan_rows.append(row)
                print(f"        {row['elapsed']:.2f}s, "
                      f"discovered={row['discovered']} "
                      f"analysed={row['analysed']} failed={row['failed']} "
                      f"skipped={row['skipped']} "
                      f"-> {row['files_per_sec']:.2f} files/s, "
                      f"{row['mb_per_sec']:.2f} MB/s",
                      flush=True)
                if args.cached_scan:
                    shutil.rmtree(os.path.join(scan_out, "items"),
                                  ignore_errors=True)
                    print("[scan] re-run against warm cache ...", flush=True)
                    cached = run_scan(path, scan_out, "fast", args.scan_jobs,
                                      args.scan_max_files, args.scan_timeout)
                    cached["label"] = "cached"
                    scan_rows.append(cached)
                    speedup = (row["elapsed"] / cached["elapsed"]
                               if cached["elapsed"] > 0 else 0.0)
                    if scan_rows:
                        scan_rows[-1]["target"] = name + " (cached)"
                    print(f"        cached: {cached['elapsed']:.2f}s, "
                          f"cached_hits={cached['cached_hits']}, "
                          f"speedup={speedup:.1f}x", flush=True)

        markdown = render_markdown(analyze_rows, scan_rows, targets, profiles,
                                   scan_meta)
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(markdown)
            print(f"\nmarkdown written to {os.path.abspath(args.out)}")
        if args.json:
            payload = {
                "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "host": host_summary(),
                "python": VENV_PY,
                "revdec": revdec_version(),
                "profiles": profiles,
                "targets": targets,
                "analyze": analyze_rows,
                "scan": scan_rows,
                "scan_meta": scan_meta,
            }
            with open(args.json, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2, ensure_ascii=False)
            print(f"json written to {os.path.abspath(args.json)}")
        if not args.quiet:
            print()
            print(markdown)
        return 0
    finally:
        if args.keep:
            print(f"\nkept benchmark outputs at {tmpdir}")
        else:
            shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
