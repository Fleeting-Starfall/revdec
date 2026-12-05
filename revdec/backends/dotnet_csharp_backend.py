"""Managed .NET -> C# decompilation backend (ILSpy / ``ilspycmd``).

The format-stage ``dotnet`` backend already reports the CLI metadata (types,
methods, user strings, obfuscation hints).  This backend goes one step further
and recovers *readable C# source* for the assembly:

* runs ``ilspycmd`` in project mode (``-p -o <dir>``, one ``.cs`` per type) and
  falls back to single-file mode (``ilspycmd <file>`` captured to one ``.cs``)
  when project mode produces nothing;
* counts C# types / methods / namespaces by regex over the generated source;
* registers every emitted source file as an artifact (``source="ilspy"``) and
  records a summary under ``tool_results["ilspy"]``;
* emits findings for the decompilation result and degrades gracefully (a
  failure is recorded as a backend error plus a finding - the metadata view
  from the ``dotnet`` backend always remains available).

The tool is a framework-dependent .NET apphost, so ``DOTNET_ROOT`` is pointed
at the vendored SDK and every scratch write (HOME / DOTNET_CLI_HOME) is kept
inside the report's output directory.
"""
from __future__ import annotations

import os
import re
import time
from typing import Any, Dict, List, Optional, Tuple

from ..model import Report
from ..util import decode, human_size, safe_name, truncate
from .base import STAGE_ANALYSIS, Backend, Context

NAME = "ilspy"

#: Assemblies larger than this are almost always obfuscated/huge enough that
#: a full C# project dump is not worth it (and can blow up the out dir).
MAX_ASSEMBLY_BYTES = 60 * 1024 * 1024
#: Never let one assembly monopolise the run; the pipeline default is 240s.
MAX_TIMEOUT = 300.0
#: Upper bound on artifact entries for one assembly (real assemblies can emit
#: thousands of tiny files; the report stays readable this way).
MAX_SOURCE_ARTIFACTS = 400
#: Upper bound on the amount of generated source we read back for stats.
MAX_STATS_BYTES = 64 * 1024 * 1024
MAX_SAMPLE_TYPES = 40
MAX_LIST = 200

#: `[attrs] public sealed partial class Foo : Bar` / `interface` / `struct`
#: / `enum` / `record (class|struct)?` / `delegate`.
TYPE_RE = re.compile(
    r"(?m)^[ \t]*(?:(?:public|internal|private|protected|static|sealed|abstract|"
    r"partial|readonly|unsafe|new|file)\s+)*"
    r"(?P<kind>class|interface|struct|enum|record|delegate)\s+"
    r"(?P<name>[A-Za-z_]\w*)")
NS_RE = re.compile(r"(?m)^[ \t]*namespace\s+([\w.]+)")
USING_RE = re.compile(r"(?m)^[ \t]*using\s+(?:static\s+)?([\w.]+)\s*;")
# `public static void Main(string[] args)` / `internal int Foo(...)`; control
# keywords are filtered out afterwards.
METHOD_RE = re.compile(
    r"(?m)^[ \t]*(?:(?:public|private|protected|internal|static|virtual|override|"
    r"abstract|sealed|async|unsafe|extern|new|partial)\s+)+"
    r"(?:[\w<>\[\],.?*]+\s+)?(?P<name>[A-Za-z_]\w*)\s*\(")
_NOT_METHODS = {
    "if", "for", "foreach", "while", "switch", "catch", "using", "lock",
    "fixed", "return", "sizeof", "typeof", "nameof", "checked", "unchecked",
    "stackalloc", "new", "throw", "await", "when", "get", "set",
}


def _has_clr_header(path: str) -> bool:
    """Cheap raw-header check for the CLR runtime data directory (index 14)."""
    import struct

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
        return bool(struct.unpack_from("<I", head, dd_off + 14 * 8)[0])
    except (struct.error, IndexError):
        return False


def _read_source(path: str, budget: int) -> Tuple[str, int]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read(budget)
        return text, len(text.encode("utf-8", "replace"))
    except OSError:
        return "", 0


def _iter_cs_files(root: str) -> List[str]:
    found: List[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            if name.lower().endswith(".cs"):
                found.append(os.path.join(dirpath, name))
    return found


class DotnetCSharpBackend(Backend):
    """ILSpy: decompile a managed assembly to readable C# source."""

    name = NAME
    stage = STAGE_ANALYSIS
    priority = 70  # after Ghidra/r2: native view first, C# fills the gaps
    description = "ILSpy (ilspycmd): .NET assembly -> C# source, types, namespaces"

    # ------------------------------------------------------------- capability
    def available(self) -> bool:
        return self.tc.has("ilspycmd") and self.tc.has("dotnet")

    def unavailable_reason(self) -> str:
        missing = [name for name in ("ilspycmd", "dotnet")
                   if not self.tc.has(name)]
        return ("missing " + ", ".join(missing) +
                " (need the .NET SDK and `dotnet tool install ilspycmd`)")

    def supports(self, rep: Report) -> bool:
        if getattr(rep, "format", "") != "pe":
            return False
        if os.path.isdir(rep.path) or not os.path.isfile(rep.path):
            return False
        try:
            if os.path.getsize(rep.path) <= 0:
                return False
        except OSError:
            return False
        if "dotnet" in (rep.subformat or "").lower():
            return True
        return _has_clr_header(rep.path)

    # ------------------------------------------------------------------ work
    def apply(self, rep: Report, ctx: Context) -> None:
        started = time.time()
        try:
            self._run(rep, ctx, started)
        except Exception as exc:  # never raise out of a backend
            rep.error(self.name, f"{type(exc).__name__}: {exc}")
            rep.add_finding("notice", "C# decompilation failed",
                            f"{type(exc).__name__}: {exc}", self.name)

    # ------------------------------------------------------------------ run
    def _run(self, rep: Report, ctx: Context, started: float) -> None:
        if NAME in rep.tool_results:
            return
        try:
            size = os.path.getsize(rep.path)
        except OSError as exc:
            rep.error(self.name, f"cannot stat input: {exc}")
            return
        if size > MAX_ASSEMBLY_BYTES:
            detail = (f"assembly is {human_size(size)}, above the "
                      f"{human_size(MAX_ASSEMBLY_BYTES)} decompilation guard; "
                      f"dnfile metadata was still collected")
            rep.tool_results[NAME] = {
                "present": True, "skipped": True, "files": 0, "classes": 0,
                "reason": "assembly too large", "size": size,
            }
            rep.add_finding("notice", ".NET C# decompilation skipped", detail,
                            self.name)
            return

        tool = self.tc.get("ilspycmd")
        dotnet = self.tc.get("dotnet")
        if tool is None or dotnet is None:
            return  # available() should have prevented this

        signature = _short_signature(rep)
        home = ctx.workdir("ilspy-home")
        env = self._env(dotnet.path, home)
        timeout = _budget(ctx)
        project_dir = self._project_dir(ctx)

        summary: Dict[str, Any] = {
            "present": True, "mode": "", "files": 0, "bytes": 0,
            "classes": 0, "methods_est": 0, "namespaces": [], "usings": [],
            "sample_types": [], "outdir": "", "elapsed": 0.0,
        }
        cs_files: List[str] = []
        rc = 0
        stderr = ""
        partial = False

        # -- preferred: project mode (one .cs per type) --------------------
        ctx.emit(f"ilspycmd: decompiling {os.path.basename(rep.path)} to C#")
        try:
            res = self._invoke(tool, ["-p", "-o", project_dir, rep.path],
                               env, home, timeout)
            rc = res.returncode
            stderr = decode(res.stderr)
            cs_files = _iter_cs_files(project_dir)
            if cs_files:
                summary["mode"] = "project"
            if rc != 0 and cs_files:
                partial = True
                ctx.emit("ilspycmd: project mode exited non-zero but produced "
                         "source; keeping partial output")
        except Exception as exc:  # defensive: shim may vanish
            stderr = f"{type(exc).__name__}: {exc}"
            rc = -1

        # -- fallback: single-file mode (C# on stdout) ---------------------
        if not cs_files:
            ctx.emit("ilspycmd: falling back to single-file mode")
            saved = self._single_file(rep, ctx, tool, env, home, timeout)
            if saved:
                cs_files = [saved]
                summary["mode"] = "single-file"
            elif not stderr:
                stderr = "ilspycmd produced no C# source"

        if not cs_files:
            reason = _reason_from_stderr(stderr, rc)
            rep.tool_results[NAME] = {
                "present": True, "mode": "failed", "files": 0, "classes": 0,
                "elapsed": round(time.time() - started, 2),
                "error": reason[:1500],
            }
            rep.error(self.name, f"C# decompilation failed: {reason}")
            rep.add_finding(
                "notice", "C# decompilation unavailable",
                f"ilspycmd could not decompile {os.path.basename(rep.path)}: "
                f"{reason}; dnfile metadata findings still apply", self.name)
            return

        # -- stats from the generated source ------------------------------
        stats = self._stats(cs_files)
        elapsed = round(time.time() - started, 2)
        summary.update(stats)
        summary["files"] = len(cs_files)
        summary["outdir"] = project_dir if summary["mode"] == "project" else \
            os.path.dirname(cs_files[0])
        summary["elapsed"] = elapsed
        summary["timeout"] = rc == 124
        summary["partial"] = partial
        if stderr:
            summary["stderr_tail"] = truncate(stderr.strip(), 800)
        if summary["mode"] == "project":
            summary["outdir"] = project_dir
        rep.tool_results[NAME] = summary

        # -- artifacts ---------------------------------------------------
        saved_artifacts = 0
        for path in cs_files[:MAX_SOURCE_ARTIFACTS]:
            rel = os.path.relpath(path, summary["outdir"])
            rep.add_artifact("csharp-source", path, self.name,
                             f"{rel} ({signature})")
            saved_artifacts += 1
        if len(cs_files) > MAX_SOURCE_ARTIFACTS:
            summary["artifacts_truncated"] = (
                len(cs_files) - MAX_SOURCE_ARTIFACTS)
        proj = os.path.join(summary["outdir"], _project_file_name(cs_files))
        if summary["mode"] == "project" and os.path.isfile(proj):
            rep.add_artifact("csharp-project", proj, self.name,
                             "ILSpy project file")
        manifest = self._manifest(cs_files, stats, summary)
        mpath = ctx.save_text("ilspy-csharp-manifest.txt", manifest)
        rep.add_artifact("csharp-manifest", mpath, self.name,
                         f"{len(cs_files)} generated .cs files")

        # -- findings ----------------------------------------------------
        kinds = stats.get("type_kinds") or {}
        kind_detail = ", ".join(f"{k}={v}" for k, v in kinds.items() if v)
        types = int(stats.get("classes", 0) or 0)
        title = f"{types} C# types decompiled"
        detail = (f"{len(cs_files)} files, {human_size(stats.get('bytes', 0))}; "
                  f"{stats.get('methods_est', 0)} methods; "
                  f"{len(stats.get('namespaces') or [])} namespaces")
        if kind_detail:
            detail += f" ({kind_detail})"
        if signature:
            detail += f"; {signature}"
        sample = stats.get("sample_types") or []
        if sample:
            detail += "; e.g. " + ", ".join(sample[:10])
        rep.add_finding("info", title, detail, self.name)
        if partial and summary.get("timeout"):
            rep.add_finding(
                "notice", ".NET C# decompilation hit timeout",
                f"partial source kept ({len(cs_files)} files); raise --timeout "
                f"for a complete project", self.name)
        elif partial:
            rep.add_finding(
                "notice", ".NET C# decompilation was partial",
                f"ilspycmd exited rc={rc}; {len(cs_files)} source files were "
                f"still recovered: {truncate(stderr.strip(), 300)}", self.name)
        ctx.emit(f"ilspy: {types} types / {len(cs_files)} .cs files / "
                 f"{human_size(stats.get('bytes', 0))} in {elapsed}s")

    # ------------------------------------------------------------- helpers
    @staticmethod
    def _env(dotnet_path: str, home: str) -> Dict[str, str]:
        env = {
            "HOME": home,
            "DOTNET_CLI_HOME": home,
            "DOTNET_NOLOGO": "1",
            "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
            "DOTNET_SKIP_FIRST_TIME_EXPERIENCE": "1",
            "DOTNET_MULTILEVEL_LOOKUP": "0",
        }
        root = os.path.dirname(os.path.abspath(dotnet_path))
        if root:
            env["DOTNET_ROOT"] = root
        return env

    @staticmethod
    def _project_dir(ctx: Context) -> str:
        base = os.path.join(ctx.outdir, "artifacts", "ilspy-csharp")
        path = base
        n = 1
        while os.path.exists(path):
            path = f"{base}-{n}"
            n += 1
        os.makedirs(path, exist_ok=True)
        return path

    def _single_file(self, rep: Report, ctx: Context, tool: Any,
                     env: Dict[str, str], home: str,
                     timeout: float) -> Optional[str]:
        try:
            res = self._invoke(tool, [rep.path], env, home, timeout)
        except Exception:
            return None
        text = decode(res.stdout)
        if not text.strip():
            return None
        # A real C# dump declares at least one type; anything else means the
        # tool only printed an error banner on stdout.
        if not TYPE_RE.search(text) and "using System" not in text:
            return None
        name = safe_name(os.path.splitext(os.path.basename(rep.path))[0])
        path = ctx.save_text(f"{name}.decompiled.cs", text)
        return path

    @staticmethod
    def _invoke(tool: Any, args: List[str], env: Dict[str, str], home: str,
                timeout: float) -> Any:
        """Run ilspycmd with the offline/update-check flag when supported.

        ``--disable-updatecheck`` removes a per-run NuGet version lookup (and
        the ``~/.nuget/http-cache`` writes it causes).  Older ilspycmd builds
        do not know the flag, so a failed first attempt is retried without it.
        """
        base = list(args)
        attempts = [["--disable-updatecheck", *base], base]
        res = None
        for index, argv in enumerate(attempts):
            res = tool.run(*argv, timeout=timeout, cwd=home, env=env)
            if res.returncode == 0:
                return res
            err = decode(res.stderr).lower()
            unsupported = ("disable-updatecheck" in err and
                           ("unrecogn" in err or "unknown" in err or
                            "not a valid" in err or "cannot parse" in err))
            if not unsupported or index == len(attempts) - 1:
                return res
        return res

    @staticmethod
    def _stats(cs_files: List[str]) -> Dict[str, Any]:
        kinds: Dict[str, int] = {
            "class": 0, "interface": 0, "struct": 0, "enum": 0,
            "record": 0, "delegate": 0,
        }
        namespaces: List[str] = []
        seen_ns = set()
        usings: List[str] = []
        seen_using = set()
        sample: List[str] = []
        seen_types = set()
        methods = 0
        total = 0
        read_budget = MAX_STATS_BYTES
        for path in cs_files:
            if read_budget <= 0:
                break
            text, nbytes = _read_source(path, min(read_budget, 4 << 20))
            read_budget -= nbytes
            total += nbytes
            for match in NS_RE.finditer(text):
                ns = match.group(1)
                if ns not in seen_ns:
                    seen_ns.add(ns)
                    namespaces.append(ns)
            for match in USING_RE.finditer(text):
                ns = match.group(1)
                if ns not in seen_using:
                    seen_using.add(ns)
                    usings.append(ns)
            file_types = 0
            for match in TYPE_RE.finditer(text):
                kind = match.group("kind")
                name = match.group("name")
                kinds[kind] = kinds.get(kind, 0) + 1
                file_types += 1
                if name not in seen_types:
                    seen_types.add(name)
                    # keep the first nested namespace-ish full name readable
                    sample.append(name)
            for match in METHOD_RE.finditer(text):
                if match.group("name") not in _NOT_METHODS:
                    methods += 1
            if file_types and len(sample) >= MAX_SAMPLE_TYPES * 4:
                sample = sample[:MAX_SAMPLE_TYPES * 4]
        type_total = sum(kinds.values())
        return {
            "classes": type_total,
            "type_kinds": kinds,
            "methods_est": methods,
            "namespaces": namespaces[:MAX_LIST],
            "usings": usings[:MAX_LIST],
            "sample_types": sample[:MAX_SAMPLE_TYPES],
            "bytes": total,
        }

    @staticmethod
    def _manifest(cs_files: List[str], stats: Dict[str, Any],
                  summary: Dict[str, Any]) -> str:
        lines = [
            "# revdec / ilspy C# decompilation manifest",
            "",
            f"mode: {summary.get('mode')}",
            f"files: {len(cs_files)}",
            f"types: {stats.get('classes')} "
            f"({', '.join(f'{k}={v}' for k, v in (stats.get('type_kinds') or {}).items() if v)})",
            f"methods_est: {stats.get('methods_est')}",
            f"namespaces: {', '.join((stats.get('namespaces') or [])[:40])}",
            "",
            "## source files",
            "",
        ]
        outdir = summary.get("outdir") or ""
        for path in cs_files:
            rel = os.path.relpath(path, outdir) if outdir else path
            try:
                size = os.path.getsize(path)
            except OSError:
                size = 0
            lines.append(f"- {rel} ({size} bytes)")
        return "\n".join(lines) + "\n"


def _budget(ctx: Context) -> float:
    try:
        requested = float(ctx.opts.timeout or 240.0)
    except (TypeError, ValueError):
        requested = 240.0
    # 10s is the smallest useful floor for a .NET tool start-up; never
    # exceed the user's --timeout otherwise.
    return max(10.0, min(requested, MAX_TIMEOUT))


def _short_signature(rep: Report) -> str:
    info = (rep.tool_results.get("dotnet") or {})
    name = info.get("name") or info.get("module") or ""
    version = info.get("version") or ""
    if not name:
        return ""
    return f"assembly={name} {version}".strip()


def _project_file_name(cs_files: List[str]) -> str:
    """ILSpy writes `<name>.csproj` next to the generated sources."""
    if not cs_files:
        return ""
    root = os.path.dirname(cs_files[0])
    try:
        for name in os.listdir(root):
            if name.lower().endswith(".csproj"):
                return name
    except OSError:
        pass
    return ""


def _reason_from_stderr(stderr: str, rc: int) -> str:
    text = (stderr or "").strip()
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    # drop the "you are not using the latest version" banner
    lines = [line for line in lines
             if "latest version" not in line.lower()
             and "please update" not in line.lower()]
    if rc == 124:
        return "ilspycmd exceeded the analysis timeout"
    if rc == 127:
        return "ilspycmd could not be executed (missing .NET runtime?)"
    if lines:
        return truncate("; ".join(lines[-6:]), 1200)
    return f"ilspycmd exited rc={rc} without producing source"


BACKENDS = [DotnetCSharpBackend]
