"""Go symbol recovery backend (stage ``analysis``).

Go binaries usually ship a ``.gopclntab`` even when stripped with
``-ldflags="-s -w"``; GoReSym (``tools/bin/gore``) turns that into full
function names plus module/build metadata.  This backend:

* detects Go binaries via ``go version -m`` and/or in-file markers
  (``\\xff Go buildinf:``, ``.gopclntab``, ...),
* runs GoReSym (``gore -t``) and fills ``rep.functions`` with the recovered
  user/standard functions,
* recovers module path / Go version / build settings into
  ``rep.tool_results["go"]``,
* falls back to a small native Go 1.18+ pclntab parser (GoReSym predates very
  recent Go releases and refuses their pclntab) and finally to ``go tool nm``.
"""
from __future__ import annotations

import json
import mmap
import os
import re
import struct
from typing import Any, Dict, List, Optional, Tuple

from ..model import Function, Report
from ..util import decode
from .base import STAGE_ANALYSIS, Backend, Context

BUILDINFO_MAGIC = b"\xff Go buildinf:"
GO_INFILE_MARKERS = (b".gopclntab", b"Go build ID", b"go:buildid",
                     b"runtime.main", b"runtime.gopanic", BUILDINFO_MAGIC)
# pcHeader magics: 1.20+, 1.18/1.19, 1.16/1.17, pre-1.16
PCLNTAB_MAGICS = (0xFFFFFFF1, 0xFFFFFFF0, 0xFFFFFFFA, 0xFFFFFFFB)
_MAX_FUNC_NAME = 2048
_NM_LINE_RE = re.compile(
    r"^\s*([0-9a-fA-F]{6,16})\s+([TtRrDdBb])\s+(\S+)\s*$")


class GoSymBackend(Backend):
    name = "gosym"
    stage = STAGE_ANALYSIS
    priority = 20
    description = "Go symbol recovery via GoReSym + Go build info (stripped-safe)"

    # ------------------------------------------------------------- capability
    def available(self) -> bool:
        return (self.tc.has("gore") or self.tc.has("go") or self.tc.has("nm"))

    def unavailable_reason(self) -> str:
        return "no GoReSym / go toolchain / nm available for Go symbol recovery"

    def supports(self, rep: Report) -> bool:
        if getattr(rep, "format", "") in ("bundle", "zip", "apk", "jar", "asar",
                                           "dex", "javaclass"):
            return False
        if not os.path.isfile(rep.path):
            return False
        if _unpacked_replacement(rep):
            # packed stub; the unpacked child is analyzed recursively instead
            return False
        return True  # cheap detection happens in apply()

    # ------------------------------------------------------------------ work
    def apply(self, rep: Report, ctx: Context) -> None:
        started = _now()
        budget = max(30.0, float(ctx.opts.timeout or 240))
        info = self._go_version_m(rep.path)
        if not info.get("ok") and not self._has_go_markers(rep.path):
            return  # not a Go binary: nothing to do

        # ---- GoReSym (rich: functions + build info + types) --------------
        gore_funcs: List[Tuple[int, str, int]] = []
        gore_build: Dict[str, Any] = {}
        gore_meta: Dict[str, Any] = {}
        gore_error = ""
        gore = self.tc.get("gore")
        if gore is not None and gore.available:
            remaining = max(20.0, budget - _since(started))
            gore_error, gore_funcs, gore_build, gore_meta = self._run_gore(
                rep.path, min(remaining, 180.0))
            if gore_error:
                ctx.emit(f"gosym: gore failed ({gore_error}); falling back")

        # ---- native pclntab fallback (works on very new Go releases) -----
        source = "gore" if gore_funcs else ""
        pcln_funcs: List[Tuple[int, str, int]] = []
        pcln_meta: Dict[str, Any] = {}
        if not gore_funcs:
            text_base = self._text_base(rep, rep.path)
            pcln_funcs, pcln_meta, pcln_error = self._parse_pclntab(
                rep.path, text_base)
            if pcln_funcs:
                source = "pclntab"
                ctx.emit(f"gosym: native pclntab parser recovered "
                         f"{len(pcln_funcs)} functions")
            elif pcln_error:
                ctx.emit(f"gosym: pclntab parser: {pcln_error}")

        # ---- nm fallback (only for non-stripped binaries) ----------------
        nm_funcs: List[Tuple[int, str, int]] = []
        if not gore_funcs and not pcln_funcs:
            nm_funcs = self._nm_functions(rep.path)
            if nm_funcs:
                source = "nm"
                ctx.emit(f"gosym: nm recovered {len(nm_funcs)} functions")

        entries = gore_funcs or pcln_funcs or nm_funcs
        if not entries and not (gore_build or gore_meta):
            if rep.packed:
                # packer stub: markers may be leftovers of the packed payload
                rep.tool_results["go"] = {"packed": True,
                                          "error": gore_error or "packed stub",
                                          "recovered": False}
            else:
                rep.error(self.name, gore_error or "no Go functions recovered")
            return

        build = self._build_info(info, gore_build, gore_meta)
        user_funcs = self._user_functions(entries, build.get("path", ""))
        std_funcs = [e for e in entries if e not in user_funcs]

        # Always expose user functions; standard-library functions only on --deep.
        chosen = list(user_funcs)
        if ctx.opts.deep:
            chosen += std_funcs
        limit = max(1000, int(ctx.opts.max_functions) * 40)
        if len(chosen) > limit:
            chosen = sorted(chosen, key=lambda e: e[2], reverse=True)[:limit]
        added = self._merge_functions(rep, chosen)

        packages = self._packages(entries, build)
        version = build.get("version", "") or gore_meta.get("Version", "")
        stripped = self._is_stripped(build)
        rep.compiler = "go" if not version else f"go ({version})"
        rep.tool_results["go"] = {
            "version": version,
            "build": build,
            "packages": packages,
            "user_functions": len(user_funcs),
            "std_functions": len(std_funcs),
            "functions_added": added,
            "recovered_by": source or "buildinfo-only",
            "stripped": stripped,
            "gore_error": gore_error[:500] if gore_error else "",
            "elapsed": round(_since(started), 2),
        }
        module = build.get("path") or "unknown module"
        goversion = version or "unknown"
        title = f"Go binary: {len(user_funcs)} user functions, module {module}, {goversion}"
        detail_parts = [f"recovered via {source or 'build info'}"]
        if std_funcs:
            detail_parts.append(f"{len(std_funcs)} stdlib/runtime functions")
        if stripped:
            detail_parts.append("stripped (-s -w)")
        if build.get("deps"):
            detail_parts.append(f"{len(build['deps'])} dependencies")
        rep.add_finding("info", title, "; ".join(detail_parts), self.name)
        ctx.emit(f"gosym: {title}")

    # ------------------------------------------------------------- detection
    def _go_version_m(self, path: str) -> Dict[str, Any]:
        """Run ``go version -m <path>``; the authoritative cheap Go check."""
        go = self.tc.get("go")
        if go is None or not go.available:
            return {}
        env = go.env(os.environ)
        env["GOTELEMETRY"] = "off"
        try:
            res = go.run("version", "-m", path, timeout=30.0, env=env)
        except Exception:
            return {}
        text = decode(res.stdout).strip()
        if res.returncode != 0 or not text:
            return {}
        info = self._parse_version_m(text)
        info["ok"] = bool(info.get("version"))
        return info

    @staticmethod
    def _parse_version_m(text: str) -> Dict[str, Any]:
        out: Dict[str, Any] = {"raw": text[:4000], "deps": [], "settings": {}}
        lines = text.splitlines()
        if not lines:
            return out
        first = lines[0]
        if ": " in first:
            out["version"] = first.split(": ", 1)[1].strip()
        for line in lines[1:]:
            if not line.startswith("\t"):
                continue
            fields = line.strip().split("\t")
            if len(fields) < 2:
                continue
            key, value = fields[0], fields[1]
            if key == "path":
                out["path"] = value
            elif key == "mod":
                out["module"] = value
            elif key == "build":
                if "=" in value:
                    k, v = value.split("=", 1)
                    out["settings"][k] = v
            elif key == "dep":
                out["deps"].append(value)
        return out

    def _has_go_markers(self, path: str) -> bool:
        try:
            size = os.path.getsize(path)
            with open(path, "rb") as fh:
                head = fh.read(min(size, 4 << 20))
                if any(marker in head for marker in GO_INFILE_MARKERS):
                    return True
                if size > (4 << 20):
                    fh.seek(max(0, size - (1 << 20)))
                    tail = fh.read(1 << 20)
                    return any(marker in tail for marker in GO_INFILE_MARKERS)
        except OSError:
            return False
        return False

    # ------------------------------------------------------------- GoReSym
    def _run_gore(self, path: str,
                  timeout: float) -> Tuple[str, List[Tuple[int, str, int]],
                                          Dict[str, Any], Dict[str, Any]]:
        gore = self.tc.get("gore")
        if gore is None or not gore.available:
            return "gore not installed", [], {}, {}
        # -t enumerates types/typelenks too; useful metadata but can be slow on
        # huge binaries, so retry without it when the first run times out.
        attempts = (["-t", path], [path])
        last_error = ""
        for args in attempts:
            try:
                res = gore.run(*args, timeout=timeout)
            except Exception as exc:
                return f"gore failed: {exc}", [], {}, {}
            text = decode(res.stdout).strip()
            if res.returncode == 124:
                last_error = f"timed out after {timeout:.0f}s"
                continue
            if res.returncode != 0 or not text:
                last_error = (decode(res.stderr).strip() or text or
                              f"exit code {res.returncode}")[-500:]
                continue
            try:
                data = json.loads(text)
            except ValueError:
                last_error = "gore output is not valid JSON"
                continue
            if not isinstance(data, dict):
                last_error = "unexpected gore output"
                continue
            if data.get("error"):
                last_error = str(data["error"])[:500]
                continue
            funcs = _entries_from_gore(data)
            if not funcs:
                last_error = "gore parsed the file but found no functions"
                continue
            build = data.get("BuildInfo") or {}
            meta = {k: data.get(k) for k in
                    ("Version", "Arch", "OS", "BuildId", "TabMeta", "ModuleMeta")
                    if k in data}
            return "", funcs, build, meta
        return last_error, [], {}, {}

    # ------------------------------------------------------ native pclntab
    def _text_base(self, rep: Report, path: str) -> int:
        """Virtual address of ``runtime.text`` (the Go text segment base).

        Go >= 1.25 stopped storing ``textStart`` in the pclntab header (it needs
        a relocation), so recover it from the container: parsed sections first,
        then rabin2.
        """
        for section in rep.sections or []:
            name = (section.name or "").strip()
            if name in (".text", "__text", "text", ".text$mn") and section.va:
                return int(section.va)
        rabin = self.tc.get("rabin2")
        if rabin is not None and rabin.available:
            try:
                res = rabin.run("-Sj", path, timeout=30.0)
                data = json.loads(decode(res.stdout) or "{}")
                for section in data.get("sections") or []:
                    name = (section.get("name") or "").strip()
                    if name in (".text", "__text", "text", ".text$mn"):
                        vaddr = section.get("vaddr")
                        if vaddr:
                            return int(vaddr)
            except Exception:
                pass
        return 0

    def _parse_pclntab(self, path: str, text_base: int = 0,
                       ) -> Tuple[List[Tuple[int, str, int]], Dict[str, Any], str]:
        """Minimal Go 1.18+ pclntab parser (survives GoReSym version gaps)."""
        try:
            size = os.path.getsize(path)
            if size < 1024:
                return [], {}, "file too small"
            with open(path, "rb") as fh:
                with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                    for magic in PCLNTAB_MAGICS:
                        for base in _iter_pclntab(mm, magic, size):
                            result = _parse_pclntab_at(mm, base, magic, text_base)
                            if result:
                                funcs, meta = result
                                return funcs, meta, ""
        except (OSError, ValueError, BufferError) as exc:
            return [], {}, f"{type(exc).__name__}: {exc}"
        return [], {}, "no valid pclntab found"

    # ------------------------------------------------------------------- nm
    def _nm_functions(self, path: str) -> List[Tuple[int, str, int]]:
        outputs: List[str] = []
        go = self.tc.get("go")
        if go is not None and go.available:
            try:
                res = go.run("tool", "nm", path, timeout=60.0,
                             env={**go.env(os.environ), "GOTELEMETRY": "off"})
                outputs.append(decode(res.stdout))
            except Exception:
                pass
        nm = self.tc.get("nm")
        if nm is not None and nm.available and not any(outputs):
            try:
                res = nm.run("-U", path, timeout=60.0)
                outputs.append(decode(res.stdout))
            except Exception:
                pass
        entries: List[Tuple[int, str, int]] = []
        seen = set()
        for text in outputs:
            for line in text.splitlines():
                m = _NM_LINE_RE.match(line)
                if not m or m.group(2) not in ("T", "t"):
                    continue
                try:
                    va = int(m.group(1), 16)
                except ValueError:
                    continue
                name = m.group(3)
                if va in seen:
                    continue
                seen.add(va)
                entries.append((va, name, 0))
        return entries

    # ---------------------------------------------------------------- merge
    @staticmethod
    def _merge_functions(rep: Report,
                         entries: List[Tuple[int, str, int]]) -> int:
        by_va: Dict[int, Function] = {}
        for f in rep.functions:
            by_va.setdefault(f.va, f)
        added = 0
        for va, name, size in entries:
            if not va:
                continue
            existing = by_va.get(va)
            if existing is None:
                existing = Function(name=name, va=va, size=size)
                rep.functions.append(existing)
                by_va[va] = existing
                added += 1
                continue
            if not existing.name or existing.name.startswith(
                    ("fcn.", "sub_", "func_", "loc.")):
                existing.name = name
            if not existing.size and size:
                existing.size = size
        return added

    # ------------------------------------------------------------- metadata
    @staticmethod
    def _build_info(info: Dict[str, Any], gore_build: Dict[str, Any],
                    gore_meta: Dict[str, Any]) -> Dict[str, Any]:
        build: Dict[str, Any] = {}
        if gore_build:
            build.update({k: gore_build.get(k) for k in
                          ("GoVersion", "Path", "Main", "Deps", "Settings")
                          if gore_build.get(k) is not None})
        # go version -m data is lighter to read; prefer it where available
        if info.get("version"):
            build["version"] = info["version"]
        if info.get("path"):
            build["path"] = info["path"]
        if info.get("module"):
            build["module"] = info["module"]
        if info.get("deps"):
            build["deps"] = info["deps"]
        if info.get("settings"):
            build["settings"] = info["settings"]
        if gore_meta.get("Version") and not build.get("version"):
            build["version"] = "go" + str(gore_meta["Version"])
        if gore_meta.get("Arch") and not build.get("goarch"):
            build["goarch"] = gore_meta["Arch"]
        if gore_meta.get("OS") and not build.get("goos"):
            build["goos"] = gore_meta["OS"]
        if gore_meta.get("TabMeta"):
            build["tab_meta"] = gore_meta["TabMeta"]
        if not build.get("path") and gore_build.get("Path"):
            build["path"] = gore_build["Path"]
        return build

    @staticmethod
    def _user_functions(entries: List[Tuple[int, str, int]],
                        module: str) -> List[Tuple[int, str, int]]:
        """Split application functions from stdlib/runtime/dependency code."""
        user: List[Tuple[int, str, int]] = []
        for entry in entries:
            name = entry[1]
            if _is_linker_generated(name):
                continue
            if module and (name.startswith(module + ".") or name == module):
                user.append(entry)
                continue
            if name.startswith("main.") or name == "main":
                user.append(entry)
                continue
            if module:
                continue  # a module path is known: everything else is dep/std
            # No build info (very unusual): fall back to a stdlib heuristic.
            if _is_stdlib_name(name):
                continue
            if "." in name or "/" in name:
                user.append(entry)
        return user

    @staticmethod
    def _packages(entries: List[Tuple[int, str, int]],
                  build: Dict[str, Any]) -> List[str]:
        packages = set()
        path = build.get("path")
        if path:
            packages.add(str(path))
        module = build.get("module")
        if module:
            packages.add(str(module))
        for dep in build.get("deps") or []:
            dep = str(dep).strip()
            if dep:
                packages.add(dep)
        for _va, name, _size in entries:
            pkg = _package_of(name)
            if pkg:
                packages.add(pkg)
        return sorted(packages)[:500]

    @staticmethod
    def _is_stripped(build: Dict[str, Any]) -> Optional[bool]:
        settings = build.get("settings") or {}
        ldflags = ""
        for key, value in settings.items():
            if key == "-ldflags":
                ldflags = str(value)
        if ldflags:
            return "-s" in ldflags or "-w" in ldflags
        return None


# --------------------------------------------------------------------- helpers
def _now() -> float:
    import time
    return time.time()


def _since(start: float) -> float:
    import time
    return time.time() - start


STDLIB_ROOTS = frozenset({
    "runtime", "internal", "syscall", "reflect", "os", "fmt", "strings",
    "bytes", "sort", "time", "sync", "unicode", "strconv", "math", "net",
    "crypto", "encoding", "hash", "io", "bufio", "path", "errors", "context",
    "compress", "vendor", "slices", "maps", "iter", "unique", "weak", "log",
    "mime", "debug", "cmd", "testing", "embed", "html", "index", "archive",
    "container", "database", "image", "plugin", "regexp", "text", "unsafe",
    "cmp", "constraints", "flag", "go", "arena", "structs", "crypto",
})


def _is_linker_generated(name: str) -> bool:
    return name.startswith(("go.", "type:.", "go:itab", "go:string",
                            "go.shape", "go.buildid", "go:fips", "_."))


def _first_segment(name: str) -> str:
    """Package path root: ``internal/abi.Foo`` -> ``internal``."""
    body = name.split("(", 1)[0]
    if "/" in body:
        return body.split("/", 1)[0]
    return body.split(".", 1)[0]


def _is_stdlib_name(name: str) -> bool:
    root = _first_segment(name)
    if root in STDLIB_ROOTS:
        return True
    return "." not in root  # a bare package name is almost certainly std


def _package_of(name: str) -> str:
    """Extract the package path from a Go symbol name (may be empty)."""
    if not name or name.startswith(("go.", "type:.", "go:", "go.shape")):
        return ""
    body = name.split("(", 1)[0]
    if "/" in body:
        slash = body.rfind("/")
        dot = body.find(".", slash)
        pkg = body[:dot] if dot > 0 else body
        return pkg if "/" in pkg else ""
    head = body.split(".", 1)[0]
    return "main" if head == "main" else ""


def _entries_from_gore(data: Dict[str, Any]) -> List[Tuple[int, str, int]]:
    entries: List[Tuple[int, str, int]] = []
    seen = set()
    for key in ("UserFunctions", "StdFunctions"):
        for item in data.get(key) or []:
            if not isinstance(item, dict):
                continue
            try:
                start = int(item.get("Start") or 0)
            except (TypeError, ValueError):
                continue
            name = str(item.get("FullName") or "")
            if not start or not name:
                continue
            if start in seen:
                continue
            seen.add(start)
            try:
                size = max(0, int(item.get("End") or 0) - start)
            except (TypeError, ValueError):
                size = 0
            entries.append((start, name, size))
    return entries


def _valid_func_name(raw: bytes) -> bool:
    """Go symbol names are printable, but since Go 1.22 generic instances may
    contain non-ASCII UTF-8 (e.g. the middle dot in ``...·1``)."""
    if not raw or len(raw) > _MAX_FUNC_NAME:
        return False
    if all(0x20 <= byte <= 0x7E for byte in raw):
        return True
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return all(ch.isprintable() for ch in text)


def _iter_pclntab(mm, magic: int, size: int, max_candidates: int = 8192):
    """Yield candidate pclntab file offsets for a pcHeader magic."""
    pattern = struct.pack("<I", magic)
    pos = 0
    found = 0
    while found < max_candidates:
        pos = mm.find(pattern, pos)
        if pos < 0:
            return
        if pos % 4 == 0 and pos + 72 <= size:
            found += 1
            yield pos
        pos += 1


def _parse_pclntab_at(mm, base: int, magic: int, text_base: int = 0,
                      ) -> Optional[Tuple[List[Tuple[int, str, int]],
                                          Dict[str, Any]]]:
    try:
        _m, pad1, pad2, min_lc, ptr_size = struct.unpack_from("<IBBBB", mm, base)
    except struct.error:
        return None
    if pad1 or pad2 or min_lc not in (1, 2, 4) or ptr_size not in (4, 8):
        return None
    if ptr_size == 8:
        hdr = 72
        try:
            nfunc, nfiles = struct.unpack_from("<QQ", mm, base + 8)
            (text_start, funcname_off, cu_off, filetab_off, pctab_off,
             pcln_off) = struct.unpack_from("<QQQQQQ", mm, base + 24)
        except struct.error:
            return None
    else:
        hdr = 40
        try:
            nfunc, nfiles = struct.unpack_from("<II", mm, base + 8)
            (text_start, funcname_off, cu_off, filetab_off, pctab_off,
             pcln_off) = struct.unpack_from("<IIIIII", mm, base + 16)
        except struct.error:
            return None
    file_size = len(mm)
    if not (10 <= nfunc <= 10_000_000) or nfiles > 5_000_000:
        return None
    if text_start >= (1 << 56):
        return None
    if not (hdr <= funcname_off < file_size):
        return None
    if not (funcname_off < cu_off < filetab_off < pctab_off < pcln_off):
        return None
    if base + pcln_off + (nfunc + 1) * 8 > file_size:
        return None
    if base + pctab_off > file_size:
        return None
    ftab_off = base + pcln_off
    # moduledata.pclntable starts at the ftab, so functab.funcoff is relative
    # to that symbol (== pcHeader + pclnOffset), *not* to the pcHeader.
    func_base = ftab_off
    # Single pass over ftab: entry offsets + names (_func.nameOff is at +4).
    raws: List[Tuple[int, str]] = []
    prev_entry = -1
    dotted = 0
    for i in range(nfunc + 1):
        try:
            entry_off, func_off = struct.unpack_from("<II", mm, ftab_off + i * 8)
        except struct.error:
            return None
        if entry_off < prev_entry:
            return None
        prev_entry = entry_off
        if i == nfunc:
            raws.append((entry_off, ""))
            break
        func_struct = func_base + func_off
        if func_struct + 8 > file_size:
            return None
        try:
            name_off = struct.unpack_from("<i", mm, func_struct + 4)[0]
        except struct.error:
            return None
        name_addr = base + funcname_off + name_off
        if not (base + funcname_off <= name_addr < file_size):
            return None
        end = mm.find(b"\x00", name_addr,
                      min(file_size, name_addr + _MAX_FUNC_NAME))
        if end < 0:
            return None
        raw_name = mm[name_addr:end]
        if not _valid_func_name(raw_name):
            return None
        if b"." in raw_name or b"/" in raw_name:
            dotted += 1
        raws.append((entry_off, raw_name.decode("utf-8", "replace")))
    if raws[0][0] not in (0, 1, 4):
        return None  # first function starts at runtime.text
    if dotted < max(1, int(nfunc * 0.7)):
        return None  # not Go symbol names
    effective_text = text_start if text_start >= 0x1000 else int(text_base or 0)
    entries: List[Tuple[int, str, int]] = []
    for i in range(nfunc):
        entry_off, name = raws[i]
        next_off = raws[i + 1][0]
        va = (effective_text + entry_off) if effective_text else entry_off
        entries.append((va, name, max(0, next_off - entry_off - 1)))
    if not entries:
        return None
    meta = {
        "nfunc": nfunc,
        "nfiles": nfiles,
        "text_start": effective_text,
        "header_text_start": text_start,
        "pclntab_offset": base,
        "text_start_unknown": effective_text == 0,
        "pclntab_version": "1.20+" if magic == 0xFFFFFFF1 else hex(magic),
    }
    return entries, meta


def _unpacked_replacement(rep: Report) -> bool:
    """True when this report is a packed stub whose real payload was unpacked."""
    upx = rep.tool_results.get("upx")
    if isinstance(upx, dict) and upx.get("unpacked_path"):
        return True
    if rep.packed and getattr(rep, "children", None):
        child = rep.children[0]
        if child.format in ("elf", "pe", "macho"):
            return True
    return False


BACKENDS = [GoSymBackend]
