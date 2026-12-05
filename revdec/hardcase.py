"""One-shot strong-protector ("hardcase") pipeline.

Chains the three hard-shell stages that already exist as separate tools into a
single call, so the CLI can offer ``revdec hardcase TARGET -o OUT``:

1. **identify + hardened emulation** - triage the target; unpack installers
   (NSIS / Inno / 7z-SFX / MSI ...) with the vendored 7-Zip and pick the main
   executable; then run the regular :func:`revdec.pipeline.analyze` pipeline
   with ``force_unpack=True`` and ``vm_trace=True`` so the VM-shell detector,
   the hardened Unicorn emulator and the forced unpacker all run and write
   their raw artifacts (``memory_map.json`` / ``stage_dumps.json`` /
   ``stage_*.bin`` / ``unpack_stats.json``) under ``<outdir>/intermediate``.
2. **snapshot diff** - if any dump/snapshot directory was produced, run
   :func:`revdec.snapshot.analyze_dump_dir` and
   :func:`revdec.snapshot.rebuild_from_dir` on it: decrypted regions, readable
   strings, import candidates, best-snapshot ranking and a candidate image.
3. **dump import + loadability repair** - run
   :func:`revdec.dumpimport.ingest` on the same directory (rebuild PE, IAT,
   validation) and, when the optional :mod:`revdec.loadfix` module is
   installed, feed its rebuilt image through ``loadfix.fix_image`` /
   ``loadfix.validate_image``.

Every stage is wrapped in ``try/except``: a failure is recorded (``failed``)
and the pipeline keeps going.  Results are honest - ``partial`` /
``unsupported`` are always explicit, and a real VM shell never gets a "fully
unpacked" verdict, because only the protector's outer layer can be recovered.

Public API
----------
``run_hardcase(target, outdir, opts=None, tc=None, quiet=False) -> dict``
    Run the whole pipeline.  ``target`` is a file (PE/ELF/Mach-O, installer,
    archive) or a directory (app bundle, extracted installer, dump/snapshot
    directory).  Returns::

        {
          "target":  str,                 # absolute target path
          "outdir":  str,                 # absolute output directory
          "stages":  {                    # stable keys, insertion order
             "identify": {...}, "emulate": {...}, "snapshot": {...},
             "dump": {...}, "loadfix": {...}
          },
          "metrics": {...},               # key numbers (see _build_metrics)
          "artifacts": {...},             # report files + all produced paths
          "notes":   [str, ...],          # honest Chinese summary lines
          "elapsed": float,               # wall-clock seconds
        }

    Each stage dict has ``status`` (``ok`` / ``partial`` / ``failed`` /
    ``skipped``), ``reason`` (human readable) and ``elapsed`` plus stage
    specific fields (see the functions below).

``render_markdown(summary) -> str``
    Chinese Markdown rendering of the summary (written to ``report.md``).

Files written to ``outdir``: ``report.json`` (analysis report shaped like a
regular ``revdec analyze`` report, with the hardcase summary embedded under
``"hardcase"``), ``report.md`` (Chinese tables) and ``summary.json`` (the
machine-readable summary returned by :func:`run_hardcase`).
"""
from __future__ import annotations

import os
import time
from dataclasses import replace
from typing import Any, Dict, Iterable, List, Optional, Tuple

from . import dumpimport, pipeline, snapshot
from . import triage as triage_mod
from .backends.base import Options
from .tools import Toolchain
from .util import human_size, write_json

__all__ = ["run_hardcase", "render_markdown", "STAGE_NAMES"]

#: Stage names in execution/report order (stable contract for the CLI).
STAGE_NAMES = ("identify", "emulate", "snapshot", "dump", "loadfix")

#: executable-ish extensions considered when picking an installer's payload.
EXEC_EXTS = (".exe", ".dll", ".scr", ".cpl", ".ocx", ".sys", ".drv", ".com")

#: archive/installer formats that 7-Zip can unpack.
ARCHIVE_FORMATS = frozenset({
    "7z", "zip", "rar", "cab", "msi", "cfb", "dmg", "tar", "gzip",
    "bzip2", "xz", "zstd",
})
ARCHIVE_EXTS = (".zip", ".7z", ".rar", ".cab", ".msi", ".tar", ".tgz", ".gz",
                ".bz2", ".xz", ".zst")

#: triage packed hints that mean "this PE is an installer, not the payload".
INSTALLER_HINTS = (
    "NSIS", "Inno Setup", "InstallShield", "7z SFX", "MoleBox",
    "Setup Factory", "Wise Installer",
)

#: files whose presence identifies a dump/snapshot directory.
DUMP_MARKERS = (
    "memory_map.json", "stage_dumps.json", "dump_manifest.json",
    "dump_map.json", "mapping.json",
)

HELPER_PREFIXES = ("unins", "uninst", "setup", "update", "crash", "helper",
                   "installer")

_MACHO_MAGICS = (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
                 b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")

#: scratch dirs whose subtrees never contain dumps (Ghidra projects etc.).
_WALK_PRUNE = {"project", "home", "settings", "cache", "ghidra",
               "__pycache__", "decompiled"}

_STATUS_ZH = {"ok": "成功", "partial": "部分", "failed": "失败",
              "skipped": "跳过"}
_STAGE_ZH = {"identify": "识别与解包", "emulate": "硬化模拟脱壳",
             "snapshot": "快照差分", "dump": "转储导入",
             "loadfix": "可加载性修复"}


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------
def _log(quiet: bool, message: str) -> None:
    if not quiet:
        print(f"[hardcase] {message}", flush=True)


def _now() -> float:
    return time.time()


def _secs(started: float) -> float:
    return round(time.time() - started, 2)


def _int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        if isinstance(value, float):
            return int(value)
        if isinstance(value, str):
            text = value.strip()
            if not text:
                return None
            return int(text, 16) if text.lower().startswith("0x") else int(text)
    except (TypeError, ValueError):
        return None
    return None


def _num(value: Any, default: int = 0) -> int:
    parsed = _int(value)
    return default if parsed is None else parsed


def _safe_size(path: str) -> int:
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def _read_head(path: str, size: int = 4096) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(size)
    except OSError:
        return b""


def _is_executable(path: str) -> bool:
    head = _read_head(path, 4)
    return (head.startswith(b"MZ") or head.startswith(b"\x7fELF")
            or head[:4] in _MACHO_MAGICS)


def _json_safe(value: Any, depth: int = 0) -> Any:
    """Best-effort conversion so a summary can always be json.dump-ed."""
    if depth > 12:
        return str(value)[:200]
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, dict):
        return {str(k): _json_safe(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(v, depth + 1) for v in value]
    if hasattr(value, "to_dict"):
        try:
            return _json_safe(value.to_dict(), depth + 1)
        except Exception:
            pass
    return str(value)[:400]


def _stage(status: str, reason: str = "", elapsed: float = 0.0,
           **extra: Any) -> Dict[str, Any]:
    data: Dict[str, Any] = {
        "status": status,
        "reason": str(reason or "")[:600],
        "elapsed": round(float(elapsed), 2),
    }
    data.update(extra)
    return _json_safe(data)


def _artifact_dicts(items: Iterable[Any], limit: int = 80) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for item in items or []:
        if isinstance(item, dict):
            path = item.get("path") or ""
            kind = item.get("kind") or ""
            detail = item.get("detail") or ""
        else:
            path = getattr(item, "path", "") or ""
            kind = getattr(item, "kind", "") or ""
            detail = getattr(item, "detail", "") or ""
        if not path or not os.path.exists(path):
            continue
        out.append({"kind": str(kind), "path": str(path),
                    "size": _safe_size(path),
                    "detail": str(detail)[:160]})
        if len(out) >= limit:
            break
    return out


def _tail(items: Any, count: int = 8) -> List[str]:
    if not isinstance(items, list):
        return []
    return [str(item)[:240] for item in items[-count:]]


def _loadfix_newline(text: Any) -> str:
    if isinstance(text, (list, tuple)):
        text = "; ".join(str(item) for item in text if item)
    return str(text or "").strip()[:500]


# ---------------------------------------------------------------------------
# target identification / installer extraction
# ---------------------------------------------------------------------------
def _find_executables(root: str, limit: int = 4000,
                      max_depth: int = 4) -> List[Dict[str, Any]]:
    """Collect executable files below ``root`` (bounded walk)."""
    found: List[Dict[str, Any]] = []
    root_abs = os.path.abspath(root)
    base_depth = root_abs.rstrip(os.sep).count(os.sep)
    seen = 0
    for dirpath, dirnames, filenames in os.walk(root_abs):
        depth = dirpath.rstrip(os.sep).count(os.sep) - base_depth
        if depth >= max_depth:
            dirnames[:] = []
        dirnames[:] = [d for d in dirnames
                       if d not in _WALK_PRUNE and not d.startswith("__MACOSX")]
        for name in filenames:
            if not name.lower().endswith(EXEC_EXTS):
                continue
            seen += 1
            if seen > limit:
                return found
            path = os.path.join(dirpath, name)
            if not _is_executable(path):
                continue
            found.append({"path": path, "name": name, "size": _safe_size(path)})
    return found


def _pick_main_executable(candidates: List[Dict[str, Any]]
                          ) -> Optional[Dict[str, Any]]:
    """Largest non-helper ``.exe`` (known helper names are deprioritised)."""
    best: Optional[Dict[str, Any]] = None
    best_key: Optional[Tuple[int, int, int]] = None
    for cand in candidates:
        name = str(cand.get("name") or "").lower()
        helper = name.startswith(HELPER_PREFIXES)
        ext_rank = 2 if name.endswith(".exe") else (1 if name.endswith(".dll")
                                                    else 0)
        key = (0 if helper else 1, ext_rank, _safe_size(cand.get("path") or ""))
        if best_key is None or key > best_key:
            best, best_key = cand, key
    return best


def _looks_like_archive(path: str, tri: Any) -> bool:
    if tri is None:
        return False
    if (tri.format or "") in ARCHIVE_FORMATS:
        return True
    if (tri.format or "") != "pe":
        return False
    if (tri.packed_hint or "") in INSTALLER_HINTS:
        return True
    low = os.path.basename(path).lower()
    if low.endswith(ARCHIVE_EXTS):
        return True
    body = _read_head(path, 2 << 20)
    return (b"7z\xbc\xaf\x27\x1c" in body or b"Nullsoft" in body
            or b"Inno Setup" in body or body.startswith(b"MSCF"))


def _extract_with_7z(path: str, dest: str, tc: Toolchain, timeout: float,
                     quiet: bool) -> Dict[str, Any]:
    tool = tc.get("7z") if tc is not None else None
    if tool is None or not tool.available:
        return {"ok": False, "files": 0, "dest": dest, "returncode": 127,
                "reason": "7-Zip 不可用（tools/7z/7zz 或 $REVDEC_7Z）"}
    os.makedirs(dest, exist_ok=True)
    _log(quiet, f"7z 解包 {os.path.basename(path)} -> {dest}")
    try:
        res = tool.run("x", "-y", f"-o{dest}", path,
                       timeout=max(30.0, float(timeout)))
    except Exception as exc:  # tool.run normally never raises
        return {"ok": False, "files": 0, "dest": dest, "returncode": 1,
                "reason": f"7z 调用失败: {type(exc).__name__}: {exc}"}
    files = 0
    for _dirpath, dirnames, filenames in os.walk(dest):
        dirnames[:] = [d for d in dirnames if d not in _WALK_PRUNE]
        files += len(filenames)
        if files > 20000:
            break
    ok = bool(files) and res.returncode in (0, 1)
    reason = ""
    if not ok:
        err = (res.stderr or b"").decode("utf-8", "replace").strip()
        reason = (f"7z 退出码 {res.returncode}，解出 {files} 个文件"
                  + (f": {err[-300:]}" if err else ""))
    return {"ok": ok, "files": files, "dest": dest,
            "returncode": res.returncode, "reason": reason}


def _identify_reason(extra: Dict[str, Any],
                     effective: Optional[str]) -> str:
    kind = extra.get("kind") or "file"
    if kind == "dump-dir":
        markers = ", ".join(extra.get("dump_markers") or [])
        return ("内存转储/快照目录"
                + (f"（{markers}）" if markers else "")
                + "：无需模拟脱壳，直接进入快照差分")
    reason = f"{kind}: {extra.get('format') or '?'}"
    if extra.get("subformat"):
        reason += f"/{extra['subformat']}"
    if extra.get("arch"):
        reason += f" {extra['arch']}"
    if extra.get("bits"):
        reason += f" {extra['bits']}bit"
    if extra.get("packed_hint"):
        reason += f"（壳线索: {extra['packed_hint']}）"
    if effective:
        reason += f"；主程序 {os.path.basename(effective)}"
    return reason


def _identify_target(target: str, outdir: str, tc: Toolchain, quiet: bool,
                     budget_secs: float) -> Tuple[Dict[str, Any], Optional[str]]:
    """Identify the target and return the effective file to analyse.

    Returns ``(stage_extra, effective_path)``.  ``stage_extra`` is the payload
    of the ``identify`` stage; a dump/snapshot directory returns
    ``effective_path = None`` (nothing to emulate).
    """
    t0 = _now()
    target_abs = os.path.abspath(target)
    extra: Dict[str, Any] = {
        "kind": "", "format": "", "subformat": "", "arch": "", "bits": 0,
        "packed_hint": "", "size": 0, "extracted_dir": "",
        "main_executable": "", "candidates": [], "notes": [],
    }
    if not os.path.exists(target_abs):
        raise FileNotFoundError(f"目标不存在: {target_abs}")
    tri = triage_mod.detect(target_abs)
    extra.update({
        "format": tri.format or "",
        "subformat": tri.subformat or "",
        "arch": tri.arch or "",
        "bits": tri.bits or 0,
        "packed_hint": tri.packed_hint or "",
        "size": _num(tri.extra.get("size")) or (
            _safe_size(target_abs) if os.path.isfile(target_abs) else 0),
    })
    extra["notes"].extend(str(note)[:200] for note in (tri.notes or [])[:6])

    # -- directory target ---------------------------------------------------
    if os.path.isdir(target_abs):
        if tri.format == "dump":
            extra["kind"] = "dump-dir"
            extra["dump_markers"] = [name for name in DUMP_MARKERS
                                     if os.path.isfile(os.path.join(
                                         target_abs, name))]
            extra["notes"].append("目标是内存转储/快照目录，不需要模拟脱壳")
            extra["elapsed"] = _secs(t0)
            return extra, None
        candidates = _find_executables(target_abs)
        main = _pick_main_executable(candidates)
        extra["candidates"] = [{"path": c["path"], "size": c["size"]}
                               for c in sorted(candidates,
                                               key=lambda c: -c["size"])[:10]]
        if main is None:
            extra["kind"] = "dir"
            raise ValueError(f"目录中未找到可执行文件: {target_abs}")
        extra["kind"] = "dir"
        extra["main_executable"] = main["path"]
        extra["notes"].append(
            f"目标目录中挑选主程序 {os.path.basename(main['path'])} "
            f"({human_size(main['size'])})")
        extra["elapsed"] = _secs(t0)
        return extra, str(main["path"])

    # -- file target --------------------------------------------------------
    if _looks_like_archive(target_abs, tri):
        extra["kind"] = "installer"
        extracted = os.path.join(outdir, "extracted")
        _log(quiet, f"识别为安装包/归档: {tri.format} "
                    f"{(tri.packed_hint or tri.subformat or '').strip()}")
        unpack = _extract_with_7z(target_abs, extracted, tc,
                                  min(budget_secs, 180.0), quiet)
        extra["extract"] = unpack
        extra["notes"].extend(
            [f"7z 解包: {unpack.get('files', 0)} 个文件"]
            + ([str(unpack.get("reason"))] if unpack.get("reason") else []))
        main = None
        if unpack.get("ok"):
            extra["extracted_dir"] = extracted
            main = _pick_main_executable(_find_executables(extracted))
        if main is not None:
            extra["main_executable"] = main["path"]
            extra["notes"].append(
                f"解包后主程序 {os.path.basename(main['path'])} "
                f"({human_size(main['size'])})")
            extra["elapsed"] = _secs(t0)
            return extra, str(main["path"])
        # extraction failed / no executable inside: fall back to the installer
        extra["notes"].append("解包未得到可执行主程序，改为直接分析安装包自身")
        extra["elapsed"] = _secs(t0)
        return extra, target_abs

    extra["kind"] = "file"
    extra["elapsed"] = _secs(t0)
    return extra, target_abs


# ---------------------------------------------------------------------------
# stage 1: hardened emulation via the regular analysis pipeline
# ---------------------------------------------------------------------------
def _shell_summary(rep: Any) -> Dict[str, Any]:
    """Normalise ``tool_results["vm_shell"]`` for the report/metral data."""
    tr = getattr(rep, "tool_results", {}) or {}
    vm = tr.get("vm_shell") if isinstance(tr.get("vm_shell"), dict) else {}
    protections: List[Dict[str, Any]] = []
    for item in (vm.get("protections") or [])[:8]:
        if not isinstance(item, dict):
            continue
        protections.append({
            "product": item.get("product") or "",
            "confidence": item.get("confidence"),
            "evidence": [str(e)[:180] for e in (item.get("evidence") or [])[:5]],
        })
    return {
        "detected": bool(vm.get("detected")),
        "vm_like": bool(vm.get("vm_like")),
        "products": [p["product"] for p in protections if p["product"]],
        "protections": protections,
        "dynamic_attempt": bool(vm.get("dynamic_attempt")),
        "dynamic_skip_reason": str(vm.get("dynamic_skip_reason") or "")[:300],
        "anti_debug": [str(x)[:120] for x in (vm.get("anti_debug") or [])[:8]],
        "tls_callbacks": len(vm.get("tls_callbacks") or []),
        "partial": bool(vm.get("partial")),
        "decrypted_sections": [
            str((item or {}).get("section") or item)[:80]
            if isinstance(item, dict) else str(item)[:80]
            for item in (vm.get("decrypted_sections") or [])[:12]],
    }


def _collect_emulation(rep: Any) -> Dict[str, Any]:
    """Extract the emulation statistics spread across tool_results."""
    tr = getattr(rep, "tool_results", {}) or {}
    vm = tr.get("vm_shell") if isinstance(tr.get("vm_shell"), dict) else {}
    uf = tr.get("unpack_force") if isinstance(tr.get("unpack_force"), dict) else {}
    attempts = [a for a in (vm.get("attempts") or []) if isinstance(a, dict)]
    hardened = next((a for a in attempts
                     if a.get("kind") == "hardened_emulation"), {})
    snapshot_rebuild = next((a for a in attempts
                             if a.get("kind") == "best_snapshot_rebuild"), {})
    stage_dumps = [d for d in (vm.get("stage_dumps") or [])
                   if isinstance(d, dict)]

    insns = _num(uf.get("insns")) or _num(hardened.get("insns"))
    api_calls = _int(uf.get("api_calls"))
    if api_calls is None:
        api_calls = _num(hardened.get("api_calls"))
    exceptions = _num(hardened.get("exception_count"))
    syscalls = hardened.get("syscalls")
    syscall_count = len(syscalls) if isinstance(syscalls, dict) else 0
    dump_regions = _int(uf.get("dumped_region_count"))
    if dump_regions is None:
        dump_regions = len(uf.get("dumped_regions") or [])
    validation = uf.get("validation") if isinstance(uf.get("validation"),
                                                    dict) else {}
    unpacked = (uf.get("unpacked_path") or vm.get("unpacked_path")
                or snapshot_rebuild.get("path") or "")
    stop_reason = str(uf.get("stop_reason") or hardened.get("reason") or "")
    oep = uf.get("oep") or hardened.get("oep") or ""
    attempted = bool(vm.get("dynamic_attempt")) or bool(
        uf and not uf.get("skipped"))
    return {
        "attempted": attempted,
        "shell": _shell_summary(rep),
        "insns": insns,
        "api_calls": api_calls,
        "exceptions": exceptions,
        "syscall_count": syscall_count,
        "written_bytes": _num(uf.get("written_bytes")),
        "dumped_regions": dump_regions,
        "snapshot_count": len(stage_dumps),
        "stop_reason": stop_reason,
        "stop_detail": str(uf.get("stop_detail") or
                           hardened.get("stop_detail") or "")[:300],
        "oep": oep,
        "confidence": uf.get("confidence", hardened.get("confidence")),
        "unpacked_path": unpacked,
        # a real unpack means the forced unpacker found an OEP; a snapshot
        # rebuild (vm_shell "best_snapshot_rebuild") is only the outer layer.
        "real_unpack": bool(uf.get("ok")),
        "unpack_ok": bool(uf.get("ok")),
        "validation": {key: validation.get(key) for key in
                       ("ok", "error", "entrypoint", "import_count",
                        "sections")},
        "imports_recovered": _num(uf.get("imports_recovered")),
        "iat_slots_restored": _num(uf.get("iat_slots_restored")),
        "rebuild_mode": uf.get("rebuild_mode") or "",
        "child_functions": _num(uf.get("child_functions")),
        "child_decompiled": _num(uf.get("child_decompiled")),
        "skipped_reason": str(uf.get("reason") or "")[:300]
        if uf.get("skipped") else "",
        "errors": [str((e or {}).get("error") or "")[:240]
                   for e in (getattr(rep, "errors", None) or [])
                   if isinstance(e, dict)][:6],
    }


def _emulate_stage(rep: Any, effective: str, fmt: str,
                   dump_dirs: List[Dict[str, Any]], started_at: float
                   ) -> Dict[str, Any]:
    info = _collect_emulation(rep)
    shell = info["shell"]
    attempted = info["attempted"]
    unpacked = info["unpacked_path"]
    status = "ok"
    reason_parts: List[str] = []
    if shell["products"]:
        reason_parts.append("识别为 " + "/".join(shell["products"]) + " 类壳")
    if info["stop_reason"]:
        reason_parts.append(f"模拟停止={info['stop_reason']}")
    if unpacked:
        reason_parts.append("已重建脱壳镜像" if info["unpack_ok"]
                            else "已产出候选重建镜像（partial）")
    if info["oep"]:
        reason_parts.append(f"OEP={info['oep']}")

    if fmt not in ("pe",):
        status = "skipped"
        reason_parts = [f"格式 {fmt or '?'} 不支持硬化模拟（仅 PE x86/x86_64）"]
    elif not attempted and not unpacked:
        status = "skipped"
        why = info["skipped_reason"] or shell["dynamic_skip_reason"] or \
            "未触发模拟脱壳"
        reason_parts = [f"硬化模拟未执行: {why}"]
    elif shell["detected"]:
        # honesty rule: for a real VM shell only the protector's outer layer /
        # decrypted VM payload can be recovered, never the original OEP.
        status = "partial"
        reason_parts.append(
            "VM 壳仅恢复保护器外层/解密载荷，未恢复真实 OEP 与保护代码")
    elif info["real_unpack"] and unpacked and \
            info["validation"].get("ok") is not False:
        status = "ok"
    elif unpacked or info["snapshot_count"] or info["dumped_regions"] or attempted:
        status = "partial"
        if not unpacked:
            reason_parts.append("未产出可重建镜像")
    else:
        status = "failed"
        reason_parts.append("模拟脱壳未产生任何镜像或快照")
    if info["errors"]:
        reason_parts.append("错误: " + "; ".join(info["errors"][:2]))

    return _stage(
        status, "; ".join(part for part in reason_parts if part),
        elapsed=_secs(started_at),
        attempted=attempted,
        shell=shell,
        insns=info["insns"],
        api_calls=info["api_calls"],
        exceptions=info["exceptions"],
        syscall_count=info["syscall_count"],
        written_bytes=info["written_bytes"],
        dumped_regions=info["dumped_regions"],
        snapshot_count=info["snapshot_count"],
        stop_reason=info["stop_reason"],
        stop_detail=info["stop_detail"],
        oep=info["oep"],
        confidence=info["confidence"],
        unpacked_path=unpacked,
        unpack_ok=info["unpack_ok"],
        rebuild_mode=info["rebuild_mode"],
        validation=info["validation"],
        imports_recovered=info["imports_recovered"],
        iat_slots_restored=info["iat_slots_restored"],
        child_functions=info["child_functions"],
        child_decompiled=info["child_decompiled"],
        dump_dirs=[d["path"] for d in dump_dirs],
        effective_path=effective,
    )


# ---------------------------------------------------------------------------
# dump/snapshot directory discovery
# ---------------------------------------------------------------------------
def _inspect_dump_dir(path: str) -> Optional[Dict[str, Any]]:
    if not os.path.isdir(path):
        return None
    try:
        names = set(os.listdir(path))
    except OSError:
        return None
    markers = [marker for marker in DUMP_MARKERS if marker in names]
    stage_files = sorted(name for name in names
                         if name.startswith("stage_")
                         and name.lower().endswith(".bin"))
    memory_dump = ""
    for candidate in ("memory_dump.bin", "dump.bin", "dump.dmp"):
        if candidate in names:
            memory_dump = os.path.join(path, candidate)
            break
    if not markers and not stage_files:
        return None
    if not markers and not memory_dump:
        return None
    size = _safe_size(memory_dump) if memory_dump else 0
    mtime = 0.0
    for name in names:
        if (name.startswith(("stage_", "memory_", "dump_"))
                or name in DUMP_MARKERS):
            try:
                mtime = max(mtime, os.path.getmtime(os.path.join(path, name)))
            except OSError:
                continue
    return {
        "path": os.path.abspath(path),
        "kind": "staged" if stage_files else "memory",
        "markers": markers,
        "stage_files": stage_files,
        "snapshot_count": len(stage_files),
        "memory_dump": memory_dump,
        "size": size,
        "mtime": round(mtime, 2),
    }


def _find_dump_dirs(outdir: str, since: float,
                    rep: Any = None,
                    target_dump_dir: Optional[str] = None
                    ) -> List[Dict[str, Any]]:
    """Find dump/snapshot directories created by this run (staged first)."""
    found: Dict[str, Dict[str, Any]] = {}

    def add(path: str, force: bool = False) -> None:
        info = _inspect_dump_dir(path)
        if info is None:
            return
        # stale dirs from a previous run in the same outdir are ignored
        # (an explicitly supplied dump directory is always kept)
        if (not force) and since and info["mtime"] \
                and info["mtime"] + 5.0 < since:
            return
        found[info["path"]] = info

    if target_dump_dir:
        add(target_dump_dir, force=True)
    intermediate = os.path.join(outdir, "intermediate")
    if os.path.isdir(intermediate):
        for dirpath, dirnames, _filenames in os.walk(intermediate):
            dirnames[:] = [d for d in dirnames if d not in _WALK_PRUNE]
            add(dirpath)
    # artifacts may live outside intermediate/ (ctx.save_bytes dirs)
    if rep is not None:
        for art in (getattr(rep, "artifacts", None) or []):
            path = getattr(art, "path", "") or (
                art.get("path") if isinstance(art, dict) else "")
            if path:
                add(os.path.dirname(path))

    def score(info: Dict[str, Any]) -> Tuple[float, float]:
        value = 0.0
        if "stage_dumps.json" in info["markers"]:
            value += 100.0
        value += min(info["snapshot_count"], 10) * 5.0
        if "memory_map.json" in info["markers"]:
            value += 25.0
        if info["memory_dump"]:
            value += 10.0
        value += min(info["size"] / float(1 << 20), 500.0) * 0.05
        return value, info["mtime"]

    return sorted(found.values(), key=score, reverse=True)


# ---------------------------------------------------------------------------
# stage 2: snapshot diff + candidate rebuild
# ---------------------------------------------------------------------------
def _snapshot_rebuild_summary(rebuild: Optional[Dict[str, Any]]
                              ) -> Dict[str, Any]:
    if not isinstance(rebuild, dict):
        return {}
    validation = rebuild.get("validation")
    validation = validation if isinstance(validation, dict) else {}
    entry = rebuild.get("entry")
    entry = entry if isinstance(entry, dict) else {}
    return {
        "ok": bool(rebuild.get("ok")),
        "path": rebuild.get("path") or "",
        "size": _num(rebuild.get("size")),
        "mode": rebuild.get("mode") or "",
        "entry": {key: entry.get(key) for key in
                  ("va", "rva", "source", "confidence", "real_oep")},
        "partial": bool(rebuild.get("partial")),
        "confidence": rebuild.get("confidence"),
        "reason": str(rebuild.get("reason") or "")[:400],
        "validation": {key: validation.get(key) for key in
                       ("pefile_ok", "pefile_error", "entrypoint",
                        "import_count", "sections")},
        "imports_recovered": _num(rebuild.get("imports_recovered")),
        "iat_slots_restored": _num(rebuild.get("iat_slots_restored")),
        "artifacts": _artifact_dicts(rebuild.get("artifacts")),
    }


def _snapshot_stage(dump_dir: str, outdir: str, quiet: bool) -> Dict[str, Any]:
    t0 = _now()
    snap_out = os.path.join(outdir, "snapshot")
    analysis: Dict[str, Any] = {}
    rebuild: Optional[Dict[str, Any]] = None
    error = ""
    try:
        analysis = snapshot.analyze_dump_dir(dump_dir, snap_out)
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
    rebuild_error = ""
    if not error and analysis.get("snapshots"):
        try:
            rebuild = snapshot.rebuild_from_dir(dump_dir, snap_out)
        except Exception as exc:
            rebuild_error = f"{type(exc).__name__}: {exc}"
    snapshots = list(analysis.get("snapshots") or [])
    best = analysis.get("best") if isinstance(analysis.get("best"),
                                              dict) else {}
    decrypted = list(analysis.get("decrypted_regions") or [])
    strings = analysis.get("strings") if isinstance(analysis.get("strings"),
                                                    dict) else {}
    imports = analysis.get("imports") if isinstance(analysis.get("imports"),
                                                    dict) else {}
    limitations = [str(item)[:240]
                   for item in (analysis.get("limitations") or [])[:8]]
    rb_summary = _snapshot_rebuild_summary(rebuild)
    extra: Dict[str, Any] = {
        "dump_dir": os.path.abspath(dump_dir),
        "kind": analysis.get("kind") or "",
        "snapshots": len(snapshots),
        "best_snapshot": best.get("name") or "",
        "best_score": best.get("score"),
        "decrypted_regions": len(decrypted),
        "decrypted_region_samples": [
            {"va": item.get("va"), "size": item.get("size"),
             "section": item.get("section"), "kind": item.get("kind")}
            for item in decrypted[:8] if isinstance(item, dict)],
        "plaintext_strings": _num(strings.get("ascii_count")),
        "interesting_strings": _num(strings.get("interesting_count")),
        "new_strings_vs_disk": _num(strings.get("new_vs_disk_count")),
        "import_candidates": _num(imports.get("recovered_count"))
        or len(imports.get("recovered") or []),
        "oep_candidate": analysis.get("oep_candidate"),
        "confidence": analysis.get("confidence"),
        "encrypted_sections": [str(item)[:80]
                               for item in (analysis.get("encrypted_sections")
                                            or [])[:8]],
        "limitations": limitations,
        "artifacts": _artifact_dicts(analysis.get("artifacts")),
        "rebuild": rb_summary,
        "error": error,
        "rebuild_error": rebuild_error,
    }
    if error:
        return _stage("failed", f"快照差分异常: {error}",
                      elapsed=_secs(t0), **extra)
    if not snapshots:
        reason = "未找到可读快照/内存镜像"
        if limitations:
            reason += f"（{limitations[0]}）"
        return _stage("skipped", reason, elapsed=_secs(t0), **extra)
    if rb_summary.get("ok"):
        reason = (f"最佳快照 {extra['best_snapshot'] or '?'} 重建为可解析镜像；"
                  f"{len(decrypted)} 个解密区域 / "
                  f"{extra['plaintext_strings']} 条明文串 / "
                  f"{extra['import_candidates']} 条导入候选")
        return _stage("ok", reason, elapsed=_secs(t0), **extra)
    reason = "快照分析完成但候选重建未通过验证"
    if rb_summary.get("reason"):
        reason += f": {rb_summary['reason']}"
    elif rebuild_error:
        reason += f": {rebuild_error}"
    return _stage("partial", reason, elapsed=_secs(t0), **extra)


# ---------------------------------------------------------------------------
# stage 3a: dump import
# ---------------------------------------------------------------------------
def _ingest_options(opts: Options, remaining: float) -> Options:
    """Bounded child-analysis options for ``dumpimport.ingest``."""
    timeout = max(20.0, min(float(remaining or 120.0) - 5.0, 120.0))
    try:
        return replace(
            opts,
            force_unpack=False,
            vm_trace=False,
            deep=False,
            profile="fast",       # child analysis of the rebuilt PE stays cheap
            decompile="none",
            max_functions=10,
            timeout=timeout,
        )
    except Exception:  # pragma: no cover - defensive
        return Options(force_unpack=False, vm_trace=False, profile="fast",
                       decompile="none", max_functions=10, timeout=timeout)


def _dump_stage(dump_dir: str, outdir: str, opts: Options, tc: Toolchain,
                remaining: float, quiet: bool) -> Dict[str, Any]:
    t0 = _now()
    ingest_out = os.path.join(outdir, "dump-import")
    ing_opts = _ingest_options(opts, remaining)
    result: Dict[str, Any] = {}
    error = ""
    try:
        result = dumpimport.ingest(dump_dir, ingest_out, opts=ing_opts, tc=tc)
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
    public = dumpimport.public_result(result) if result else {}
    validation = public.get("validation")
    validation = validation if isinstance(validation, dict) else {}
    iat = public.get("iat") if isinstance(public.get("iat"), dict) else {}
    entry = public.get("entry") if isinstance(public.get("entry"), dict) else {}
    child = public.get("child_analysis")
    child = child if isinstance(child, dict) else {}
    extra: Dict[str, Any] = {
        "dump_dir": os.path.abspath(dump_dir),
        "format": public.get("format") or "",
        "layout": public.get("layout") or "",
        "image_base": public.get("image_base"),
        "regions": len(public.get("regions") or []),
        "rebuilt_path": public.get("rebuilt_path") or "",
        "rebuilt_size": _num(public.get("rebuilt_size")),
        "sections": len(public.get("sections") or []),
        "section_names": [str((sec or {}).get("name") or "")
                          for sec in (public.get("sections") or [])[:24]
                          if isinstance(sec, dict)],
        "entry": {key: entry.get(key) for key in
                  ("va", "rva", "source", "confidence")},
        "iat": {key: iat.get(key) for key in
                ("modules", "functions", "recovered", "source",
                 "iat_pointers_valid", "pointers_rewritten")},
        "validation": {
            "ok": validation.get("ok"),
            "error": str(validation.get("error") or "")[:240],
            "entrypoint": validation.get("entrypoint"),
            "sections": len(validation.get("sections") or []),
        },
        "confidence": public.get("confidence"),
        "partial": bool(public.get("partial")),
        "truncated": bool(public.get("truncated")),
        "child_analysis": {
            "analyzed": bool(child.get("analyzed")),
            "functions": _num(child.get("functions")),
            "functions_with_code": _num(child.get("functions_with_code")),
            "imports": _num(child.get("imports")),
            "elapsed": child.get("elapsed"),
            "report_path": child.get("report_path") or "",
        },
        "notes": _tail(public.get("notes"), 8),
        "artifacts": _artifact_dicts(public.get("artifacts")),
        "ingest_options": {"profile": ing_opts.profile,
                           "decompile": ing_opts.decompile,
                           "timeout": ing_opts.timeout},
        "error": error,
    }
    if error:
        return _stage("failed", f"转储导入异常: {error}", elapsed=_secs(t0),
                      **extra)
    if not extra["rebuilt_path"]:
        reason = "转储导入未产出重建 PE"
        notes = extra["notes"]
        if notes:
            reason += f"（{notes[-1]}）"
        return _stage("failed", reason, elapsed=_secs(t0), **extra)
    if validation.get("ok"):
        reason = (f"重建 {human_size(extra['rebuilt_size'])} / "
                  f"{extra['sections']} 段，验证通过；IAT "
                  f"{_num(iat.get('modules'))} 模块 / "
                  f"{_num(iat.get('functions'))} 函数")
        status = "ok" if not extra["partial"] else "partial"
        if extra["partial"]:
            reason += "（partial：导入表或入口未完全恢复）"
        return _stage(status, reason, elapsed=_secs(t0), **extra)
    reason = f"重建 {human_size(extra['rebuilt_size'])} 但验证失败"
    if extra["validation"].get("error"):
        reason += f": {extra['validation']['error']}"
    return _stage("partial", reason, elapsed=_secs(t0), **extra)


# ---------------------------------------------------------------------------
# stage 3b: loadability repair (optional revdec.loadfix module)
# ---------------------------------------------------------------------------
def _call_with_fallbacks(fn: Any, variants: List[Tuple[tuple, dict]]
                         ) -> Tuple[Any, str]:
    """Call ``fn`` with the first argument variant that does not TypeError."""
    last = ""
    for args, kwargs in variants:
        try:
            return fn(*args, **kwargs), ""
        except TypeError as exc:
            last = f"{type(exc).__name__}: {exc}"
            continue
        except Exception as exc:
            return None, f"{type(exc).__name__}: {exc}"
    return None, last or "no compatible call signature"


def _normalize_loadfix_result(value: Any, image_path: str) -> Dict[str, Any]:
    if isinstance(value, str):
        return {"path": value, "raw": {}}
    if isinstance(value, tuple):
        for item in value:
            if isinstance(item, str):
                return {"path": item, "raw": {}}
            if isinstance(item, dict):
                return _normalize_loadfix_result(item, image_path)
        return {"path": image_path, "raw": {}}
    if not isinstance(value, dict):
        return {"path": image_path, "raw": {}}
    path = ""
    for key in ("path", "fixed_path", "out_path", "image_path", "output"):
        candidate = value.get(key)
        if isinstance(candidate, str) and candidate:
            path = candidate
            break
    return {"path": path or image_path, "raw": value}


def _loadfix_stage(images: List[str], outdir: str, quiet: bool) -> Dict[str, Any]:
    t0 = _now()
    image = next((path for path in images if path and os.path.isfile(path)), "")
    extra: Dict[str, Any] = {
        "module": "revdec.loadfix", "image": image, "fixed_path": "",
        "load_score": None, "entry": {}, "imports": {}, "sections": {},
        "validation": {}, "partial": False, "note": "",
        "artifacts": [], "error": "",
    }
    if not image:
        return _stage("skipped", "没有可修复的重建镜像（前置阶段未产出）",
                      elapsed=_secs(t0), **extra)
    try:
        from . import loadfix  # optional module (may not be installed)
    except ImportError as exc:
        return _stage("skipped",
                      "revdec.loadfix 模块不存在，跳过可加载性修复"
                      f"（{type(exc).__name__}: {exc}）",
                      elapsed=_secs(t0), **extra)
    except Exception as exc:  # pragma: no cover - broken optional module
        return _stage("skipped",
                      f"revdec.loadfix 导入失败，跳过（{type(exc).__name__}: "
                      f"{exc}）", elapsed=_secs(t0), **extra)
    fix_dir = os.path.join(outdir, "loadfix")
    os.makedirs(fix_dir, exist_ok=True)

    fix_fn = getattr(loadfix, "fix_image", None)
    if not callable(fix_fn):
        return _stage("failed", "revdec.loadfix 未提供 fix_image()",
                      elapsed=_secs(t0), **extra)
    _log(quiet, f"可加载性修复: {os.path.basename(image)}")
    raw, err = _call_with_fallbacks(fix_fn, [
        ((image, fix_dir), {}),
        ((image,), {"outdir": fix_dir}),
        ((image, fix_dir, None), {}),
        ((image,), {}),
    ])
    if raw is None:
        extra["error"] = err
        return _stage("failed", f"loadfix.fix_image 失败: {err}",
                      elapsed=_secs(t0), **extra)
    normalized = _normalize_loadfix_result(raw, image)
    payload = normalized["raw"]
    fixed_path = normalized["path"]
    extra["fixed_path"] = fixed_path

    validation = payload.get("validation")
    validation = dict(validation) if isinstance(validation, dict) else {}
    validate_fn = getattr(loadfix, "validate_image", None)
    if callable(validate_fn) and fixed_path and os.path.isfile(fixed_path):
        vres, verr = _call_with_fallbacks(validate_fn, [
            ((fixed_path,), {}), ((fixed_path, None), {})])
        if isinstance(vres, dict):
            for key in ("ok", "issues", "score", "error"):
                if key in vres and key not in validation:
                    validation[key] = vres[key]
        elif verr:
            extra["error"] = verr

    entry = payload.get("entry")
    entry = entry if isinstance(entry, dict) else {}
    imports = payload.get("imports")
    imports = imports if isinstance(imports, dict) else {}
    sections = payload.get("sections")
    sections = sections if isinstance(sections, dict) else {}
    issues = validation.get("issues") or validation.get("problems") or []
    if not isinstance(issues, list):
        issues = [str(issues)]
    issues = [str(issue)[:240] for issue in issues[:8]]
    load_score = _int(payload.get("load_score"))
    if load_score is None:
        load_score = _int(payload.get("score"))
    if load_score is None:
        load_score = _int(validation.get("score"))
    note = payload.get("note") or payload.get("notes") or payload.get("summary")
    extra.update({
        "load_score": load_score,
        "entry": {"chosen": entry.get("chosen") or entry.get("entry") or "",
                  "score": entry.get("score"),
                  "candidates": len(entry.get("candidates") or [])},
        "imports": {"modules": _num(imports.get("modules")),
                    "functions": _num(imports.get("functions")),
                    "rewritten": _num(imports.get("rewritten")),
                    "source": imports.get("source") or ""},
        "sections": {"fixed": _num(sections.get("fixed"))},
        "validation": {"ok": bool(validation.get("ok")),
                       "issues": issues,
                       "issue_count": len(issues)},
        "partial": bool(payload.get("partial")),
        "note": _loadfix_newline(note),
        "artifacts": _artifact_dicts(payload.get("artifacts")),
    })
    if not fixed_path or not os.path.isfile(fixed_path):
        return _stage("failed", "fix_image 未产出可用的修复镜像",
                      elapsed=_secs(t0), **extra)
    extra["fixed_size"] = _safe_size(fixed_path)
    if extra["validation"]["ok"] and not extra["partial"]:
        reason = (f"修复镜像验证通过"
                  + (f"，可加载性评分 {load_score}" if load_score is not None
                     else "")
                  + f"；导入 {extra['imports']['functions']} 函数 / "
                    f"{extra['imports']['modules']} 模块")
        return _stage("ok", reason, elapsed=_secs(t0), **extra)
    reason = "修复完成"
    if load_score is not None:
        reason += f"（可加载性评分 {load_score}）"
    if extra["partial"]:
        reason += "但仍为 partial：未完全恢复真实入口/导入"
    if issues:
        reason += "；验证问题：" + "; ".join(issues[:3])
    elif extra["note"]:
        reason += "；" + str(extra["note"])[:180]
    return _stage("partial", reason, elapsed=_secs(t0), **extra)


# ---------------------------------------------------------------------------
# metrics / summary assembly
# ---------------------------------------------------------------------------
def _build_metrics(stages: Dict[str, Dict[str, Any]],
                   budget_seconds: float) -> Dict[str, Any]:
    emulate = stages.get("emulate") or {}
    snap = stages.get("snapshot") or {}
    dump = stages.get("dump") or {}
    loadfix = stages.get("loadfix") or {}
    shell = emulate.get("shell") or {}
    rebuild = snap.get("rebuild") or {}
    metrics: Dict[str, Any] = {
        "shell_detected": bool(shell.get("detected")),
        "shell_product": (shell.get("products") or [""])[0],
        "insns": _num(emulate.get("insns")),
        "api_calls": _num(emulate.get("api_calls")),
        "exceptions": _num(emulate.get("exceptions")),
        "syscalls": _num(emulate.get("syscall_count")),
        "written_bytes": _num(emulate.get("written_bytes")),
        "decrypted_regions": _num(snap.get("decrypted_regions"))
        or len(shell.get("decrypted_sections") or []),
        "snapshot_count": max(_num(emulate.get("snapshot_count")),
                              _num(snap.get("snapshots"))),
        "stop_reason": emulate.get("stop_reason") or "",
        "oep": emulate.get("oep") or "",
        "unpack_ok": bool(emulate.get("unpack_ok")),
        "plaintext_strings": _num(snap.get("plaintext_strings")),
        "import_candidates": _num(snap.get("import_candidates")),
        "snapshot_rebuild_ok": bool(rebuild.get("ok")),
        "rebuilt_size": _num(dump.get("rebuilt_size"))
        or _num(rebuild.get("size")),
        "dump_sections": _num(dump.get("sections")),
        "import_functions": _num((dump.get("iat") or {}).get("functions")),
        "dump_validation_ok": (dump.get("validation") or {}).get("ok"),
        "load_score": loadfix.get("load_score"),
        "loadfix_validation_ok": (loadfix.get("validation") or {}).get("ok"),
    }
    counts = {"ok": 0, "partial": 0, "failed": 0, "skipped": 0}
    for name in STAGE_NAMES:
        status = str((stages.get(name) or {}).get("status") or "skipped")
        counts[status] = counts.get(status, 0) + 1
    metrics.update({
        "stages_ok": counts["ok"],
        "stages_partial": counts["partial"],
        "stages_failed": counts["failed"],
        "stages_skipped": counts["skipped"],
    })
    core_ok = all(str((stages.get(name) or {}).get("status")) == "ok"
                  for name in ("emulate", "snapshot", "dump"))
    any_failed = counts["failed"] > 0
    metrics["partial"] = (not core_ok) or any_failed
    metrics["budget_seconds"] = round(float(budget_seconds or 0.0), 1)
    return _json_safe(metrics)


def _duration_str(seconds: Any) -> str:
    value = float(seconds or 0.0)
    if value < 60:
        return f"{value:.1f}s"
    return f"{int(value // 60)}m{int(value % 60):02d}s"


# ---------------------------------------------------------------------------
# reporting
# ---------------------------------------------------------------------------
def _md_row(*cells: Any) -> str:
    rendered = []
    for cell in cells:
        if cell is None:
            rendered.append("")
        elif isinstance(cell, bool):
            rendered.append("是" if cell else "否")
        else:
            rendered.append(str(cell).replace("|", "\\|").replace("\n", " "))
    return "| " + " | ".join(rendered) + " |"


def _md_table(header: Tuple[str, ...], rows: List[Tuple[Any, ...]]) -> List[str]:
    lines = [_md_row(*header), _md_row(*("---" for _ in header))]
    for row in rows:
        lines.append(_md_row(*row))
    return lines


def render_markdown(summary: Dict[str, Any]) -> str:
    """Render *summary* (return value of :func:`run_hardcase`) as Markdown."""
    summary = summary or {}
    stages = summary.get("stages") or {}
    metrics = summary.get("metrics") or {}
    target = str(summary.get("target") or "")
    name = os.path.basename(target.rstrip("/")) or target or "target"
    lines: List[str] = []
    add = lines.append
    add(f"# revdec hardcase 综合报告：`{name}`")
    add("")
    add(f"* 目标: `{target}`")
    add(f"* 输出目录: `{summary.get('outdir') or ''}`")
    add(f"* 总耗时: **{_duration_str(summary.get('elapsed'))}** "
        f"（{summary.get('elapsed')}s）")
    add(f"* 结论: **{'partial（仅部分恢复）' if metrics.get('partial') else '完成'}**"
        f"；壳: {metrics.get('shell_product') or '未识别'}"
        f"（扫描到 {metrics.get('snapshot_count')} 份快照）")
    add("")

    add("## 阶段状态")
    add("")
    rows = []
    for stage_name in STAGE_NAMES:
        info = stages.get(stage_name) or {}
        rows.append((_STAGE_ZH.get(stage_name, stage_name),
                     _STATUS_ZH.get(info.get("status"), info.get("status")),
                     f"{info.get('elapsed', 0)}",
                     info.get("reason") or ""))
    lines.extend(_md_table(("阶段", "状态", "耗时(s)", "说明"), rows))
    add("")

    add("## 关键指标")
    add("")
    metric_rows: List[Tuple[Any, ...]] = [
        ("壳产品", metrics.get("shell_product") or "-"),
        ("模拟指令数", metrics.get("insns")),
        ("接口调用数", metrics.get("api_calls")),
        ("异常数", metrics.get("exceptions")),
        ("直接 syscall 数", metrics.get("syscalls")),
        ("写入字节", human_size(metrics.get("written_bytes") or 0)),
        ("解密区域", metrics.get("decrypted_regions")),
        ("快照数", metrics.get("snapshot_count")),
        ("停止原因", metrics.get("stop_reason") or "-"),
        ("OEP 候选", metrics.get("oep") or "-"),
        ("明文串", metrics.get("plaintext_strings")),
        ("导入候选", metrics.get("import_candidates")),
        ("快照重建", "成功" if metrics.get("snapshot_rebuild_ok")
         else "未通过"),
        ("转储重建大小", human_size(metrics.get("rebuilt_size") or 0)),
        ("重建段数", metrics.get("dump_sections")),
        ("IAT 函数", metrics.get("import_functions")),
        ("可加载性评分", metrics.get("load_score")
         if metrics.get("load_score") is not None else "-"),
        ("总体 partial", metrics.get("partial")),
        ("预算(s)", metrics.get("budget_seconds")),
    ]
    lines.extend(_md_table(("指标", "值"), metric_rows))
    add("")

    emulate = stages.get("emulate") or {}
    shell = emulate.get("shell") or {}
    protections = shell.get("protections") or []
    add("## 壳识别与硬化模拟")
    add("")
    if shell.get("detected"):
        add(f"* 检测到 VM 加固壳；产品候选: "
            f"{', '.join(shell.get('products') or []) or '-'}")
        add(f"* 动态模拟: {'已执行' if emulate.get('attempted') else '未执行'}"
            + (f"；跳过原因: {shell.get('dynamic_skip_reason')}"
               if shell.get("dynamic_skip_reason") else ""))
        add(f"* 反调试命中: {len(shell.get('anti_debug') or [])} 项；"
            f"TLS callback: {shell.get('tls_callbacks')}")
        if protections:
            add("")
            rows = [(
                item.get("product") or "-",
                item.get("confidence"),
                "; ".join(item.get("evidence") or []),
            ) for item in protections]
            lines.extend(_md_table(("产品", "置信度", "证据"), rows))
    elif emulate.get("attempted"):
        add("* 未检测到 VM 壳指纹（按普通 PE 走强制脱壳路径）")
    else:
        add(f"* {emulate.get('reason') or '未执行硬化模拟'}")
    add("")
    if emulate.get("attempted"):
        rows = [
            ("模拟指令数", emulate.get("insns")),
            ("接口调用数", emulate.get("api_calls")),
            ("异常数", emulate.get("exceptions")),
            ("直接 syscall 数", emulate.get("syscall_count")),
            ("写入字节", human_size(emulate.get("written_bytes") or 0)),
            ("dump 区域数", emulate.get("dumped_regions")),
            ("快照数", emulate.get("snapshot_count")),
            ("停止原因", emulate.get("stop_reason") or "-"),
            ("停止明细", emulate.get("stop_detail") or "-"),
            ("OEP", emulate.get("oep") or "-"),
            ("脱壳镜像", emulate.get("unpacked_path") or "-"),
            ("重建模式", emulate.get("rebuild_mode") or "-"),
        ]
        lines.extend(_md_table(("项", "值"), rows))
        add("")
    dump_dirs = emulate.get("dump_dirs") or []
    if dump_dirs:
        add("产物快照/转储目录：")
        add("")
        for path in dump_dirs[:6]:
            add(f"* `{path}`")
        add("")

    snap = stages.get("snapshot") or {}
    add("## 快照差分")
    add("")
    oep_candidate = snap.get("oep_candidate")
    if isinstance(oep_candidate, dict):
        oep_text = (f"{oep_candidate.get('va') or '-'} "
                    f"(source={oep_candidate.get('source') or '-'}, "
                    f"real={oep_candidate.get('real')})")
    else:
        oep_text = str(oep_candidate or "-")
    if snap.get("status") in ("ok", "partial"):
        rows = [
            ("输入目录", f"`{snap.get('dump_dir')}`"),
            ("快照数", snap.get("snapshots")),
            ("最佳快照", snap.get("best_snapshot") or "-"),
            ("最佳评分", snap.get("best_score")),
            ("解密区域", snap.get("decrypted_regions")),
            ("明文串 (ASCII)", snap.get("plaintext_strings")),
            ("高价值串", snap.get("interesting_strings")),
            ("新增串 vs 磁盘", snap.get("new_strings_vs_disk")),
            ("导入候选", snap.get("import_candidates")),
            ("OEP 候选", oep_text),
            ("置信度", snap.get("confidence")),
        ]
        lines.extend(_md_table(("项", "值"), rows))
        rebuild = snap.get("rebuild") or {}
        add("")
        add(f"* 候选镜像重建: {'成功' if rebuild.get('ok') else '未通过'}"
            + (f"，大小 {human_size(rebuild.get('size') or 0)}"
               if rebuild.get("size") else "")
            + (f"，模式 {rebuild.get('mode')}" if rebuild.get("mode") else ""))
        entry = rebuild.get("entry") or {}
        if entry.get("va"):
            add(f"* 候选入口: {entry.get('va')} "
                f"(source={entry.get('source') or '-'}, "
                f"real_oep={entry.get('real_oep')})")
        if rebuild.get("reason"):
            add(f"* 结论: {rebuild.get('reason')}")
        limitations = snap.get("limitations") or []
        if limitations:
            add("")
            add("限制：")
            add("")
            for item in limitations[:6]:
                add(f"* {item}")
    else:
        add(f"* {snap.get('reason') or '未执行快照差分'}")
    add("")

    dump = stages.get("dump") or {}
    add("## 转储导入（重建与验证）")
    add("")
    if dump.get("status") in ("ok", "partial"):
        validation = dump.get("validation") or {}
        iat = dump.get("iat") or {}
        rows = [
            ("输入目录", f"`{dump.get('dump_dir')}`"),
            ("格式/布局", f"{dump.get('format') or '?'} / "
                          f"{dump.get('layout') or '?'}"),
            ("镜像基址", dump.get("image_base") or "-"),
            ("区域数", dump.get("regions")),
            ("重建产物", dump.get("rebuilt_path") or "-"),
            ("重建大小", human_size(dump.get("rebuilt_size") or 0)),
            ("段数", dump.get("sections")),
            ("入口", (dump.get("entry") or {}).get("va") or "-"),
            ("入口来源", (dump.get("entry") or {}).get("source") or "-"),
            ("验证", "通过" if validation.get("ok") else
             f"未通过 {validation.get('error') or ''}"),
            ("IAT", f"{_num(iat.get('modules'))} 模块 / "
                    f"{_num(iat.get('functions'))} 函数"),
            ("partial", dump.get("partial")),
        ]
        lines.extend(_md_table(("项", "值"), rows))
        child = dump.get("child_analysis") or {}
        if child.get("analyzed"):
            add("")
            add(f"* 重建镜像子分析: {_num(child.get('functions'))} 个函数"
                f"（{_num(child.get('functions_with_code'))} 个有反编译代码），"
                f"耗时 {child.get('elapsed')}s")
    else:
        add(f"* {dump.get('reason') or '未执行转储导入'}")
    add("")

    loadfix = stages.get("loadfix") or {}
    add("## 可加载性修复")
    add("")
    if loadfix.get("status") in ("ok", "partial"):
        validation = loadfix.get("validation") or {}
        entry = loadfix.get("entry") or {}
        imports = loadfix.get("imports") or {}
        rows = [
            ("修复产物", loadfix.get("fixed_path") or "-"),
            ("可加载性评分", loadfix.get("load_score")
             if loadfix.get("load_score") is not None else "-"),
            ("入口", f"{entry.get('chosen') or '-'} "
                    f"(score={entry.get('score')})"),
            ("导入", f"{_num(imports.get('modules'))} 模块 / "
                    f"{_num(imports.get('functions'))} 函数"
                    f"（{imports.get('source') or '-'}）"),
            ("验证", "通过" if validation.get("ok") else "有问题"),
            ("问题数", validation.get("issue_count")),
            ("partial", loadfix.get("partial")),
        ]
        lines.extend(_md_table(("项", "值"), rows))
        issues = validation.get("issues") or []
        if issues:
            add("")
            add("验证问题：")
            add("")
            for issue in issues[:6]:
                add(f"* {issue}")
    else:
        add(f"* {loadfix.get('reason') or '未执行可加载性修复'}")
    add("")

    artifacts = summary.get("artifacts") or {}
    add("## 产物")
    add("")
    for label, key in (("报告 JSON", "report_json"), ("报告 Markdown",
                                                      "report_md"),
                       ("摘要 JSON", "summary_json"),
                       ("解包目录", "extracted_dir"),
                       ("转储目录", "dump_dir"),
                       ("中间产物", "intermediate")):
        value = artifacts.get(key)
        if value:
            add(f"* {label}: `{value}`")
    files = artifacts.get("files") or []
    if files:
        add("")
        rows = [(item.get("kind") or "-", item.get("path") or "",
                 human_size(item.get("size") or 0)) for item in files[:40]]
        lines.extend(_md_table(("类型", "路径", "大小"), rows))
    add("")

    notes = summary.get("notes") or []
    if notes:
        add("## 说明与限制")
        add("")
        for note in notes[:20]:
            add(f"* {note}")
        add("")
    return "\n".join(lines).rstrip() + "\n"


# ---------------------------------------------------------------------------
# output files
# ---------------------------------------------------------------------------
def _report_paths(outdir: str) -> Dict[str, str]:
    return {
        "report_json": os.path.join(outdir, "report.json"),
        "report_md": os.path.join(outdir, "report.md"),
        "summary_json": os.path.join(outdir, "summary.json"),
    }


def _write_early_report(rep: Any, outdir: str, elapsed: float) -> None:
    """Write a Report-shaped report.json early so snapshot/loadfix can find the
    original on-disk sample through the ``report.json`` ancestor convention."""
    if rep is None:
        return
    try:
        data = rep.to_dict(with_children=False)
        data["hardcase"] = {"status": "in_progress", "elapsed": elapsed}
        write_json(os.path.join(outdir, "report.json"), data)
    except Exception:
        pass


def _write_outputs(summary: Dict[str, Any], rep: Any) -> None:
    outdir = summary["outdir"]
    paths = summary["artifacts"]
    summary_json = paths["summary_json"]
    report_json = paths["report_json"]
    report_md = paths["report_md"]
    write_json(summary_json, summary)
    if rep is not None:
        try:
            data = rep.to_dict(with_children=True)
        except Exception:
            data = dict(summary)
        data["hardcase"] = summary
    else:
        data = dict(summary)
    write_json(report_json, data)
    with open(report_md, "w", encoding="utf-8") as fh:
        fh.write(render_markdown(summary))


# ---------------------------------------------------------------------------
# public entry point
# ---------------------------------------------------------------------------
def run_hardcase(target: str, outdir: str, opts: Optional[Options] = None,
                 tc: Optional[Toolchain] = None, quiet: bool = False
                 ) -> Dict[str, Any]:
    """Run the one-shot hard-shell pipeline (see module docstring).

    Parameters
    ----------
    target:
        File (PE/ELF/Mach-O, installer, archive) or directory (app bundle,
        extracted installer, or a dump/snapshot directory to analyse directly).
    outdir:
        Output directory; reports and all intermediate artifacts are written
        below it.  Created when missing.
    opts:
        :class:`revdec.backends.base.Options`.  ``force_unpack`` and
        ``vm_trace`` are forced on for stage 1; ``profile`` / ``timeout`` are
        honoured as the budget (``timeout`` also bounds the later stages).
    tc:
        Optional :class:`revdec.tools.Toolchain` (created when omitted).
    quiet:
        Suppress the ``[hardcase]`` progress lines.

    Returns
    -------
    dict
        ``{target, outdir, stages{identify,emulate,snapshot,dump,loadfix},
        metrics, artifacts, notes, elapsed}`` - see the module docstring.
    """
    started = _now()
    # The hardened emulator touches deprecated Unicorn registers on some
    # 32-bit protectors; silence the per-register deprecation spam so the
    # one-shot CLI output stays readable (Unicorn's own documented opt-out;
    # it changes no emulation behaviour and must be set before the library
    # is imported, which happens lazily inside the unpack backends).
    os.environ.setdefault("UC_IGNORE_REG_BREAK", "1")
    target_abs = os.path.abspath(str(target))
    outdir = os.path.abspath(str(outdir or "out/hardcase"))
    os.makedirs(outdir, exist_ok=True)
    base_opts = opts if isinstance(opts, Options) else Options()
    tc = tc if tc is not None else Toolchain()
    budget_seconds = float(getattr(base_opts, "timeout", 0) or 300.0)
    stages: Dict[str, Dict[str, Any]] = {}
    notes: List[str] = []
    rep: Any = None
    dump_dirs: List[Dict[str, Any]] = []
    effective: Optional[str] = None
    identify_extra: Dict[str, Any] = {}

    # ------------------------------------------------------------ identify
    _log(quiet, f"识别目标: {target_abs}")
    try:
        identify_extra, effective = _identify_target(
            target_abs, outdir, tc, quiet, budget_seconds)
        stages["identify"] = _stage(
            "ok", _identify_reason(identify_extra, effective),
            elapsed=identify_extra.pop("elapsed", 0.0), **identify_extra)
    except Exception as exc:
        stages["identify"] = _stage(
            "failed", f"{type(exc).__name__}: {exc}", elapsed=_secs(started))
        notes.append(f"目标识别失败: {type(exc).__name__}: {exc}")
        effective = None
    target_dump_dir = (target_abs if stages["identify"].get("kind") == "dump-dir"
                       else None)
    if target_dump_dir:
        # analyse the supplied dump/snapshot directory directly (no emulation)
        dump_dirs = _find_dump_dirs(outdir, started, rep=None,
                                    target_dump_dir=target_dump_dir)
        notes.append(f"目标是转储/快照目录，直接分析 `{target_dump_dir}`")

    # ------------------------------------------------------------- emulate
    # stage 1 runs pipeline.analyze; leave the VM/emulation backends enough
    # room while still sizing the run for the overall budget.
    _log(quiet, "阶段一: 硬化模拟脱壳")
    emulate_started = _now()
    if stages["identify"].get("status") != "ok":
        stages["emulate"] = _stage(
            "failed", "目标识别失败，无法进入硬化模拟", elapsed=_secs(emulate_started))
    elif effective is None:
        stages["emulate"] = _stage(
            "skipped", "目标是转储/快照目录，无需模拟脱壳，直接进入快照差分",
            elapsed=_secs(emulate_started))
    else:
        analyze_timeout = max(30.0, min(budget_seconds * 0.55, 240.0))
        try:
            hard_opts = replace(
                base_opts,
                force_unpack=True,
                vm_trace=True,
                timeout=analyze_timeout,
                outdir=outdir,
                verbose=bool(getattr(base_opts, "verbose", False)) and not quiet,
            )
            if hard_opts.decompile == "auto":
                # the packed outer layer is not the real code: keep it on the
                # cheap r2 path and spend the decompiler budget on children.
                hard_opts = replace(hard_opts, decompile="r2")
        except Exception:  # pragma: no cover - duck-typed Options
            hard_opts = Options(force_unpack=True, vm_trace=True,
                                timeout=analyze_timeout, outdir=outdir,
                                decompile="r2")
        notes.append(
            f"阶段一预算: {analyze_timeout:.0f}s（总预算 {budget_seconds:.0f}s）")
        try:
            rep = pipeline.analyze(effective, outdir, opts=hard_opts, tc=tc)
        except Exception as exc:
            rep = None
            notes.append(f"阶段一分析异常: {type(exc).__name__}: {exc}")
        dump_dirs = _find_dump_dirs(outdir, started, rep=rep,
                                    target_dump_dir=target_dump_dir)
        stages["emulate"] = _emulate_stage(
            rep,
            effective,
            stages["identify"].get("format") or "",
            dump_dirs,
            emulate_started)
        if rep is not None:
            _write_early_report(rep, outdir, _secs(started))
        else:
            stages["emulate"] = _stage(
                "failed",
                str(stages["emulate"].get("reason")
                    or "阶段一分析未返回报告")[:600],
                elapsed=_secs(emulate_started))
    shell = (stages["emulate"].get("shell") or {})
    if shell.get("products"):
        notes.append("壳识别: " + " / ".join(shell["products"]) +
                     "（硬化模拟结果为 partial，仅能恢复保护器外层/解密载荷）")
    if not dump_dirs and stages["identify"].get("status") == "ok":
        notes.append("阶段一未产出 memory_map.json / stage_dumps.json 快照目录，"
                     "快照差分与转储导入将跳过")
    else:
        notes.append(f"发现 {len(dump_dirs)} 个转储/快照目录，主用 "
                     f"{dump_dirs[0]['path']}")

    # ------------------------------------------------------------ snapshot
    primary_dump = dump_dirs[0]["path"] if dump_dirs else target_dump_dir
    _log(quiet, f"阶段二: 快照差分 {primary_dump or '(无转储目录)'}")
    if not primary_dump:
        stages["snapshot"] = _stage(
            "skipped", "没有可分析的转储/快照目录（模拟未产生或未执行）")
    else:
        try:
            stages["snapshot"] = _snapshot_stage(primary_dump, outdir, quiet)
        except Exception as exc:  # defensive: stage must never abort the run
            stages["snapshot"] = _stage(
                "failed", f"{type(exc).__name__}: {exc}")
        notes.append("快照差分: " + str(stages["snapshot"].get("reason") or ""))

    # ---------------------------------------------------------------- dump
    _log(quiet, "阶段三: 转储导入")
    remaining = budget_seconds - (_secs(started))
    if not primary_dump:
        stages["dump"] = _stage("skipped", "没有转储/快照目录可导入")
    elif remaining < 15.0:
        stages["dump"] = _stage(
            "skipped",
            f"预算剩余 {remaining:.1f}s，跳过转储导入以遵守 opts.timeout")
        notes.append("转储导入因预算耗尽跳过")
    else:
        try:
            stages["dump"] = _dump_stage(primary_dump, outdir, base_opts, tc,
                                         remaining, quiet)
        except Exception as exc:
            stages["dump"] = _stage("failed", f"{type(exc).__name__}: {exc}")
        notes.append("转储导入: " + str(stages["dump"].get("reason") or ""))

    # ------------------------------------------------------------- loadfix
    _log(quiet, "阶段四: 可加载性修复")
    images: List[str] = []
    for candidate in ((stages.get("dump") or {}).get("rebuilt_path"),
                      (stages.get("snapshot") or {}).get("rebuild", {})
                      .get("path") if isinstance(
                          (stages.get("snapshot") or {}).get("rebuild"),
                          dict) else "",
                      (stages.get("emulate") or {}).get("unpacked_path")):
        if candidate and candidate not in images:
            images.append(str(candidate))
    try:
        stages["loadfix"] = _loadfix_stage(images, outdir, quiet)
    except Exception as exc:
        stages["loadfix"] = _stage("failed", f"{type(exc).__name__}: {exc}")
    if (stages["loadfix"].get("status") == "skipped"
            and "loadfix" in str(stages["loadfix"].get("reason") or "")):
        notes.append(str(stages["loadfix"].get("reason")))

    # ------------------------------------------------------- assemble report
    for stage_name in STAGE_NAMES:
        stages.setdefault(stage_name, _stage("skipped", "未执行"))
    metrics = _build_metrics(stages, budget_seconds)
    if metrics.get("shell_detected"):
        notes.append(
            f"模拟统计: {metrics.get('insns')} 指令 / "
            f"{metrics.get('api_calls')} 接口调用 / "
            f"{metrics.get('exceptions')} 异常 / "
            f"{metrics.get('snapshot_count')} 快照 / "
            f"停止={metrics.get('stop_reason') or '-'}")
    if metrics.get("partial"):
        notes.append("最终结论: partial（部分恢复）——未虚报完整脱壳；"
                     "详见各阶段 reason")
    else:
        notes.append("最终结论: 各核心阶段均成功，脱壳镜像验证通过")

    # artifacts: merge everything the stages produced
    files: List[Dict[str, Any]] = []
    seen_paths = set()

    def add_file(path: str, kind: str = "") -> None:
        if not path or path in seen_paths or not os.path.exists(path):
            return
        seen_paths.add(path)
        files.append({"kind": kind or "file", "path": path,
                      "size": _safe_size(path)})

    if rep is not None:
        for item in _artifact_dicts(getattr(rep, "artifacts", None)):
            add_file(item["path"], item["kind"])
    for stage_name in ("snapshot", "dump", "loadfix"):
        for item in (stages.get(stage_name) or {}).get("artifacts") or []:
            add_file(item.get("path") or "", item.get("kind") or stage_name)
    for candidate in images:
        add_file(candidate, "rebuilt_image")
    for dump in dump_dirs:
        for stage_file in dump.get("stage_files") or []:
            add_file(os.path.join(dump["path"], stage_file), "vm_stage_dump")
        if dump.get("memory_dump"):
            add_file(dump["memory_dump"], "memory_dump")
    paths = _report_paths(outdir)
    extracted_dir = identify_extra.get("extracted_dir") or ""
    summary: Dict[str, Any] = {
        "target": target_abs,
        "outdir": outdir,
        "stages": stages,
        "metrics": metrics,
        "artifacts": {
            "report_json": paths["report_json"],
            "report_md": paths["report_md"],
            "summary_json": paths["summary_json"],
            "extracted_dir": extracted_dir,
            "dump_dir": primary_dump or "",
            "intermediate": os.path.join(outdir, "intermediate"),
            "files": files[:120],
        },
        "notes": [str(note)[:400] for note in notes if note],
        "elapsed": _secs(started),
    }
    summary = _json_safe(summary)

    try:
        _write_outputs(summary, rep)
    except Exception as exc:  # pragma: no cover - disk trouble
        summary["notes"].append(f"报告写入失败: {type(exc).__name__}: {exc}")
    _log(quiet, f"完成: {summary['elapsed']}s，报告 {paths['report_md']}")
    return summary
