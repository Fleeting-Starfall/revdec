"""Snapshot / memory-dump analysis backend (stage ``analysis``).

When forced unpacking of a commercial protector (Themida, VMProtect, ...)
fails, the unpacker writes raw artifacts to ``intermediate/...``: the dumped
image, a memory map, write ranges, the fake-API table and - when staged
snapshots were enabled - several multi-hundred-MB stage dumps.

This backend turns such a directory into intelligence *offline* (no emulator
re-run): per-snapshot entropy / written-page / entropy-drop tables, decrypted
region detection, readable strings, MZ/PE header carving, import candidates and
a candidate rebuilt PE that the pipeline then analyses recursively.

It is intentionally conservative: only directories carrying dump metadata
(``memory_map.json`` / ``stage_dumps.json``) are handled, priority 12 keeps it
after the generic strings backend, and ``apply`` never raises.
"""
from __future__ import annotations

import hashlib
import os
import time
from typing import Any, Dict, List, Optional

from ..model import Report
from ..util import human_size
from .base import STAGE_ANALYSIS, Backend, Context


class SnapshotBackend(Backend):
    name = "snapshot"
    stage = STAGE_ANALYSIS
    priority = 12
    description = ("offline unpacker snapshot analysis: staged-dump diff, "
                   "decrypted-region detection, candidate PE rebuild and "
                   "import recovery")

    # ----------------------------------------------------------- capability
    def supports(self, rep: Report) -> bool:
        path = rep.path
        if not path or not os.path.isdir(path):
            return False
        for marker in ("memory_map.json", "stage_dumps.json"):
            if os.path.isfile(os.path.join(path, marker)):
                return True
        return False

    def available(self) -> bool:
        return True

    # ----------------------------------------------------------------- work
    def apply(self, rep: Report, ctx: Context) -> None:
        started = time.time()
        try:
            self._apply(rep, ctx, started)
        except Exception as exc:  # never let snapshot analysis kill the pipeline
            info = rep.tool_results.setdefault("snapshot_analysis", {})
            info["error"] = f"{type(exc).__name__}: {exc}"
            info["elapsed"] = round(time.time() - started, 3)
            rep.error(self.name, f"{type(exc).__name__}: {exc}")
            rep.add_finding("notice", "快照/内存转储分析失败",
                            f"{type(exc).__name__}: {exc}", self.name)

    # ------------------------------------------------------------- internals
    def _apply(self, rep: Report, ctx: Context, started: float) -> None:
        from ..snapshot import analyze_dump_dir, rebuild_from_dir

        # this backend only makes sense for dump directories
        rep.format = "dump"
        ctx.emit(f"snapshot: analysing dump directory {os.path.basename(rep.path)}")

        analysis_dir = ctx.workdir("snapshot-analysis")
        info = analyze_dump_dir(rep.path, outdir=analysis_dir)
        rep.tool_results["snapshot_analysis"] = info
        if not rep.subformat:
            rep.subformat = {"staged": "unpack_snapshot",
                             "memory-dump": "memory_dump",
                             "single-dump": "single_dump"}.get(
                info.get("kind") or "", "unpack_snapshot")
        if not rep.arch and info.get("arch"):
            rep.arch = info["arch"]
        if not rep.bits and info.get("bits"):
            rep.bits = int(info["bits"])
        if not rep.machine and info.get("machine"):
            rep.machine = str(info["machine"])
        if rep.image_base is None and info.get("image_base"):
            try:
                rep.image_base = int(str(info["image_base"]), 0)
            except (TypeError, ValueError):
                pass
        if not rep.entrypoint and info.get("entrypoint"):
            try:
                rep.entrypoint = int(str(info["entrypoint"]), 0)
            except (TypeError, ValueError):
                pass

        for item in info.get("artifacts") or []:
            self._register_artifact(rep, ctx, item)
        self._add_findings(rep, info)

        # ---------------- candidate image rebuild + recursive analysis -----
        rebuild_dir = ctx.workdir("snapshot-rebuild")
        rebuilt: Dict[str, Any] = {}
        try:
            rebuilt = rebuild_from_dir(rep.path, rebuild_dir)
        except Exception as exc:
            rebuilt = {"ok": False,
                       "reason": f"{type(exc).__name__}: {exc}",
                       "artifacts": []}
            rep.error(self.name, f"snapshot rebuild failed: {exc}")
        info["rebuild"] = {k: v for k, v in rebuilt.items()
                           if k not in ("artifacts",)}
        for item in rebuilt.get("artifacts") or []:
            self._register_artifact(rep, ctx, item)
        child: Optional[Report] = None
        if rebuilt.get("ok") and rebuilt.get("path"):
            validation = rebuilt.get("validation") or {}
            ctx.emit(
                f"snapshot: rebuilt candidate from "
                f"'{rebuilt.get('best_snapshot', {}).get('name', '?')}' -> "
                f"{os.path.basename(rebuilt['path'])} "
                f"({human_size(rebuilt.get('size') or 0)}, "
                f"{validation.get('sections')} sections, pefile ok)")
            rep.add_finding(
                "warn" if rebuilt.get("partial") else "notice",
                f"快照候选镜像重建: {'(partial) ' if rebuilt.get('partial') else ''}"
                f"pefile 可解析, {validation.get('sections')} 个段, "
                f"入口 {rebuilt.get('entry_va')}",
                f"mode={rebuilt.get('mode')}; entry_source="
                f"{(rebuilt.get('entry') or {}).get('source')}; "
                f"imports={rebuilt.get('imports_recovered')}; "
                f"roundtrip={rebuilt.get('roundtrip', {}).get('sections_ok')}"
                f"/{rebuilt.get('roundtrip', {}).get('sections_checked')} 段一致; "
                f"reason={rebuilt.get('reason', '')[:400]}",
                self.name)
            if rebuilt.get("carved"):
                rep.add_finding(
                    "notice", f"内嵌 PE 雕刻: {len(rebuilt['carved'])} 个",
                    ", ".join(f"{c.get('va')}({c.get('size')}B)"
                              for c in rebuilt["carved"][:6]), self.name)
            # 容器阶段的转储导入可能已经重建并分析过同一镜像：若内容一致就
            # 复用其子报告，避免对同一 13MB 镜像重复跑一遍反汇编。
            child = self._reuse_existing_child(rep, rebuilt["path"], info)
            if child is None:
                child = self._analyze_rebuilt(rep, ctx, rebuilt["path"], info)
        else:
            rep.add_finding(
                "warn", "快照候选镜像重建失败",
                str(rebuilt.get("reason") or "unknown reason")[:600], self.name)
        if child is not None:
            info["child"] = {
                "path": child.path,
                "format": child.format,
                "functions": len(child.functions),
                "decompiled": sum(1 for f in child.functions if f.decompiled),
                "imports": len(child.imports),
            }
        info["elapsed_total"] = round(time.time() - started, 3)
        info["backend"] = self.name
        ctx.emit(f"snapshot: done partial={info.get('partial')} "
                 f"rebuild={'ok' if rebuilt.get('ok') else 'no'} "
                 f"in {time.time() - started:.1f}s")

    # ------------------------------------------------------------- helpers
    @staticmethod
    def _register_artifact(rep: Report, ctx: Context,
                           item: Dict[str, Any]) -> None:
        path = item.get("path") or ""
        if not path or not os.path.isfile(path):
            return
        rep.add_artifact(item.get("kind") or "snapshot_artifact", path,
                         "snapshot", str(item.get("detail") or "")[:300])
        ctx.artifacts.append(path)

    def _add_findings(self, rep: Report, info: Dict[str, Any]) -> None:
        snapshots = info.get("snapshots") or []
        best = info.get("best") or {}
        strings = info.get("strings") or {}
        imports = info.get("imports") or {}
        regions = info.get("decrypted_regions") or []
        encrypted = info.get("encrypted_sections") or []
        embedded = info.get("embedded") or []

        if not snapshots:
            rep.add_finding("warn", "快照目录无可读快照",
                            str(info.get("summary") or ""), self.name)
            return
        rep.add_finding(
            "notice",
            f"脱壳快照分析: {len(snapshots)} 份快照/转储, 最佳 "
            f"'{best.get('name')}' (熵 {best.get('entropy')})",
            f"已写入页 {best.get('written_pages')}, 写入区熵 "
            f"{best.get('written_entropy')}, 相对磁盘镜像新增 "
            f"{best.get('new_bytes_vs_disk')} 字节, "
            f"解密区域 {len(regions)} 处, 可读串 "
            f"{strings.get('ascii_count')}(ASCII)/{strings.get('utf16_count')}"
            f"(UTF-16), 导入候选 {imports.get('recovered_count')}, "
            f"新 MZ/PE 头 {best.get('new_pe_headers')} | partial=True",
            self.name)
        if regions:
            top = [dict(r) for r in regions if r.get("class") in
                   ("plaintext", "decrypted-section", "code",
                    "runtime-filled-section")]
            for item in top[:4]:
                samples = ", ".join(item.get("sample_strings") or [])[:200]
                rep.add_finding(
                    "info",
                    f"解密区域: {item.get('class')} "
                    f"{human_size(item.get('size') or 0)} "
                    f"@ {item.get('va')} ({item.get('section') or '?'})",
                    f"entropy {item.get('entropy')}, confidence "
                    f"{item.get('confidence')}, strings "
                    f"{item.get('strings')}, prologues "
                    f"{item.get('prologues')}"
                    + (f"; sample: {samples}" if samples else ""),
                    self.name)
        if encrypted:
            rep.add_finding(
                "warn", "仍有高熵/加密段（partial）",
                ", ".join(encrypted[:8]) +
                "; 说明只恢复了外层/解密后的 VM 载荷，原始受保护代码没有恢复",
                self.name)
        if imports.get("recovered_count"):
            src_notes = imports.get("notes") or []
            rep.add_finding(
                "notice", f"导入候选恢复: {imports['recovered_count']} 条"
                f"（{len(imports.get('modules_found') or [])} 个模块）",
                ("; ".join(src_notes[:2]) or "") +
                "; 来源: emulator fake-API 表 / 内存导入描述符 / hint-name 匹配，"
                "置信度已标注",
                self.name)
        if embedded:
            rep.add_finding("info", f"内嵌 PE: {len(embedded)} 个",
                            ", ".join(str(e.get("va")) for e in embedded[:6]),
                            self.name)

    @staticmethod
    def _sha256(path: str) -> str:
        try:
            digest = hashlib.sha256()
            with open(path, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    digest.update(chunk)
            return digest.hexdigest()
        except OSError:
            return ""

    def _reuse_existing_child(self, rep: Report, path: str,
                              info: Dict[str, Any]) -> Optional[Report]:
        """复用 dump_import 已分析过的同内容重建镜像。"""
        try:
            existing = rep.tool_results.get("dump_import") or {}
            other = existing.get("rebuilt_path") if isinstance(existing, dict) else ""
            if not other or not os.path.isfile(other) or not os.path.isfile(path):
                return None
            if os.path.getsize(other) != os.path.getsize(path):
                return None
            if self._sha256(other) != self._sha256(path):
                return None
            for child in rep.children:
                if os.path.abspath(child.path) == os.path.abspath(other):
                    info["reused_child"] = child.path
                    return child
        except Exception:
            return None
        return None

    def _analyze_rebuilt(self, rep: Report, ctx: Context, path: str,
                         info: Dict[str, Any]) -> Optional[Report]:
        """Run the regular pipeline on the rebuilt candidate image."""
        saved_force = bool(getattr(ctx.opts, "force_unpack", False))
        saved_trace = bool(getattr(ctx.opts, "vm_trace", False))
        ctx.opts.force_unpack = False
        ctx.opts.vm_trace = False
        child: Optional[Report] = None
        try:
            child = ctx.analyze_child(path)
        except Exception as exc:
            rep.error(self.name, f"rebuilt-image child analysis failed: "
                                 f"{type(exc).__name__}: {exc}")
        finally:
            ctx.opts.force_unpack = saved_force
            ctx.opts.vm_trace = saved_trace
        if child is not None:
            rep.children.append(child)
            ctx.emit(f"snapshot: child analysis: format={child.format} "
                     f"functions={len(child.functions)} "
                     f"imports={len(child.imports)}")
        return child


BACKENDS: List[type] = [SnapshotBackend]
