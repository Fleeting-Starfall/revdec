"""Electron ``app.asar`` container backend.

Parses the asar archive format (a little-endian uint32 header size followed by
a pickled/JSON header describing a virtual file tree, then the concatenated
file data) and extracts every entry preserving its relative path.  Both the
classic format (JSON at offset 4) and the pickled format used by modern
Electron (header length + JSON length before the JSON) are supported, as is an
asar nested inside a zip archive.

The ``package.json`` found inside is parsed to report the application name,
version and main entry point.
"""
from __future__ import annotations

import json
import os
import struct
import zipfile
from typing import Any, Dict, Iterator, List, Optional, Tuple

from ..model import Report
from ..util import human_size
from .base import STAGE_CONTAINER, Backend, Context

MAX_FILES = 4000                       # extracted entries per container
MAX_ENTRY_BYTES = 200 * 1024 * 1024    # skip single files larger than this
MAX_ASAR_BYTES = 1024 * 1024 * 1024    # refuse to mmap absurd archives
MAX_HEADER_BYTES = 512 * 1024 * 1024   # sanity cap for the JSON header
MAX_UNPACKED = 1000


class AsarBackend(Backend):
    """Electron asar extractor backend."""

    name = "asar"
    stage = STAGE_CONTAINER
    priority = 20
    description = "Electron app.asar: header/tree parse, full extraction, package.json"

    # ------------------------------------------------------------------ support
    def supports(self, rep: Report) -> bool:
        if not os.path.isfile(rep.path):
            return False
        if rep.format == "asar":
            return True
        if rep.format == "zip":
            return _zip_has_asar(rep.path)
        # Modern Electron asar files start with the pickle marker (u32 == 4)
        # instead of a JSON header at offset 4, so triage may classify them as
        # "unknown".  Sniff the header bytes ourselves in that case.
        if rep.format in ("unknown", "asar"):
            return _looks_like_asar(rep.path)
        return False

    # ------------------------------------------------------------------- apply
    def apply(self, rep: Report, ctx: Context) -> None:
        try:
            self._apply(rep, ctx)
        except Exception as exc:  # never raise into the pipeline
            rep.error(self.name, f"{type(exc).__name__}: {exc}")

    # -------------------------------------------------------------------- work
    def _apply(self, rep: Report, ctx: Context) -> None:
        result: Dict[str, Any] = {}
        rep.tool_results["asar"] = result
        asar_path = rep.path
        archive_note = ""
        zip_unpacked = 0

        # ----------------------------------------------------- zip-wrapped asar
        if rep.format == "zip":
            asar_path = self._extract_asar_from_zip(rep, ctx, result)
            if not asar_path:
                rep.error(self.name, "zip does not contain a readable app.asar")
                return
            archive_note = f"app.asar extracted from {os.path.basename(rep.path)}"
            zip_unpacked = self._extract_zip_unpacked(rep, ctx, result)

        try:
            data = _read_asar(asar_path)
        except (OSError, ValueError) as exc:
            rep.error(self.name, f"asar read failed: {exc}")
            return
        if data is None:
            rep.error(self.name, "asar too large to parse")
            return
        header, data_offset, header_format = _parse_asar_header(data)
        if header is None:
            rep.error(self.name, "unrecognised asar header")
            return
        files_node = header.get("files")
        if not isinstance(files_node, dict):
            rep.error(self.name, "asar header has no file tree")
            return

        result.update({
            "archive": asar_path,
            "header_format": header_format,
            "header_bytes": data_offset,
            "data_bytes": len(data) - data_offset,
            "data_offset": data_offset,
            "note": archive_note,
        })
        # triage cannot recognise the modern pickled header; fix the report up
        if rep.format != "asar":
            rep.subformat = rep.subformat or header_format
            rep.format = "asar"

        # ------------------------------------------------------------- extract
        outroot = os.path.join(ctx.outdir, "asar")
        os.makedirs(outroot, exist_ok=True)
        extracted = 0
        # extraction cap scales with the budget profile (industrial apps can
        # contain 30k+ files; deep runs may want them all on disk)
        profile = getattr(ctx.opts, "profile", "balanced")
        max_files = {"fast": 1500, "balanced": 4000, "deep": 12000}.get(
            profile, MAX_FILES)
        failed = 0
        links: List[Dict[str, str]] = []
        unpacked: List[str] = []
        extracted_paths: Dict[str, str] = {}
        total_files = 0
        for kind, rel, node in _iter_nodes(files_node):
            if kind == "dir":
                continue
            total_files += 1
            if kind == "link":
                if len(links) < 200:
                    links.append({"path": rel, "target": node.get("link", "")})
                continue
            if kind != "file":
                if len(unpacked) < 500:
                    unpacked.append(rel)
                continue
            if extracted >= max_files:
                continue
            size = _int(node.get("size"))
            if size is None or size < 0 or size > MAX_ENTRY_BYTES:
                failed += 1
                continue
            offset = _int(node.get("offset"))
            if offset is None:
                failed += 1
                continue
            start = data_offset + offset
            if start < data_offset or start + size > len(data):
                failed += 1
                continue
            target = _safe_join(outroot, rel)
            if target is None:
                failed += 1
                continue
            try:
                os.makedirs(os.path.dirname(target) or outroot, exist_ok=True)
                with open(target, "wb") as fh:
                    fh.write(data[start:start + size])
            except OSError:
                failed += 1
                continue
            extracted += 1
            rel_norm = rel.replace("\\", "/")
            extracted_paths[rel_norm] = target
            detail = "executable" if node.get("executable") else ""
            rep.add_artifact("asar-file", target, self.name, detail)
            if size > 4 * 1024 * 1024:
                ctx.emit(f"asar: extracted {rel_norm} ({human_size(size)})")

        result.update({
            "files_total": total_files,
            "files_extracted": extracted,
            "files_failed": failed,
            "truncated": extracted >= max_files and total_files > extracted,
            "symlinks": links,
            "unpacked_entries": unpacked[:200],
            "unpacked_count": len(unpacked),
            "extracted_dir": outroot,
        })
        if zip_unpacked:
            result["zip_unpacked_extracted"] = zip_unpacked
        if links:
            rep.add_finding("info", f"{len(links)} asar symlinks",
                            ", ".join(x["path"] for x in links[:8]), self.name)

        # ------------------------------------------------ package.json summary
        self._package_summary(rep, ctx, result, extracted_paths, files_node)

        # ----------------------------------------------------------- findings
        pkg = result.get("package") or {}
        app_name = pkg.get("name") or ""
        app_version = pkg.get("version") or ""
        label = " ".join(x for x in (app_name, app_version) if x) or "unknown"
        rep.add_finding(
            "info", f"Electron app: {label}, {total_files} files",
            f"asar header {header_format}, data {human_size(result['data_bytes'])}, "
            f"{extracted} files extracted", self.name)
        if pkg.get("main"):
            rep.add_finding(
                "info", f"Electron main entry: {pkg['main']}",
                f"main entry size: {result.get('main_size', 0)} bytes", self.name)
        electron = str(pkg.get("electron") or "")
        if electron:
            result["electron_version"] = electron
            rep.add_finding("info", f"Electron runtime {electron}",
                            "declared in package.json dependencies", self.name)
        deps = list(pkg.get("dependencies") or [])
        if deps:
            result["dependencies"] = deps[:120]
            rep.add_finding("info", f"{len(deps)} runtime dependencies",
                            ", ".join(deps[:20]) + (" ..." if len(deps) > 20 else ""),
                            self.name)
        if failed:
            rep.add_finding("notice", "asar extraction gaps",
                            f"{failed} entries could not be extracted "
                            f"(out of bounds or too large)", self.name)

    # ---------------------------------------------------- zip-wrapped archive
    def _extract_asar_from_zip(self, rep: Report, ctx: Context,
                               result: Dict[str, Any]) -> Optional[str]:
        try:
            with zipfile.ZipFile(rep.path) as zf:
                candidates = [i for i in zf.infolist()
                              if i.filename.replace("\\", "/").lower()
                              .endswith("app.asar")]
                if not candidates:
                    return None
                info = candidates[0]
                if info.file_size > MAX_ASAR_BYTES:
                    result["zip_error"] = "app.asar too large"
                    return None
                payload = zf.read(info)
        except (zipfile.BadZipFile, OSError, KeyError) as exc:
            result["zip_error"] = f"{type(exc).__name__}: {exc}"
            return None
        target = os.path.join(ctx.outdir, "app.asar")
        try:
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "wb") as fh:
                fh.write(payload)
        except OSError as exc:
            rep.error(self.name, f"cannot save app.asar: {exc}")
            return None
        result["source_zip"] = rep.path
        rep.add_artifact("asar-archive", target, self.name,
                         f"extracted from {info.filename}")
        return target

    def _extract_zip_unpacked(self, rep: Report, ctx: Context,
                              result: Dict[str, Any]) -> int:
        """Copy ``app.asar.unpacked/`` members out of the wrapping zip."""
        outroot = os.path.join(ctx.outdir, "asar_unpacked")
        count = 0
        try:
            with zipfile.ZipFile(rep.path) as zf:
                for info in zf.infolist():
                    norm = info.filename.replace("\\", "/")
                    low = norm.lower()
                    if "/app.asar.unpacked/" not in "/" + low:
                        continue
                    if count >= MAX_UNPACKED or info.is_dir():
                        continue
                    if info.file_size > MAX_ENTRY_BYTES:
                        continue
                    rel = norm.split("app.asar.unpacked/", 1)[-1]
                    target = _safe_join(outroot, rel)
                    if target is None:
                        continue
                    try:
                        os.makedirs(os.path.dirname(target) or outroot,
                                    exist_ok=True)
                        with open(target, "wb") as fh:
                            fh.write(zf.read(info))
                    except (OSError, KeyError, zipfile.BadZipFile):
                        continue
                    count += 1
                    rep.add_artifact("asar-unpacked", target, self.name,
                                     norm)
        except (zipfile.BadZipFile, OSError) as exc:
            result["unpacked_error"] = f"{type(exc).__name__}: {exc}"
        return count

    # ------------------------------------------------------- package metadata
    def _package_summary(self, rep: Report, ctx: Context,
                         result: Dict[str, Any],
                         extracted_paths: Dict[str, str],
                         files_node: Dict[str, Any]) -> None:
        pkg_path = (extracted_paths.get("package.json")
                    or extracted_paths.get("./package.json"))
        if not pkg_path:
            # the tree may nest the app one directory down
            for rel, path in extracted_paths.items():
                if rel.endswith("package.json") and rel.count("/") <= 1:
                    pkg_path = path
                    break
        if not pkg_path:
            return
        try:
            with open(pkg_path, "r", encoding="utf-8", errors="replace") as fh:
                pkg = json.load(fh)
            if not isinstance(pkg, dict):
                return
        except (OSError, ValueError):
            return
        deps = pkg.get("dependencies")
        dev_deps = pkg.get("devDependencies")
        electron = ""
        for table in (deps, dev_deps):
            if isinstance(table, dict) and table.get("electron"):
                electron = str(table["electron"])
                break
        summary = {
            "name": pkg.get("name") or "",
            "version": pkg.get("version") or "",
            "main": pkg.get("main") or "",
            "description": (pkg.get("description") or "")[:300],
            "author": _stringify(pkg.get("author")),
            "homepage": pkg.get("homepage") or "",
            "electron": electron,
            "dependencies": list(deps.keys())[:120] if isinstance(deps, dict) else [],
            "devDependencies": (list(dev_deps.keys())[:120]
                                if isinstance(dev_deps, dict) else []),
        }
        result["package"] = summary
        result["package_json"] = pkg_path
        main_rel = (summary["main"] or "").replace("\\", "/").lstrip("./")
        if main_rel:
            for cand in (main_rel, main_rel + ".js", main_rel + ".mjs",
                         main_rel + ".cjs", main_rel + "/index.js"):
                path = extracted_paths.get(cand)
                if path:
                    try:
                        result["main_entry"] = cand
                        result["main_size"] = os.path.getsize(path)
                    except OSError:
                        pass
                    break


# --------------------------------------------------------------------- helpers
def _read_asar(path: str) -> Optional[bytes]:
    try:
        size = os.path.getsize(path)
    except OSError:
        return None
    if size > MAX_ASAR_BYTES:
        return None
    with open(path, "rb") as fh:
        return fh.read()


def _looks_like_asar(path: str) -> bool:
    """Cheap sniff for asar archives (classic JSON header or pickled header)."""
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            head = fh.read(24)
    except OSError:
        return False
    if size < 32 or len(head) < 16:
        return False
    for pos in (4, 8, 12, 16, 20):
        if pos + 1 >= len(head) or head[pos:pos + 1] != b"{":
            continue
        for field in (pos - 4, pos - 8, pos - 12, pos - 16, 0):
            if field < 0:
                continue
            value = struct.unpack_from("<I", head, field)[0]
            if 8 < value <= min(size, MAX_HEADER_BYTES) and pos + value <= size:
                return True
    return False


def _zip_has_asar(path: str) -> bool:
    try:
        with zipfile.ZipFile(path) as zf:
            return any(n.replace("\\", "/").lower().endswith("app.asar")
                       for n in zf.namelist())
    except (zipfile.BadZipFile, OSError):
        return False


def _parse_asar_header(data: bytes) -> Tuple[Optional[Dict[str, Any]], int, str]:
    """Return (header dict, data offset, format name) or (None, 0, '')."""
    size = len(data)
    if size < 8:
        return None, 0, ""
    starts: List[int] = []
    for pos in (4, 8, 12, 16, 20, 24):
        if pos < size and data[pos:pos + 1] == b"{":
            starts.append(pos)
    for start in starts:
        lengths: List[int] = []
        for field in (start - 4, start - 8, start - 12, start - 16, 0):
            if 0 <= field + 4 <= start:
                val = struct.unpack_from("<I", data, field)[0]
                if 4 < val <= MAX_HEADER_BYTES and start + val <= size:
                    lengths.append(val)
        for length in lengths:
            header = _try_json(data, start, length)
            if header is not None:
                fmt = _format_name(start)
                offset = start + length
                if fmt == "pickle":
                    # Modern Chromium Pickle header: the data region starts on
                    # a 4-byte boundary after the JSON body, not immediately
                    # after it (off-by-<4 bytes shift corrupts every file).
                    offset = (offset + 3) & ~3
                if _data_offset_plausible(data, header, offset):
                    return header, offset, fmt
        # last resort: scan braces for the exact JSON object
        length = _brace_end(data, start)
        if length:
            header = _try_json(data, start, length)
            if header is not None:
                fmt = _format_name(start)
                offset = start + length
                if fmt == "pickle":
                    offset = (offset + 3) & ~3
                if _data_offset_plausible(data, header, offset):
                    return header, offset, fmt
    return None, 0, ""


def _format_name(start: int) -> str:
    return "legacy" if start == 4 else "pickle"


def _try_json(data: bytes, start: int, length: int) -> Optional[Dict[str, Any]]:
    try:
        header = json.loads(data[start:start + length].decode("utf-8",
                                                             "replace"))
    except (ValueError, UnicodeDecodeError):
        return None
    if isinstance(header, dict) and isinstance(header.get("files"), dict):
        return header
    return None


def _data_offset_plausible(data: bytes, header: Dict[str, Any],
                           offset: int) -> bool:
    if not (0 < offset < len(data)):
        return False
    max_end = 0
    for kind, _rel, node in _iter_nodes(header["files"]):
        if kind != "file":
            continue
        off = _int(node.get("offset"))
        size = _int(node.get("size"))
        if off is None or size is None:
            continue
        if off + size > max_end:
            max_end = off + size
    return offset + max_end <= len(data)


def _brace_end(data: bytes, start: int) -> int:
    """Return the byte length of the JSON object starting at ``start``."""
    depth = 0
    in_str = False
    esc = False
    limit = min(len(data), start + MAX_HEADER_BYTES)
    for i in range(start, limit):
        b = data[i]
        if in_str:
            if esc:
                esc = False
            elif b == 0x5C:  # backslash
                esc = True
            elif b == 0x22:  # quote
                in_str = False
            continue
        if b == 0x22:
            in_str = True
        elif b == 0x7B:  # {
            depth += 1
        elif b == 0x7D:  # }
            depth -= 1
            if depth == 0:
                return i - start + 1
    return 0


def _iter_nodes(root: Dict[str, Any]) -> Iterator[Tuple[str, str, Dict[str, Any]]]:
    """Yield (kind, relative path, node) for every node in the asar tree.

    kind is one of ``dir``, ``file``, ``link``, ``unpacked``.
    """
    stack: List[Tuple[Dict[str, Any], str]] = [(root, "")]
    while stack:
        node, prefix = stack.pop()
        for name, child in node.items():
            rel = f"{prefix}/{name}" if prefix else name
            if not isinstance(child, dict):
                continue
            if "files" in child and isinstance(child["files"], dict):
                stack.append((child["files"], rel))
                yield ("dir", rel, child)
                continue
            if "link" in child:
                yield ("link", rel, child)
            elif child.get("unpacked"):
                yield ("unpacked", rel, child)
            elif "size" in child or "offset" in child:
                yield ("file", rel, child)
            else:
                yield ("unpacked", rel, child)


def _safe_join(root: str, rel: str) -> Optional[str]:
    rel = rel.replace("\\", "/").lstrip("/")
    parts = [p for p in rel.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        return None
    target = os.path.join(root, *parts)
    root_abs = os.path.abspath(root)
    if not os.path.abspath(target).startswith(root_abs + os.sep):
        return None
    return target


def _int(value: Any) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _stringify(value: Any) -> str:
    if isinstance(value, dict):
        return str(value.get("name") or "")
    return str(value or "")[:200]


BACKENDS = [AsarBackend]
