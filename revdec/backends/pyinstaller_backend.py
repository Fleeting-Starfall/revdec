"""PyInstaller CArchive container backend.

PyInstaller freezes a Python program into a bootloader executable with a
``CArchive`` appended: a table of contents + zlib-compressed data blobs and an
88-byte cookie near the end of the file (the "MEI\\x0c\\x0b\\x0a\\x0b\\x0e"
magic).  This backend locates and validates that cookie (tolerating a code
signature appended after it on macOS), walks the TOC, extracts the embedded
``.pyc`` modules (plus the ``PYZ`` archive and bundled data/binaries) and turns
them back into Python source with ``pycdas`` + ``pycdc``.

The parser is deliberately defensive: malformed sizes/offsets stop the walk
instead of raising.
"""
from __future__ import annotations

import marshal
import os
import re
import struct
import zlib
from typing import Any, Dict, List, Optional, Tuple

from ..model import Report
from ..util import decode, human_size, safe_name
from .base import STAGE_CONTAINER, Backend, Context

MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
COOKIE_SIZE = 88

# compression flags in the TOC
PYZ_MODULE_TYPES = ("s", "m", "M")
KNOWN_TYPES = set("smMzxbdon")

MAX_ENTRY_BYTES = 200 * 1024 * 1024
MAX_FILES = 400
MAX_DECOMPILE = 30
MAX_PYZ_DECOMPILE = 25
MAX_DISASM = 5
PYC_HEADER = 16

# pyc magic numbers (4-byte little-endian magic word) for known CPython releases
PYC_MAGIC_BY_PYVER: Dict[int, bytes] = {
    27: b"\x03\xf3\r\n",
    35: b"\x17\x0d\r\n",
    36: b"\x33\r\r\n",
    37: b"\x42\r\r\n",
    38: b"\x55\r\r\n",
    39: b"\x61\r\r\n",
    310: b"\x6f\r\r\n",
    311: b"\xa7\r\r\n",
    312: b"\xcb\r\r\n",
    313: b"\xf3\r\r\n",
}
PYC_MAGIC_SET = set(PYC_MAGIC_BY_PYVER.values())
FALLBACK_MAGICS = (b"\xcb\r\r\n", b"\xa7\r\r\n", b"\x6f\r\r\n",
                   b"\x61\r\r\n", b"\x55\r\r\n")
PYINSTALLER_VERSION_RE = re.compile(rb"PyInstaller:\s*([0-9][0-9A-Za-z.\-]+)")


class PyInstallerBackend(Backend):
    """PyInstaller onefile CArchive extractor + pyc decompiler."""

    name = "pyinstaller"
    stage = STAGE_CONTAINER
    priority = 15
    description = ("PyInstaller CArchive: TOC parse, pyc/PYZ extraction, "
                   "pycdc decompilation")

    # ------------------------------------------------------------------ support
    def supports(self, rep: Report) -> bool:
        if not os.path.isfile(rep.path):
            return False
        if rep.format == "bundle":
            return False
        tri = rep.tool_results.get("triage") or {}
        extra = tri.get("extra") or {}
        if extra.get("pyinstaller"):
            return True
        if "PyInstaller" in rep.packed:
            return True
        return _has_magic(rep.path)

    # ------------------------------------------------------------------- apply
    def apply(self, rep: Report, ctx: Context) -> None:
        try:
            self._apply(rep, ctx)
        except Exception as exc:  # never raise into the pipeline
            rep.error(self.name, f"{type(exc).__name__}: {exc}")

    # --------------------------------------------------------------------- run
    def _apply(self, rep: Report, ctx: Context) -> None:
        result: Dict[str, Any] = {}
        rep.tool_results["pyinstaller"] = result
        try:
            size = os.path.getsize(rep.path)
        except OSError as exc:
            rep.error(self.name, f"stat failed: {exc}")
            return
        if size > MAX_ENTRY_BYTES:
            rep.error(self.name, f"file too large to parse ({human_size(size)})")
            return
        try:
            with open(rep.path, "rb") as fh:
                data = fh.read()
        except OSError as exc:
            rep.error(self.name, f"read failed: {exc}")
            return

        archive = _parse_archive(data)
        if archive is None:
            result["error"] = "no valid PyInstaller CArchive cookie found"
            rep.error(self.name, result["error"])
            rep.add_finding("notice", "PyInstaller marker without archive",
                            "the magic string is present but the CArchive "
                            "cookie/TOC could not be parsed", self.name)
            return

        data_start = archive["data_start"]
        entries = archive["entries"]
        pyver = archive["pyver"]
        result.update({
            "cookie": {
                "package_length": archive["package_length"],
                "toc_offset": archive["toc_offset"],
                "toc_length": archive["toc_length"],
                "pyver": pyver,
                "python": _pyver_string(pyver),
                "pylibname": archive["pylibname"],
                "cookie_end": archive["cookie_end"],
                "trailing_bytes": archive["trailing"],
            },
            "data_start": data_start,
            "entries": len(entries),
            "types": _count_types(entries),
        })
        version = _pyinstaller_version(data)
        if version:
            result["pyinstaller_version"] = version

        # ------------------------------------------------------------ layout
        pyc_dir = os.path.join(ctx.outdir, "pyinstaller", "pyc")
        dec_dir = os.path.join(ctx.outdir, "pyinstaller", "decompiled")
        bin_dir = os.path.join(ctx.outdir, "pyinstaller", "bin")
        data_dir = os.path.join(ctx.outdir, "pyinstaller", "data")
        for path in (pyc_dir, dec_dir, bin_dir, data_dir):
            os.makedirs(path, exist_ok=True)
        result["decompiled_dir"] = dec_dir

        decompile_candidates: List[Tuple[str, str, bytes]] = []
        pyz_modules_decompiled = 0
        names: List[str] = []
        options: List[str] = []
        binaries = 0
        data_files = 0

        for entry in entries:
            typ = entry["type"]
            name = entry["name"]
            if typ == "n":
                if len(names) < 100:
                    names.append(name)
                continue
            if typ == "o":
                if len(options) < 100:
                    options.append(name)
                continue
            payload = _entry_payload(data, data_start, entry)
            if payload is None:
                continue
            if typ in PYZ_MODULE_TYPES:
                blob = _pyc_blob(payload, pyver)
                module = _module_label(name, typ, pyver)
                if blob is not None and len(decompile_candidates) < MAX_DECOMPILE:
                    decompile_candidates.append(
                        ("pyc", module, blob, len(payload)))
                continue
            if typ == "z":
                self._handle_pyz(rep, ctx, result, payload, pyver, pyc_dir,
                                 decompile_candidates)
                continue
            if typ == "b":
                if binaries >= MAX_FILES or len(payload) > MAX_ENTRY_BYTES:
                    continue
                target = _write(bin_dir, name, payload)
                if target:
                    binaries += 1
                    rep.add_artifact("pyinstaller-binary", target, self.name,
                                     name)
                continue
            if typ in ("x", "d"):
                if data_files >= MAX_FILES or len(payload) > MAX_ENTRY_BYTES:
                    continue
                target = _write(data_dir, name, payload)
                if target:
                    data_files += 1
                    rep.add_artifact("pyinstaller-data", target, self.name,
                                     name)
                    self._inspect_data(rep, result, name, target, payload)
                continue
            # unknown types: keep the bytes out of the way but do not fail
            if len(payload) <= 8 * 1024 * 1024:
                _write(os.path.join(ctx.outdir, "pyinstaller", "other"),
                       name or typ, payload)

        result["binaries"] = binaries
        result["data_files"] = data_files
        result["names"] = names
        result["options"] = options

        # -------------------------------------------------------- decompile
        strict = [(kind, module, blob, len_)
                  for kind, module, blob, len_ in decompile_candidates]
        self._decompile(rep, ctx, result, strict, pyc_dir, dec_dir)

        # --------------------------------------------------------- findings
        pyc_count = result["types"].get("s", 0) + result["types"].get("m", 0) \
            + result["types"].get("M", 0)
        decompiled = result.get("decompiled", 0)
        pystr = _pyver_string(pyver) or f"pyver {pyver}"
        detail = (f"{pyc_count} .pyc modules, {decompiled} decompiled to Python "
                  f"source, {binaries} binaries, {data_files} data files")
        if version:
            detail += f" (PyInstaller {version})"
        rep.add_finding("info", f"PyInstaller {pystr} bundle: "
                                f"{len(entries)} entries", detail, self.name)
        if archive["trailing"]:
            rep.add_finding(
                "info", f"{archive['trailing']} bytes after CArchive cookie",
                "code signature or overlay appended after the archive",
                self.name)
        if pyc_count and decompiled == 0:
            rep.add_finding("notice", "no Python source decompiled",
                            "pycdc/pycdas unavailable or the embedded .pyc "
                            "files are from an unsupported Python version",
                            self.name)

    # ---------------------------------------------------------------- helpers
    def _handle_pyz(self, rep: Report, ctx: Context, result: Dict[str, Any],
                    payload: bytes, pyver: int, pyc_dir: str,
                    candidates: List[Tuple[str, str, bytes]]) -> None:
        target = os.path.join(ctx.outdir, "pyinstaller", "PYZ.pyz")
        try:
            with open(target, "wb") as fh:
                fh.write(payload)
        except OSError:
            return
        rep.add_artifact("pyinstaller-pyz", target, self.name,
                         f"{len(payload)} bytes")
        modules = _parse_pyz(payload)
        block: Dict[str, Any] = {"size": len(payload), "entries": 0}
        result["pyz"] = block
        if not modules:
            block["error"] = "PYZ table of contents not parsable"
            return
        block["entries"] = len(modules)
        block["modules"] = [name for name, _t, _p, _l in modules][:80]
        names_path = ctx.save_text("pyinstaller_pyz_modules.txt",
                                   "\n".join(m[0] for m in modules))
        rep.add_artifact("pyinstaller-pyz-modules", names_path, self.name,
                         f"{len(modules)} modules")
        extracted = 0
        for name, typ, pos, length in modules:
            if len(candidates) >= MAX_DECOMPILE:
                break
            if typ not in (0, 1):
                continue
            if pos < 0 or length <= 0 or pos + 1 > len(payload):
                continue
            seg = payload[pos:pos + length]
            raw = _inflate(seg)
            if raw is None:
                continue
            if not _looks_marshalled(raw):
                continue
            blob = _pyc_blob(raw, pyver)
            if blob is None:
                continue
            candidates.append(("pyz", name.replace(".", "/"), blob, len(raw)))
            extracted += 1
            if extracted >= MAX_PYZ_DECOMPILE:
                break
        block["modules_ready_for_decompile"] = extracted

    def _inspect_data(self, rep: Report, result: Dict[str, Any], name: str,
                      target: str, payload: bytes) -> None:
        low = name.lower()
        if low.endswith("base_library.zip"):
            info: Dict[str, Any] = {"size": len(payload)}
            try:
                import zipfile
                with zipfile.ZipFile(target) as zf:
                    members = zf.namelist()
                info["members"] = len(members)
                info["sample"] = members[:20]
            except Exception:
                pass
            result["base_library_zip"] = info
            if info.get("members"):
                rep.add_finding("info", "base_library.zip extracted",
                                f"{info['members']} stdlib .pyc modules",
                                self.name)
        elif low.endswith("info.plist"):
            result.setdefault("data_notes", []).append(name)

    def _decompile(self, rep: Report, ctx: Context, result: Dict[str, Any],
                   candidates: List[Tuple[str, str, bytes, int]],
                   pyc_dir: str, dec_dir: str) -> None:
        result.update({"pyc_extracted": 0, "decompiled": 0,
                       "decompile_attempts": 0, "decompiled_files": []})
        if not candidates:
            return
        pycdc = ctx.tc.get("pycdc") if ctx.tc.has("pycdc") else None
        pycdas = ctx.tc.get("pycdas") if ctx.tc.has("pycdas") else None
        timeout = min(max(float(ctx.opts.timeout) / 8.0, 5.0), 30.0)
        disassembled = 0
        attempts = 0
        for kind, module, blob, raw_len in candidates:
            if attempts >= MAX_DECOMPILE:
                break
            attempts += 1
            label = safe_name(module.replace("/", "_"), 90)
            pyc_path = os.path.join(pyc_dir, f"{kind}__{label}.pyc")
            try:
                with open(pyc_path, "wb") as fh:
                    fh.write(blob)
            except OSError:
                continue
            result["pyc_extracted"] += 1
            rep.add_artifact("pyinstaller-pyc", pyc_path, self.name,
                             f"{kind}:{module} ({raw_len} bytes)")
            source: Optional[str] = None
            if pycdc is not None:
                res = pycdc.run(pyc_path, timeout=timeout)
                text = decode(res.stdout)
                if text.strip() and _looks_like_source(text):
                    source = text
            if source is None and pycdas is not None and disassembled < MAX_DISASM:
                res = pycdas.run(pyc_path, timeout=timeout)
                text = decode(res.stdout) + decode(res.stderr)
                if text.strip():
                    path = os.path.join(dec_dir, f"{kind}__{label}.disasm.txt")
                    try:
                        os.makedirs(os.path.dirname(path), exist_ok=True)
                        with open(path, "w", encoding="utf-8",
                                  errors="replace") as fh:
                            fh.write(text)
                        rep.add_artifact("pyinstaller-disasm", path, self.name,
                                         module)
                        disassembled += 1
                    except OSError:
                        pass
            if source is None:
                continue
            path = os.path.join(dec_dir, f"{kind}__{label}.py")
            try:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8", errors="replace") as fh:
                    fh.write(source)
            except OSError:
                continue
            result["decompiled"] += 1
            if len(result["decompiled_files"]) < 20:
                result["decompiled_files"].append(
                    {"module": module, "source": path})
            rep.add_artifact("pyinstaller-decompiled", path, self.name, module)
        result["decompile_attempts"] = attempts
        result["disassembled"] = disassembled


# --------------------------------------------------------------------- parsing
def _has_magic(path: str) -> bool:
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            head = fh.read(min(size, 1 << 20))
            if MAGIC in head:
                return True
            if size > (1 << 20):
                fh.seek(max(0, size - (1 << 20)))
                return MAGIC in fh.read()
    except OSError:
        return False
    return False


def _parse_archive(data: bytes) -> Optional[Dict[str, Any]]:
    positions: List[int] = []
    idx = data.rfind(MAGIC)
    while idx >= 0 and len(positions) < 32:
        positions.append(idx)
        idx = data.rfind(MAGIC, 0, idx)
    for pos in positions:
        if pos + COOKIE_SIZE > len(data):
            continue
        cookie = data[pos:pos + COOKIE_SIZE]
        try:
            package_length, toc_off, toc_len, pyver = struct.unpack(
                "!IIII", cookie[8:24])
        except struct.error:
            continue
        pylib = cookie[24:88].rstrip(b"\x00")
        if not _printable(pylib):
            continue
        if not (0 < package_length <= pos + COOKIE_SIZE):
            continue
        if not (10 < pyver < 400):
            continue
        if not (0 < toc_len <= 64 * 1024 * 1024):
            continue
        cookie_end = pos + COOKIE_SIZE
        starts = [cookie_end - package_length]
        if len(data) - package_length not in starts:
            starts.append(len(data) - package_length)
        for data_start in starts:
            if not (0 <= data_start <= cookie_end):
                continue
            for toc_start in (data_start + toc_off, toc_off):
                entries = _parse_toc(data, toc_start, toc_len, data_start,
                                     package_length)
                if entries:
                    return {
                        "package_length": package_length,
                        "toc_offset": toc_off,
                        "toc_length": toc_len,
                        "pyver": pyver,
                        "pylibname": pylib.decode("utf-8", "replace"),
                        "cookie_end": cookie_end,
                        "data_start": data_start,
                        "entries": entries,
                        "trailing": len(data) - cookie_end,
                    }
    return None


def _parse_toc(data: bytes, start: int, length: int,
               data_start: int,
               data_region: int) -> Optional[List[Dict[str, Any]]]:
    if start < 0 or length <= 0 or start + length > len(data):
        return None
    end = start + length
    pos = start
    entries: List[Dict[str, Any]] = []
    while pos + 18 <= end:
        entrylen, off, clen, ulen = struct.unpack_from("!IIII", data, pos)
        flag = data[pos + 16]
        typ = chr(data[pos + 17])
        if entrylen < 18 or entrylen > 4096 or pos + entrylen > end:
            return None
        raw_name = data[pos + 18:pos + entrylen].rstrip(b"\x00")
        if not raw_name or not _printable(raw_name):
            return None
        if typ not in KNOWN_TYPES:
            return None
        if off > data_region or clen > MAX_ENTRY_BYTES * 4:
            return None
        if off + clen > data_region + length:
            return None
        entries.append({
            "type": typ,
            "name": raw_name.decode("utf-8", "replace"),
            "offset": off,
            "compressed_length": clen,
            "uncompressed_length": ulen,
            "flag": flag,
        })
        pos += entrylen
    if not entries:
        return None
    if end - pos >= 18:
        return None
    return entries


def _entry_payload(data: bytes, data_start: int,
                   entry: Dict[str, Any]) -> Optional[bytes]:
    clen = entry["compressed_length"]
    if clen <= 0:
        return b""
    start = data_start + entry["offset"]
    if start < 0 or start + clen > len(data):
        return None
    raw = data[start:start + clen]
    if entry["flag"] & 1:
        inflated = _inflate(raw)
        return inflated if inflated is not None else raw
    if len(raw) > 2 and raw[0] == 0x78:  # compressed despite the flag
        inflated = _inflate(raw)
        if inflated is not None:
            return inflated
    return raw


def _inflate(raw: bytes) -> Optional[bytes]:
    try:
        return zlib.decompress(raw)
    except zlib.error:
        return None


def _parse_pyz(payload: bytes) -> Optional[List[Tuple[str, int, int, int]]]:
    if not payload.startswith(b"PYZ\x00") or len(payload) < 16:
        return None
    try:
        toc_offset = struct.unpack("!I", payload[8:12])[0]
    except struct.error:
        return None
    if not (0 < toc_offset < len(payload)):
        return None
    try:
        toc = marshal.loads(payload[toc_offset:])
    except (ValueError, EOFError, TypeError):
        return None
    if not isinstance(toc, (list, tuple)):
        return None
    modules: List[Tuple[str, int, int, int]] = []
    for item in toc:
        try:
            name, meta = item
            typ, pos, length = meta
            modules.append((str(name), int(typ), int(pos), int(length)))
        except (TypeError, ValueError):
            continue
    return modules or None


def _pyc_blob(payload: bytes, pyver: int) -> Optional[bytes]:
    if len(payload) >= 4 and payload[:4] in PYC_MAGIC_SET:
        return payload
    if payload[:1] in (b"\xe3", b"\x63"):  # raw marshalled code object
        magic = PYC_MAGIC_BY_PYVER.get(pyver) or PYC_MAGIC_BY_PYVER[312]
        return magic + b"\x00" * (PYC_HEADER - 4) + payload
    return None


def _looks_marshalled(raw: bytes) -> bool:
    return raw[:1] in (b"\xe3", b"\x63")


def _count_types(entries: List[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for entry in entries:
        counts[entry["type"]] = counts.get(entry["type"], 0) + 1
    return counts


def _module_label(name: str, typ: str, pyver: int) -> str:
    prefix = {"s": "module", "m": "pymodule", "M": "pymodule"}.get(typ, typ)
    return f"{prefix}__{name}"


def _pyver_string(pyver: int) -> str:
    if 20 <= pyver < 100:  # 2.x stored as e.g. 27
        return f"2.{pyver % 10}"
    if 100 <= pyver < 400:
        major, minor = divmod(pyver, 100)
        return f"{major}.{minor}"
    return ""


def _pyinstaller_version(data: bytes) -> str:
    match = PYINSTALLER_VERSION_RE.search(data[:8 << 20])
    if match:
        try:
            return match.group(1).decode("ascii", "replace")
        except Exception:
            return ""
    return ""


def _printable(raw: bytes) -> bool:
    if not raw:
        return False
    return all(0x20 <= b < 0x7F or b in (0x09, 0x0A, 0x0D) for b in raw)


def _write(base_dir: str, rel: str, payload: bytes) -> Optional[str]:
    rel = rel.replace("\\", "/").lstrip("/")
    parts = [p for p in rel.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        parts = [safe_name(rel or "blob", 100)]
    target = os.path.join(base_dir, *parts)
    base_abs = os.path.abspath(base_dir)
    if not os.path.abspath(target).startswith(base_abs + os.sep):
        return None
    try:
        os.makedirs(os.path.dirname(target) or base_dir, exist_ok=True)
        with open(target, "wb") as fh:
            fh.write(payload)
    except OSError:
        return None
    return target


def _looks_like_source(text: str) -> bool:
    """Reject pycdc error noise masquerading as decompiled output."""
    head = text[:400]
    if not head.strip():
        return False
    lowered = head.lower()
    for marker in ("bad magic", "unsupported", "error:", "traceback",
                   "can't", "cannot", "failed"):
        if marker in lowered:
            # pycdc puts the warning as a comment; real source usually follows
            body = "\n".join(line for line in text.splitlines()
                             if not line.lstrip().startswith("#"))
            if body.strip():
                return True
            return False
    return True


BACKENDS = [PyInstallerBackend]
