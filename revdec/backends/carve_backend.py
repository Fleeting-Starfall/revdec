"""Embedded-payload carving backend (stage ``analysis``).

Malware and droppers routinely hide a second executable inside their own
file: an overlay appended to a legitimate PE, a dropped DLL stored as data, a
PyInstaller/NSIS payload, a ZIP inside a resource, or a Mach-O inside a fat
blob.  This backend scans the raw bytes for those payloads, validates the
headers rigorously (a bare ``MZ`` is worthless), extracts each candidate as an
artifact and recurses into it through the full pipeline.

Supported signatures: PE, ELF, Mach-O (thin), ZIP, PyInstaller CArchive
(``MEI`` cookie).  Compressed/XOR-wrapped payloads are handled by the
``crypto`` backend instead.

Safety rails: candidates are deduplicated by overlapping ranges (earliest
wins), extraction is capped (64 MiB per payload, 5 payloads, 3 recursions) and
weak/unvalidated matches are dropped instead of polluting the report.
"""
from __future__ import annotations

import io
import os
import struct
import time
import zipfile
from typing import Any, Dict, List, Optional, Tuple

from ..model import Report
from ..util import human_size
from .base import STAGE_ANALYSIS, Backend, Context

MAX_CARVE_BYTES = 64 * 1024 * 1024     # never extract a single payload above this
MAX_CANDIDATES = 5                     # extracted payloads per host file
MAX_CHILDREN = 3                       # recursive analyses of carved payloads
CHILD_TIME_BUDGET = 90.0               # seconds spent on recursion per run
MAX_MZ_ATTEMPTS = 4096                 # bound the MZ scan on huge binaries
MAX_ZIP_SCAN = 256 * 1024 * 1024       # how far we look for a ZIP EOCD

PE_MACHINES = {
    0x014C, 0x8664, 0xAA64, 0x01C0, 0x01C4, 0x0200, 0x5032, 0x5064,
    0x6264, 0xA641, 0x01F1, 0x0001, 0x0002,
}
ELF_MACHINES = {0, 2, 3, 8, 20, 21, 22, 40, 42, 50, 62, 183, 243, 258,
                43, 46, 189, 191, 0xF3}
MACHO_THIN = {
    b"\xce\xfa\xed\xfe": (False, 32), b"\xcf\xfa\xed\xfe": (False, 64),
    b"\xfe\xed\xfa\xce": (True, 32), b"\xfe\xed\xfa\xcf": (True, 64),
}
FAT_MAGICS = (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca")
MEI_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
COOKIE_SIZE = 88
MIN_PAYLOAD = 256
MAX_SCAN_BYTES = 64 * 1024 * 1024      # only carve the first 64 MiB of a file

CONTAINER_FORMATS = {
    "bundle", "apk", "jar", "asar", "javaclass", "pdf", "zip", "7z", "rar",
    "cab", "cfb", "dmg", "tar", "gzip", "bzip2", "xz", "zstd", "iso", "doc",
    "visio",
}


class CarveBackend(Backend):
    """Signature-validated extraction of embedded executables/archives."""

    name = "carve"
    stage = STAGE_ANALYSIS
    priority = 8
    description = ("carve embedded PE/ELF/Mach-O/ZIP/PyInstaller payloads "
                   "out of overlays and data blobs, recursing into them")

    # ------------------------------------------------------------- capability
    def supports(self, rep: Report) -> bool:
        if not os.path.isfile(rep.path):
            return False
        if rep.format in CONTAINER_FORMATS:
            return False
        if rep.format not in ("pe", "elf", "macho", "dex", "unknown",
                              "dos-mz", "executable"):
            return False
        if isinstance(rep.tool_results.get("carve"), dict):
            return False
        try:
            return os.path.getsize(rep.path) >= MIN_PAYLOAD
        except OSError:
            return False

    # ------------------------------------------------------------------ work
    def apply(self, rep: Report, ctx: Context) -> None:
        if (getattr(ctx, "installer", False)
                and getattr(ctx.opts, "profile", "balanced") == "fast"
                and rep.size > 96 << 20):
            rep.tool_results["carve"] = {"skipped": True,
                                      "reason": "huge installer (fast profile)"}
            return
        started = time.monotonic()
        block: Dict[str, Any] = {"signatures": {}, "candidates": [],
                                 "warnings": []}
        rep.tool_results["carve"] = block
        try:
            size = os.path.getsize(rep.path)
        except OSError as exc:
            rep.error(self.name, f"cannot stat file: {exc}")
            return
        scan_size = min(size, MAX_SCAN_BYTES)
        if scan_size < MIN_PAYLOAD:
            return
        try:
            with open(rep.path, "rb") as fh:
                data = fh.read(scan_size)
        except OSError as exc:
            rep.error(self.name, f"cannot read file: {exc}")
            return

        candidates: List[Dict[str, Any]] = []
        pyinstaller_host = self._pyinstaller_handled(rep)
        # cheap counting pass so tool_results always has signal
        block["signatures"]["MZ"] = data.count(b"MZ")
        block["signatures"]["ELF"] = data.count(b"\x7fELF")
        block["signatures"]["MEI"] = data.count(MEI_MAGIC)
        block["signatures"]["PK"] = data.count(b"PK\x03\x04")
        block["scanned_bytes"] = scan_size

        self._scan_pe(data, candidates)
        self._scan_elf(data, candidates)
        self._scan_macho(data, candidates)
        self._scan_zip(data, candidates)
        if not pyinstaller_host:
            self._scan_mei(data, candidates)

        chosen = self._dedupe(candidates)
        for cand in chosen:
            self._materialize(rep, ctx, data, cand, block)
        block["candidates"] = [
            {k: cand[k] for k in ("kind", "offset", "length", "score",
                                  "artifact") if k in cand}
            for cand in chosen
        ]
        block["extracted"] = sum(1 for c in chosen if c.get("artifact"))
        ctx.emit(f"carve: {len(candidates)} raw candidate(s), "
                 f"{block['extracted']} carved from {os.path.basename(rep.path)}")

        if chosen:
            summary = ", ".join(
                f"{c['kind']}@0x{c['offset']:x}"
                + (f" ({human_size(c['length'])})" if c.get("length") else "")
                for c in chosen)
            rep.add_finding(
                "notice", "embedded payloads carved",
                f"{len(chosen)} validated payload signature(s): {summary}",
                self.name)
        children = self._recurse(rep, ctx, chosen, started)
        block["children_analyzed"] = children

    # -------------------------------------------------------------- scanners
    def _scan_pe(self, data: bytes, out: List[Dict[str, Any]]) -> None:
        size = len(data)
        pos = 1
        attempts = 0
        while attempts < MAX_MZ_ATTEMPTS:
            off = data.find(b"MZ", pos)
            if off < 0:
                break
            pos = off + 2
            attempts += 1
            if off + 0x40 > size:
                break
            cand = self._validate_pe(data, off)
            if cand:
                out.append(cand)

    def _validate_pe(self, data: bytes, off: int) -> Optional[Dict[str, Any]]:
        size = len(data)
        try:
            e_lfanew = struct.unpack_from("<I", data, off + 0x3C)[0]
        except struct.error:
            return None
        if not (0x40 <= e_lfanew <= 0x1000):
            return None
        pe = off + e_lfanew
        if pe + 24 > size or data[pe:pe + 4] != b"PE\x00\x00":
            return None
        try:
            (machine, nsect, _ts, _sym, _nsym, opt_size,
             _chars) = struct.unpack_from("<HHIIIHH", data, pe + 4)
        except struct.error:
            return None
        if machine not in PE_MACHINES or not (1 <= nsect <= 96):
            return None
        if opt_size < 0xE0 or pe + 24 + opt_size > size:
            return None
        opt = pe + 24
        magic = struct.unpack_from("<H", data, opt)[0]
        if magic not in (0x10B, 0x20B):
            return None
        bits = 64 if magic == 0x20B else 32
        try:
            size_of_image = struct.unpack_from("<I", data, opt + 56)[0]
            size_of_headers = struct.unpack_from("<I", data, opt + 60)[0]
        except struct.error:
            return None
        if not (0 < size_of_image <= 0xC0000000) or \
                not (0 < size_of_headers <= 0x100000):
            return None
        # end of last section's raw data -> safe extraction length
        end = min(off + max(size_of_headers, 0x200), size)
        sect = opt + opt_size
        for idx in range(nsect):
            base = sect + idx * 40
            if base + 40 > size:
                break
            raw_size = struct.unpack_from("<I", data, base + 16)[0]
            raw_ptr = struct.unpack_from("<I", data, base + 20)[0]
            if raw_size and raw_ptr:
                end = max(end, min(off + raw_ptr + raw_size, size))
        length = min(end - off, MAX_CARVE_BYTES, size - off)
        if length < MIN_PAYLOAD:
            return None
        score = 10
        # a fully parsable image is a much stronger signal than a header hit
        if self._pefile_ok(data[off:off + length]):
            score += 5
        return {"kind": "pe", "offset": off, "length": length,
                "score": score, "bits": bits, "machine": f"0x{machine:x}"}

    @staticmethod
    def _pefile_ok(blob: bytes) -> bool:
        try:
            import pefile  # local import: optional dependency
        except ImportError:
            return False
        try:
            pe = pefile.PE(data=blob, fast_load=True)
            return bool(pe.sections)
        except Exception:
            return False

    def _scan_elf(self, data: bytes, out: List[Dict[str, Any]]) -> None:
        size = len(data)
        pos = 1
        attempts = 0
        while attempts < MAX_MZ_ATTEMPTS:
            off = data.find(b"\x7fELF", pos)
            if off < 0:
                break
            pos = off + 4
            attempts += 1
            if off + 52 > size:
                break
            cand = self._validate_elf(data, off)
            if cand:
                out.append(cand)

    def _validate_elf(self, data: bytes, off: int) -> Optional[Dict[str, Any]]:
        size = len(data)
        if data[off + 4] not in (1, 2) or data[off + 5] not in (1, 2):
            return None
        if data[off + 6] != 1:          # EI_VERSION
            return None
        endian = "<" if data[off + 5] == 1 else ">"
        try:
            e_type = struct.unpack_from(endian + "H", data, off + 16)[0]
            e_machine = struct.unpack_from(endian + "H", data, off + 18)[0]
        except struct.error:
            return None
        if e_type not in (1, 2, 3, 4) or e_machine not in ELF_MACHINES:
            return None
        try:
            if data[off + 4] == 2:
                phnum = struct.unpack_from(endian + "H", data, off + 56)[0]
                shnum = struct.unpack_from(endian + "H", data, off + 60)[0]
                shoff = struct.unpack_from(endian + "Q", data, off + 40)[0]
                shentsize = struct.unpack_from(endian + "H", data, off + 58)[0]
            else:
                phnum = struct.unpack_from(endian + "H", data, off + 44)[0]
                shnum = struct.unpack_from(endian + "H", data, off + 48)[0]
                shoff = struct.unpack_from(endian + "I", data, off + 32)[0]
                shentsize = struct.unpack_from(endian + "H", data, off + 46)[0]
        except struct.error:
            return None
        if phnum > 0x1000:
            return None
        length = 0
        if shnum and shoff and shentsize:
            end = off + shoff + shnum * shentsize
            if 0 < end - off <= size - off and end - off <= MAX_CARVE_BYTES:
                length = end - off
        if length < MIN_PAYLOAD:
            length = min(size - off, 8 * 1024 * 1024, MAX_CARVE_BYTES)
        if length < MIN_PAYLOAD:
            return None
        return {"kind": "elf", "offset": off, "length": length, "score": 10,
                "bits": 64 if data[off + 4] == 2 else 32,
                "machine": f"0x{e_machine:x}"}

    def _scan_macho(self, data: bytes, out: List[Dict[str, Any]]) -> None:
        size = len(data)
        for magic, (big, bits) in MACHO_THIN.items():
            pos = 1
            attempts = 0
            while attempts < 1024:
                off = data.find(magic, pos)
                if off < 0:
                    break
                pos = off + 4
                attempts += 1
                if off + 28 > size:
                    break
                fmt = ">" if big else "<"
                try:
                    ncmds = struct.unpack_from(fmt + "I", data, off + 16)[0]
                    sizeofcmds = struct.unpack_from(fmt + "I",
                                                   data, off + 20)[0]
                except struct.error:
                    break
                if not (0 < ncmds <= 0x10000) or not (0 < sizeofcmds <= 16 << 20):
                    continue
                if sizeofcmds > size - off:
                    continue
                length = min(size - off, 32 + sizeofcmds + 8, MAX_CARVE_BYTES)
                if length < MIN_PAYLOAD:
                    continue
                out.append({"kind": "macho", "offset": off, "length": length,
                            "score": 9, "bits": bits})

    def _scan_zip(self, data: bytes, out: List[Dict[str, Any]]) -> None:
        size = len(data)
        pos = 1
        attempts = 0
        while attempts < 512:
            off = data.find(b"PK\x03\x04", pos)
            if off < 0:
                break
            pos = off + 4
            attempts += 1
            cand = self._validate_zip(data, off)
            if cand:
                out.append(cand)

    def _validate_zip(self, data: bytes, off: int) -> Optional[Dict[str, Any]]:
        size = len(data)
        search_end = min(size, off + MAX_ZIP_SCAN)
        eocd = data.rfind(b"PK\x05\x06", off, search_end)
        if eocd < 0 or eocd + 22 > size:
            return None
        try:
            comment_len = struct.unpack_from("<H", data, eocd + 20)[0]
            cd_size = struct.unpack_from("<I", data, eocd + 12)[0]
            cd_off = struct.unpack_from("<I", data, eocd + 16)[0]
            entries = struct.unpack_from("<H", data, eocd + 10)[0]
        except struct.error:
            return None
        end = eocd + 22 + comment_len
        if end > size or entries < 1:
            return None
        cd_start = off + cd_off
        if not (off <= cd_start < eocd) or cd_start + 4 > size:
            return None
        if data[cd_start:cd_start + 4] != b"PK\x01\x02":
            return None
        if cd_size and cd_start + cd_size > eocd + 22 + comment_len:
            return None
        length = min(end - off, MAX_CARVE_BYTES)
        if length < MIN_PAYLOAD:
            return None
        blob = data[off:off + length]
        try:
            with zipfile.ZipFile(io.BytesIO(blob)) as zf:
                names = zf.namelist()
        except (zipfile.BadZipFile, OSError):
            return None
        return {"kind": "zip", "offset": off, "length": length, "score": 10,
                "entries": len(names), "sample": names[:6]}

    def _scan_mei(self, data: bytes, out: List[Dict[str, Any]]) -> None:
        size = len(data)
        pos = 0
        attempts = 0
        while attempts < 32:
            off = data.find(MEI_MAGIC, pos)
            if off < 0:
                break
            pos = off + 8
            attempts += 1
            if off + COOKIE_SIZE > size:
                continue
            try:
                package_length, toc_off, toc_len, pyver = struct.unpack_from(
                    "!IIII", data, off + 8)
            except struct.error:
                continue
            if not (0 < package_length <= off + COOKIE_SIZE):
                continue
            if not (10 < pyver < 400) or not (0 < toc_len <= 64 << 20):
                continue
            start = off + COOKIE_SIZE - package_length
            if start < 0:
                continue
            length = min(size - start, MAX_CARVE_BYTES)
            if length < MIN_PAYLOAD:
                continue
            out.append({"kind": "pyinstaller", "offset": start,
                        "length": length, "score": 10,
                        "cookie_offset": off, "pyver": pyver,
                        "toc_offset": toc_off})

    # ------------------------------------------------------------ candidates
    @staticmethod
    def _dedupe(candidates: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Drop overlapping duplicates: earliest (then largest) wins."""
        ordered = sorted(candidates, key=lambda c: (c["offset"], -c["length"]))
        chosen: List[Dict[str, Any]] = []
        for cand in ordered:
            start = cand["offset"]
            end = start + cand["length"]
            overlap = False
            for prev in chosen:
                prev_end = prev["offset"] + prev["length"]
                if start < prev_end and prev["offset"] < end:
                    overlap = True
                    break
            if not overlap:
                chosen.append(cand)
        chosen.sort(key=lambda c: (-c["score"], c["offset"]))
        return chosen[:MAX_CANDIDATES]

    def _materialize(self, rep: Report, ctx: Context, data: bytes,
                     cand: Dict[str, Any], block: Dict[str, Any]) -> None:
        start, length = cand["offset"], cand["length"]
        if length <= 0 or length > MAX_CARVE_BYTES:
            block["warnings"].append(
                f"skipped {cand['kind']} at 0x{start:x}: unsafe length {length}")
            return
        name = f"carved-{cand['kind']}-{start:08x}.bin"
        path = ctx.save_bytes(name, data[start:start + length])
        cand["artifact"] = path
        rep.add_artifact("carved-payload", path, self.name,
                         f"{cand['kind']} payload carved at offset "
                         f"0x{start:x} ({human_size(length)}, "
                         f"score={cand['score']})")
        detail = {
            "pe": "embedded PE image",
            "elf": "embedded ELF image",
            "macho": "embedded Mach-O image",
            "zip": "embedded ZIP archive",
            "pyinstaller": "embedded PyInstaller CArchive",
        }.get(cand["kind"], "embedded payload")
        rep.add_finding(
            "info", f"carved {detail}",
            f"{cand['kind']} at file offset 0x{start:x} "
            f"({human_size(length)}), saved as {os.path.basename(path)}",
            self.name)

    def _recurse(self, rep: Report, ctx: Context,
                 chosen: List[Dict[str, Any]], started: float) -> int:
        children = 0
        for cand in chosen:
            path = cand.get("artifact")
            if not path:
                continue
            if children >= MAX_CHILDREN:
                break
            if not os.path.isfile(path):
                rep.tool_results["carve"]["warnings"].append(
                    f"carved payload vanished before analysis: "
                    f"{os.path.basename(path)}")
                continue
            if time.monotonic() - started > CHILD_TIME_BUDGET:
                rep.tool_results["carve"]["warnings"].append(
                    "child recursion wall-clock budget exhausted")
                break
            try:
                child = ctx.analyze_child(path, "carved-payload")
            except Exception as exc:
                rep.tool_results["carve"]["warnings"].append(
                    f"child analysis failed: {type(exc).__name__}: {exc}")
                continue
            if child is None:
                break
            rep.children.append(child)
            children += 1
            cand["child_format"] = child.format
        return children

    # ---------------------------------------------------------------- helpers
    @staticmethod
    def _pyinstaller_handled(rep: Report) -> bool:
        if isinstance(rep.tool_results.get("pyinstaller"), dict):
            return True
        sub = (rep.subformat or "").lower()
        return "pyinstaller" in sub or "PyInstaller" in (rep.packed or [])


BACKENDS = [CarveBackend]
