"""Thin-slice extraction for universal ("fat") Mach-O binaries.

radare2/Ghidra handle *some* fat binaries, but real commercial universal apps
(e.g. Tencent Lemon, Thunder) trip them up ("Segment __TEXT: content corrupted",
out-of-bounds LINKEDIT) because the analyzers see the fat container rather than
one sliced image.  revdec therefore materialises the slice matching the host
architecture (or the first executable slice) into the analysis workdir and runs
the disassemblers/decompilers on that thin image.  Virtual addresses are
slice-local, which matches what Mach-O function-starts / symbol backends report.
"""
from __future__ import annotations

import os
import struct
from typing import Any, Dict, Optional, Tuple

FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
FAT_CIGAM = 0xBEBAFECA
FAT_CIGAM_64 = 0xBFBAFECA
THIN_MAGICS = (0xFEEDFACE, 0xFEEDFACF, 0xCEFAEDFE, 0xCFFAEDFE)

# cputype values Apple uses (low 24 bits after the 64-bit flag)
_CPU_NAMES = {
    7: "x86", 0x01000007: "x86_64", 12: "arm", 0x0100000C: "arm64",
    0x0200000C: "arm64_32", 18: "ppc", 0x01000012: "ppc64",
}
_HOST_PREFERENCE = ("arm64", "x86_64", "arm", "x86")


def is_fat(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            head = fh.read(8)
    except OSError:
        return False
    if len(head) < 8:
        return False
    be = struct.unpack_from(">I", head, 0)[0]
    le = struct.unpack_from("<I", head, 0)[0]
    return be in (FAT_MAGIC, FAT_MAGIC_64) or le in (FAT_CIGAM, FAT_CIGAM_64)


def slices(path: str) -> list:
    """Return [{arch, cputype, offset, size, align}] for a fat binary."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
    except OSError:
        return []
    if len(head) < 8:
        return []
    big = struct.unpack_from(">I", head, 0)[0]
    little = struct.unpack_from("<I", head, 0)[0]
    if big in (FAT_MAGIC, FAT_MAGIC_64):
        endian, width = ">", 32 if big == FAT_MAGIC_64 else 20
    elif little in (FAT_CIGAM, FAT_CIGAM_64):
        endian, width = "<", 32 if little == FAT_CIGAM_64 else 20
    else:
        return []
    nfat = struct.unpack_from(endian + "I", head, 4)[0]
    if not 1 <= nfat <= 64:
        return []
    out = []
    for index in range(nfat):
        base = 8 + index * width
        if base + width > len(head):
            break
        if width == 20:
            cpu, _sub, offset, size, align = struct.unpack_from(
                endian + "iiIII", head, base)
        else:
            cpu, _sub, offset, size, align, _res = struct.unpack_from(
                endian + "iiQQII", head, base)
        cpu &= 0xFFFFFFFF
        out.append({
            "index": index,
            "cputype": cpu,
            "arch": _CPU_NAMES.get(cpu, f"cpu-{cpu:x}"),
            "offset": offset,
            "size": size,
            "align": align,
        })
    return out


def _pick(slices_: list, preferred: str = "") -> Optional[Dict[str, Any]]:
    if not slices_:
        return None
    if preferred:
        for item in slices_:
            if item["arch"] == preferred:
                return item
    for wanted in _HOST_PREFERENCE:
        for item in slices_:
            if item["arch"] == wanted:
                return item
    return slices_[0]


def ensure_thin_image(rep: Any, ctx: Any) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    """Materialise the preferred slice of a fat Mach-O (cached on the report).

    Returns (thin_path_or_None, info_or_None).  Never raises: on any problem the
    caller keeps using the original fat path.
    """
    if os.path.isdir(getattr(rep, "path", "")):
        return None, None
    if getattr(rep, "format", "") != "macho":
        return None, None
    cached = getattr(rep, "_thin_image", None)
    if cached:
        return cached, getattr(rep, "_thin_info", None)
    if not is_fat(rep.path):
        return None, None
    try:
        items = slices(rep.path)
        chosen = _pick(items)
        if not chosen:
            return None, None
        workdir = ctx.workdir("macho-slice")
        dest = os.path.join(workdir, f"thin_{chosen['arch']}.macho")
        with open(rep.path, "rb") as src:
            src.seek(chosen["offset"])
            remaining = chosen["size"]
            with open(dest, "wb") as out:
                while remaining > 0:
                    chunk = src.read(min(1 << 20, remaining))
                    if not chunk:
                        break
                    out.write(chunk)
                    remaining -= len(chunk)
        # sanity: the extracted file must be a thin Mach-O
        with open(dest, "rb") as fh:
            magic = struct.unpack_from("<I", fh.read(4), 0)[0]
        if magic not in THIN_MAGICS:
            return None, None
        info = {
            "fat": True,
            "slices": [{"arch": i["arch"], "offset": i["offset"],
                        "size": i["size"]} for i in items],
            "selected": chosen["arch"],
            "selected_index": chosen["index"],
            "thin_path": dest,
            "note": "analysis runs on the extracted slice; VAs are slice-local",
        }
        rep._thin_image = dest
        rep._thin_info = info
        rep.tool_results["macho_slice"] = info
        return dest, info
    except Exception:
        return None, None


def analysis_target(rep: Any) -> str:
    """Path the disassembler/decompiler should actually consume."""
    return getattr(rep, "_thin_image", None) or rep.path


BACKENDS = []
