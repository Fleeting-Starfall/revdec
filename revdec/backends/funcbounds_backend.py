"""Cheap, exhaustive function-boundary recovery from container metadata.

radare2/Ghidra need minutes on 100MB+ binaries before any function is known.
Executables usually carry a *function table* that gives exact boundaries in
milliseconds:

* PE/PE32+  -> exception directory (data dir 3, ``.pdata``): each
  ``RUNTIME_FUNCTION`` = {BeginAddress, EndAddress, UnwindInfoAddress} RVAs.
  PE32/x86 has no ``.pdata``, so fall back to the export directory
  (``IMAGE_EXPORT_DIRECTORY``) and finally to the entry point.
* Mach-O   -> ``LC_FUNCTION_STARTS`` (0x26): ULEB128 deltas of function
  offsets.  Without it: ``LC_SYMTAB`` ``nlist`` symbols living in
  ``__TEXT,__text``, and finally the ``__TEXT,__text`` region / ``LC_MAIN``
  entry point.
* ELF      -> ``.symtab``/``.dynsym`` ``STT_FUNC`` symbols, then the
  ``.eh_frame``/``.eh_frame_hdr`` DWARF call-frame records (works on stripped
  Linux/Android binaries), then the entry point (see
  :mod:`revdec.funcbounds_elf`).

This fills ``Report.functions`` with real boundaries (real names when the
container carries a symbol table, ``sub_<rva>`` otherwise), which makes reports
useful on huge stripped binaries even when decompilation is skipped for budget
reasons, and gives the analysis stage a cheap function inventory to prioritise.
Bounds are merged by VA, so functions recovered by r2/Ghidra/GoReSym keep their
names and get their sizes filled in.
"""
from __future__ import annotations

import mmap
import struct
from contextlib import contextmanager
from typing import Any, Dict, Iterator, List, Optional, Tuple

from ..funcbounds_elf import elf_function_bounds
from ..model import Function, Report
from .base import STAGE_ANALYSIS, Backend, Context

MAX_FUNCTIONS = 30000
_U64 = 0xFFFFFFFFFFFFFFFF


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
@contextmanager
def _mapped(path: str) -> Iterator[Any]:
    """Yield a read-only buffer (mmap when possible, bytes otherwise)."""
    fh = open(path, "rb")
    data: Any = None
    try:
        try:
            data = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        except (ValueError, OSError):
            data = fh.read()
        yield data
    finally:
        try:
            if isinstance(data, mmap.mmap):
                data.close()
        except Exception:  # pragma: no cover - defensive
            pass
        fh.close()


def _effective_cap(rep: Report, ctx: Optional[Context]) -> int:
    """Function cap: ``MAX_FUNCTIONS`` tightened by an explicit budget."""
    cap = MAX_FUNCTIONS
    budget = None
    try:
        budget = rep.tool_results.get("budget")
    except Exception:
        budget = None
    if isinstance(budget, dict):
        try:
            value = int(budget.get("max_functions_total") or 0)
        except (TypeError, ValueError):
            value = 0
        if value > 0:
            cap = min(cap, value)
    opts = getattr(ctx, "opts", None) if ctx is not None else None
    try:
        requested = int(getattr(opts, "max_functions_total", 0) or 0)
    except (TypeError, ValueError):
        requested = 0
    if requested > 0:
        cap = min(cap, requested)
    return max(1, cap)


def _dedupe_sorted(bounds: List[Tuple]) -> List[Tuple[int, int, str]]:
    """Merge duplicate VAs (largest size, first non-empty name), sort by VA."""
    merged: Dict[int, Tuple[int, str]] = {}
    for item in bounds:
        try:
            va = int(item[0]) & _U64
            size = max(0, int(item[1]))
        except (TypeError, ValueError, IndexError):
            continue
        name = str(item[2]) if len(item) > 2 and item[2] else ""
        if not va:
            continue
        prev = merged.get(va)
        if prev is None:
            merged[va] = (size, name)
        else:
            merged[va] = (max(size, prev[0]), prev[1] or name)
    return [(va, size, name) for va, (size, name) in sorted(merged.items())]


# ---------------------------------------------------------------------------
# backend
# ---------------------------------------------------------------------------
class FuncBoundsBackend(Backend):
    name = "funcbounds"
    stage = STAGE_ANALYSIS
    priority = 22
    description = ("cheap function boundaries: PE .pdata/exports, "
                   "Mach-O LC_FUNCTION_STARTS/symtab, ELF .eh_frame/symtab")

    def supports(self, rep: Report) -> bool:
        if rep.format == "pe":
            return "dotnet" not in (rep.subformat or "")
        return rep.format in ("macho", "elf")

    def apply(self, rep: Report, ctx: Context) -> None:
        try:
            cap = _effective_cap(rep, ctx)
            source = ""
            bounds: List[Tuple] = []
            extra: Dict[str, Any] = {}
            if rep.format == "pe":
                source, bounds, extra = _pe_recover(rep.path)
            elif rep.format == "macho":
                source, bounds, extra = _macho_recover(rep.path)
                if source in ("macho-symbols", "macho-text") and rep.functions:
                    # Another backend (Go pclntab) already recovered functions
                    # for this binary.  A bulk symbol/segment placeholder would
                    # only inflate the function inventory (which disables the
                    # budgeted decompiler) without adding real value.
                    return
            else:  # elf
                source, bounds, extra = elf_function_bounds(rep.path, cap)
                if source == "elf-text-fallback" and rep.functions:
                    # A symbol/pclntab backend (gosym, r2 symbols) already
                    # recovered real functions: a bare entry-point placeholder
                    # would only add noise.
                    return
            total = int(extra.pop("total", 0) or len(bounds))
            capped = bool(extra.pop("capped", False)) or total > cap
            if not bounds:
                return
            # merge by VA (other backends may already provide names/sizes)
            known: Dict[int, Function] = {}
            for fn in rep.functions:
                if fn.va:
                    known[fn.va & _U64] = fn
            added = 0
            for item in bounds[:cap]:
                va, size = int(item[0]), int(item[1])
                name = str(item[2]) if len(item) > 2 and item[2] else ""
                key = va & _U64
                cur = known.get(key)
                if cur is not None:
                    if not cur.size and size:
                        cur.size = size
                    continue
                fn = Function(name=name or f"sub_{key:x}", va=key, size=size,
                              n_instr=0, decompiler="")
                rep.functions.append(fn)
                known[key] = fn
                added += 1
            result: Dict[str, Any] = {
                "source": source,
                "total": total,
                "added": added,
                "capped": capped,
            }
            if extra:
                result["info"] = extra
            rep.tool_results["funcbounds"] = result
            detail = ("从容器元数据直接恢复边界，无需反汇编；已合并 "
                      f"{added} 个新函数")
            if capped:
                detail += f"（超过上限 {cap} 已截断）"
            rep.add_finding("info", f"函数边界: {total} 个（{source}）",
                            detail, self.name)
        except Exception as exc:  # defensive: never break the pipeline
            rep.error(self.name, f"{type(exc).__name__}: {exc}")


# ---------------------------------------------------------------------------
# PE / PE32+
# ---------------------------------------------------------------------------
def _pe_function_bounds(path: str) -> List[Tuple[int, int]]:
    """Backward-compatible helper: PE function bounds as ``[(va, size)]``."""
    try:
        return [(int(item[0]), int(item[1])) for item in _pe_recover(path)[1]]
    except Exception:
        return []


def _pe_recover(path: str) -> Tuple[str, List[Tuple[int, int]], Dict[str, Any]]:
    """PE bounds: ``.pdata`` first, then exports, then the entry point."""
    with _mapped(path) as data:
        if len(data) < 0x40 or data[:2] != b"MZ":
            return "", [], {}
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
            return "", [], {}
        machine, nsect = struct.unpack_from("<HH", data, pe_off + 4)
        opt_off = pe_off + 24
        magic = struct.unpack_from("<H", data, opt_off)[0]
        if magic not in (0x10B, 0x20B):
            return "", [], {}
        bits = 64 if magic == 0x20B else 32
        if bits == 64:
            image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
        else:
            image_base = struct.unpack_from("<I", data, opt_off + 28)[0]
        entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
        dd_off = opt_off + (112 if bits == 64 else 96)
        sections: List[Tuple[int, int, int, int]] = []
        opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
        sec_off = opt_off + opt_size
        for i in range(min(nsect, 96)):
            base = sec_off + i * 40
            if base + 40 > len(data):
                break
            vsize, va, raw_size, raw_off = struct.unpack_from(
                "<IIII", data, base + 8)
            sections.append((va, max(vsize, raw_size), raw_off, raw_size))

        def rva_to_off(rva: int) -> Optional[int]:
            for va, vsize, raw_off, raw_size in sections:
                if va <= rva < va + max(vsize, raw_size) and rva - va < raw_size:
                    return raw_off + (rva - va)
            return None

        # 1) exception table (.pdata) -- exact boundaries.
        #    x64/ARM64 use 12-byte RUNTIME_FUNCTION (Begin, End, UnwindInfo);
        #    32-bit ARM/Thumb use 8-byte entries (Begin, UnwindData) without an
        #    end address, so sizes are derived from the next entry.
        exc_rva, exc_size = struct.unpack_from("<II", data, dd_off + 3 * 8)
        if exc_rva and exc_size:
            if machine in (0x1C0, 0x1C2, 0x1C4):  # ARM, THUMB, ARMNT
                bounds = _pe_pdata_arm_bounds(data, image_base, exc_rva,
                                              exc_size, rva_to_off)
                if bounds:
                    return "pe-pdata", bounds, {"pdata_entries": len(bounds),
                                                "pdata_arm32": True}
            else:
                bounds = _pe_pdata_bounds(data, image_base, exc_rva, exc_size,
                                          rva_to_off)
                if bounds:
                    return "pe-pdata", bounds, {"pdata_entries": len(bounds)}
        # 2) export directory (PE32 has no .pdata but usually has exports).
        exp_rva, exp_size = struct.unpack_from("<II", data, dd_off)
        if exp_rva and exp_size:
            bounds = _pe_export_bounds(data, image_base, exp_rva, exp_size,
                                       rva_to_off)
            if bounds:
                return "pe-exports", bounds, {"exports": len(bounds)}
        # 3) entry point as the last resort.
        if entry_rva:
            return "pe-entry", [(image_base + entry_rva, 0)], {}
    return "", [], {}


def _pe_pdata_bounds(data, image_base: int, exc_rva: int, exc_size: int,
                     rva_to_off) -> List[Tuple[int, int]]:
    off = rva_to_off(exc_rva)
    if off is None:
        return []
    count = exc_size // 12
    out: List[Tuple[int, int]] = []
    seen = set()
    for i in range(min(count, 400000)):
        p = off + i * 12
        if p + 12 > len(data):
            break
        begin, end, _unwind = struct.unpack_from("<III", data, p)
        if not begin or end <= begin or begin in seen:
            continue
        seen.add(begin)
        out.append((image_base + begin, end - begin))
    return out


def _pe_pdata_arm_bounds(data, image_base: int, exc_rva: int, exc_size: int,
                         rva_to_off) -> List[Tuple[int, int]]:
    """ARM32 ``.pdata``: 8-byte {BeginAddress, UnwindData}, no end address."""
    off = rva_to_off(exc_rva)
    if off is None:
        return []
    count = exc_size // 8
    begins: List[int] = []
    seen = set()
    for i in range(min(count, 400000)):
        p = off + i * 8
        if p + 8 > len(data):
            break
        begin, _unwind = struct.unpack_from("<II", data, p)
        begin &= ~1  # ARM/Thumb function table stores the Thumb bit in VA
        if not begin or begin in seen:
            continue
        seen.add(begin)
        begins.append(begin)
    begins.sort()
    out: List[Tuple[int, int]] = []
    for idx, begin in enumerate(begins):
        if idx + 1 < len(begins):
            size = begins[idx + 1] - begin
        else:
            size = 0
        if 0 < size <= 1 << 24:
            out.append((image_base + begin, size))
        else:
            out.append((image_base + begin, 0))
    return out


def _pe_export_bounds(data, image_base: int, exp_rva: int, exp_size: int,
                      rva_to_off) -> List[Tuple[int, int]]:
    off = rva_to_off(exp_rva)
    if off is None or off + 40 > len(data):
        return []
    try:
        (_chars, _ts, _major, _minor, _name_rva, _base, n_funcs, _n_names,
         funcs_rva, names_rva, ords_rva) = struct.unpack_from(
            "<IIHHIIIIIII", data, off)
    except struct.error:
        return []
    foff = rva_to_off(funcs_rva)
    if foff is None:
        return []
    # optional friendly names: name pointer table + ordinal table
    names: Dict[int, str] = {}
    noff = rva_to_off(names_rva)
    ooff = rva_to_off(ords_rva)
    if noff is not None and ooff is not None:
        for k in range(min(int(_n_names), 65536)):
            pn, po = noff + k * 4, ooff + k * 2
            if pn + 4 > len(data) or po + 2 > len(data):
                break
            name_rva = struct.unpack_from("<I", data, pn)[0]
            ordinal = struct.unpack_from("<H", data, po)[0]
            if ordinal in names or ordinal >= n_funcs:
                continue
            noff_name = rva_to_off(name_rva)
            if noff_name is None:
                continue
            stop = data.find(b"\x00", noff_name, min(noff_name + 256, len(data)))
            if stop < 0:
                stop = min(noff_name + 256, len(data))
            try:
                names[ordinal] = bytes(data[noff_name:stop]).decode(
                    "utf-8", "replace")
            except Exception:
                continue
    exp_end = exp_rva + max(exp_size, 40)
    out: List[Tuple[int, int, str]] = []
    seen = set()
    for i in range(min(n_funcs, 65536)):
        p = foff + i * 4
        if p + 4 > len(data):
            break
        frva = struct.unpack_from("<I", data, p)[0]
        if not frva or frva in seen:
            continue
        if exp_rva <= frva < exp_end:
            continue  # forwarder string, not code
        seen.add(frva)
        out.append((image_base + frva, 0, names.get(i, "")))
    return out


# ---------------------------------------------------------------------------
# Mach-O (incl. universal/fat binaries)
# ---------------------------------------------------------------------------
_MACHO_MAGICS = (0xFEEDFACE, 0xFEEDFACF, 0xCEFAEDFE, 0xCFFAEDFE)
_SOURCE_PRIORITY = {
    "macho-function-starts": 3,
    "macho-symbols": 2,
    "macho-text": 1,
}
_LC_SEGMENT = 0x1
_LC_SYMTAB = 0x2
_LC_SEGMENT_64 = 0x19
_LC_FUNCTION_STARTS = 0x26
_LC_MAIN = 0x28
_N_STAB = 0xE0
_N_SECT = 0x0E


def _macho_function_starts(path: str) -> List[Tuple[int, int]]:
    """Backward-compatible helper: Mach-O function bounds as ``[(va, size)]``."""
    try:
        return [(int(item[0]), int(item[1])) for item in _macho_recover(path)[1]]
    except Exception:
        return []


def _macho_recover(path: str) -> Tuple[str, List[Tuple[int, int]], Dict[str, Any]]:
    """Mach-O bounds: LC_FUNCTION_STARTS -> LC_SYMTAB -> __TEXT,__text."""
    with _mapped(path) as data:
        if len(data) < 28:
            return "", [], {}
        all_bounds: List[Tuple[int, int]] = []
        sources: List[str] = []
        slices = 0
        for magic_be, width in ((0xCAFEBABE, 20), (0xCAFEBABF, 32)):
            try:
                head = struct.unpack_from(">I", data, 0)[0]
            except struct.error:
                return "", [], {}
            if head == magic_be:
                n = struct.unpack_from(">I", data, 4)[0]
                for i in range(min(n, 16)):
                    base = 8 + i * width
                    if base + width > len(data):
                        break
                    if width == 20:
                        _cpu, _sub, off, size, _al = struct.unpack_from(
                            ">iiIII", data, base)
                    else:
                        _cpu, _sub, off, size, _al, _res = struct.unpack_from(
                            ">iiQQII", data, base)
                    source, bounds = _macho_slice_recover(data, int(off),
                                                          int(size))
                    if source:
                        sources.append(source)
                    all_bounds.extend(bounds)
                    slices += 1
                break
        else:
            source, bounds = _macho_slice_recover(data, 0, len(data))
            if source:
                sources.append(source)
            all_bounds = bounds
            slices = 1
        bounds = _dedupe_sorted(all_bounds)
        source = ""
        if sources:
            source = max(sources, key=lambda name: _SOURCE_PRIORITY.get(name, 0))
        extra: Dict[str, Any] = {"slices": slices}
        if len(set(sources)) > 1:
            extra["slice_sources"] = sorted(set(sources))
        return source, bounds, extra


def _macho_slice_recover(data, base: int, size: int) -> Tuple[str, List[Tuple]]:
    """Recover bounds from one Mach-O slice starting at file offset *base*."""
    if base < 0 or base + 28 > len(data):
        return "", []
    magic_le = struct.unpack_from("<I", data, base)[0]
    magic_be = struct.unpack_from(">I", data, base)[0]
    if magic_le in _MACHO_MAGICS:
        endian, magic = "<", magic_le
    elif magic_be in _MACHO_MAGICS:
        endian, magic = ">", magic_be
    else:
        return "", []
    is64 = magic in (0xFEEDFACF, 0xCFFAEDFE)
    header_size = 32 if is64 else 28
    if base + header_size > len(data):
        return "", []
    try:
        hdr = struct.unpack_from(endian + "IiiIIII", data, base)
    except struct.error:
        return "", []
    ncmds = int(hdr[4])
    limit = min(base + (size or (len(data) - base)), len(data))
    off = base + header_size
    base_vmaddr: Optional[int] = None
    text_vmaddr = 0
    text_size = 0
    text_sect_index = 0
    fnstarts: Optional[Tuple[int, int]] = None
    symtab: Optional[Tuple[int, int, int, int]] = None
    entryoff: Optional[int] = None
    for _ in range(min(ncmds, 8192)):
        if off + 8 > limit:
            break
        try:
            cmd, cmdsize = struct.unpack_from(endian + "II", data, off)
        except struct.error:
            break
        if cmdsize < 8:
            break
        if cmd == _LC_SEGMENT_64 and is64 and off + 72 <= limit:
            name = data[off + 8: off + 24].rstrip(b"\x00")
            vmaddr, _vmsize = struct.unpack_from(endian + "QQ", data, off + 24)
            fileoff = struct.unpack_from(endian + "Q", data, off + 40)[0]
            nsects = struct.unpack_from(endian + "I", data, off + 64)[0]
            if base_vmaddr is None and fileoff == 0 and name != b"__PAGEZERO":
                base_vmaddr = int(vmaddr)
            sect_start = off + 72
            for si in range(min(int(nsects), 1024)):
                p = sect_start + si * 80
                if p + 80 > min(off + int(cmdsize), limit):
                    break
                sectname = data[p:p + 16].rstrip(b"\x00")
                segname = data[p + 16:p + 32].rstrip(b"\x00")
                addr = struct.unpack_from(endian + "Q", data, p + 32)[0]
                ssize = struct.unpack_from(endian + "Q", data, p + 40)[0]
                if segname == b"__TEXT" and sectname == b"__text":
                    text_vmaddr = int(addr)
                    text_size = int(ssize)
                    text_sect_index = si + 1
        elif cmd == _LC_SEGMENT and not is64 and off + 56 <= limit:
            name = data[off + 8: off + 24].rstrip(b"\x00")
            vmaddr = struct.unpack_from(endian + "I", data, off + 24)[0]
            fileoff = struct.unpack_from(endian + "I", data, off + 32)[0]
            nsects = struct.unpack_from(endian + "I", data, off + 48)[0]
            if base_vmaddr is None and fileoff == 0 and name != b"__PAGEZERO":
                base_vmaddr = int(vmaddr)
            sect_start = off + 56
            for si in range(min(int(nsects), 1024)):
                p = sect_start + si * 68
                if p + 68 > min(off + int(cmdsize), limit):
                    break
                sectname = data[p:p + 16].rstrip(b"\x00")
                segname = data[p + 16:p + 32].rstrip(b"\x00")
                addr = struct.unpack_from(endian + "I", data, p + 32)[0]
                ssize = struct.unpack_from(endian + "I", data, p + 36)[0]
                if segname == b"__TEXT" and sectname == b"__text":
                    text_vmaddr = int(addr)
                    text_size = int(ssize)
                    text_sect_index = si + 1
        elif cmd == _LC_SYMTAB and off + 24 <= limit:
            symoff, nsyms, stroff, strsize = struct.unpack_from(
                endian + "IIII", data, off + 8)
            # linkedit offsets are slice-relative in universal binaries
            symtab = (base + int(symoff), int(nsyms),
                      base + int(stroff), int(strsize))
        elif cmd == _LC_FUNCTION_STARTS and off + 16 <= limit:
            dataoff, datasize = struct.unpack_from(endian + "II", data, off + 8)
            fnstarts = (base + int(dataoff), int(datasize))
        elif cmd == _LC_MAIN and off + 16 <= limit:
            entryoff = struct.unpack_from(endian + "Q", data, off + 8)[0]
        off += int(cmdsize)
    image_base = base_vmaddr if base_vmaddr is not None else text_vmaddr
    if fnstarts and fnstarts[1]:
        bounds = _macho_decode_function_starts(data, image_base, fnstarts)
        if bounds:
            return "macho-function-starts", bounds
    if symtab:
        bounds = _macho_symbol_bounds(data, endian, is64, symtab,
                                      text_vmaddr, text_size, text_sect_index)
        if bounds:
            return "macho-symbols", bounds
    if text_vmaddr:
        return "macho-text", [(text_vmaddr, max(0, text_size))]
    if entryoff is not None:
        return "macho-text", [(image_base + int(entryoff), 0)]
    return "", []


def _macho_decode_function_starts(data, image_base: int,
                                  fnstarts: Tuple[int, int],
                                  ) -> List[Tuple[int, int]]:
    dataoff, datasize = fnstarts
    if dataoff <= 0 or datasize <= 0 or dataoff >= len(data):
        return []
    blob = data[dataoff: min(dataoff + datasize, len(data))]
    addrs: List[int] = []
    cur = int(image_base)
    i = 0
    length = len(blob)
    while i < length:
        value = 0
        shift = 0
        while i < length:
            byte = blob[i]
            i += 1
            value |= (byte & 0x7F) << shift
            shift += 7
            if not (byte & 0x80):
                break
        if value == 0:
            break
        cur += value
        addrs.append(cur)
    out: List[Tuple[int, int]] = []
    for idx, addr in enumerate(addrs):
        end = addrs[idx + 1] if idx + 1 < len(addrs) else addr + 16
        out.append((addr, max(end - addr, 1)))
    return out


def _macho_symbol_bounds(data, endian: str, is64: bool,
                         symtab: Tuple[int, int, int, int],
                         text_vmaddr: int, text_size: int,
                         text_sect_index: int) -> List[Tuple[int, int]]:
    symoff, nsyms, stroff, strsize = symtab
    if symoff <= 0 or nsyms <= 0 or symoff >= len(data):
        return []
    entsize = 16 if is64 else 12
    count = min(int(nsyms), 300000)
    text_hi = text_vmaddr + text_size if text_size else 0
    str_end = min(int(stroff) + int(strsize), len(data)) if stroff else 0
    values: List[Tuple[int, str]] = []
    for i in range(count):
        p = symoff + i * entsize
        if p + entsize > len(data):
            break
        try:
            if is64:
                _strx, n_type, n_sect, n_desc, n_value = struct.unpack_from(
                    endian + "IBBHQ", data, p)
            else:
                _strx, n_type, n_sect, n_desc, n_value = struct.unpack_from(
                    endian + "IBBHI", data, p)
        except struct.error:
            break
        if n_type & _N_STAB:
            continue
        if (n_type & 0x0E) != _N_SECT:
            continue
        if text_sect_index and n_sect != text_sect_index:
            continue
        va = int(n_value)
        if not is64 and (n_desc & 0x0008):  # N_ARM_THUMB_DEF
            va &= ~1
        if not va:
            continue
        if text_size and text_vmaddr <= text_hi and not (
                text_vmaddr <= va < text_hi):
            continue
        name = ""
        if str_end and int(_strx) and int(_strx) < int(strsize):
            begin = int(stroff) + int(_strx)
            if begin < str_end:
                stop = data.find(b"\x00", begin, min(begin + 256, str_end))
                if stop < 0:
                    stop = min(begin + 256, str_end)
                try:
                    name = bytes(data[begin:stop]).decode("utf-8", "replace")
                except Exception:
                    name = ""
                if name.startswith("_"):
                    name = name[1:]  # Mach-O C symbols are underscore-prefixed
        values.append((int(va) & _U64, name))
    values.sort(key=lambda pair: pair[0])
    out: List[Tuple[int, int, str]] = []
    for idx, (va, name) in enumerate(values):
        if idx + 1 < len(values):
            size = values[idx + 1][0] - va
        elif text_size and text_vmaddr <= va < text_hi:
            size = text_hi - va
        else:
            size = 0
        out.append((va, max(0, min(size, 1 << 26)), name))
    return out


BACKENDS = [FuncBoundsBackend]
