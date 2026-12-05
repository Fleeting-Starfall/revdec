"""Cheap ELF function-boundary recovery (stdlib only, no pyelftools).

ELF binaries do not carry a PE/Mach-O style function table, but they do carry
two cheap, exhaustive sources of function *starts*:

* ``.symtab`` / ``.dynsym`` ``STT_FUNC`` symbols -- exact entry addresses and
  (usually) sizes.  Stripped binaries lose ``.symtab`` but keep ``.dynsym``
  exports, so this path still works for shared libraries.
* ``.eh_frame`` / ``.eh_frame_hdr`` -- the DWARF call-frame information that
  ``-funwind-tables`` / C++ exception handling emits for *every* function.
  It survives ``strip`` (it is allocated and needed at run time), which makes
  it the key win for stripped Linux/Android binaries: we recover thousands of
  exact ``[start, start+range)`` function ranges without disassembly.

This module parses both with :mod:`struct` + :mod:`mmap` only (ELF32/ELF64,
little/big endian) and degrades silently: any malformed record ends that
source, never the analysis.

Public API::

    source, bounds, info = elf_function_bounds(path, cap=30000)

``source`` is one of ``elf-symbols`` / ``elf-eh-frame`` /
``elf-text-fallback`` (``""`` when nothing was recovered); ``bounds`` is a
deterministic list of ``(va, size)`` tuples; ``info`` is a small dict of
diagnostics for ``tool_results``.
"""
from __future__ import annotations

import mmap
import struct
from contextlib import contextmanager
from typing import Any, Dict, Iterator, List, Optional, Tuple

# ------------------------------------------------------------------ limits
MAX_FUNCTIONS = 30000        # caller passes a tighter budget cap when known
MAX_SECTIONS = 8192          # section headers are 40/64 bytes each
MAX_SYMBOLS = 400000         # symbol table entries examined per table
MAX_FDE = 500000             # call-frame records examined
MAX_CIE = 4096               # cached CIEs
MAX_SIZE = 1 << 26           # 64 MiB: sanity bound for a single function

# --------------------------------------------------------------- constants
SHT_SYMTAB = 2
SHT_DYNSYM = 11
SHT_NOBITS = 8
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4
STT_FUNC = 2
STT_GNU_IFUNC = 10
EM_386 = 3
EM_X86_64 = 62
EM_AARCH64 = 183

PT_LOAD = 1
PF_X = 0x1

#: common page size / PIE base makes VA 0 impossible for a real function
_MIN_VA = 1

# DW_EH_PE pointer encodings (LSB, "Exception Frames")
PE_ABS = 0x00
PE_ULEB = 0x01
PE_UDATA2 = 0x02
PE_UDATA4 = 0x03
PE_UDATA8 = 0x04
PE_SLEB = 0x09
PE_SDATA2 = 0x0A
PE_SDATA4 = 0x0B
PE_SDATA8 = 0x0C
PE_PCREL = 0x10
PE_TEXTREL = 0x20
PE_DATAREL = 0x30
PE_FUNCREL = 0x40
PE_ALIGNED = 0x50
PE_INDIRECT = 0x80
PE_OMIT = 0xFF


@contextmanager
def _mapped(path: str) -> Iterator[Any]:
    """Yield a read-only buffer for *path* (mmap when possible, else bytes)."""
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


class _Elf:
    """Minimal, bounds-checked ELF reader focused on function metadata."""

    def __init__(self, data: Any) -> None:
        self.data = data
        self.ok = False
        self.is64 = True
        self.le = True
        self.fmt = "<"
        self.addrsize = 8
        self.etype = 0
        self.machine = 0
        self.entry = 0
        self.shoff = 0
        self.shentsize = 0
        self.shnum = 0
        self.shstrndx = 0
        self.sections: List[Dict[str, Any]] = []
        self._by_name: Dict[str, Dict[str, Any]] = {}
        self.exec_ranges: List[Tuple[int, int]] = []
        self.text_addr = 0
        self.text_end = 0
        self.hdr_addr: Optional[int] = None
        self._parse_header()
        self._parse_sections()
        self._parse_segments()
        self._collect_exec_ranges()

    # ----------------------------------------------------------- header
    def _parse_header(self) -> None:
        data = self.data
        n = len(data)
        if n < 0x34 or data[:4] != b"\x7fELF":
            return
        elfclass, elfdata = data[4], data[5]
        if elfclass not in (1, 2) or elfdata not in (1, 2):
            return
        self.is64 = elfclass == 2
        self.le = elfdata == 1
        self.fmt = "<" if self.le else ">"
        self.addrsize = 8 if self.is64 else 4
        f = self.fmt
        try:
            (self.etype, self.machine) = struct.unpack_from(f + "HH", data, 16)
            if self.is64:
                if n < 0x40:
                    return
                (self.entry,) = struct.unpack_from(f + "Q", data, 24)
                (self.shoff,) = struct.unpack_from(f + "Q", data, 40)
                (self.shentsize,) = struct.unpack_from(f + "H", data, 58)
                (self.shnum,) = struct.unpack_from(f + "H", data, 60)
                (self.shstrndx,) = struct.unpack_from(f + "H", data, 62)
            else:
                (self.entry,) = struct.unpack_from(f + "I", data, 24)
                (self.shoff,) = struct.unpack_from(f + "I", data, 32)
                (self.shentsize,) = struct.unpack_from(f + "H", data, 46)
                (self.shnum,) = struct.unpack_from(f + "H", data, 48)
                (self.shstrndx,) = struct.unpack_from(f + "H", data, 50)
        except struct.error:
            return
        self.ok = True

    # --------------------------------------------------------- sections
    def _section_header(self, index: int) -> Optional[Dict[str, Any]]:
        """Parse one section header by index (bounds checked)."""
        data = self.data
        n = len(data)
        default_size = 64 if self.is64 else 40
        entsize = self.shentsize or default_size
        if entsize < default_size:
            entsize = default_size
        pos = self.shoff + index * entsize
        if pos + entsize > n:
            return None
        f = self.fmt
        try:
            if self.is64:
                (name, sh_type, flags, addr, offset, size, link, info,
                 align, sh_entsize) = struct.unpack_from(
                    f + "IIQQQQIIQQ", data, pos)
            else:
                (name, sh_type, flags, addr, offset, size, link, info,
                 align, sh_entsize) = struct.unpack_from(
                    f + "IIIIIIIIII", data, pos)
        except struct.error:
            return None
        return {"name_off": name, "type": sh_type, "flags": flags,
                "addr": addr, "offset": offset, "size": size,
                "link": link, "info": info, "align": align,
                "entsize": sh_entsize, "index": index}

    def _parse_sections(self) -> None:
        if not self.ok or not self.shoff:
            return
        data = self.data
        n = len(data)
        count = self.shnum
        if count == 0:
            # ELF extended numbering: real count lives in section 0's sh_size,
            # extended string-table index in section 0's sh_link.
            first = self._section_header(0)
            if first is None:
                return
            count = min(int(first["size"] or 0), MAX_SECTIONS)
            self.shnum = count
            if self.shstrndx == 0xFFFF:
                self.shstrndx = int(first["link"] or 0)
        count = min(count, MAX_SECTIONS)
        raw: List[Dict[str, Any]] = []
        for i in range(count):
            sec = self._section_header(i)
            if sec is None:
                break
            raw.append(sec)
        if not raw:
            return
        strtab = None
        if 0 < self.shstrndx < len(raw):
            sec = raw[self.shstrndx]
            if int(sec["type"]) != SHT_NOBITS and int(sec["size"]) > 0:
                start = int(sec["offset"])
                end = min(start + int(sec["size"]), n)
                if 0 <= start < end:
                    strtab = data[start:end]
        for sec in raw:
            name = ""
            if strtab is not None:
                off = int(sec["name_off"])
                if 0 <= off < len(strtab):
                    stop = strtab.find(b"\x00", off)
                    if stop < 0:
                        stop = min(off + 256, len(strtab))
                    try:
                        name = bytes(strtab[off:stop]).decode(
                            "ascii", "replace")
                    except Exception:
                        name = ""
            sec["name"] = name
            self.sections.append(sec)
            if name and name not in self._by_name:
                self._by_name[name] = sec
        text = self._by_name.get(".text")
        if text is not None and int(text["size"]) > 0:
            self.text_addr = int(text["addr"])
            self.text_end = self.text_addr + int(text["size"])
        hdr = self._by_name.get(".eh_frame_hdr")
        if hdr is not None:
            self.hdr_addr = int(hdr["addr"])

    # --------------------------------------------------------- segments
    def _parse_segments(self) -> None:
        if not self.ok:
            return
        data = self.data
        n = len(data)
        f = self.fmt
        try:
            if self.is64:
                phoff = struct.unpack_from(f + "Q", data, 32)[0]
                phentsize = struct.unpack_from(f + "H", data, 54)[0]
                phnum = struct.unpack_from(f + "H", data, 56)[0]
            else:
                phoff = struct.unpack_from(f + "I", data, 28)[0]
                phentsize = struct.unpack_from(f + "H", data, 42)[0]
                phnum = struct.unpack_from(f + "H", data, 44)[0]
        except struct.error:
            return
        if not phoff or phoff >= n:
            return
        want = 56 if self.is64 else 32
        if phentsize < want:
            phentsize = want
        self._segments: List[Tuple[int, int, int, int]] = []
        for i in range(min(int(phnum), 512)):
            pos = int(phoff) + i * int(phentsize)
            if pos + want > n:
                break
            try:
                if self.is64:
                    p_type, p_flags = struct.unpack_from(f + "II", data, pos)
                    p_offset = struct.unpack_from(f + "Q", data, pos + 8)[0]
                    p_vaddr = struct.unpack_from(f + "Q", data, pos + 16)[0]
                    p_memsz = struct.unpack_from(f + "Q", data, pos + 40)[0]
                else:
                    (p_type, p_offset, p_vaddr, _paddr, _filesz,
                     p_memsz, p_flags, _align) = struct.unpack_from(
                        f + "IIIIIIII", data, pos)
            except struct.error:
                break
            if p_type == PT_LOAD and p_memsz:
                self._segments.append((int(p_vaddr), int(p_offset),
                                       int(p_memsz), int(p_flags)))

    # ------------------------------------------------------ address maps
    def _collect_exec_ranges(self) -> None:
        if self.etype == 1:  # ET_REL: section addresses are not real VAs
            return
        ranges: List[Tuple[int, int]] = []
        for sec in self.sections:
            try:
                flags = int(sec["flags"])
                addr = int(sec["addr"])
                size = int(sec["size"])
                stype = int(sec["type"])
            except (KeyError, TypeError, ValueError):
                continue
            if not (flags & SHF_EXECINSTR) or stype == SHT_NOBITS:
                continue
            if addr <= 0 or size <= 0:
                continue
            ranges.append((addr, addr + size))
        if not ranges:
            for segs in (getattr(self, "_segments", []) or []):
                vaddr, _off, memsz, pflags = segs
                if pflags & PF_X and vaddr > 0 and memsz > 0:
                    ranges.append((vaddr, vaddr + memsz))
        ranges.sort()
        merged: List[Tuple[int, int]] = []
        for start, end in ranges:
            if merged and start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], end))
            else:
                merged.append((start, end))
        self.exec_ranges = merged

    def _in_exec(self, va: int) -> bool:
        if not self.exec_ranges:
            return True
        if self.exec_ranges[0][0] <= va < self.exec_ranges[-1][1]:
            for start, end in self.exec_ranges:
                if start <= va < end:
                    return True
                if start > va:
                    break
            return False
        return False

    def va_to_offset(self, va: int, size: int = 1) -> Optional[int]:
        """Best-effort VA -> file offset, via sections then PT_LOAD."""
        data = self.data
        n = len(data)
        for sec in self.sections:
            try:
                addr = int(sec["addr"])
                sec_size = int(sec["size"])
                offset = int(sec["offset"])
                stype = int(sec["type"])
            except (KeyError, TypeError, ValueError):
                continue
            if stype == SHT_NOBITS:
                continue
            if addr and addr <= va and va + size <= addr + sec_size:
                pos = offset + (va - addr)
                if 0 <= pos and pos + size <= n:
                    return pos
        for segs in (getattr(self, "_segments", []) or []):
            vaddr, offset, memsz, _flags = segs
            if vaddr <= va and va + size <= vaddr + memsz:
                pos = offset + (va - vaddr)
                if 0 <= pos and pos + size <= n:
                    return pos
        return None

    # ----------------------------------------------------------- helpers
    def _read_uint(self, pos: int,
                   size: int) -> Tuple[Optional[int], int]:
        data = self.data
        if size not in (1, 2, 4, 8) or pos < 0 or pos + size > len(data):
            return None, pos
        f = self.fmt
        try:
            if size == 1:
                return data[pos], pos + 1
            if size == 2:
                return struct.unpack_from(f + "H", data, pos)[0], pos + 2
            if size == 4:
                return struct.unpack_from(f + "I", data, pos)[0], pos + 4
            return struct.unpack_from(f + "Q", data, pos)[0], pos + 8
        except struct.error:
            return None, pos

    def _read_int(self, pos: int, size: int) -> Tuple[Optional[int], int]:
        value, newpos = self._read_uint(pos, size)
        if value is None:
            return None, pos
        bits = size * 8
        if value & (1 << (bits - 1)):
            value -= 1 << bits
        return value, newpos

    def _uleb(self, pos: int, limit: int) -> Tuple[Optional[int], int]:
        data = self.data
        result = 0
        shift = 0
        while pos < limit and shift <= 63:
            byte = data[pos]
            pos += 1
            result |= (byte & 0x7F) << shift
            if not (byte & 0x80):
                return result, pos
            shift += 7
        return None, pos

    def _sleb(self, pos: int, limit: int) -> Tuple[Optional[int], int]:
        data = self.data
        result = 0
        shift = 0
        byte = 0
        while pos < limit and shift <= 63:
            byte = data[pos]
            pos += 1
            result |= (byte & 0x7F) << shift
            shift += 7
            if not (byte & 0x80):
                if byte & 0x40:
                    result -= 1 << shift
                return result, pos
        return None, pos

    def _read_enc_value(self, pos: int, encoding: int,
                        limit: int) -> Tuple[Optional[int], int]:
        """Read the raw value of *encoding* (no relocation applied)."""
        fmt = encoding & 0x0F
        if fmt == PE_ABS:
            return self._read_uint(pos, self.addrsize)
        if fmt == PE_ULEB:
            return self._uleb(pos, limit)
        if fmt == PE_UDATA2:
            return self._read_uint(pos, 2)
        if fmt == PE_UDATA4:
            return self._read_uint(pos, 4)
        if fmt == PE_UDATA8:
            return self._read_uint(pos, 8)
        if fmt == PE_SLEB:
            return self._sleb(pos, limit)
        if fmt == PE_SDATA2:
            return self._read_int(pos, 2)
        if fmt == PE_SDATA4:
            return self._read_int(pos, 4)
        if fmt == PE_SDATA8:
            return self._read_int(pos, 8)
        # PE_ALIGNED is only an application: not a value format
        return None, pos

    def _decode_encoded(self, pos: int, encoding: Optional[int], limit: int,
                        field_va: Optional[int] = None,
                        datarel_base: Optional[int] = None,
                        text_addr: Optional[int] = None,
                        ) -> Tuple[Optional[int], int]:
        """Decode one DW_EH_PE pointer, applying its relocation."""
        if encoding is None or encoding == PE_OMIT:
            return None, pos
        raw, newpos = self._read_enc_value(pos, encoding, limit)
        if raw is None:
            return None, pos
        app = encoding & 0x70
        if app == PE_PCREL:
            value = (field_va if field_va is not None else 0) + raw
        elif app == PE_TEXTREL:
            value = (text_addr or 0) + raw
        elif app == PE_DATAREL:
            value = (datarel_base if datarel_base is not None else 0) + raw
        elif app == PE_FUNCREL:
            value = raw
        elif app == PE_ALIGNED:
            value = raw
        else:
            value = raw
        if value is None:
            return None, pos
        if encoding & PE_INDIRECT and value:
            deref = self.va_to_offset(value, self.addrsize)
            if deref is None:
                return None, newpos
            value, newpos2 = self._read_uint(deref, self.addrsize)
            if value is None:
                return None, newpos
            newpos = newpos2
        return value & 0xFFFFFFFFFFFFFFFF, newpos

    # -------------------------------------------------------- symbols
    def _section_at(self, index: int) -> Optional[Dict[str, Any]]:
        if 0 <= index < len(self.sections):
            return self.sections[index]
        return None

    def _read_cstr(self, sec: Optional[Dict[str, Any]], offset: int,
                   cap: int = 256) -> str:
        """Read one NUL-terminated string from *sec* at section-relative *offset*."""
        if sec is None or offset < 0:
            return ""
        try:
            start = int(sec["offset"])
            size = int(sec["size"])
            stype = int(sec["type"])
        except (KeyError, TypeError, ValueError):
            return ""
        if stype == SHT_NOBITS or size <= 0 or offset >= size:
            return ""
        data = self.data
        begin = start + offset
        end = min(start + size, begin + cap, len(data))
        if begin >= end:
            return ""
        try:
            stop = data.find(b"\x00", begin, end)
        except (AttributeError, TypeError):
            stop = -1
        if stop < 0:
            stop = end
        raw = bytes(data[begin:stop])
        try:
            return raw.decode("utf-8", "replace").strip()[:200]
        except Exception:
            return ""

    def symbol_bounds(self, sec: Optional[Dict[str, Any]],
                      cap: int = MAX_SYMBOLS
                      ) -> List[Tuple[int, int, str]]:
        """Recover ``STT_FUNC`` symbols (with names) from a symbol table."""
        if sec is None or not self.ok:
            return []
        try:
            offset = int(sec["offset"])
            size = int(sec["size"])
            entsize = int(sec["entsize"] or 0)
        except (KeyError, TypeError, ValueError):
            return []
        if entsize <= 0:
            entsize = 24 if self.is64 else 16
        min_entsize = 24 if self.is64 else 16
        if entsize < min_entsize:
            return []
        if size <= 0 or offset <= 0 or offset >= len(self.data):
            return []
        count = min(size // entsize, min(MAX_SYMBOLS, cap))
        if count <= 0:
            return []
        data = self.data
        f = self.fmt
        relocatable = self.etype == 1
        strtab = self._section_at(int(sec.get("link") or 0))
        items: List[Tuple[int, int, str]] = []
        exec_ranges = self.exec_ranges
        for i in range(count):
            pos = offset + i * entsize
            if pos + min_entsize > len(data):
                break
            try:
                if self.is64:
                    name_off, info, _other, shndx, value, st_size = \
                        struct.unpack_from(f + "IBBHQQ", data, pos)
                else:
                    # Elf32_Sym: name, value, size, info, other, shndx
                    name_off, value, st_size, info, _other, shndx = \
                        struct.unpack_from(f + "IIIBBH", data, pos)
            except struct.error:
                break
            stype = info & 0x0F
            if stype not in (STT_FUNC, STT_GNU_IFUNC):
                continue
            if shndx == 0 or value == 0:
                continue
            if relocatable:
                if not (0 < shndx < len(self.sections)):
                    continue
                va = int(self.sections[shndx]["addr"]) + int(value)
            else:
                va = int(value)
            if va < _MIN_VA:
                continue
            if exec_ranges and not _in_ranges(exec_ranges, va):
                continue
            sz = int(st_size)
            if sz < 0 or sz > MAX_SIZE:
                sz = 0
            items.append((va, sz, self._read_cstr(strtab, int(name_off))))
        return _fill_zero_sizes(items)

    # ------------------------------------------------------- eh_frame
    def _section_limit(self, sec: Dict[str, Any]) -> int:
        try:
            start = int(sec["offset"])
            size = int(sec["size"])
        except (KeyError, TypeError, ValueError):
            return 0
        if start < 0 or size <= 0:
            return 0
        return min(start + size, len(self.data))

    def _record_header(self, sec: Dict[str, Any],
                       pos: int) -> Optional[Tuple[int, int, int, int]]:
        """Return ``(length, header_len, id_size, record_end)`` for a CFI record."""
        limit = self._section_limit(sec)
        data = self.data
        if limit <= 0 or pos + 4 > limit:
            return None
        try:
            (length,) = struct.unpack_from(self.fmt + "I", data, pos)
        except struct.error:
            return None
        header_len = 4
        id_size = 4
        if length == 0xFFFFFFFF:
            if pos + 12 > limit:
                return None
            try:
                (length,) = struct.unpack_from(self.fmt + "Q", data, pos + 4)
            except struct.error:
                return None
            header_len = 12
            id_size = 8
        if length == 0:
            return 0, header_len, id_size, pos + header_len
        if length < id_size:
            return None
        rec_end = pos + header_len + int(length)
        if rec_end > limit:
            return None
        return int(length), header_len, id_size, rec_end

    def _read_id(self, pos: int, id_size: int) -> int:
        try:
            if id_size == 8:
                return struct.unpack_from(self.fmt + "Q", self.data, pos)[0]
            return struct.unpack_from(self.fmt + "I", self.data, pos)[0]
        except struct.error:
            return -1

    def _parse_cie(self, sec: Dict[str, Any],
                   rec_start: int) -> Optional[Dict[str, Any]]:
        """Parse a CIE record; return its FDE pointer encoding (or None)."""
        header = self._record_header(sec, rec_start)
        if header is None:
            return None
        _length, header_len, id_size, rec_end = header
        id_pos = rec_start + header_len
        if self._read_id(id_pos, id_size) != 0:
            return None
        data = self.data
        pos = id_pos + id_size
        if pos >= rec_end:
            return None
        version = data[pos]
        pos += 1
        aug_start = pos
        while pos < rec_end:
            byte = data[pos]
            pos += 1
            if byte == 0:
                break
        else:
            return None
        aug = bytes(data[aug_start:pos - 1]) if pos - 1 >= aug_start else b""
        code_align, pos = self._uleb(pos, rec_end)
        if code_align is None:
            return None
        data_align, pos = self._sleb(pos, rec_end)
        if data_align is None:
            return None
        if version == 1:
            if pos >= rec_end:
                return None
            _ra = data[pos]
            pos += 1
        else:
            _ra, pos = self._uleb(pos, rec_end)
            if _ra is None:
                return None
        fde_enc = PE_ABS
        if aug[:1] == b"z":
            aug_len, pos = self._uleb(pos, rec_end)
            if aug_len is None:
                return None
            aug_end = min(pos + int(aug_len), rec_end)
            try:
                for ch in aug[1:]:
                    if ch == 0x4C:      # 'L' LSDA pointer encoding
                        pos += 1
                    elif ch == 0x52:    # 'R' FDE pointer encoding
                        if pos >= aug_end:
                            break
                        fde_enc = data[pos]
                        pos += 1
                    elif ch == 0x50:    # 'P' personality routine
                        if pos >= aug_end:
                            break
                        enc = data[pos]
                        pos += 1
                        _val, pos = self._decode_encoded(
                            pos, enc, aug_end,
                            field_va=int(sec["addr"]) + (pos - int(sec["offset"])),
                            datarel_base=self.hdr_addr,
                            text_addr=self.text_addr)
                    elif ch in (0x53, 0x42, 0x47, 0x65, 0x68):
                        # 'S' signal frame / 'B' / 'G' / 'e' 'h' (eh data)
                        continue
                    else:
                        break
            except Exception:
                pass
            pos = aug_end
        return {"enc": fde_enc, "version": version,
                "code_align": code_align, "data_align": data_align}

    def _parse_fde(self, sec: Dict[str, Any], rec_start: int, header_len: int,
                   id_size: int, rec_end: int,
                   cie: Dict[str, Any]) -> Optional[Tuple[int, int]]:
        data = self.data
        pos = rec_start + header_len + id_size
        sec_addr = int(sec["addr"])
        sec_off = int(sec["offset"])
        field_va = sec_addr + (pos - sec_off)
        enc = cie.get("enc", PE_ABS)
        start, pos2 = self._decode_encoded(
            pos, enc, rec_end, field_va=field_va,
            datarel_base=self.hdr_addr, text_addr=self.text_addr)
        if start is None:
            return None
        rfmt = enc & 0x0F
        if rfmt == PE_ABS:
            range_val, _pos3 = self._read_uint(pos2, self.addrsize)
        else:
            range_val, _pos3 = self._read_enc_value(pos2, rfmt, rec_end)
        if range_val is None:
            range_val = 0
        size = int(range_val)
        if size < 0 or size > MAX_SIZE:
            size = 0
        return int(start), size

    def eh_frame_bounds(self) -> Tuple[List[Tuple[int, int]], Dict[str, Any]]:
        """Recover function ranges from ``.eh_frame`` (with hdr fallback)."""
        info: Dict[str, Any] = {}
        if self.etype == 1:
            # ET_REL: relocations are not applied, relative encodings would
            # decode to garbage.  The symbol table is authoritative there.
            info["skipped"] = "et_rel"
            return [], info
        sec = self._by_name.get(".eh_frame")
        bounds: List[Tuple[int, int]] = []
        if sec is not None:
            info["eh_frame_size"] = int(sec["size"])
            bounds = self._walk_eh_frame(sec)
            info["eh_frame_fdes"] = len(bounds)
        if not bounds:
            hdr = self._by_name.get(".eh_frame_hdr")
            if hdr is not None:
                starts = self._parse_eh_frame_hdr(hdr)
                info["eh_frame_hdr_entries"] = len(starts)
                if starts:
                    bounds = _starts_to_bounds(starts)
        return bounds, info

    def _walk_eh_frame(self, sec: Dict[str, Any]) -> List[Tuple[int, int]]:
        data = self.data
        limit = self._section_limit(sec)
        if limit <= 0:
            return []
        pos = int(sec["offset"])
        cies: Dict[int, Dict[str, Any]] = {}
        found: Dict[int, int] = {}
        fde_count = 0
        while pos + 4 <= limit and fde_count <= MAX_FDE:
            header = self._record_header(sec, pos)
            if header is None:
                break
            length, header_len, id_size, rec_end = header
            if length == 0:
                break
            id_pos = pos + header_len
            cie_id = self._read_id(id_pos, id_size)
            if cie_id < 0:
                break
            if cie_id == 0:
                if len(cies) < MAX_CIE:
                    cie = self._parse_cie(sec, pos)
                    if cie is not None:
                        cies[pos] = cie
                pos = rec_end
                continue
            cie_start = id_pos - cie_id
            cie = cies.get(cie_start)
            if cie is None and 0 <= cie_start < limit:
                cie = self._parse_cie(sec, cie_start)
                if cie is not None and len(cies) < MAX_CIE:
                    cies[cie_start] = cie
            if cie is None:
                pos = rec_end
                continue
            fde_count += 1
            try:
                bound = self._parse_fde(sec, pos, header_len, id_size,
                                        rec_end, cie)
            except Exception:
                bound = None
            if bound is not None:
                va, size = bound
                if va >= _MIN_VA and self._in_exec(va):
                    prev = found.get(va)
                    if prev is None or size > prev:
                        found[va] = size
            pos = rec_end
        return sorted(found.items())

    def _parse_eh_frame_hdr(self, sec: Dict[str, Any]) -> List[int]:
        """Fallback: function starts from the ``.eh_frame_hdr`` search table."""
        data = self.data
        limit = self._section_limit(sec)
        if limit <= 0:
            return []
        pos = int(sec["offset"])
        if pos + 4 > limit:
            return []
        hdr_va = int(sec["addr"])
        try:
            _version = data[pos]
            eh_enc = data[pos + 1]
            count_enc = data[pos + 2]
            table_enc = data[pos + 3]
        except IndexError:
            return []
        pos += 4
        _eh_frame_ptr, pos = self._decode_encoded(
            pos, eh_enc, limit, field_va=hdr_va + (pos - int(sec["offset"])),
            datarel_base=hdr_va, text_addr=self.text_addr)
        count, pos = self._decode_encoded(
            pos, count_enc, limit, field_va=hdr_va + (pos - int(sec["offset"])),
            datarel_base=hdr_va, text_addr=self.text_addr)
        if count is None or count <= 0:
            return []
        count = min(int(count), MAX_FDE)
        starts: List[int] = []
        for _ in range(count):
            field_va = hdr_va + (pos - int(sec["offset"]))
            loc, pos = self._decode_encoded(
                pos, table_enc, limit, field_va=field_va,
                datarel_base=hdr_va, text_addr=self.text_addr)
            fde_field_va = hdr_va + (pos - int(sec["offset"]))
            _fde_ptr, pos = self._decode_encoded(
                pos, table_enc, limit, field_va=fde_field_va,
                datarel_base=hdr_va, text_addr=self.text_addr)
            if loc is None:
                break
            if loc >= _MIN_VA and self._in_exec(loc):
                starts.append(int(loc))
        starts.sort()
        # keep deterministic unique starts
        out: List[int] = []
        last = -1
        for value in starts:
            if value != last:
                out.append(value)
                last = value
        return out

    # ------------------------------------------------------ text fallback
    def text_fallback(self) -> List[Tuple[int, int]]:
        entry = int(self.entry or 0)
        if entry >= _MIN_VA and self._in_exec(entry):
            return [(entry, 0)]
        if self.text_addr >= _MIN_VA:
            return [(self.text_addr, 0)]
        return []

    # ------------------------------------------------------------ driver
    def recover(self, cap: int = MAX_FUNCTIONS
                ) -> Tuple[str, List[Tuple], Dict[str, Any]]:
        info: Dict[str, Any] = {
            "elf_class": 64 if self.is64 else 32,
            "elf_endian": "little" if self.le else "big",
            "elf_type": self.etype,
            "machine": self.machine,
            "sections": len(self.sections),
        }
        symtab = self.symbol_bounds(self._by_name.get(".symtab"))
        dynsym = self.symbol_bounds(self._by_name.get(".dynsym"))
        info["symtab_funcs"] = len(symtab)
        info["dynsym_funcs"] = len(dynsym)
        symbols = _merge_bounds(symtab, dynsym)
        if symbols:
            source = "elf-symbols"
            bounds = symbols
            # .dynsym only sees exported functions; for stripped shared
            # libraries .eh_frame usually covers far more of the code.
            if not symtab:
                fde, fde_info = self.eh_frame_bounds()
                info.update(fde_info)
                if len(fde) > len(bounds):
                    source = "elf-eh-frame"
                    bounds = fde
        else:
            fde, fde_info = self.eh_frame_bounds()
            info.update(fde_info)
            if fde:
                source = "elf-eh-frame"
                bounds = fde
            else:
                fallback = self.text_fallback()
                if fallback:
                    source = "elf-text-fallback"
                    bounds = fallback
                else:
                    return "", [], info
        bounds = _merge_bounds(bounds)
        info["named"] = sum(1 for item in bounds if len(item) > 2 and item[2])
        info["total"] = len(bounds)
        info["capped"] = cap > 0 and len(bounds) > cap
        if cap > 0:
            bounds = bounds[:cap]
        return source, bounds, info


# --------------------------------------------------------------- helpers
def _in_ranges(ranges: List[Tuple[int, int]], va: int) -> bool:
    if not ranges:
        return True
    if va < ranges[0][0] or va >= ranges[-1][1]:
        return False
    for start, end in ranges:
        if start <= va < end:
            return True
        if start > va:
            break
    return False


def _fill_zero_sizes(items: List[Tuple]) -> List[Tuple[int, int, str]]:
    """Give zero-sized symbols the distance to the next symbol start."""
    if not items:
        return []
    ordered = sorted(items, key=lambda pair: pair[0])
    out: List[Tuple[int, int, str]] = []
    last_va = -1
    for idx, item in enumerate(ordered):
        va, size = int(item[0]), int(item[1])
        name = item[2] if len(item) > 2 else ""
        if va == last_va:
            if size > out[-1][1]:
                out[-1] = (va, size, out[-1][2] or name)
            continue
        if size <= 0:
            nxt = 0
            for j in range(idx + 1, len(ordered)):
                if int(ordered[j][0]) > va:
                    nxt = int(ordered[j][0])
                    break
            if nxt > va:
                size = min(nxt - va, MAX_SIZE)
        out.append((va, size, name))
        last_va = va
    return out


def _merge_bounds(*groups: List[Tuple]) -> List[Tuple[int, int, str]]:
    merged: Dict[int, Tuple[int, str]] = {}
    for group in groups:
        for item in group:
            va, size = int(item[0]), int(item[1])
            name = item[2] if len(item) > 2 else ""
            if va <= 0:
                continue
            prev = merged.get(va)
            if prev is None:
                merged[va] = (size, name)
            else:
                merged[va] = (max(size, prev[0]), prev[1] or name)
    return [(va, size, name) for va, (size, name) in sorted(merged.items())]


def _starts_to_bounds(starts: List[int]) -> List[Tuple[int, int, str]]:
    out: List[Tuple[int, int, str]] = []
    for idx, va in enumerate(starts):
        if idx + 1 < len(starts):
            size = starts[idx + 1] - va
            if size <= 0 or size > MAX_SIZE:
                size = 0
        else:
            size = 0
        out.append((va, size, ""))
    return out


# ------------------------------------------------------------- public API
def elf_function_bounds(path: str,
                        cap: int = MAX_FUNCTIONS,
                        ) -> Tuple[str, List[Tuple], Dict[str, Any]]:
    """Recover ``(source, [(va, size)], info)`` function bounds from an ELF.

    Never raises: malformed files yield ``("", [], {"error": ...})``.
    """
    try:
        with _mapped(path) as data:
            elf = _Elf(data)
            if not elf.ok:
                return "", [], {"error": "not an ELF file"}
            return elf.recover(cap)
    except Exception as exc:  # pragma: no cover - defensive
        return "", [], {"error": f"{type(exc).__name__}: {exc}"}
