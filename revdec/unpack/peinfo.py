"""Minimal PE parser + header patcher for the forced-unpacker.

The rebuild path needs byte-exact control over section layout (packers leave
raw sizes at zero, sections out of order, overlap, etc.), so we parse the
headers with :mod:`struct` directly instead of relying on a library that wants
to keep the file "as is".  ``pefile`` is used opportunistically as a second
opinion for imports because it handles bound/ordinal imports and odd section
layouts robustly; a small hand-written parser is the fallback.

Only PE32 / PE32+ little-endian images are supported (x86 and x86_64).
"""
from __future__ import annotations

import math
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from ..util import entropy as _entropy

# section characteristics
SCN_CNT_CODE = 0x00000020
SCN_CNT_INITIALIZED_DATA = 0x00000040
SCN_CNT_UNINITIALIZED_DATA = 0x00000080
SCN_MEM_DISCARDABLE = 0x02000000
SCN_MEM_NOT_CACHED = 0x04000000
SCN_MEM_NOT_PAGED = 0x08000000
SCN_MEM_SHARED = 0x10000000
SCN_MEM_EXECUTE = 0x20000000
SCN_MEM_READ = 0x40000000
SCN_MEM_WRITE = 0x80000000

# data directory indexes
DIR_EXPORT = 0
DIR_IMPORT = 1
DIR_RESOURCE = 2
DIR_EXCEPTION = 3
DIR_SECURITY = 4
DIR_BASERELOC = 5
DIR_DEBUG = 6
DIR_ARCHITECTURE = 7
DIR_GLOBALPTR = 8
DIR_TLS = 9
DIR_LOAD_CONFIG = 10
DIR_BOUND_IMPORT = 11
DIR_IAT = 12
DIR_DELAY_IMPORT = 13
DIR_CLR = 14
DIR_RESERVED = 15

PE32_MAGIC = 0x10B
PE32P_MAGIC = 0x20B

MACHINE_X86 = 0x014C
MACHINE_X64 = 0x8664


def align_up(value: int, alignment: int) -> int:
    if alignment <= 1:
        return value
    return (value + alignment - 1) // alignment * alignment


def perms_from_characteristics(ch: int) -> str:
    """'rwx' style permission string (always at least r for mapped images)."""
    p = ""
    if ch & SCN_MEM_READ or not (ch & (SCN_MEM_WRITE | SCN_MEM_EXECUTE)):
        p += "r"
    else:
        p += "r"
    p += "w" if ch & SCN_MEM_WRITE else "-"
    p += "x" if ch & SCN_MEM_EXECUTE else "-"
    return p


@dataclass
class Section:
    name: str = ""
    va: int = 0                 # RVA
    vsize: int = 0
    raw_offset: int = 0
    raw_size: int = 0
    characteristics: int = 0
    raw_entropy: float = 0.0
    _index: int = 0

    @property
    def end_va(self) -> int:
        return self.va + max(self.vsize, self.raw_size)

    @property
    def is_exec(self) -> bool:
        return bool(self.characteristics & SCN_MEM_EXECUTE)

    @property
    def is_write(self) -> bool:
        return bool(self.characteristics & SCN_MEM_WRITE)

    @property
    def is_code(self) -> bool:
        return bool(self.characteristics & (SCN_CNT_CODE | SCN_MEM_EXECUTE))

    @property
    def perms(self) -> str:
        return perms_from_characteristics(self.characteristics)

    def to_dict(self) -> Dict:
        return {
            "name": self.name, "va": hex(self.va), "vsize": self.vsize,
            "raw_offset": hex(self.raw_offset), "raw_size": self.raw_size,
            "characteristics": hex(self.characteristics),
            "perms": self.perms, "entropy": round(self.raw_entropy, 3),
        }


@dataclass
class ImportRef:
    """One imported function (module + name/ordinal + IAT slot RVA)."""
    module: str = ""
    name: str = ""
    ordinal: Optional[int] = None
    iat_rva: int = 0
    int_rva: int = 0
    thunk_index: int = 0

    @property
    def key(self) -> Tuple[str, str, Optional[int]]:
        return (self.module.lower(), self.name, self.ordinal)


class PEImage:
    """Parsed PE image (headers + sections + imports) with RVA helpers."""

    def __init__(self, path: str) -> None:
        self.path = path
        with open(path, "rb") as fh:
            self.data = fh.read()
        self.error = ""
        self.e_lfanew = 0
        self.machine = 0
        self.bits = 0
        self.image_base = 0
        self.entry_rva = 0
        self.section_alignment = 0x1000
        self.file_alignment = 0x200
        self.size_of_image = 0
        self.size_of_headers = 0
        self.subsystem = 0
        self.nsections = 0
        self.size_opt = 0
        self.checksum_offset = 0
        self.opt_offset = 0
        self.section_table_offset = 0
        self.data_dirs: List[Tuple[int, int]] = []
        self.sections: List[Section] = []
        self.imports: List[ImportRef] = []
        self.tls_dir: Tuple[int, int] = (0, 0)
        self._parse()

    # ------------------------------------------------------------- parsing
    def _parse(self) -> None:
        data = self.data
        if len(data) < 0x40 or data[:2] != b"MZ":
            self.error = "not an MZ/PE file"
            return
        try:
            self.e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        except struct.error:
            self.error = "truncated DOS header"
            return
        if self.e_lfanew + 24 > len(data) or data[self.e_lfanew:self.e_lfanew + 4] != b"PE\x00\x00":
            self.error = "missing PE signature"
            return
        pe = self.e_lfanew + 4
        (self.machine, self.nsections, _ts, _symp, _nsym, self.size_opt,
         _chars) = struct.unpack_from("<HHIIIHH", data, pe)
        self.opt_offset = pe + 20
        if self.opt_offset + 2 > len(data):
            self.error = "truncated optional header"
            return
        magic = struct.unpack_from("<H", data, self.opt_offset)[0]
        if magic == PE32P_MAGIC:
            self.bits = 64
        elif magic == PE32_MAGIC:
            self.bits = 32
        else:
            self.error = f"bad optional header magic 0x{magic:x}"
            return
        o = self.opt_offset
        try:
            self.entry_rva = struct.unpack_from("<I", data, o + 16)[0]
            if self.bits == 64:
                self.image_base = struct.unpack_from("<Q", data, o + 24)[0]
                self.section_alignment = struct.unpack_from("<I", data, o + 32)[0]
                self.file_alignment = struct.unpack_from("<I", data, o + 36)[0]
                self.size_of_image = struct.unpack_from("<I", data, o + 56)[0]
                self.size_of_headers = struct.unpack_from("<I", data, o + 60)[0]
                self.subsystem = struct.unpack_from("<H", data, o + 68)[0]
                self.checksum_offset = o + 64
                ndir_off = o + 108
                self.data_dirs = self._read_dirs(o + 112)
            else:
                self.image_base = struct.unpack_from("<I", data, o + 28)[0]
                self.section_alignment = struct.unpack_from("<I", data, o + 32)[0]
                self.file_alignment = struct.unpack_from("<I", data, o + 36)[0]
                self.size_of_image = struct.unpack_from("<I", data, o + 56)[0]
                self.size_of_headers = struct.unpack_from("<I", data, o + 60)[0]
                self.subsystem = struct.unpack_from("<H", data, o + 68)[0]
                self.checksum_offset = o + 64
                ndir_off = o + 92
                self.data_dirs = self._read_dirs(o + 96)
            _ = struct.unpack_from("<I", data, ndir_off)[0]
        except struct.error:
            self.error = "truncated optional header"
            return
        self.section_table_offset = o + self.size_opt
        self._parse_sections()
        if not self.sections and not self.error:
            self.error = "no sections"
        self._parse_imports()
        self._parse_tls()
        for sec in self.sections:
            sec.raw_entropy = self._section_entropy(sec)

    def _read_dirs(self, off: int) -> List[Tuple[int, int]]:
        dirs: List[Tuple[int, int]] = []
        for i in range(16):
            try:
                dirs.append(struct.unpack_from("<II", self.data, off + i * 8))
            except struct.error:
                dirs.append((0, 0))
        return dirs

    def _parse_sections(self) -> None:
        off = self.section_table_offset
        for i in range(min(self.nsections, 96)):
            base = off + i * 40
            if base + 40 > len(self.data):
                break
            raw = self.data[base:base + 8]
            name = raw.split(b"\x00", 1)[0].decode("latin-1", "replace")
            vsize, va, raw_size, raw_off, _pr, _pl, _nr, _nl, ch = \
                struct.unpack_from("<IIIIIIHHI", self.data, base + 8)
            self.sections.append(Section(name, va, vsize, raw_off, raw_size,
                                         ch, _index=i))

    def _section_entropy(self, sec: Section) -> float:
        if sec.raw_size == 0 or sec.raw_offset == 0:
            return 0.0
        blob = self.data[sec.raw_offset:sec.raw_offset + sec.raw_size]
        return _entropy(blob[: min(len(blob), 1 << 20)])

    def _parse_imports(self) -> None:
        rva, size = self.dir(DIR_IMPORT)
        if not rva:
            return
        ptr = 8 if self.bits == 64 else 4
        limit = min(size or 0x1000, 0x10000)
        off = self.rva_to_offset(rva)
        if off is None:
            return
        pos = off
        seen_modules = 0
        while pos + 20 <= len(self.data) and seen_modules < 256:
            try:
                oft, _ts, _fc, name_rva, ft = struct.unpack_from("<IIIII", self.data, pos)
            except struct.error:
                break
            if not (oft or name_rva or ft):
                break
            module = self._read_cstr_rva(name_rva, 260) or f"module_{seen_modules}"
            int_rva = oft or ft
            iat_rva = ft
            self._parse_thunks(module, int_rva, iat_rva)
            seen_modules += 1
            pos += 20

    def _parse_thunks(self, module: str, int_rva: int, iat_rva: int) -> None:
        if not int_rva:
            return
        ptr = 8 if self.bits == 64 else 4
        flag_bit = 1 << (ptr * 8 - 1)
        mask = flag_bit - 1
        fmt = "<Q" if self.bits == 64 else "<I"
        off = self.rva_to_offset(int_rva)
        if off is None:
            return
        for i in range(4096):
            pos = off + i * ptr
            if pos + ptr > len(self.data):
                break
            value = struct.unpack_from(fmt, self.data, pos)[0]
            if value == 0:
                break
            ordinal: Optional[int] = None
            name = ""
            if value & flag_bit:
                ordinal = value & 0xFFFF
            else:
                # the thunk value points at IMAGE_IMPORT_BY_NAME:
                # 2-byte hint followed by the null-terminated name
                name = self._read_cstr_rva((value & mask) + 2, 260)
                if not name:
                    continue
            self.imports.append(ImportRef(
                module=module, name=name, ordinal=ordinal,
                iat_rva=iat_rva + i * ptr if iat_rva else 0,
                int_rva=int_rva, thunk_index=i))

    def _parse_tls(self) -> None:
        rva, size = self.dir(DIR_TLS)
        self.tls_dir = (rva, size)

    # -------------------------------------------------------------- helpers
    def dir(self, index: int) -> Tuple[int, int]:
        if 0 <= index < len(self.data_dirs):
            return self.data_dirs[index]
        return (0, 0)

    def rva_to_offset(self, rva: int) -> Optional[int]:
        for sec in self.sections:
            span = max(sec.vsize, sec.raw_size)
            if sec.va <= rva < sec.va + span:
                delta = rva - sec.va
                if delta >= sec.raw_size:
                    return None
                return sec.raw_offset + delta
        if rva < self.size_of_headers:
            return rva
        return None

    def read_rva(self, rva: int, size: int) -> bytes:
        off = self.rva_to_offset(rva)
        if off is None:
            return b""
        return self.data[off:off + size]

    def _read_cstr_rva(self, rva: int, limit: int = 260) -> str:
        off = self.rva_to_offset(rva)
        if off is None:
            return ""
        raw = self.data[off:off + limit]
        return raw.split(b"\x00", 1)[0].decode("latin-1", "replace")

    def section_at_rva(self, rva: int) -> Optional[Section]:
        for sec in self.sections:
            if sec.va <= rva < sec.va + max(sec.vsize, sec.raw_size):
                return sec
        return None

    def section_index_at_rva(self, rva: int) -> int:
        for i, sec in enumerate(self.sections):
            if sec.va <= rva < sec.va + max(sec.vsize, sec.raw_size):
                return i
        return -1

    def section_at_va(self, va: int) -> Optional[Section]:
        if va < self.image_base:
            return None
        return self.section_at_rva(va - self.image_base)

    @property
    def image_end_va(self) -> int:
        return self.image_base + self.size_of_image

    @property
    def max_section_end(self) -> int:
        return max((s.end_va for s in self.sections), default=self.size_of_headers)

    @property
    def first_exec_section_index(self) -> int:
        for i, sec in enumerate(self.sections):
            if sec.is_exec and sec.va:
                return i
        return -1

    @property
    def entry_section_index(self) -> int:
        return self.section_index_at_rva(self.entry_rva)

    def entry_section(self) -> Optional[Section]:
        return self.section_at_rva(self.entry_rva)

    def header_bytes(self) -> bytes:
        return bytes(self.data[:self.size_of_headers])

    # ---------------------------------------------------------------- summary
    def to_dict(self) -> Dict:
        return {
            "path": self.path,
            "bits": self.bits,
            "machine": hex(self.machine),
            "image_base": hex(self.image_base),
            "entry_rva": hex(self.entry_rva),
            "entry_va": hex(self.image_base + self.entry_rva),
            "size_of_image": self.size_of_image,
            "size_of_headers": self.size_of_headers,
            "section_alignment": self.section_alignment,
            "file_alignment": self.file_alignment,
            "subsystem": self.subsystem,
            "sections": [s.to_dict() for s in self.sections],
            "imports": len(self.imports),
            "import_modules": sorted({i.module for i in self.imports}),
            "tls": {"rva": hex(self.tls_dir[0]), "size": self.tls_dir[1]}
            if self.tls_dir[0] else None,
            "error": self.error,
        }

    # -------------------------------------------------------- import fallback
    def imports_by_module(self) -> Dict[str, List[ImportRef]]:
        out: Dict[str, List[ImportRef]] = {}
        for imp in self.imports:
            out.setdefault(imp.module, []).append(imp)
        return out


def pefile_imports(path: str) -> List[ImportRef]:
    """Cross-check imports with pefile (returns [] when pefile is unavailable)."""
    try:
        import pefile  # type: ignore
    except Exception:
        return []
    try:
        pe = pefile.PE(path, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    except Exception:
        return []
    out: List[ImportRef] = []
    try:
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            mod = entry.dll.decode("latin-1", "replace") if entry.dll else ""
            for imp in entry.imports:
                out.append(ImportRef(
                    module=mod,
                    name=(imp.name.decode("latin-1", "replace") if imp.name else ""),
                    ordinal=imp.ordinal if not imp.name else None,
                    iat_rva=imp.address - pe.OPTIONAL_HEADER.ImageBase
                    if imp.address else 0,
                    int_rva=0,
                    thunk_index=0,
                ))
    except Exception:
        return []
    return out
