"""Apple runtime metadata backend (stage ``analysis``).

Reversing a modern macOS/iOS app is mostly about *names*: Swift type
descriptors, stored properties and ObjC selectors survive ``strip`` because
the runtime needs them, but they are not ordinary symbols -- they live in
dedicated metadata sections, which a plain symbol/string scan cannot decode.

This backend recovers that metadata from the raw Mach-O image:

* **Swift 5 reflection metadata** -- ``__swift5_types`` (nominal type
  descriptors), ``__swift5_protos`` (protocol descriptors) and
  ``__swift5_fieldmd`` (field descriptors).  All of them use self-relative
  pointers, so no relocation / chained-fixup handling is needed; type and
  field names are demangled with the toolchain's ``swift-demangle``.
* **Objective-C runtime metadata** -- ``otool -ov`` class dump is decoded
  (classes, superclasses, instance size, methods with type encodings and IMP
  addresses, ivars, properties, protocols, categories).  ``otool`` is the one
  Apple tool that already resolves chained fixups and pointer authentication,
  which is why the class list is read through it; a section scan
  (``__objc_classname`` / ``__objc_methname``) is the fallback when ``otool``
  is unavailable.

A second pass (:class:`AppleNameBackend`, after the decompilers) feeds the
recovered names back into the report: Swift symbol table entries and r2/Ghidra
function names that still carry mangled ``_$s...`` names are renamed with the
demangled form, and functions whose address matches an ObjC IMP get the real
selector (``-[Class selector:]``).  That makes ``Functions`` / ``pdc`` output
readable instead of a wall of ``_$s4App...``).

Everything is bounded (sections are tiny, but ObjC class lists of huge
frameworks are not), and every failure degrades to a note in
``tool_results["apple_meta"]`` -- the backend never raises to the pipeline.
"""
from __future__ import annotations

import os
import re
import shutil
import struct
import subprocess
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ..model import Report
from .base import STAGE_ANALYSIS, Backend, Context

NAME = "apple_meta"

# --------------------------------------------------------------------- caps
MAX_SWIFT_TYPES = 800
MAX_SWIFT_FIELDS = 48
MAX_SWIFT_PROTOS = 300
MAX_SYMBOL_NAMES = 4000
MAX_OBJC_CLASSES = 600
MAX_OBJC_METHODS = 80
MAX_OBJC_IVARS = 64
MAX_OBJC_PROPS = 32
MAX_OBJC_PROTOS = 300
MAX_OTOOL_LINES = 400_000
MAX_IMAGE_BYTES = 256 << 20          # do not load bigger images just for names
OTOOL_MAX_BYTES = 64 << 20           # otool -ov output explodes on huge frameworks
OTOOL_TIMEOUT = 60.0

# ---------------------------------------------------------------- Mach-O ABI
MH_MAGIC = 0xFEEDFACE
MH_CIGAM = 0xCEFAEDFE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
LC_SEGMENT = 0x1
LC_SEGMENT_64 = 0x19
LC_DYLD_CHAINED_FIXUPS = 0x80000034

CONTEXT_KIND = {
    0: "module", 1: "extension", 2: "anonymous", 3: "protocol",
    4: "opaque", 16: "class", 17: "struct", 18: "enum",
}
NOMINAL_KINDS = (16, 17, 18)

CPU_ARCH = {
    0x00000007: "i386",
    0x01000007: "x86_64",
    0x0000000C: "arm",
    0x0100000C: "arm64",
    0x0200000C: "arm64_32",
    0x00000012: "ppc",
    0x01000012: "ppc64",
}


def _arch_name(cputype: int) -> str:
    return CPU_ARCH.get(cputype & 0xFFFFFFFF, hex(cputype))


def _image_arch(img: "_Image") -> str:
    """Architecture label incl. the arm64e subtype (needed for ``otool -arch``)."""
    if (img.cputype & 0xFFFFFFFF) == 0x0100000C and (img.cpusubtype & 0x00FFFFFF) == 2:
        return "arm64e"
    return _arch_name(img.cputype)


# ------------------------------------------------------------------ demangle
_DEMANGLER: Optional[str] = None
_DEMANGLER_PROBED = False
_DEMANGLE_CACHE: Dict[str, str] = {}
_MANGLED_RE = re.compile(r"(?:\$s|\$S|_Tt)")


def _demangler() -> Optional[str]:
    """Locate ``swift-demangle`` (PATH, /usr/bin or the active Xcode)."""
    global _DEMANGLER, _DEMANGLER_PROBED
    if _DEMANGLER_PROBED:
        return _DEMANGLER
    _DEMANGLER_PROBED = True
    for candidate in (shutil.which("swift-demangle"), "/usr/bin/swift-demangle"):
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            _DEMANGLER = candidate
            return _DEMANGLER
    try:
        out = subprocess.run(["xcrun", "--find", "swift-demangle"],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             timeout=10, text=True)
        path = (out.stdout or "").strip()
        if out.returncode == 0 and path and os.path.isfile(path):
            _DEMANGLER = path
    except (OSError, subprocess.SubprocessError):
        pass
    return _DEMANGLER


def _looks_mangled(name: str) -> bool:
    return bool(name) and bool(_MANGLED_RE.search(name))


def _demangle(names: Iterable[str]) -> Dict[str, str]:
    """Batch-demangle names; returns ``{original: demangled}`` (identity on miss)."""
    todo: List[str] = []
    for name in dict.fromkeys(n for n in names if n):
        if name not in _DEMANGLE_CACHE:
            todo.append(name)
    if not todo:
        return {n: _DEMANGLE_CACHE.get(n, n) for n in names if n}
    tool = _demangler()
    if not tool:
        for name in todo:
            _DEMANGLE_CACHE[name] = name
        return {n: _DEMANGLE_CACHE.get(n, n) for n in names if n}
    for start in range(0, len(todo), 500):
        batch = todo[start:start + 500]
        try:
            proc = subprocess.run([tool], input="\n".join(batch) + "\n",
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  timeout=45, text=True)
            lines = (proc.stdout or "").splitlines()
        except (OSError, subprocess.SubprocessError):
            lines = []
        if len(lines) == len(batch):
            for src, dst in zip(batch, lines):
                _DEMANGLE_CACHE[src] = dst.strip() or src
        else:  # unexpected tool behaviour: keep names untouched
            for src in batch:
                _DEMANGLE_CACHE[src] = src
    return {n: _DEMANGLE_CACHE.get(n, n) for n in names if n}


def _demangle_type(mangled: str) -> str:
    """Field/type metadata stores *substituted* manglings (``SS``, ``Si``)."""
    if not mangled:
        return ""
    probe = mangled if _looks_mangled(mangled) else "$s" + mangled
    return _demangle([probe]).get(probe, mangled)


# ------------------------------------------------------------------ Mach-O
class _Image:
    """One Mach-O slice (thin image) parsed from ``data[base:base+size]``."""

    def __init__(self, data: bytes, base: int, size: int) -> None:
        self.data = data
        self.base = base
        self.size = size
        self.endian = "<"
        self.bits = 64
        self.cputype = 0
        self.cpusubtype = 0
        self.filetype = 0
        self.segments: List[Tuple[str, int, int, int, int]] = []
        self._sections: Dict[str, List[Tuple[int, int, int]]] = {}
        self.image_base = 0
        self.chained_fixups: Optional[Tuple[int, int]] = None
        self._parse_header()
        for name, vmaddr, _vmsize, _fileoff, filesize in self.segments:
            if vmaddr and (name == "__TEXT" or filesize):
                self.image_base = vmaddr if not self.image_base else min(self.image_base, vmaddr)

    # -- low level ---------------------------------------------------
    def _unpack(self, fmt: str, offset: int) -> Tuple[Any, ...]:
        return struct.unpack_from(self.endian + fmt, self.data, offset)

    def u32(self, offset: int) -> int:
        return struct.unpack_from(self.endian + "I", self.data, offset)[0]

    def i32(self, offset: int) -> int:
        return struct.unpack_from(self.endian + "i", self.data, offset)[0]

    def u16(self, offset: int) -> int:
        return struct.unpack_from(self.endian + "H", self.data, offset)[0]

    def u64(self, offset: int) -> int:
        return struct.unpack_from(self.endian + "Q", self.data, offset)[0]

    def ptr(self, offset: int) -> int:
        return self.u64(offset) if self.bits == 64 else self.u32(offset)

    # -- header / load commands --------------------------------------
    def _parse_header(self) -> None:
        if self.size < 32:
            raise ValueError("truncated Mach-O")
        raw = self.data[self.base:self.base + 4]
        magic_le = struct.unpack_from("<I", raw, 0)[0]
        if magic_le in (MH_MAGIC, MH_MAGIC_64):
            self.endian = "<"
            magic = magic_le
        else:
            magic = struct.unpack_from(">I", raw, 0)[0]
            self.endian = ">"
        if magic in (MH_MAGIC, MH_CIGAM):
            self.bits = 32
        elif magic in (MH_MAGIC_64, MH_CIGAM_64):
            self.bits = 64
        else:
            raise ValueError(f"not Mach-O: {magic:#x}")
        hdr = self.base
        self.cputype = self.u32(hdr + 4)
        self.cpusubtype = self.u32(hdr + 8)
        self.filetype = self.u32(hdr + 12)
        ncmds = self.u32(hdr + 16)
        off = hdr + (32 if self.bits == 64 else 28)
        for _ in range(min(ncmds, 100_000)):
            if off + 8 > self.base + self.size:
                break
            cmd = self.u32(off)
            cmdsize = self.u32(off + 4)
            if cmdsize < 8:
                break
            if cmd in (LC_SEGMENT, LC_SEGMENT_64):
                self._parse_segment(off, cmd == LC_SEGMENT_64)
            elif cmd == LC_DYLD_CHAINED_FIXUPS:
                try:
                    dataoff, datasize = struct.unpack_from(self.endian + "II", self.data, off + 8)
                    self.chained_fixups = (dataoff, datasize)
                except struct.error:
                    pass
            off += cmdsize

    def _parse_segment(self, off: int, is64: bool) -> None:
        end = self.endian
        segname = self.data[off + 8:off + 24].rstrip(b"\0").decode("latin-1")
        if is64:
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from(end + "QQQQ", self.data, off + 24)
            nsects = self.u32(off + 64)
            sec = off + 72
            sec_size = 80
        else:
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from(end + "IIII", self.data, off + 24)
            nsects = self.u32(off + 48)
            sec = off + 56
            sec_size = 68
        self.segments.append((segname, vmaddr, vmsize, fileoff, filesize))
        for i in range(min(nsects, 4096)):
            so = sec + i * sec_size
            if so + sec_size > self.base + self.size:
                break
            sectname = self.data[so:so + 16].rstrip(b"\0").decode("latin-1")
            if is64:
                addr, size = struct.unpack_from(end + "QQ", self.data, so + 32)
                offset = self.u32(so + 48)
            else:
                addr, size = struct.unpack_from(end + "II", self.data, so + 32)
                offset = self.u32(so + 40)
            if size:
                self._sections.setdefault(sectname, []).append((addr, size, offset))

    # -- address mapping ---------------------------------------------
    def section(self, name: str) -> Optional[Tuple[int, int, int]]:
        """Return ``(vmaddr, size, file_offset)`` for a section (first match)."""
        items = self._sections.get(name) or []
        if not items:
            return None
        addr, size, offset = items[0]
        if offset <= 0 or offset + size > len(self.data):
            return None
        return addr, size, offset

    def sections(self, name: str) -> List[Tuple[int, int, int]]:
        return [(a, s, o) for (a, s, o) in self._sections.get(name, [])
                if 0 < o and o + s <= len(self.data)]

    def va2off(self, va: int) -> Optional[int]:
        for _name, vmaddr, vmsize, fileoff, filesize in self.segments:
            if vmaddr <= va < vmaddr + vmsize:
                if filesize and va - vmaddr >= filesize:
                    return None
                off = self.base + fileoff + (va - vmaddr)
                if 0 <= off < len(self.data):
                    return off
                return None
        return None

    def fileoff_to_va(self, fileoff: int) -> Optional[int]:
        for _name, vmaddr, _vmsize, seg_fileoff, filesize in self.segments:
            if seg_fileoff <= fileoff < seg_fileoff + filesize:
                return vmaddr + (fileoff - seg_fileoff)
        return None

    def cstr(self, va: int, limit: int = 512) -> str:
        off = self.va2off(va)
        if off is None:
            return ""
        end = self.data.find(b"\0", off)
        if end < 0:
            return ""
        raw = self.data[off:min(end, off + limit)]
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("latin-1", "replace")
        return text.replace("\n", " ").replace("\r", " ").strip()

    def rel(self, field_va: int) -> int:
        """Resolve a Swift *direct* self-relative pointer stored at ``field_va``.

        All descriptor fields used here (context/type/protocol/field names and
        ``FieldDescriptor``/``FieldRecord`` pointers) are direct relative
        pointers.  The target offset may be odd because reflection strings are
        packed without alignment, so no indirectable-pointer decoding applies.
        """
        off = self.va2off(field_va)
        if off is None:
            return 0
        return field_va + self.i32(off)


def _fat_slices(data: bytes) -> List[Tuple[int, int, int]]:
    """Return ``(file_offset, size, cputype)`` for every slice of the image."""
    if len(data) < 8:
        return []
    magic = struct.unpack_from(">I", data, 0)[0]
    if magic not in (FAT_MAGIC, FAT_MAGIC_64):
        cputype = struct.unpack_from("<I", data, 4)[0]
        return [(0, len(data), cputype)]
    nfat = struct.unpack_from(">I", data, 4)[0]
    slices: List[Tuple[int, int, int]] = []
    off = 8
    for _ in range(min(nfat, 64)):
        if magic == FAT_MAGIC_64:
            if off + 32 > len(data):
                break
            cputype, _sub, offset, size, _align, _res = struct.unpack_from(">iiQQII", data, off)
            off += 32
        else:
            if off + 20 > len(data):
                break
            cputype, _sub, offset, size, _align = struct.unpack_from(">iiIII", data, off)
            off += 20
        if offset + size <= len(data):
            slices.append((offset, size, cputype))
    return slices


def _primary_slice(slices: List[Tuple[int, int, int]]) -> Tuple[int, int, int]:
    for item in slices:
        if "arm64" in _arch_name(item[2]):
            return item
    return slices[0]


# ------------------------------------------------------- chained fixup binds
# Pointer formats (dyld_chained_fixups.h) that carry bind entries we care
# about; the *_KERNEL_CACHE variants are not used by user-space binaries.
_CHAINED_ARM64E_FORMATS = {1, 9, 10, 12}
_CHAINED_64_FORMATS = {2, 6}


def _chained_bind_map(img: "_Image", limit: int = 250_000) -> Dict[int, str]:
    """Return ``{slot_va: imported symbol name}`` for chained-fixup bind slots.

    Swift conformances to standard-library protocols store the protocol
    descriptor through a GOT slot; the slot is filled by a chained-fixup
    *bind*.  Recovering the bind ordinal -> import name mapping is what lets
    the conformance parser name ``Swift.Equatable``/``Swift.Hashable`` instead
    of leaving dangling pointers.
    """
    binds: Dict[int, str] = {}
    if not img.chained_fixups:
        return binds
    data = img.data
    base = img.base + img.chained_fixups[0]
    if base < 0 or base + 28 > len(data):
        return binds
    try:
        (_version, starts_off, imports_off, symbols_off,
         imports_count, imports_fmt, symbols_fmt) = struct.unpack_from("<7I", data, base)
    except struct.error:
        return binds
    if not starts_off or symbols_fmt not in (0,):
        return binds
    starts = base + starts_off
    try:
        seg_count = struct.unpack_from("<I", data, starts)[0]
    except struct.error:
        return binds
    symbols_base = base + symbols_off
    imports: List[str] = []
    for index in range(min(imports_count, 100_000)):
        try:
            if imports_fmt == 1:
                entry = struct.unpack_from("<I", data, base + imports_off + index * 4)[0]
                name_off = entry >> 9
            elif imports_fmt == 2:
                entry = struct.unpack_from("<I", data, base + imports_off + index * 8)[0]
                name_off = entry >> 9
            elif imports_fmt == 3:
                entry = struct.unpack_from("<Q", data, base + imports_off + index * 8)[0]
                name_off = entry >> 32
            else:
                break
        except struct.error:
            break
        start = symbols_base + name_off
        end = data.find(b"\0", start)
        if end < 0:
            imports.append("")
            continue
        try:
            imports.append(data[start:end].decode("utf-8"))
        except UnicodeDecodeError:
            imports.append("")
    for seg_index in range(min(seg_count, 64)):
        try:
            seg_info_off = struct.unpack_from("<I", data, starts + 4 + seg_index * 4)[0]
        except struct.error:
            break
        if not seg_info_off:
            continue
        seg = starts + seg_info_off
        try:
            _size, page_size, ptr_format = struct.unpack_from("<IHH", data, seg)
            segment_offset = struct.unpack_from("<Q", data, seg + 8)[0]
            _max_valid, page_count = struct.unpack_from("<IH", data, seg + 16)
        except struct.error:
            continue
        arm64e = ptr_format in _CHAINED_ARM64E_FORMATS
        ptr64 = ptr_format in _CHAINED_64_FORMATS
        if not (arm64e or ptr64):
            continue
        for page in range(min(page_count, 4096)):
            try:
                page_start = struct.unpack_from("<H", data, seg + 22 + page * 2)[0]
            except struct.error:
                break
            if page_start == 0xFFFF:
                continue
            chain = segment_offset + page * page_size + page_start
            for _ in range(100_000):
                slot = img.base + chain
                if slot < 0 or slot + 8 > len(data):
                    break
                raw = struct.unpack_from("<Q", data, slot)[0]
                if arm64e:
                    next_bits = (raw >> 51) & 0x7FF
                    is_bind = bool((raw >> 62) & 1)
                    stride = 8
                    ordinal = raw & 0xFFFF
                else:
                    next_bits = (raw >> 51) & 0xFFF
                    is_bind = bool((raw >> 63) & 1)
                    stride = 4
                    ordinal = raw & 0xFFFFFF
                if is_bind and ordinal < len(imports) and imports[ordinal]:
                    va = img.fileoff_to_va(chain)
                    if va is not None:
                        binds[va] = imports[ordinal]
                        if len(binds) >= limit:
                            return binds
                if next_bits == 0:
                    break
                chain += next_bits * stride
    return binds


_DEMANGLE_STRIP_PREFIXES = (
    "protocol descriptor for ", "protocol conformance descriptor for ",
    "type metadata for ", "type metadata accessor for ",
    "nominal type descriptor for ", "method descriptor for ",
    "opaque type descriptor for ", "reflection metadata for ",
)


def _demangle_symbol_to_swift(name: str) -> str:
    """Demangle a Swift runtime symbol (``_$sSQMp`` -> ``Swift.Equatable``)."""
    if not name:
        return ""
    probe = name.lstrip("_") if name.startswith("_$s") else name
    text = _demangle([probe]).get(probe, probe)
    for prefix in _DEMANGLE_STRIP_PREFIXES:
        if text.startswith(prefix):
            text = text[len(prefix):]
            break
    return text


def _resolve_swift_ref(img: "_Image", binds: Dict[int, str],
                       field_va: int) -> Tuple[str, Any]:
    """Resolve a Swift ``RelativeIndirectablePointer`` at ``field_va``.

    Returns ``("sym", import_name)`` for external references (GOT bind),
    ``("va", address)`` for in-image references, or ``("", 0)``.
    """
    off = img.va2off(field_va)
    if off is None:
        return "", 0
    try:
        raw = img.i32(off)
    except struct.error:
        return "", 0
    if raw & 1:                       # indirect: points at a pointer slot
        slot = field_va + (raw & ~1)
        if slot in binds:
            return "sym", binds[slot]
        slot_off = img.va2off(slot)
        if slot_off is not None:
            try:
                pointer = img.ptr(slot_off)
            except struct.error:
                pointer = 0
            if pointer:
                return "va", pointer
        return "", 0
    return "va", field_va + raw


def _swift_ref_name(img: "_Image", binds: Dict[int, str], field_va: int) -> str:
    """Name of the nominal type / protocol referenced by ``field_va``."""
    kind, value = _resolve_swift_ref(img, binds, field_va)
    if kind == "sym":
        return _demangle_symbol_to_swift(value)
    if kind == "va" and value:
        name = img.cstr(img.rel(value + 8))
        if name:
            return _demangle([name]).get(name, name) if _looks_mangled(name) else name
    return ""


def _parse_swift_conformances(img: "_Image", binds: Dict[int, str]) -> List[Dict[str, str]]:
    """Decode ``__swift5_proto`` conformance descriptors (type: protocol)."""
    out: List[Dict[str, str]] = []
    section = img.section("__swift5_proto")
    if not section:
        return out
    addr, size, _offset = section
    for index in range(min(size // 4, 2000)):
        target = img.rel(addr + index * 4)
        if not target:
            continue
        protocol = _swift_ref_name(img, binds, target)
        type_name = _swift_ref_name(img, binds, target + 4)
        if not protocol and not type_name:
            continue
        out.append({"type": type_name, "protocol": protocol})
    return out


def _attach_swift_members(types: List[Dict[str, Any]],
                          demangled_symbols: Iterable[str]) -> int:
    """Attach method/property members (from demangled symbols) to types."""
    by_key: Dict[str, Dict[str, Any]] = {}
    for item in types:
        key = str(item.get("name") or "").split(".")[-1]
        if key:
            by_key.setdefault(key, item)
    added = 0
    for name in demangled_symbols:
        if not name:
            continue
        base = name.split(" with unmangled suffix")[0]
        head = base.split(" : ")[0].split(" -> ")[0]
        components = head.split(".")
        found = next((i for i, part in enumerate(components) if part in by_key), None)
        if found is None or found + 1 >= len(components):
            continue
        member = ".".join(components[found + 1:]).strip()
        if not member:
            continue
        bucket = by_key[components[found]].setdefault("members", [])
        if len(bucket) < 120 and member not in bucket:
            bucket.append(member)
            added += 1
    return added


# ------------------------------------------------------------------- Swift
def _parse_swift(img: _Image) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "method": "raw-section",
        "types": [], "protocols": [],
        "types_truncated": False,
    }
    types_sec = img.section("__swift5_types")
    if types_sec:
        base, size, offset = types_sec
        pending: List[Tuple[Dict[str, Any], int]] = []
        count = min(size // 4, MAX_SWIFT_TYPES)
        result["types_truncated"] = (size // 4) > count
        for i in range(count):
            field_va = base + i * 4
            target = img.rel(field_va)
            if not target:
                continue
            try:
                flags = img.u32(img.va2off(target))
            except (struct.error, TypeError):
                continue
            kind_id = flags & 0x1F
            kind = CONTEXT_KIND.get(kind_id, f"kind{kind_id}")
            name = img.cstr(img.rel(target + 8))
            if not name:
                continue
            item: Dict[str, Any] = {"name": name, "kind": kind, "mangled": ""}
            if kind_id in NOMINAL_KINDS:
                fields_va = img.rel(target + 16)
                item["fields"] = _parse_swift_fields(img, fields_va) if fields_va else []
            if _looks_mangled(name):
                item["mangled"] = name
            result["types"].append(item)
            pending.append((item, 0))
        names = [item["mangled"] or item["name"] for item in result["types"]
                 if _looks_mangled(item["mangled"] or item["name"])]
        if names:
            mapping = _demangle(names)
            for item in result["types"]:
                key = item["mangled"] or item["name"]
                if key in mapping and mapping[key] != key:
                    item["name"] = mapping[key]

    protos_sec = img.section("__swift5_protos")
    if protos_sec:
        base, size, _offset = protos_sec
        for i in range(min(size // 4, MAX_SWIFT_PROTOS)):
            target = img.rel(base + i * 4)
            if not target:
                continue
            try:
                kind_id = img.u32(img.va2off(target)) & 0x1F
            except (struct.error, TypeError):
                continue
            if kind_id != 3:
                continue
            name = img.cstr(img.rel(target + 8))
            if name:
                result["protocols"].append(name)
        mangled = [p for p in result["protocols"] if _looks_mangled(p)]
        if mangled:
            mapping = _demangle(mangled)
            result["protocols"] = [mapping.get(p, p) for p in result["protocols"]]

    proto_sec = img.section("__swift5_proto")
    if proto_sec:
        binds = _chained_bind_map(img)
        conformances = _parse_swift_conformances(img, binds)
        if conformances:
            result["conformances"] = conformances
            by_key = {str(t.get("name") or "").split(".")[-1]: t
                      for t in result["types"]}
            for item in conformances:
                protocol = item.get("protocol") or ""
                type_key = (item.get("type") or "").split(".")[-1]
                target = by_key.get(type_key)
                if target is not None and protocol:
                    bucket = target.setdefault("conforms_to", [])
                    if protocol not in bucket and len(bucket) < 40:
                        bucket.append(protocol)

    result["type_count"] = len(result["types"])
    result["protocol_count"] = len(result["protocols"])
    result["field_count"] = sum(len(t.get("fields") or []) for t in result["types"])
    result["conformance_count"] = len(result.get("conformances") or [])
    return result


def _parse_swift_fields(img: _Image, fields_va: int) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    off = img.va2off(fields_va)
    if off is None:
        return out
    try:
        record_size = img.u16(off + 10)
        count = img.u32(off + 12)
    except struct.error:
        return out
    if not (8 <= record_size <= 128) or not count:
        return out
    for j in range(min(count, MAX_SWIFT_FIELDS)):
        rec_va = fields_va + 16 + j * record_size
        name = img.cstr(img.rel(rec_va + 8))
        if not name:
            continue
        mangled_type = img.cstr(img.rel(rec_va + 4))
        out.append({"name": name, "type": _demangle_type(mangled_type)})
    return out


# -------------------------------------------------------------------- ObjC
_PRINTABLE_RE = re.compile(r"^[\x20-\x7e]+$")


def _resolve_cstring(img: _Image, va: int) -> str:
    """Resolve a relative method-list name field (a ``selref`` slot).

    Compilers that emit *relative* method lists store the selector as a
    relative pointer to a ``selref`` slot; on modern images that slot holds a
    chained fixup whose rebase target is image-base relative, so the slot can
    never be read as a C string directly.  Dereference first (plain pointer,
    ``image_base + target`` for the 36/43-bit chained formats, bare offset,
    and the ARM64e high8 form) and only then fall back to a direct string for
    compilers that point at ``__objc_methname`` straight away.
    """
    off = img.va2off(va)
    if off is not None:
        try:
            raw = img.ptr(off)
        except struct.error:
            raw = 0
        candidates: List[int] = []
        if raw:
            candidates.append(raw)
        for mask in (0x7FFFFFFFFFF, 0xFFFFFFFFF):
            target = raw & mask
            if target:
                candidates.append(img.image_base + target)
                candidates.append(target)
        high8 = (raw >> 43) & 0xFF
        if high8:
            candidates.append((raw & 0x7FFFFFFFFFF) | (high8 << 56))
        for cand in candidates:
            text = img.cstr(cand)
            if text and _PRINTABLE_RE.match(text):
                return text
    text = img.cstr(va)
    return text if text and _PRINTABLE_RE.match(text) else ""


_CLASS_START_RE = re.compile(r"^([0-9a-fA-F]{8,16}) (0x[0-9a-fA-F]+)(?: (\S+))?$")
_SECTION_RE = re.compile(r"^Contents of \((\w+),(\w+)\) section")
_METHOD_NAME_RE = re.compile(r"^ {12}name\s+(0x[0-9a-fA-F]+)(?: \((0x[0-9a-fA-F]+)\))?\s*(.*)$")
_METHOD_TYPES_RE = re.compile(r"^ {12}types\s+(?:0x[0-9a-fA-F]+)(?: \(0x[0-9a-fA-F]+\))?\s*(.*)$")
_METHOD_IMP_RE = re.compile(r"^ {12}imp\s+(0x[0-9a-fA-F]+)(?: \((0x[0-9a-fA-F]+)\))?")
_ENTRY8_NAME_RE = re.compile(r"^ {8}name\s+(0x[0-9a-fA-F]+)(?: \((0x[0-9a-fA-F]+)\))?\s*(.*)$")
_ENTRY8_TYPES_RE = re.compile(r"^ {8}types\s+(?:0x[0-9a-fA-F]+)(?: \(0x[0-9a-fA-F]+\))?\s*(.*)$")
_ENTRY8_IMP_RE = re.compile(r"^ {8}imp\s+(0x[0-9a-fA-F]+)(?: \((0x[0-9a-fA-F]+)\))?")
_IVAR_NAME_RE = re.compile(r"^ {12}name\s+0x[0-9a-fA-F]+\s+(\S+)\s*$")
_PROP_NAME_RE = re.compile(r"^ {12}name\s+0x[0-9a-fA-F]+\s+(\S+)\s*$")
_PROP_ATTR_RE = re.compile(r"^ {12}attributes\s+0x[0-9a-fA-F]+\s+(.*)$")
_CLASS_NAME_RE = re.compile(r"^ {8}name\s+0x[0-9a-fA-F]+\s+(\S+)\s*$")
_CLASS_SUPER_RE = re.compile(r"^ {4}superclass\s+0x[0-9a-fA-F]+\s+(.*)$")
_CLASS_SIZE_RE = re.compile(r"^ {8}instanceSize\s+(\d+)")
_PROTO_NAME_RE = re.compile(r"^ {4}name\s+0x[0-9a-fA-F]+\s+(\S+)\s*$")
_CAT_NAME_RE = re.compile(r"^ {4}name\s+0x[0-9a-fA-F]+\s+(\S+)\s*$")
_CAT_CLASS_RE = re.compile(r"^ {4}cls\s+0x[0-9a-fA-F]+\s+(.*)$")


def _decode_objc_name(name: str) -> str:
    if not name:
        return ""
    name = name.strip()
    if name.startswith("_Tt") or name.startswith("_$s") or name.startswith("$s"):
        return _demangle([name]).get(name, name)
    return name


_TYPE_CODES = {
    "v": "void", "@": "id", "#": "Class", ":": "SEL", "B": "BOOL",
    "c": "char", "C": "unsigned char", "s": "short", "S": "unsigned short",
    "i": "int", "I": "unsigned int", "l": "long", "L": "unsigned long",
    "q": "long long", "Q": "unsigned long long", "f": "float", "d": "double",
    "D": "long double", "*": "char *", "?": "void *", "%": "void *",
    "A": "_Atomic", "T": "type", "t": "type",
}
_TYPE_QUALIFIERS = set("rnNoORV")


def _decode_type_token(enc: str, pos: int) -> Tuple[str, int]:
    """Decode one Objective-C type-encoding token starting at ``pos``."""
    n = len(enc)
    while pos < n and (enc[pos].isdigit() or enc[pos] == "-" or enc[pos] in _TYPE_QUALIFIERS):
        pos += 1
    if pos >= n:
        return "", pos
    ch = enc[pos]
    if ch == "^":
        inner, nxt = _decode_type_token(enc, pos + 1)
        return (f"{inner or 'void'} *", nxt)
    if ch == "@":
        if pos + 1 < n and enc[pos + 1] == '"':
            end = enc.find('"', pos + 2)
            if end < 0:
                return "id", n
            return enc[pos + 2:end].strip() or "id", end + 1
        if pos + 1 < n and enc[pos + 1] == "?":
            return "id /*block*/", pos + 2
        return "id", pos + 1
    if ch in "{([":
        close = {"{": "}", "(": ")", "[": "]"}[ch]
        depth = 0
        end = pos
        while end < n:
            if enc[end] == ch:
                depth += 1
            elif enc[end] == close:
                depth -= 1
                if depth == 0:
                    break
            end += 1
        if end >= n:
            return {"{": "struct", "(": "union", "[": "array"}[ch], n
        inner = enc[pos + 1:end]
        if ch == "{":
            name = inner.split("=")[0].strip()
            return (f"struct {name}" if name else "struct"), end + 1
        if ch == "(":
            name = inner.split("=")[0].strip()
            return (f"union {name}" if name else "union"), end + 1
        return f"array[{inner}]", end + 1
    if ch == "b":
        j = pos + 1
        while j < n and enc[j].isdigit():
            j += 1
        return f"bitfield({enc[pos + 1:j]})", j
    return _TYPE_CODES.get(ch, ch), pos + 1


def _decode_type_encoding(enc: str) -> List[str]:
    """``"v24@0:8@16"`` -> ``["void", "id", "SEL", "id"]``."""
    out: List[str] = []
    pos = 0
    while pos < len(enc) and len(out) < 64:
        text, pos = _decode_type_token(enc, pos)
        if not text:
            break
        out.append(text)
    return out


def _objc_signature(enc: str) -> str:
    """Human-readable ObjC method signature from its type encoding."""
    tokens = _decode_type_encoding(enc or "")
    if not tokens:
        return ""
    returns = tokens[0]
    # Encoding order is: return, self (@), _cmd (:), arguments...
    args = tokens[3:] if len(tokens) >= 3 else []
    if not args:
        return returns
    return f"{returns} ({', '.join(args)})"


_PROPERTY_FLAGS = {
    "R": "readonly", "C": "copy", "&": "retain", "N": "nonatomic",
    "W": "weak", "D": "dynamic",
}
_PROPERTY_SCALARS = {
    "long long": "NSInteger", "unsigned long long": "NSUInteger",
    "int": "int", "unsigned int": "unsigned int", "BOOL": "BOOL",
    "double": "double", "float": "float", "char": "char",
    "unsigned char": "unsigned char", "short": "short",
    "unsigned short": "unsigned short", "long": "long",
    "unsigned long": "unsigned long", "void": "void", "char *": "char *",
    "Class": "Class", "SEL": "SEL", "id": "id",
}


def _property_type(encoding: str) -> str:
    """Decode a property ``T...`` encoding into a readable ObjC type."""
    tokens = _decode_type_encoding(encoding or "")
    if not tokens:
        return "id"
    token = tokens[0]
    if token in _PROPERTY_SCALARS:
        return _PROPERTY_SCALARS[token]
    if token.startswith(("struct ", "union ", "array[", "bitfield(")):
        return token
    if token.endswith("*"):
        return token
    return f"{token} *"


def _property_declaration(attributes: str, name: str) -> str:
    """``T@"NSString",C,N,V_title`` -> ``@property (nonatomic, copy) NSString *title;``"""
    type_text = "id"
    flags: List[str] = []
    for item in (attributes or "").split(","):
        if item.startswith("T"):
            type_text = _property_type(item[1:])
        elif len(item) == 1 and item in _PROPERTY_FLAGS:
            flags.append(_PROPERTY_FLAGS[item])
        elif item.startswith("G") and len(item) > 1:
            flags.append(f"getter={item[1:]}")
        elif item.startswith("S") and len(item) > 1:
            flags.append(f"setter={item[1:]}")
    attr_text = f" ({', '.join(flags)})" if flags else ""
    sep = "" if type_text.endswith("*") else " "
    return f"@property{attr_text} {type_text}{sep}{name};"


def _method_declaration(prefix: str, method: Dict[str, Any]) -> str:
    """``v24@0:8@16q24`` + ``doThing:with:`` -> ``- (void)doThing:(id)arg0 with:(long long)arg1;``"""
    selector = method.get("selector") or "?"
    tokens = _decode_type_encoding(method.get("types") or "")
    if not tokens:
        return f"{prefix} ({method.get('signature') or 'id'}){selector};"
    tokens = [t[7:] if t.startswith("struct ") else t for t in tokens]
    returns = tokens[0]
    args = tokens[3:] if len(tokens) >= 3 else []
    if args and selector.endswith(":"):
        parts = selector[:-1].split(":")
        if len(parts) == len(args):
            chunks = [f"{part}:({arg})arg{idx}"
                      for idx, (part, arg) in enumerate(zip(parts, args))]
            return f"{prefix} ({returns})" + " ".join(chunks) + ";"
    return f"{prefix} ({returns}){selector};"


def _class_dump_text(path: str, arch: str, meta: Dict[str, Any]) -> str:
    """Render the recovered metadata as a class-dump style header file."""
    lines: List[str] = [f"// revdec class dump: {os.path.basename(path)} ({arch})",
                        "// generated from Swift reflection metadata + objc runtime metadata",
                        ""]
    swift = meta.get("swift") or {}
    objc = meta.get("objc") or {}
    types = swift.get("types") or []
    if types:
        lines.append("// ===================== Swift =====================")
        for item in types:
            kind = item.get("kind", "type")
            conforms = item.get("conforms_to") or []
            header = f"{kind} {item.get('name', '?')}"
            if conforms:
                header += ": " + ", ".join(conforms)
            lines.append(header + " {")
            for member in (item.get("members") or [])[:40]:
                lines.append(f"    // member: {member}")
            for field in item.get("fields") or []:
                if kind == "enum":
                    lines.append(f"    case {field.get('name')}")
                else:
                    lines.append(f"    var {field.get('name')}: {field.get('type') or '?'}")
            lines.append("}")
            lines.append("")
    classes = objc.get("classes") or []
    if classes:
        lines.append("// ==================== Objective-C ================")
        for cls in classes:
            lines.append(f"@interface {cls.get('name')} : {cls.get('superclass') or 'NSObject'}")
            for prop in cls.get("properties") or []:
                lines.append(_property_declaration(prop.get("attributes") or "",
                                                   str(prop.get("name") or "")))
            for ivar in cls.get("ivars") or []:
                lines.append(f"// ivar: {ivar}")
            for method in cls.get("methods") or []:
                lines.append(_method_declaration("-", method))
            for method in cls.get("class_methods") or []:
                lines.append(_method_declaration("+", method))
            lines.append("@end")
            lines.append("")
    categories = objc.get("categories") or []
    if categories:
        lines.append("// =================== Categories =================")
        for cat in categories:
            lines.append(f"@interface {cat.get('class') or '?'} ({cat.get('name')})")
            for method in cat.get("methods") or []:
                lines.append(_method_declaration("-", method))
            for method in cat.get("class_methods") or []:
                lines.append(_method_declaration("+", method))
            lines.append("@end")
            lines.append("")

    protocols = objc.get("protocol_details") or []
    if protocols:
        lines.append("// ==================== Protocols =================")
        for proto in protocols:
            if not (proto.get("methods") or proto.get("class_methods")):
                continue
            lines.append(f"@protocol {proto.get('name')}")
            for method in proto.get("methods") or []:
                lines.append(_method_declaration("-", method))
            for method in proto.get("class_methods") or []:
                lines.append(_method_declaration("+", method))
            lines.append("@end")
            lines.append("")
    text = "\n".join(lines)
    return text[:2_000_000]


_PROTO_LIST_SYM_RE = re.compile(
    r"__OBJC_\$_PROTOCOL_(INSTANCE|CLASS)_METHODS(?:_OPT)?_(\w+)")
_CAT_LIST_SYM_RE = re.compile(
    r"__OBJC_\$_CATEGORY_(INSTANCE|CLASS)_METHODS_(.+?)_\$_(.+?)\s*$")
_ANY_NAME_RE = re.compile(
    r"^\s+name\s+(0x[0-9a-fA-F]+)(?: \((0x[0-9a-fA-F]+)\))?\s*(.*)$")
_ANY_TYPES_RE = re.compile(r"^\s+types\s+(?:0x[0-9a-fA-F]+)(?: \(0x[0-9a-fA-F]+\))?\s*(.*)$")
_ANY_IMP_RE = re.compile(r"^\s+imp\s+(0x[0-9a-fA-F]+)(?: \((0x[0-9a-fA-F]+)\))?")
_LIST_HEADER_RE = re.compile(
    r"^\s*(?:optional)?(?:instance|class)Methods\b|^Contents of ")


def _supplement_nested_method_lists(text: str, img: _Image,
                                    objc: Dict[str, Any]) -> None:
    """Recover protocol/category method lists that ``otool`` nests deeper.

    When a class adopts a protocol (or a category extends a class), ``otool``
    re-prints the referenced protocol/category *inside* the class block with a
    deeper indentation.  The top-level ``__objc_protolist``/``__objc_catlist``
    pass misses those, so scan for the method-list symbols instead and merge
    any entries that are not already present.
    """
    lines = text.splitlines()
    by_proto = {p.get("name"): p for p in objc.get("protocol_details") or []}
    by_cat = {(c.get("class"), c.get("name")): c for c in objc.get("categories") or []}
    index = 0
    total = len(lines)
    while index < total:
        line = lines[index]
        proto_m = _PROTO_LIST_SYM_RE.search(line)
        cat_m = _CAT_LIST_SYM_RE.search(line)
        if not proto_m and not cat_m:
            index += 1
            continue
        is_class_list = (proto_m.group(1) if proto_m else cat_m.group(1)) == "CLASS"
        count = 0
        for probe in range(index + 1, min(index + 4, total)):
            m = re.match(r"^\s*count\s+(\d+)", lines[probe])
            if m:
                count = int(m.group(1))
                break
        methods: List[Dict[str, Any]] = []
        pending: Optional[Dict[str, Any]] = None
        scan = index + 1
        while scan < total and len(methods) < min(count or 0, MAX_OBJC_METHODS):
            current = lines[scan]
            if _LIST_HEADER_RE.match(current) and scan > index + 1:
                break
            m = _ANY_NAME_RE.match(current)
            if m:
                selector = (m.group(3) or "").strip()
                if not selector and m.group(2):
                    selector = _resolve_cstring(img, int(m.group(2), 16))
                pending = {"selector": selector or "?", "types": "", "signature": "", "imp": 0}
                scan += 1
                continue
            m = _ANY_TYPES_RE.match(current)
            if m and pending is not None:
                pending["types"] = m.group(1).strip()
                scan += 1
                continue
            m = _ANY_IMP_RE.match(current)
            if m and pending is not None:
                pending["imp"] = int(m.group(2) or m.group(1), 16)
                if not pending["signature"] and pending["types"]:
                    pending["signature"] = _objc_signature(pending["types"])
                methods.append(pending)
                pending = None
                scan += 1
                continue
            scan += 1
        if proto_m:
            target = by_proto.get(proto_m.group(2))
            if target is None:
                target = {"name": proto_m.group(2), "methods": [], "class_methods": []}
                by_proto[target["name"]] = target
                objc.setdefault("protocol_details", []).append(target)
        else:
            key = (cat_m.group(2), cat_m.group(3))
            target = by_cat.get(key)
            if target is None:
                target = {"name": cat_m.group(3), "class": cat_m.group(2),
                          "methods": [], "class_methods": []}
                by_cat[key] = target
                objc.setdefault("categories", []).append(target)
        bucket = target.setdefault("class_methods" if is_class_list else "methods", [])
        known = {m.get("selector") for m in bucket}
        for method in methods:
            if method.get("selector") not in known and len(bucket) < MAX_OBJC_METHODS:
                bucket.append(method)
                known.add(method.get("selector"))
        index = max(scan, index + 1)


def _parse_otool_dump(text: str, img: _Image) -> Dict[str, Any]:
    """Parse ``otool -ov`` output: classes, categories, protocols and methods."""
    classes: Dict[int, Dict[str, Any]] = {}
    protocols: List[str] = []
    protocol_details: List[Dict[str, Any]] = []
    categories: List[Dict[str, Any]] = []
    section = ""
    class_cur: Optional[Dict[str, Any]] = None
    proto_cur: Optional[Dict[str, Any]] = None
    cat_cur: Optional[Dict[str, Any]] = None
    mode = ""
    meta = False
    pending: Optional[Dict[str, Any]] = None
    pending_prop: Optional[str] = None

    def flush_method(target: Optional[Dict[str, Any]], key: str) -> None:
        nonlocal pending
        if pending is not None and target is not None and pending.get("selector"):
            bucket = target.setdefault(key, [])
            if len(bucket) < MAX_OBJC_METHODS:
                if not pending.get("signature") and pending.get("types"):
                    pending["signature"] = _objc_signature(pending["types"])
                bucket.append(pending)
        pending = None

    def make_method(resolved: Optional[str], selector: str) -> Dict[str, Any]:
        selector = (selector or "").strip()
        if not selector and resolved:
            selector = _resolve_cstring(img, int(resolved, 16))
        return {"selector": selector or "?", "types": "", "signature": "", "imp": 0}

    for raw_line in text.splitlines()[:MAX_OTOOL_LINES]:
        line = raw_line.rstrip()
        if not line:
            continue
        m = _SECTION_RE.match(line)
        if m:
            flush_method(class_cur, "class_methods" if meta else "methods")
            section = m.group(2)
            class_cur = proto_cur = cat_cur = None
            mode = ""
            meta = False
            continue
        if section == "__objc_protolist":
            if line.startswith("    ") and not line.startswith("        "):
                field = line.strip()
                if field.startswith("name "):
                    name = _decode_objc_name(field.split()[-1])
                    if name and name != "__mh_execute_header":
                        proto_cur = {"name": name, "methods": [], "class_methods": []}
                        protocol_details.append(proto_cur)
                        protocols.append(name)
                elif field.startswith("instanceMethods"):
                    mode = "instance"
                elif field.startswith("classMethods"):
                    mode = "class"
                else:
                    mode = ""
                continue
            if line.startswith("        ") and proto_cur is not None and mode:
                m = _ENTRY8_NAME_RE.match(line)
                if m:
                    flush_method(proto_cur, "methods" if mode == "instance" else "class_methods")
                    pending = make_method(m.group(2), m.group(3))
                    continue
                m = _ENTRY8_TYPES_RE.match(line)
                if m and pending is not None:
                    pending["types"] = m.group(1).strip()
                    continue
                m = _ENTRY8_IMP_RE.match(line)
                if m and pending is not None:
                    pending["imp"] = int(m.group(2) or m.group(1), 16)
                    flush_method(proto_cur, "methods" if mode == "instance" else "class_methods")
                continue
            continue
        if section == "__objc_catlist":
            if line.startswith("    ") and not line.startswith("        "):
                field = line.strip()
                if field.startswith("name "):
                    cat_cur = {"name": field.split()[-1], "class": "",
                               "methods": [], "class_methods": []}
                    categories.append(cat_cur)
                elif field.startswith("cls"):
                    token = field.split()[-1]
                    if token.startswith("_OBJC_CLASS_$_"):
                        token = token[len("_OBJC_CLASS_$_"):]
                    if cat_cur is not None:
                        cat_cur["class"] = _decode_objc_name(token)
                elif field.startswith("instanceMethods"):
                    mode = "instance"
                elif field.startswith("classMethods"):
                    mode = "class"
                else:
                    mode = ""
                continue
            if line.startswith("        ") and cat_cur is not None and mode:
                m = _ENTRY8_NAME_RE.match(line)
                if m:
                    flush_method(cat_cur, "methods" if mode == "instance" else "class_methods")
                    pending = make_method(m.group(2), m.group(3))
                    continue
                m = _ENTRY8_TYPES_RE.match(line)
                if m and pending is not None:
                    pending["types"] = m.group(1).strip()
                    continue
                m = _ENTRY8_IMP_RE.match(line)
                if m and pending is not None:
                    pending["imp"] = int(m.group(2) or m.group(1), 16)
                    flush_method(cat_cur, "methods" if mode == "instance" else "class_methods")
                continue
            continue
        if section != "__objc_classlist":
            continue
        m = _CLASS_START_RE.match(line)
        if m and not line.startswith(" "):
            flush_method(class_cur, "class_methods" if meta else "methods")
            class_cur = {"name": "", "mangled": "", "superclass": "",
                         "instance_size": 0, "methods": [], "class_methods": [],
                         "ivars": [], "properties": []}
            token = (m.group(3) or "")
            if token.startswith("_OBJC_CLASS_$_"):
                raw = token[len("_OBJC_CLASS_$_"):]
                class_cur["name"] = _decode_objc_name(raw)
                class_cur["mangled"] = raw if raw != class_cur["name"] else ""
            classes[len(classes)] = class_cur
            meta = False
            mode = ""
            continue
        if class_cur is None:
            continue
        if line.strip() == "Meta Class":
            flush_method(class_cur, "methods" if not meta else "class_methods")
            meta = True
            mode = ""
            continue
        if line.startswith("    ") and not line.startswith("        "):
            m = _CLASS_SUPER_RE.match(line)
            if m and not meta:
                token = m.group(1).strip().rsplit(" ", 1)[-1]
                if token.startswith("_OBJC_CLASS_$_"):
                    token = token[len("_OBJC_CLASS_$_"):]
                class_cur["superclass"] = _decode_objc_name(token)
            continue
        if line.startswith("        ") and not line.startswith("            "):
            field = line.strip()
            if field.startswith("name "):
                if not meta:
                    raw = field.split()[-1]
                    class_cur["name"] = _decode_objc_name(raw)
                    class_cur["mangled"] = raw if raw != class_cur["name"] else ""
                continue
            if field.startswith("instanceSize"):
                if not meta:
                    parts = field.split()
                    if len(parts) > 1 and parts[1].isdigit():
                        class_cur["instance_size"] = int(parts[1])
                continue
            if field.startswith("baseMethods"):
                mode = "methods"
                continue
            if field.startswith("ivars"):
                mode = "" if meta else "ivars"
                continue
            if field.startswith("baseProperties"):
                mode = "" if meta else "properties"
                continue
            mode = ""
            continue
        if mode == "methods":
            m = _METHOD_NAME_RE.match(line)
            if m:
                flush_method(class_cur, "class_methods" if meta else "methods")
                pending = make_method(m.group(2), m.group(3))
                continue
            m = _METHOD_TYPES_RE.match(line)
            if m and pending is not None:
                pending["types"] = m.group(1).strip()
                continue
            m = _METHOD_IMP_RE.match(line)
            if m and pending is not None:
                pending["imp"] = int(m.group(2) or m.group(1), 16)
                flush_method(class_cur, "class_methods" if meta else "methods")
                continue
            continue
        if mode == "ivars":
            m = _IVAR_NAME_RE.match(line)
            if m:
                value = m.group(1)
                if value not in ("offset", "alignment", "size", "type"):
                    if len(class_cur["ivars"]) < MAX_OBJC_IVARS:
                        class_cur["ivars"].append(value)
            continue
        if mode == "properties":
            m = _PROP_NAME_RE.match(line)
            if m:
                pending_prop = m.group(1)
                continue
            m = _PROP_ATTR_RE.match(line)
            if m and pending_prop:
                if len(class_cur["properties"]) < MAX_OBJC_PROPS:
                    class_cur["properties"].append(
                        {"name": pending_prop, "attributes": m.group(1).strip()})
                pending_prop = None
            continue
    flush_method(class_cur, "class_methods" if meta else "methods")
    result = {"classes": [], "class_count": 0, "protocols": protocols[:MAX_OBJC_PROTOS],
              "protocol_details": protocol_details[:MAX_OBJC_PROTOS],
              "categories": categories[:200]}
    _supplement_nested_method_lists(text, img, result)
    real = [c for c in classes.values() if c.get("name")]
    real.sort(key=lambda c: c["name"])
    result["classes"] = real[:MAX_OBJC_CLASSES]
    result["class_count"] = len(real)
    return result


def _scan_names(img: _Image, section: str, limit: int) -> List[str]:
    out: List[str] = []
    for _addr, size, offset in img.sections(section):
        end = min(len(img.data), offset + size)
        data = img.data[offset:end]
        for chunk in data.split(b"\0"):
            if len(out) >= limit:
                return out
            try:
                text = chunk.decode("utf-8")
            except UnicodeDecodeError:
                continue
            text = text.strip()
            if text and text.isprintable():
                out.append(text)
    return out


def _otool_dump(path: str, arch: str, fat: bool) -> Tuple[Optional[str], str]:
    tool = shutil.which("otool") or "/usr/bin/otool"
    if not os.path.isfile(tool):
        return None, "otool not found"
    argv = [tool]
    if fat and arch:
        argv += ["-arch", arch]
    argv += ["-ov", path]
    try:
        proc = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=OTOOL_TIMEOUT)
    except subprocess.TimeoutExpired:
        return None, "otool timed out"
    except OSError as exc:
        return None, f"otool failed: {exc}"
    if proc.returncode != 0 or not proc.stdout:
        return None, f"otool exit {proc.returncode}"
    return proc.stdout.decode("utf-8", "replace"), ""


# ------------------------------------------------------------------ backend
class AppleMetaBackend(Backend):
    name = "apple_meta"
    stage = STAGE_ANALYSIS
    priority = 26   # after funcbounds (22), before r2/ghidra decompilers
    description = "Swift 5 / Objective-C runtime metadata recovery (types, fields, selectors)"

    def available(self) -> bool:
        return True

    def unavailable_reason(self) -> str:
        return "not a Mach-O image"

    def supports(self, rep: Report) -> bool:
        if getattr(rep, "format", "") not in ("macho", "unknown", ""):
            return False
        return os.path.isfile(rep.path) and rep.size > 0

    # -- helpers -----------------------------------------------------
    def _load(self, rep: Report) -> Optional[Tuple[bytes, _Image, List[Tuple[int, int, int]]]]:
        if rep.size > MAX_IMAGE_BYTES:
            return None
        try:
            with open(rep.path, "rb") as fh:
                data = fh.read()
        except OSError:
            return None
        slices = _fat_slices(data)
        if not slices:
            return None
        base, size, _cp = _primary_slice(slices)
        try:
            img = _Image(data, base, size)
        except (ValueError, struct.error):
            return None
        return data, img, slices

    # -- work ---------------------------------------------------------
    def apply(self, rep: Report, ctx: Context) -> None:
        result: Dict[str, Any] = {"method": "raw-mach-o"}
        if rep.size > MAX_IMAGE_BYTES:
            rep.tool_results[NAME] = {
                "skipped": True,
                "reason": f"image larger than {MAX_IMAGE_BYTES >> 20} MiB; "
                          "metadata scan skipped to protect memory",
            }
            return
        loaded = self._load(rep)
        if loaded is None:
            rep.tool_results[NAME] = {"skipped": True, "reason": "not a parsable Mach-O image"}
            return
        data, img, slices = loaded
        arch = _image_arch(img)
        result["arch"] = arch
        result["slices"] = [_arch_name(cp) for _o, _s, cp in slices]

        swift = _parse_swift(img)
        result["swift"] = swift
        if swift["type_count"] or swift["protocol_count"]:
            ctx.emit(f"apple_meta: {swift['type_count']} Swift types, "
                     f"{swift['protocol_count']} protocols, "
                     f"{swift['field_count']} fields")

        objc: Dict[str, Any] = {"method": "none"}
        if rep.size > OTOOL_MAX_BYTES:
            objc = {"method": "section-scan", "classes": [], "class_count": 0,
                    "protocols": [], "categories": [],
                    "error": f"image > {OTOOL_MAX_BYTES >> 20} MiB: class dump skipped",
                    "class_names": _scan_names(img, "__objc_classname", 300),
                    "selectors": _scan_names(img, "__objc_methname", 800)}
        else:
            fat = len(slices) > 1
            text, error = _otool_dump(rep.path, arch, fat)
            if text:
                objc = _parse_otool_dump(text, img)
                objc["method"] = "otool -ov"
                if objc["class_count"]:
                    total_methods = sum(len(c.get("methods", [])) + len(c.get("class_methods", []))
                                        for c in objc["classes"])
                    ctx.emit(f"apple_meta: {objc['class_count']} ObjC classes, "
                             f"{total_methods} methods")
            else:
                objc = {"method": "section-scan", "classes": [], "class_count": 0,
                        "protocols": [], "categories": [], "error": error,
                        "class_names": _scan_names(img, "__objc_classname", 300),
                        "selectors": _scan_names(img, "__objc_methname", 800)}
        result["objc"] = objc

        # ---- name maps used by the rename pass ----------------------
        symbol_names: Dict[str, str] = {}
        swift_syms = [s.name for s in rep.symbols if _looks_mangled(s.name)][:MAX_SYMBOL_NAMES]
        if swift_syms:
            mapping = _demangle([s.lstrip("_") if s.startswith("_$s") else s
                                 for s in swift_syms])
            for sym in rep.symbols:
                if not _looks_mangled(sym.name):
                    continue
                key = sym.name.lstrip("_") if sym.name.startswith("_$s") else sym.name
                demangled = mapping.get(key) or _demangle([key]).get(key, key)
                if demangled and demangled != key:
                    symbol_names[hex(sym.va)] = demangled
        result["symbol_names"] = dict(list(symbol_names.items())[:MAX_SYMBOL_NAMES])
        swift_members = _attach_swift_members(swift.get("types") or [],
                                              list(symbol_names.values()))

        method_names: Dict[str, str] = {}

        def add_method_names(owner: str, methods: List[Dict[str, Any]],
                             class_methods: List[Dict[str, Any]]) -> None:
            for prefix, bucket in (("-", methods), ("+", class_methods)):
                for method in bucket:
                    imp = method.get("imp") or 0
                    selector = method.get("selector") or ""
                    if imp and selector and selector != "?":
                        method_names[hex(int(imp))] = f"{owner} {prefix}[{selector}]"

        for cls in objc.get("classes") or []:
            add_method_names(cls.get("name") or "?",
                             cls.get("methods") or [], cls.get("class_methods") or [])
        for cat in objc.get("categories") or []:
            add_method_names(f"{cat.get('class') or '?'}({cat.get('name') or '?'})",
                             cat.get("methods") or [], cat.get("class_methods") or [])
        result["objc_method_names"] = dict(list(method_names.items())[:MAX_OBJC_CLASSES * 20])

        class_methods_total = sum(
            len(c.get("methods") or []) + len(c.get("class_methods") or [])
            for c in objc.get("classes") or [])
        category_methods_total = sum(
            len(c.get("methods") or []) + len(c.get("class_methods") or [])
            for c in objc.get("categories") or [])
        protocol_methods_total = sum(
            len(p.get("methods") or []) + len(p.get("class_methods") or [])
            for p in objc.get("protocol_details") or [])
        result["counts"] = {
            "swift_types": swift["type_count"],
            "swift_protocols": swift["protocol_count"],
            "swift_fields": swift["field_count"],
            "swift_symbols_demangled": len(symbol_names),
            "swift_conformances": swift.get("conformance_count", 0),
            "swift_members": swift_members,
            "objc_classes": int(objc.get("class_count") or 0),
            "objc_methods": class_methods_total + category_methods_total,
            "objc_categories": len(objc.get("categories") or []),
            "objc_protocol_methods": protocol_methods_total,
            "objc_method_names": len(method_names),
        }

        dump = _class_dump_text(rep.path, arch, result)
        if dump.strip() and (swift["type_count"] or objc.get("class_count")):
            try:
                dump_path = ctx.save_text("apple-classes.txt", dump)
                rep.add_artifact("class-dump", dump_path, NAME,
                                 f"Swift {swift['type_count']} types, "
                                 f"ObjC {objc.get('class_count')} classes")
                result["class_dump"] = dump_path
            except OSError:
                pass
        rep.tool_results[NAME] = result

        counts = result["counts"]
        if counts["swift_types"] or counts["objc_classes"]:
            rep.add_finding(
                "info", "Apple 运行时元数据已恢复",
                f"Swift: {counts['swift_types']} 类型 / {counts['swift_protocols']} 协议 / "
                f"{counts['swift_fields']} 字段 / {counts['swift_conformances']} 遵循关系 / "
                f"{counts['swift_members']} 成员 / {counts['swift_symbols_demangled']} 符号名；"
                f"ObjC: {counts['objc_classes']} 类 / {counts['objc_categories']} 分类 / "
                f"{counts['objc_methods']} 方法 / {counts['objc_method_names']} 个 IMP 改名 "
                f"(协议方法 {counts['objc_protocol_methods']})",
                source=f"apple_meta ({arch})")
        if not rep.compiler:
            if counts["swift_types"]:
                rep.compiler = "Swift"
            elif counts["objc_classes"]:
                rep.compiler = "Objective-C"


class AppleNameBackend(Backend):
    """Post-decompiler pass: demangle function/symbol names in the report."""

    name = "apple_names"
    stage = STAGE_ANALYSIS
    priority = 66   # after r2 (30) / Ghidra (60), before C# enrichment (70)
    description = "apply Swift/ObjC metadata names to recovered functions"

    def available(self) -> bool:
        return True

    def supports(self, rep: Report) -> bool:
        meta = rep.tool_results.get(NAME)
        return bool(isinstance(meta, dict) and (meta.get("counts") or meta.get("skipped")))

    def apply(self, rep: Report, ctx: Context) -> None:
        meta = rep.tool_results.get(NAME) or {}
        if not isinstance(meta, dict):
            return
        renamed = 0
        symbol_names = meta.get("symbol_names") or {}
        method_names = meta.get("objc_method_names") or {}

        mangled_funcs: List[str] = []
        for fn in rep.functions:
            raw = fn.name or ""
            if _looks_mangled(raw):
                mangled_funcs.append(raw)
        demangled_funcs = _demangle([_strip_symbol_prefix(n) for n in mangled_funcs]) if mangled_funcs else {}

        for fn in rep.functions:
            va_key = hex(fn.va)
            if va_key in method_names:
                fn.name = method_names[va_key]
                renamed += 1
                continue
            if va_key in symbol_names:
                fn.name = symbol_names[va_key]
                renamed += 1
                continue
            if _looks_mangled(fn.name or ""):
                key = _strip_symbol_prefix(fn.name)
                target = demangled_funcs.get(key) or _demangle([key]).get(key, key)
                if target and target != key:
                    fn.name = target
                    renamed += 1

        demangled_symbols = 0
        for sym in rep.symbols:
            if not _looks_mangled(sym.name or ""):
                continue
            key = _strip_symbol_prefix(sym.name)
            target = demangled_funcs.get(key) or _demangle([key]).get(key, key)
            if target and target != key and target != sym.name:
                sym.name = target
                demangled_symbols += 1

        meta["renamed_functions"] = renamed
        meta["demangled_symbols"] = demangled_symbols
        if renamed or demangled_symbols:
            ctx.emit(f"apple_names: {renamed} functions renamed, "
                     f"{demangled_symbols} symbols demangled")


def _strip_symbol_prefix(name: str) -> str:
    """``sym._$s...`` / ``_$s...`` -> ``$s...`` so the demangler accepts it."""
    text = name or ""
    if text.startswith("sym."):
        text = text[4:]
    if text.startswith("_$s") or text.startswith("_$S"):
        text = text[1:]
    return text


BACKENDS = [AppleMetaBackend, AppleNameBackend]
