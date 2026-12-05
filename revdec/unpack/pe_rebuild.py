"""Rebuild a valid, analysable PE from a forced-unpack memory snapshot.

The emulator hands us the guest address space after the packer stub has done
its job.  This module turns that into a real PE file:

* **in-place mode** - the OEP falls inside the original image: keep the section
  table, overlay every section with the dumped bytes, fix ``SizeOfImage`` and
  ``AddressOfEntryPoint``.
* **appended-section mode** - the OEP is in a freshly allocated region
  (``VirtualAlloc``): copy that region into a new ``.unp`` section placed right
  after the last original section and point the entry point at it.  Absolute
  pointers into the moved region are rewritten when possible.

Imports get repaired too: IAT slots we redirected to fake API pages during
emulation are restored from the original import-name table, and - when the
stub resolved functions dynamically via ``GetProcAddress`` - a fresh import
directory (``.idat``) with hint/name strings, INT and IAT is appended and every
fake address found in the dumped image is rewritten to the matching IAT slot.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from ..util import entropy, human_size
from .peinfo import (DIR_BOUND_IMPORT, DIR_DELAY_IMPORT, DIR_IAT, DIR_IMPORT,
                     SCN_CNT_CODE, SCN_CNT_INITIALIZED_DATA, SCN_MEM_EXECUTE,
                     SCN_MEM_READ, SCN_MEM_WRITE, PEImage, Section, align_up)

# characteristics for the sections we synthesise
SEC_CODE_RWX = (SCN_CNT_CODE | SCN_CNT_INITIALIZED_DATA | SCN_MEM_EXECUTE
                | SCN_MEM_READ | SCN_MEM_WRITE)              # 0xE0000060
SEC_DATA_RW = SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ | SCN_MEM_WRITE
SEC_IDATA_RW = SEC_DATA_RW

MAX_DUMP_SECTION = 32 << 20      # don't create gigantic sections from a bad dump


@dataclass
class RebuildResult:
    data: bytes = b""
    mode: str = ""
    entry_rva: int = 0
    oep_va: int = 0
    oep_rva: int = 0
    sections: List[Dict] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    iat: Dict[str, str] = field(default_factory=dict)
    imports_recovered: int = 0
    iat_slots_restored: int = 0
    dynamic_imports: int = 0
    pointers_rewritten: int = 0
    image_dump_size: int = 0
    new_section_va: int = 0
    checksum_ok: bool = False

    def to_dict(self) -> Dict:
        return {
            "mode": self.mode,
            "entry_rva": hex(self.entry_rva),
            "oep_va": hex(self.oep_va),
            "oep_rva": hex(self.oep_rva),
            "size": len(self.data),
            "sections": self.sections,
            "notes": self.notes,
            "imports_recovered": self.imports_recovered,
            "iat_slots_restored": self.iat_slots_restored,
            "dynamic_imports": self.dynamic_imports,
            "pointers_rewritten": self.pointers_rewritten,
            "image_dump_size": self.image_dump_size,
            "new_section_va": hex(self.new_section_va) if self.new_section_va else None,
        }


class _Buf:
    """small read/write helpers over a bytearray PE image"""

    def __init__(self, data: bytearray, bits: int) -> None:
        self.data = data
        self.ptr = 8 if bits == 64 else 4
        self.fmt = "<Q" if bits == 64 else "<I"
        self.mask = (1 << (self.ptr * 8)) - 1

    def read_ptr(self, off: int) -> int:
        if off < 0 or off + self.ptr > len(self.data):
            return 0
        return struct.unpack_from(self.fmt, self.data, off)[0]

    def write_ptr(self, off: int, value: int) -> bool:
        if off < 0 or off + self.ptr > len(self.data):
            return False
        struct.pack_into(self.fmt, self.data, off, value & self.mask)
        return True


# ---------------------------------------------------------------- utilities
def _trim_trailing_zeros(data: bytes, minimum: int = 0) -> bytes:
    end = len(data)
    while end > minimum and data[end - 1] == 0:
        end -= 1
    return data[:end]


def _is_plausible_section_name(name: str) -> str:
    name = (name or "").strip("\x00")
    if not name:
        return ".sec"
    safe = "".join(c for c in name if c.isprintable() and c not in "/\\.")
    return ("." + safe[:7]).ljust(1, ".")


# --------------------------------------------------------------- main entry
def rebuild(result) -> RebuildResult:
    """Build a PE file from an :class:`revdec.unpack.emulate.UnpackResult`."""
    pe: PEImage = result.pe
    rr = RebuildResult()
    if pe is None:
        rr.notes.append("no parsed PE available")
        return rr
    rr.oep_va = int(result.oep_va or 0)
    bits = pe.bits
    ptr = 8 if bits == 64 else 4
    section_align = pe.section_alignment or 0x1000
    file_align = pe.file_alignment or 0x200

    # ---- 0. dump the image as it is in guest memory now
    dump_span = align_up(max(pe.size_of_image, pe.max_section_end, pe.size_of_headers),
                         section_align)
    image = bytearray(result.read_va(pe.image_base, dump_span))
    if len(image) < dump_span:
        image.extend(b"\x00" * (dump_span - len(image)))
    rr.image_dump_size = len(image)
    buf = _Buf(image, bits)

    # ---- 1. collect sections from the dump (VA/RVA unchanged in-place)
    sections: List[Dict] = []
    for sec in pe.sections:
        span = max(sec.vsize, sec.raw_size)
        if span <= 0:
            continue
        if span > MAX_DUMP_SECTION:
            span = min(span, MAX_DUMP_SECTION)
            rr.notes.append(f"section {sec.name} truncated to {human_size(span)}")
        start = sec.va
        blob = bytes(image[start:start + span])
        if len(blob) < span:
            blob += b"\x00" * (span - len(blob))
        sections.append({"name": _is_plausible_section_name(sec.name),
                         "va": sec.va, "vsize": max(sec.vsize, span),
                         "blob": blob,
                         "characteristics": sec.characteristics})
    if not sections:
        rr.notes.append("no sections recovered from dump")
        return rr

    def max_end() -> int:
        return max((s["va"] + align_up(s["vsize"], section_align)) for s in sections)

    # ---- 2. decide where the entry point lives
    oep_va = rr.oep_va
    in_image = (pe.image_base <= oep_va < pe.image_base + dump_span)
    entry_rva = 0
    if oep_va and in_image:
        rr.mode = "in-place"
        entry_rva = oep_va - pe.image_base
        covered = any(s["va"] <= entry_rva < s["va"] + s["vsize"] for s in sections)
        if not covered:
            # OEP is in the SizeOfImage gap between sections: give it a section
            start = entry_rva & ~(section_align - 1)
            span = section_align
            blob = bytes(image[start:start + span])
            sections.append({"name": ".oep", "va": start, "vsize": span,
                             "blob": blob, "characteristics": SEC_CODE_RWX})
            rr.notes.append("OEP fell in a header gap; appended .oep section")
            rr.mode = "in-place+section"
    elif oep_va:
        # OEP in a VirtualAlloc'd region: relocate the region into a new section
        alloc = None
        for item in getattr(result, "allocations", []) or []:
            if item["addr"] <= oep_va < item["addr"] + item["size"]:
                alloc = item
                break
        if alloc is not None and alloc["size"] <= MAX_DUMP_SECTION:
            start = alloc["addr"]
            span = alloc["size"]
        else:
            region = result.region_at(oep_va)
            if region is not None and region.size <= MAX_DUMP_SECTION:
                start, span = region.addr, region.size
            else:
                start = oep_va & ~(section_align - 1)
                span = max(section_align, 0x10000)
        blob = bytearray(result.read_va(start, span))
        while len(blob) < span:
            blob.append(0)
        trimmed = _trim_trailing_zeros(bytes(blob), minimum=0x100)
        new_rva = align_up(max_end(), section_align)
        sections.append({"name": ".unp", "va": new_rva,
                         "vsize": max(len(trimmed), section_align),
                         "blob": bytes(blob[:max(len(trimmed), section_align)]),
                         "characteristics": SEC_CODE_RWX})
        entry_rva = new_rva + (oep_va - start)
        rr.mode = "appended"
        rr.new_section_va = pe.image_base + new_rva
        rr.notes.append(
            f"OEP was outside the image at {hex(oep_va)}; relocated "
            f"{human_size(span)} from {hex(start)} to section .unp "
            f"({hex(pe.image_base + new_rva)})")
        # rewrite absolute pointers into the moved region
        rr.pointers_rewritten = _rewrite_pointers(image, pe.image_base, start,
                                                  span, pe.image_base + new_rva,
                                                  ptr)
        # absolute pointers inside the moved blob itself
        moved = bytearray(sections[-1]["blob"])
        inner = _rewrite_pointers(moved, pe.image_base, start, span,
                                  pe.image_base + new_rva, ptr)
        if inner:
            sections[-1]["blob"] = bytes(moved)
            rr.pointers_rewritten += inner
        if rr.pointers_rewritten:
            rr.notes.append(f"rewrote {rr.pointers_rewritten} absolute pointer(s) "
                            f"into the relocated region")
    else:
        rr.mode = "in-place"
        entry_rva = pe.entry_rva
        rr.notes.append("no OEP recovered; keeping the original entry point")
    rr.entry_rva = entry_rva
    rr.oep_rva = oep_va - pe.image_base if oep_va else 0

    # ---- 3. repair imports (IAT + possibly a fresh .idat section)
    iat_info = _repair_imports(image, pe, result, sections, section_align,
                               file_align, ptr, rr)
    if iat_info.get("new_section") is not None:
        sections.append(iat_info["new_section"])

    # ---- 4. layout: headers + sections, file aligned
    section_table_off = pe.section_table_offset
    n_out = len(sections)
    header_end = section_table_off + n_out * 40
    header_size = max(pe.size_of_headers, align_up(header_end, file_align))
    header_size = align_up(header_size, file_align)

    header = bytearray(pe.data[:pe.size_of_headers])
    if len(header) < header_size:
        header.extend(b"\x00" * (header_size - len(header)))
    # rebuild the section table from scratch
    for i in range(pe.nsections):
        off = section_table_off + i * 40
        if off + 40 <= len(header):
            header[off:off + 40] = b"\x00" * 40
    raw_off = header_size
    out_sections: List[Dict] = []
    for i, sec in enumerate(sections):
        blob = sec["blob"]
        vsize = max(sec["vsize"], len(blob))
        trimmed = _trim_trailing_zeros(blob, minimum=0x200)
        raw_size = align_up(len(trimmed), file_align)
        if raw_size > len(blob):
            trimmed = blob + b"\x00" * (raw_size - len(blob))
        if raw_size == 0:
            pointer = 0
            raw_size = 0
        else:
            pointer = raw_off
            raw_off += raw_size
        name = (sec["name"].encode("latin-1", "replace") + b"\x00" * 8)[:8]
        hdr = struct.pack("<8sIIIIIIHHI", name, vsize, sec["va"], raw_size,
                          pointer, 0, 0, 0, 0, sec["characteristics"])
        hoff = section_table_off + i * 40
        if hoff + 40 <= len(header):
            header[hoff:hoff + 40] = hdr
        out_sections.append({"name": sec["name"], "va": sec["va"],
                             "vsize": vsize, "raw_offset": pointer,
                             "raw_size": raw_size,
                             "characteristics": hex(sec["characteristics"])})
    rr.sections = out_sections

    # ---- 5. patch headers
    size_of_image = align_up(max((s["va"] + s["vsize"] for s in out_sections),
                                 default=header_size), section_align)
    size_of_image = max(size_of_image, align_up(pe.size_of_image, section_align))
    struct.pack_into("<H", header, pe.e_lfanew + 6, n_out)
    struct.pack_into("<I", header, pe.opt_offset + 16, entry_rva & 0xFFFFFFFF)
    struct.pack_into("<I", header, pe.opt_offset + 56, size_of_image)
    struct.pack_into("<I", header, pe.opt_offset + 60, header_size)
    # checksum: zero it out (spec asks for zero; loaders accept it)
    if pe.checksum_offset:
        struct.pack_into("<I", header, pe.checksum_offset, 0)

    # data directories: import/IAT rewritten by _repair_imports when needed
    dir_off = pe.opt_offset + (112 if bits == 64 else 96)
    if iat_info.get("import_dir"):
        rva, size = iat_info["import_dir"]
        struct.pack_into("<II", header, dir_off + DIR_IMPORT * 8, rva, size)
        struct.pack_into("<II", header, dir_off + DIR_BOUND_IMPORT * 8, 0, 0)
        struct.pack_into("<II", header, dir_off + DIR_DELAY_IMPORT * 8, 0, 0)
    if iat_info.get("iat_dir"):
        rva, size = iat_info["iat_dir"]
        struct.pack_into("<II", header, dir_off + DIR_IAT * 8, rva, size)

    # ---- 6. assemble the file
    body = bytearray()
    for i, sec in enumerate(sections):
        out = out_sections[i]
        if out["raw_size"] == 0:
            continue
        blob = sec["blob"]
        trimmed = _trim_trailing_zeros(blob, minimum=0x200)
        if len(trimmed) < out["raw_size"]:
            trimmed = trimmed + b"\x00" * (out["raw_size"] - len(trimmed))
        body.extend(trimmed[:out["raw_size"]])
    rr.data = bytes(header) + bytes(body)
    rr.imports_recovered = iat_info.get("imports_recovered", 0)
    rr.iat_slots_restored = iat_info.get("slots_restored", 0)
    rr.dynamic_imports = iat_info.get("dynamic_imports", 0)
    rr.iat = iat_info.get("iat_map", {})
    rr.notes.extend(iat_info.get("notes", []))
    rr.checksum_ok = len(rr.data) > 64
    return rr


# ---------------------------------------------------------------- imports
def _ptr_size(bits: int) -> int:
    return 8 if bits == 64 else 4


def _read_ptr(image: bytearray, off: int, ptr: int) -> int:
    if off < 0 or off + ptr > len(image):
        return 0
    return struct.unpack_from("<Q" if ptr == 8 else "<I", image, off)[0]


def _write_ptr(image: bytearray, off: int, value: int, ptr: int) -> bool:
    if off < 0 or off + ptr > len(image):
        return False
    struct.pack_into("<Q" if ptr == 8 else "<I", image, off, value)
    return True


def _repair_imports(image: bytearray, pe: PEImage, result, sections: List[Dict],
                    section_align: int, file_align: int, ptr: int,
                    rr: RebuildResult) -> Dict:
    """Restore/rebuild the IAT; returns layout info for the headers."""
    out: Dict = {"notes": [], "imports_recovered": 0, "slots_restored": 0,
                 "dynamic_imports": 0, "new_section": None, "import_dir": None,
                 "iat_dir": None, "iat_map": {}}
    bits = pe.bits
    image_base = pe.image_base
    fake_entries = dict(getattr(result, "fake_entries", {}) or {})
    if not fake_entries and not pe.imports:
        return out

    def fake_name(addr: int) -> Optional[Tuple[str, str, Optional[int]]]:
        entry = fake_entries.get(addr)
        if entry is None:
            return None
        return (entry.module or "kernel32.dll", entry.name or "", entry.ordinal)

    # ---- 1. restore original IAT slots from the import name table (INT)
    slots: List[Tuple[int, object]] = []       # (iat_va, ImportRef)
    for imp in pe.imports:
        if imp.iat_rva:
            slots.append((image_base + imp.iat_rva, imp))

    # pointer size / int table lookup cache
    def int_value(imp) -> int:
        if not imp.int_rva:
            return 0
        off = (imp.int_rva - pe.image_base) + imp.thunk_index * ptr
        return _read_ptr(image, off, ptr)

    restored = 0
    for slot_va, imp in slots:
        slot = _read_ptr(image, slot_va - image_base, ptr)
        if slot in fake_entries or slot == 0:
            val = int_value(imp)
            if val and val not in fake_entries:
                if _write_ptr(image, slot_va - image_base, val, ptr):
                    restored += 1
    out["slots_restored"] = restored

    # ---- 2. find fake API addresses still present in the dumped image
    known_slots = {va for va, _ in slots}
    fake_slots: Dict[int, int] = {}    # fake addr -> count of occurrences
    iat_like: Dict[int, Tuple[str, str, Optional[int]]] = {}
    scan_end = len(image)
    for off in range(0, scan_end - ptr + 1, ptr):
        value = _read_ptr(image, off, ptr)
        if value in fake_entries:
            fake_slots[value] = fake_slots.get(value, 0) + 1
            iat_like[image_base + off] = fake_name(value)  # type: ignore[assignment]
    # fake addresses referenced anywhere (used to decide whether to rebuild)
    referenced = set(fake_slots)
    called = {addr for addr, e in fake_entries.items() if getattr(e, "called", 0)}
    need_rebuild = bool(referenced) or (not pe.imports and called)
    if not need_rebuild:
        out["imports_recovered"] = len(pe.imports)
        return out

    # ---- 3. build a complete import directory from the known import names
    modules: "Dict[str, List[Tuple[str, Optional[int]]]]" = {}
    module_canon: Dict[str, str] = {}
    seen: Dict[str, set] = {}

    def add(module: str, name: str, ordinal: Optional[int]) -> None:
        module = module or "kernel32.dll"
        key = module.lower()
        canon = module_canon.setdefault(key, module)
        values = seen.setdefault(key, set())
        sig = (name or "", ordinal)
        if sig in values:
            return
        values.add(sig)
        modules.setdefault(canon, []).append(sig)

    for imp in pe.imports:
        add(imp.module, imp.name, imp.ordinal)
    for slot_va, info in iat_like.items():
        if info is None:
            continue
        add(*info)
    for addr in called:
        module, name, ordinal = fake_name(addr) or ("kernel32.dll", "", None)
        add(module, name, ordinal)
    if not modules:
        return out

    # ---- 4. lay out a fresh .idat section: descriptors, lib names, hints,
    #         INT arrays and IAT arrays (all offsets are computed first, the
    #         blob is then serialised with RVAs = new_rva + offset)
    module_names = list(modules.keys())
    ndesc = len(module_names) + 1
    new_rva = align_up(max(s["va"] + align_up(s["vsize"], section_align)
                           for s in sections), section_align)
    ptr_fmt = "<Q" if ptr == 8 else "<I"
    flag_bit = 1 << (ptr * 8 - 1)
    null_ptr = b"\x00" * ptr

    blob = bytearray(ndesc * 20)
    name_off: Dict[str, int] = {}
    for module in module_names:
        name_off[module] = len(blob)
        blob.extend(module.encode("latin-1", "replace") + b"\x00")
    hint_off: Dict[Tuple[str, str, Optional[int]], int] = {}
    for module in module_names:
        for name, ordinal in modules[module]:
            if ordinal is not None and not name:
                continue
            hint_off[(module, name, ordinal)] = len(blob)
            blob.extend(struct.pack("<H", 0) + name.encode("latin-1", "replace") + b"\x00")
            if len(blob) & 1:
                blob.append(0)
    int_off: Dict[str, int] = {}
    for module in module_names:
        int_off[module] = len(blob)
        for _sig in modules[module]:
            blob.extend(null_ptr)
        blob.extend(null_ptr)
    iat_off: Dict[str, int] = {}
    for module in module_names:
        iat_off[module] = len(blob)
        for _sig in modules[module]:
            blob.extend(null_ptr)
        blob.extend(null_ptr)

    # descriptors
    for i, module in enumerate(module_names):
        struct.pack_into("<IIIII", blob, i * 20,
                         new_rva + int_off[module], 0, 0,
                         new_rva + name_off[module], new_rva + iat_off[module])
    struct.pack_into("<IIIII", blob, len(module_names) * 20, 0, 0, 0, 0, 0)

    def entry_value(module: str, name: str, ordinal: Optional[int]) -> int:
        if ordinal is not None and not name:
            return flag_bit | (ordinal & 0xFFFF)
        return new_rva + hint_off[(module, name, ordinal)]

    for module in module_names:
        pos = int_off[module]
        for name, ordinal in modules[module]:
            struct.pack_into(ptr_fmt, blob, pos, entry_value(module, name, ordinal))
            pos += ptr
        pos = iat_off[module]
        for name, ordinal in modules[module]:
            struct.pack_into(ptr_fmt, blob, pos, entry_value(module, name, ordinal))
            pos += ptr

    total_iat_size = sum((len(modules[m]) + 1) * ptr for m in module_names)
    first_iat = new_rva + iat_off[module_names[0]]
    out["import_dir"] = (new_rva, len(blob))
    out["iat_dir"] = (first_iat, total_iat_size)
    out["new_section"] = {
        "name": ".idat", "va": new_rva, "vsize": max(len(blob), 0x200),
        "blob": bytes(blob), "characteristics": SEC_IDATA_RW,
    }

    # ---- 5. rewrite every fake-address occurrence to its new IAT slot
    fake_to_slot: Dict[int, int] = {}
    for module in module_names:
        base = new_rva + iat_off[module]
        for idx, (name, ordinal) in enumerate(modules[module]):
            want = (module.lower(), name or "", ordinal)
            for addr, entry in fake_entries.items():
                got = ((entry.module or "kernel32.dll").lower(),
                       entry.name or "", entry.ordinal)
                if got == want:
                    fake_to_slot.setdefault(addr, base + idx * ptr)
    rewritten = 0
    for off in range(0, len(image) - ptr + 1, ptr):
        value = _read_ptr(image, off, ptr)
        slot = fake_to_slot.get(value)
        if slot is not None:
            _write_ptr(image, off, slot, ptr)
            rewritten += 1
    # and in the relocated (appended) section blobs
    for sec in sections:
        if sec["name"] not in (".unp", ".oep"):
            continue
        data = bytearray(sec["blob"])
        changed = 0
        for off in range(0, len(data) - ptr + 1, ptr):
            slot = fake_to_slot.get(_read_ptr(data, off, ptr))
            if slot is not None:
                _write_ptr(data, off, slot, ptr)
                changed += 1
        if changed:
            sec["blob"] = bytes(data)
            rewritten += changed
    out["dynamic_imports"] = len(fake_to_slot)
    out["imports_recovered"] = sum(len(v) for v in modules.values())
    out["iat_map"] = {hex(k): hex(v) for k, v in fake_to_slot.items()}
    out["notes"].append(
        f"rebuilt import directory: {len(modules)} modules, "
        f"{out['imports_recovered']} functions, {rewritten} pointer(s) rewritten")
    return out


def _fake_for(result, module: str, name: str, ordinal: Optional[int]) -> int:
    for addr, entry in (getattr(result, "fake_entries", {}) or {}).items():
        if ((entry.module or "").lower() == (module or "").lower()
                and entry.name == name and entry.ordinal == ordinal):
            return addr
    return 0


def _rewrite_pointers(image: bytearray, image_base: int, start: int, span: int,
                      new_va: int, ptr: int) -> int:
    """Rewrite pointers that point into the relocated region (best effort)."""
    rewritten = 0
    end = start + span
    for off in range(0, len(image) - ptr + 1, ptr):
        value = _read_ptr(image, off, ptr)
        if start <= value < end:
            _write_ptr(image, off, new_va + (value - start), ptr)
            rewritten += 1
    return rewritten


# ------------------------------------------------------------ stage dumps
class _SnapshotResult:
    """Present a staged :class:`~revdec.unpack.emulate.StageSnapshot` with the
    ``UnpackResult`` interface :func:`rebuild` expects.

    Used by the v0.3 VM-shell backend: when normal OEP detection fails, the
    best stage dump (most written low-entropy executable pages outside the
    stub) is still turned into an analysable PE -- but only as the *packer's
    outer layer*, never as the original protected program.
    """

    def __init__(self, result, snapshot) -> None:
        self.pe = getattr(result, "pe", None)
        self.fake_entries = getattr(result, "fake_entries", {}) or {}
        self.allocations = list(getattr(result, "allocations", []) or [])
        self.snapshot = snapshot
        self._image_base = int(getattr(snapshot, "image_base", 0)
                               or (self.pe.image_base if self.pe else 0))
        self.image = bytes(getattr(snapshot, "image", b"") or b"")
        self.regions = list(getattr(snapshot, "regions", []) or [])
        oep = int(getattr(snapshot, "oep_candidate", 0) or 0)
        self.oep_va = oep
        self.oep_rva = (oep - self.pe.image_base) if (oep and self.pe) else 0
        self.tls_callbacks = []

    # -- guest memory ------------------------------------------------------
    def _image_at(self, va: int, size: int) -> Optional[bytes]:
        if not self.image or not self._image_base:
            return None
        start = self._image_base
        if start <= va < start + len(self.image):
            off = va - start
            return self.image[off:off + size]
        return None

    def region_at(self, va: int):
        for reg in self.regions:
            if reg.addr <= va < reg.addr + reg.size:
                return reg
        return None

    def read_va(self, va: int, size: int) -> bytes:
        if size <= 0:
            return b""
        out = bytearray()
        pos, end = va, va + size
        while pos < end:
            chunk = self._image_at(pos, end - pos)
            if chunk:
                out.extend(chunk)
                pos += len(chunk)
                continue
            reg = self.region_at(pos)
            if reg is not None:
                off = pos - reg.addr
                n = min(reg.size - off, end - pos)
                out.extend(reg.data[off:off + n])
                pos += n
                continue
            n = min(end - pos, 0x1000)
            out.extend(b"\x00" * n)
            pos += n
        return bytes(out)


def rebuild_from_snapshot(result, snapshot) -> RebuildResult:
    """Build a PE from a staged snapshot instead of the final memory state."""
    if getattr(result, "pe", None) is None:
        rr = RebuildResult()
        rr.notes.append("no parsed PE available")
        return rr
    return rebuild(_SnapshotResult(result, snapshot))


# --------------------------------------------------------------- validation
def validate_pe(path: str) -> Dict:
    """Parse a rebuilt PE with pefile; returns a small sanity dict."""
    info: Dict = {"path": path, "ok": False, "error": ""}
    try:
        import pefile  # type: ignore
    except Exception:
        info["error"] = "pefile not installed"
        return info
    try:
        pe = pefile.PE(path, fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        info["ok"] = True
        info["machine"] = hex(pe.FILE_HEADER.Machine)
        info["bits"] = 64 if pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS else 32
        info["image_base"] = hex(pe.OPTIONAL_HEADER.ImageBase)
        info["entrypoint"] = hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        info["image_size"] = pe.OPTIONAL_HEADER.SizeOfImage
        info["sections"] = [(s.Name.rstrip(b"\x00").decode("latin-1", "replace"),
                             hex(s.VirtualAddress), s.Misc_VirtualSize,
                             s.SizeOfRawData) for s in pe.sections]
        imports = []
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            module = entry.dll.decode("latin-1", "replace") if entry.dll else ""
            for imp in entry.imports:
                imports.append({"module": module,
                                "name": imp.name.decode("latin-1", "replace") if imp.name else "",
                                "ordinal": imp.ordinal if not imp.name else None,
                                "iat": hex(imp.address)})
        info["imports"] = imports[:200]
        info["import_count"] = len(imports)
    except Exception as exc:
        info["error"] = f"{type(exc).__name__}: {exc}"
    return info
