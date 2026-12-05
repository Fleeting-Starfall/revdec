"""VM state probing and consistency checking for VM-protected binaries.

Commercial VM protectors (Themida / VMProtect / WinLicense ...) keep their
interpreter state outside the normal PE image: a VM table of handler pointers,
a virtual stack / virtual instruction pointer, TEB-anchored context slots and a
``CONTEXT`` structure they rewrite from their "exception handlers".  When such
a protector is emulated, a single missing initialisation makes the VM read a
pointer that was never set up, fault, and then -- because the exception table
it decrypted at runtime is a decoy -- get "flown" to a bogus address instead of
being recovered.

This module is a *passive* helper for :mod:`revdec.unpack.emulate`:

* it reads the guest memory through the emulator's accessors and extracts the
  VM-relevant state (TEB slots, VM handler tables, virtual pointers, register /
  CONTEXT contents);
* it keeps a *healthy baseline* (captured right after the PE image is mapped)
  and cheap per-event snapshots (exception / stall), so a later snapshot can be
  compared with the healthy one to point at the first field that became
  inconsistent;
* it builds a consistency report: every item says where the value came from,
  what was expected and how severe the mismatch is.

The probe never raises into the emulation: every entry point is defensive and a
failure is reported in the returned data.  It has no hard dependency on
Unicorn; the host object is duck-typed (see :class:`VMStateProbe`).
"""
from __future__ import annotations

import struct
import time
from typing import Any, Dict, List, Optional, Tuple

PAGE = 0x1000

#: upper bound for one full VM-table scan (all candidate regions together)
MAX_SCAN_BYTES = 20 << 20
#: upper bound for one *page run* scan inside a candidate region
MAX_TABLE_ENTRIES = 200_000
#: how many tables we report
MAX_TABLES = 8
#: how many snapshots are retained
MAX_SNAPSHOTS = 16
#: how many unexpected TEB slots are reported per snapshot
MAX_TEB_SLOTS = 24
#: how many virtual-pointer registers / stack words are reported
MAX_VIRTUAL_POINTERS = 16
#: how many context writes are retained
MAX_CONTEXT_WRITES = 64

# x86_64 CONTEXT field offsets (winnt.h) -- duplicated from
# revdec.unpack.api to keep this module independent of the Unicorn stack.
CONTEXT64_OFFSETS = {
    "rax": 0x78, "rcx": 0x80, "rdx": 0x88, "rbx": 0x90,
    "rsp": 0x98, "rbp": 0xA0, "rsi": 0xA8, "rdi": 0xB0,
    "r8": 0xB8, "r9": 0xC0, "r10": 0xC8, "r11": 0xD0,
    "r12": 0xD8, "r13": 0xE0, "r14": 0xE8, "r15": 0xF0,
    "rip": 0xF8,
}

#: TEB fields the normal PE loader / ntdll sets up for x64.  A VM protector
#: that keeps its context in the TEB will write slots in the 0x600..0x1800
#: range (TlsSlots / TlsExpansionSlots area) that we can flag.
KNOWN_TEB_FIELDS = {
    0x00: "NtTib.ExceptionList",
    0x08: "NtTib.StackBase",
    0x10: "NtTib.StackLimit",
    0x18: "NtTib.SubSystemTib",
    0x20: "NtTib.FiberData",
    0x28: "NtTib.ArbitraryUserPointer",
    0x30: "NtTib.Self",
    0x38: "EnvironmentPointer",
    0x40: "ClientId.UniqueProcess",
    0x48: "ClientId.UniqueThread",
    0x50: "ActiveRpcHandle",
    0x58: "ThreadLocalStoragePointer",
    0x60: "ProcessEnvironmentBlock",
    0x68: "LastErrorValue",
    0x1800: "TlsExpansionSlots",
}

PROTECTOR_MARKERS = (
    ".themida", ".winlice", ".vmp0", ".vmp1", ".vmp2", ".enigma",
    ".boot", ".protect", ".packed", ".evil", ".svmp", ".pdatax",
    ".aspack", ".adata", ".mpress1", ".mpress2", ".perplex", ".codex",
    ".vmprotect", ".morph", ".obsidium",
)


def _hex(value: Any) -> Optional[str]:
    """Format an address/value as a hex string (None stays None)."""
    try:
        if value is None:
            return None
        return hex(int(value))
    except Exception:
        return None


def _as_int(value: Any) -> int:
    """Accept int or '0x...' string (the emulator mixes both)."""
    if isinstance(value, str):
        try:
            return int(value, 16)
        except Exception:
            return 0
    try:
        return int(value or 0)
    except Exception:
        return 0


class VMStateProbe:
    """Extract VM state from the emulated guest and check its consistency."""

    def __init__(self, host: Any, log=None) -> None:
        self.host = host
        self._log = log or (lambda message: None)
        self._start = time.time()
        # captured once the guest is fully set up; compared against later
        self.healthy: Optional[Dict[str, Any]] = None
        self.snapshots: List[Dict[str, Any]] = []
        self.vm_tables: List[Dict[str, Any]] = []
        self._tables_scanned_insn = -1
        self._tables_scanned_written = -1
        self._tables_scan_count = 0
        # exception-handler observations (the shell's "language handlers")
        self.handler_observations: List[Dict[str, Any]] = []
        self.context_writes: List[Dict[str, Any]] = []
        self.decoy_frames: List[Dict[str, Any]] = []
        # snapshot payloads are bounded by MAX_SNAPSHOTS
        self.errors: List[str] = []
        self._ref_cache: Dict[Tuple[int, int], Tuple[int, List[int]]] = {}

    # ----------------------------------------------------------- guest access
    def _read(self, addr: int, size: int) -> bytes:
        try:
            reader = getattr(self.host, "_guest_read", None)
            if reader is not None:
                return bytes(reader(addr, size) or b"")
            api = getattr(self.host, "api", None)
            if api is not None:
                return bytes(api.read(addr, size) or b"")
        except Exception:
            pass
        return b""

    def _read_ptr(self, addr: int) -> int:
        raw = self._read(addr, 8)
        if len(raw) < 8:
            return 0
        return struct.unpack("<Q", raw)[0]

    def _regs(self) -> Dict[str, int]:
        try:
            getter = getattr(self.host, "_regs_dict", None)
            if getter is not None:
                return {str(k): int(v) for k, v in getter().items()}
        except Exception:
            pass
        return {}

    # -------------------------------------------------------- classification
    def _image_span(self) -> Tuple[int, int]:
        pe = getattr(self.host, "pe", None)
        base = int(getattr(self.host, "_image_base", 0) or 0)
        if pe is not None:
            base = int(getattr(pe, "image_base", 0) or base)
            end = base + max(int(getattr(pe, "size_of_image", 0) or 0),
                             int(getattr(pe, "max_section_end", 0) or 0))
            return base, end
        return base, base

    def _section_of(self, va: int) -> str:
        pe = getattr(self.host, "pe", None)
        if pe is None:
            return ""
        try:
            sec = pe.section_at_va(va)
            return (sec.name or "").strip() if sec is not None else ""
        except Exception:
            return ""

    def _region_of(self, va: int) -> Optional[Any]:
        by_page = getattr(self.host, "_region_by_page", None)
        if isinstance(by_page, dict):
            return by_page.get(va & ~(PAGE - 1))
        return None

    def classify(self, va: int) -> Dict[str, Any]:
        """Describe an address: mapped? executable? region/section?."""
        try:
            va = int(va) & 0xFFFFFFFFFFFFFFFF
        except Exception:
            return {"va": None, "mapped": False, "executable": False,
                    "origin": "", "perms": "", "section": "", "kind": "invalid"}
        reg = self._region_of(va)
        origin = str(getattr(reg, "origin", "") or "")
        perms = str(getattr(reg, "perms", "") or "")
        mapped = reg is not None
        executable = bool(mapped and "x" in perms.lower())
        base, end = self._image_span()
        sec = self._section_of(va) if base <= va < end else ""
        if not mapped:
            kind = "unmapped"
        elif origin.startswith("image"):
            kind = "image"
        elif origin in ("api",):
            kind = "api-stub"
        elif origin.startswith("synth"):
            kind = "synth-module"
        elif origin == "syscall-stub":
            kind = "syscall-stub"
        elif origin == "stack":
            kind = "stack"
        elif origin in ("teb", "teb-page", "peb"):
            kind = "teb/peb"
        elif origin.startswith("heap"):
            kind = "heap"
        elif origin == "nullpage":
            kind = "nullpage"
        else:
            kind = origin or "mapped"
        return {"va": _hex(va), "mapped": mapped, "executable": executable,
                "origin": origin, "perms": perms, "section": sec,
                "kind": kind}

    def _in_protector(self, va: int) -> Tuple[bool, str]:
        """Is ``va`` inside a VM-protector section (decrypted VM code/data)?"""
        pe = getattr(self.host, "pe", None)
        names = set()
        for name in getattr(self.host, "_protector_sections", []) or []:
            names.add(str(name).strip().lower())
        if not names and pe is not None:
            for marker in PROTECTOR_MARKERS:
                names.add(marker)
        if pe is None or not names:
            return False, ""
        try:
            sec = pe.section_at_va(va)
        except Exception:
            return False, ""
        if sec is None:
            return False, ""
        lname = (sec.name or "").strip().lower()
        if not lname:
            return False, ""
        for name in names:
            if name and (name == lname or name in lname):
                return True, sec.name.strip()
        # high-entropy executable section is VM-protector-like as well
        try:
            if getattr(sec, "is_exec", False) and \
                    float(getattr(sec, "raw_entropy", 0.0) or 0.0) > 7.6:
                return True, sec.name.strip()
        except Exception:
            pass
        return False, ""

    def _protector_regions(self) -> List[Tuple[str, int, int]]:
        """(name, start_va, end_va) for prototype/decrypted VM sections."""
        pe = getattr(self.host, "pe", None)
        if pe is None:
            return []
        base, _ = self._image_span()
        names = set()
        for name in getattr(self.host, "_protector_sections", []) or []:
            names.add(str(name).strip().lower())
        out: List[Tuple[str, int, int]] = []
        for sec in getattr(pe, "sections", []) or []:
            lname = (sec.name or "").strip().lower()
            match = bool(lname) and any(
                n and (n == lname or n in lname) for n in names)
            if not match:
                try:
                    match = bool(getattr(sec, "is_exec", False)
                                 and float(getattr(sec, "raw_entropy", 0.0)
                                           or 0.0) > 7.6)
                except Exception:
                    match = False
            if not match:
                continue
            span = max(int(getattr(sec, "vsize", 0) or 0),
                       int(getattr(sec, "raw_size", 0) or 0))
            if span <= 0:
                continue
            start = base + int(getattr(sec, "va", 0) or 0)
            out.append(((sec.name or "").strip(), start, start + span))
        return out

    # ------------------------------------------------------------- baseline
    def capture_healthy(self) -> Dict[str, Any]:
        """Capture the post-loader state that every later snapshot is based on."""
        try:
            snap = self.snapshot(label="healthy", reason="post-loader baseline",
                                 force_tables=True)
            self.healthy = snap
            self.snapshots = [snap]
            self._log(f"vm_state: healthy baseline captured "
                      f"(teb slots={len(snap.get('teb', {}).get('slots', []))}, "
                      f"vm tables={len(self.vm_tables)})")
            return snap
        except Exception as exc:  # pragma: no cover - diagnostic helper
            self.errors.append(f"capture_healthy: {type(exc).__name__}: {exc}")
            return {}

    # ------------------------------------------------------------ VM tables
    def _candidate_scan_regions(self) -> List[Tuple[str, int, bytes]]:
        """Read the memory regions worth scanning for VM handler tables.

        VM handler tables are arrays of code pointers into the decrypted
        protector section.  We scan (a) every VM-protector section and
        (b) image pages the guest wrote after the image was mapped (the shell
        decrypts its tables in place, so they are "written pages").
        """
        host = self.host
        base, image_end = self._image_span()
        if not base:
            return []
        regions: List[Tuple[str, int, bytes]] = []
        budget = MAX_SCAN_BYTES
        scanned: List[Tuple[int, int]] = []

        def _overlaps(start: int, end: int) -> bool:
            for lo, hi in scanned:
                if start < hi and lo < end:
                    return True
            return False

        for name, start, end in self._protector_regions():
            if budget <= 0:
                break
            size = min(end - start, budget)
            if size < 16:
                continue
            data = self._read(start, size)
            if not data:
                continue
            regions.append((name or "protector", start, data))
            scanned.append((start, start + len(data)))
            budget -= len(data)

        written = getattr(host, "_written", None)
        if isinstance(written, dict) and budget > 0:
            pages = [int(p) for p in written
                     if base <= int(p) < image_end]
            pages = sorted(pages, reverse=True)   # freshest first
            buffer = bytearray()
            run_start = 0
            prev = -PAGE
            for page in pages:
                if not _overlaps(page, page + PAGE) and page != prev + PAGE:
                    if buffer:
                        regions.append(("written", run_start, bytes(buffer)))
                        budget -= len(buffer)
                        buffer = bytearray()
                    run_start = page
                if not _overlaps(page, page + PAGE):
                    chunk = self._read(page, PAGE)
                    if chunk:
                        if not buffer:
                            run_start = page
                        buffer.extend(chunk)
                prev = page
                if budget - len(buffer) <= 0:
                    break
            if buffer and budget > 0:
                regions.append(("written", run_start, bytes(buffer)))
        return regions

    def _pointer_runs(self, start: int, data: bytes) -> List[Dict[str, Any]]:
        """Find runs of >=8 qwords that all point inside the image."""
        base, end = self._image_span()
        if not base or len(data) < 64:
            return []
        usable = len(data) - (len(data) % 8)
        runs: List[Dict[str, Any]] = []
        cur = 0
        run_off = 0
        pos = 0
        while pos + 7 < usable:
            value = struct.unpack_from("<Q", data, pos)[0]
            if base <= value < end:
                if cur == 0:
                    run_off = pos
                cur += 1
                if cur > MAX_TABLE_ENTRIES:
                    cur = MAX_TABLE_ENTRIES
            else:
                if cur >= 8:
                    runs.append(self._describe_table(start + run_off,
                                                     data[run_off:pos], cur))
                cur = 0
            pos += 8
        if cur >= 8:
            runs.append(self._describe_table(start + run_off,
                                             data[run_off:pos], cur))
        return [r for r in runs if r]

    def _describe_table(self, table_va: int, raw: bytes,
                        entries: int) -> Dict[str, Any]:
        """Classify one pointer run: VM handler table vs ordinary table."""
        targets = {}
        in_protector = 0
        in_image = 0
        in_text = 0
        base, end = self._image_span()
        sample: List[str] = []
        count = min(entries, max(1, len(raw) // 8), 512)
        for i in range(count):
            try:
                value = struct.unpack_from("<Q", raw, i * 8)[0]
            except Exception:
                break
            is_prot, sec_name = self._in_protector(value)
            if is_prot:
                in_protector += 1
            elif base <= value < end:
                in_image += 1
                if sec_name:
                    pass
                section = self._section_of(value)
                if section.strip().lower() == ".text":
                    in_text += 1
                targets[section] = targets.get(section, 0) + 1
            if len(sample) < 6:
                sample.append(_hex(value))
        ratio_prot = in_protector / max(1, count)
        ratio_image = (in_protector + in_image) / max(1, count)
        _, sec_name = self._in_protector(table_va)
        table_section = self._section_of(table_va)
        kind = "pointer-table"
        confidence = 0.4
        if ratio_prot >= 0.8 and entries >= 16:
            kind = "vm-handler-table"
            confidence = min(0.95, 0.6 + 0.3 * ratio_prot
                             + min(0.1, entries / 4000.0))
        elif ratio_prot >= 0.5:
            kind = "vm-pointer-table?"
            confidence = 0.5
        elif ratio_image >= 0.8:
            kind = "image-pointer-table"
            confidence = 0.35
        else:
            return {}
        return {
            "table_va": _hex(table_va),
            "table_rva": (_hex(table_va - base)
                          if base <= table_va < end else None),
            "table_section": table_section,
            "section": sec_name,
            "kind": kind,
            "entries": entries,
            "sampled": count,
            "target_in_protector": in_protector,
            "target_in_image": in_image,
            "target_in_text": in_text,
            "targets": dict(sorted(targets.items(),
                                   key=lambda kv: -kv[1])[:8]),
            "ratio_protector": round(ratio_prot, 3),
            "confidence": round(confidence, 2),
            "sample": sample,
        }

    def scan_vm_tables(self, force: bool = False) -> List[Dict[str, Any]]:
        """Locate VM handler tables / VM pointer tables in guest memory.

        Expensive (reads up to a few MiB of guest memory), so it is cached and
        re-run only when the guest has written more pages or run further.
        """
        host = self.host
        insn = int(getattr(host, "_insn", 0) or 0)
        written = len(getattr(host, "_written", {}) or {})
        if (not force and self.vm_tables
                and abs(insn - self._tables_scanned_insn) < 20_000_000
                and written - self._tables_scanned_written < 256):
            return self.vm_tables
        started = time.time()
        tables: List[Dict[str, Any]] = []
        try:
            for label, start, data in self._candidate_scan_regions():
                if not data:
                    continue
                for table in self._pointer_runs(start, data):
                    table["source"] = label
                    tables.append(table)
        except Exception as exc:
            self.errors.append(f"scan_vm_tables: {type(exc).__name__}: {exc}")
        tables.sort(key=lambda t: (-t.get("confidence", 0),
                                   -t.get("entries", 0)))
        # keep the strongest tables, but always separate the VM kinds
        vm_tables = [t for t in tables if "vm" in t.get("kind", "")]
        other_tables = [t for t in tables if "vm" not in t.get("kind", "")]
        picked = vm_tables[:MAX_TABLES]
        for table in other_tables[:2]:
            if len(picked) < MAX_TABLES:
                picked.append(table)
        self.vm_tables = picked
        self._tables_scanned_insn = insn
        self._tables_scanned_written = written
        self._tables_scan_count += 1
        if picked:
            top = picked[0]
            self._log(f"vm_state: {len(picked)} pointer table(s); strongest "
                      f"{top['kind']} at {top['table_va']} "
                      f"({top['entries']} entries, "
                      f"{top['ratio_protector']:.0%} -> protector section)")
        return self.vm_tables

    # ---------------------------------------------------------- TEB probing
    def _teb_slots(self, compare_to: Optional[Dict[str, Any]] = None
                   ) -> Dict[str, Any]:
        """Read the TEB slots; flag unexpected/shell-modified pointers."""
        teb = int(getattr(self.host, "_teb", 0) or 0)
        out: Dict[str, Any] = {"base": _hex(teb), "slots": [],
                               "unexpected": [], "modified": []}
        if not teb:
            return out
        known = dict(KNOWN_TEB_FIELDS)
        baseline = {}
        if compare_to is not None:
            for item in (compare_to.get("teb", {}) or {}).get("slots", []):
                try:
                    baseline[int(item["offset"], 16)] = _as_int(item.get("value"))
                except Exception:
                    continue
        base_value = {0x08: int(getattr(self.host, "_stack_base", 0) or 0),
                      0x10: int(getattr(self.host, "_stack_limit", 0) or 0),
                      0x30: teb,
                      0x60: int(getattr(self.host, "_peb", 0) or 0)}
        for offset in sorted(known):
            raw = self._read(teb + offset, 8)
            if len(raw) < 8:
                continue
            value = struct.unpack("<Q", raw)[0]
            item = {"offset": hex(offset), "name": known[offset],
                    "value": _hex(value), "class": self.classify(value)}
            expected = base_value.get(offset)
            if expected is not None:
                item["expected"] = _hex(expected)
                item["ok"] = value == expected
            else:
                item["ok"] = True
            out["slots"].append(item)
            if offset in baseline and value != baseline[offset]:
                out["modified"].append({
                    "offset": hex(offset), "name": known[offset],
                    "before": _hex(baseline[offset]), "after": _hex(value),
                    "class": self.classify(value)})
        # unexpected pointers in the shell/loader scratch area (0x600..0x1800)
        for offset in range(0x600, 0x1800, 8):
            if offset in known:
                continue
            raw = self._read(teb + offset, 8)
            if len(raw) < 8:
                continue
            value = struct.unpack("<Q", raw)[0]
            if not value:
                continue
            cls = self.classify(value)
            if not cls.get("mapped"):
                continue
            if baseline.get(offset) == value:
                continue
            slot = {"offset": hex(offset), "value": _hex(value),
                    "class": cls}
            out["unexpected"].append(slot)
            if len(out["unexpected"]) >= MAX_TEB_SLOTS:
                break
        return out

    # ------------------------------------------------------------- snapshots
    def _virtual_pointers(self, regs: Dict[str, int]) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        seen = set()
        for name, value in regs.items():
            if name in ("rip", "rsp", "rbp"):
                continue
            if not value or value in seen:
                continue
            is_prot, sec = self._in_protector(int(value))
            if is_prot:
                seen.add(int(value))
                out.append({"source": name, "value": _hex(value),
                            "section": sec, "kind": "register"})
            if len(out) >= MAX_VIRTUAL_POINTERS:
                return out
        # virtual stack / VM context pointers hidden on the guest stack
        try:
            sp = int(regs.get("rsp") or 0)
            for index in range(12):
                value = self._read_ptr(sp + index * 8)
                if not value or value in seen:
                    continue
                is_prot, sec = self._in_protector(value)
                if is_prot:
                    seen.add(value)
                    out.append({"source": f"[rsp+{index * 8:#x}]",
                                "value": _hex(value), "section": sec,
                                "kind": "stack"})
                if len(out) >= MAX_VIRTUAL_POINTERS:
                    break
        except Exception:
            pass
        return out

    def _stack_state(self, regs: Dict[str, int]) -> Dict[str, Any]:
        sp = int(regs.get("rsp") or 0)
        ret = self._read_ptr(sp) if sp else 0
        out: Dict[str, Any] = {"rsp": _hex(sp),
                               "top": [self._read_ptr(sp + i * 8)
                                       for i in range(8)] if sp else [],
                               "return_address": _hex(ret),
                               "return_class": self.classify(ret) if ret else None}
        out["top"] = [_hex(v) for v in out["top"]]
        return out

    def snapshot(self, label: str, reason: str = "",
                 exc: Optional[Dict[str, Any]] = None,
                 force_tables: bool = False) -> Dict[str, Any]:
        """Capture one VM state snapshot (cheap; VM tables are cached)."""
        host = self.host
        regs = self._regs()
        snap: Dict[str, Any] = {
            "index": len(self.snapshots) + 1,
            "label": label,
            "reason": reason,
            "insn": int(getattr(host, "_insn", 0) or 0),
            "seconds": round(time.time() - self._start, 3),
            "registers": {name: _hex(value) for name, value in regs.items()},
            "rip": self.classify(int(regs.get("rip") or 0)),
            "stack": self._stack_state(regs),
            "teb": self._teb_slots(compare_to=self.healthy),
            "virtual_pointers": self._virtual_pointers(regs),
            "written_pages": len(getattr(host, "_written", {}) or {}),
            "decrypted_sections": list(
                (getattr(host, "_decrypted", {}) or {}).keys()),
            "exception": None,
        }
        if exc is not None:
            unwind = exc.get("unwind") or {}
            snap["exception"] = {
                "kind": exc.get("kind"),
                "pc": exc.get("pc"),
                "address": exc.get("address"),
                "access": exc.get("access"),
                "unwind_ok": bool(unwind.get("ok")),
                "handler": unwind.get("handler"),
                "decoy": exc.get("decoy"),
            }
        if force_tables or not self.vm_tables:
            try:
                snap["vm_tables"] = [dict(t) for t in
                                     self.scan_vm_tables(force=force_tables)]
            except Exception as exc2:
                snap["vm_tables"] = []
                self.errors.append(f"snapshot tables: {type(exc2).__name__}: "
                                   f"{exc2}")
        else:
            snap["vm_tables"] = [dict(t) for t in self.vm_tables]
        # health: the basic "can the guest keep running from here" invariants
        rip = snap["rip"]
        snap["health"] = {
            "rip_mapped": bool(rip.get("mapped")),
            "rip_executable": bool(rip.get("executable")),
            "stack_mapped": bool(snap["stack"].get("return_class", {})
                                 .get("mapped", False)) if snap["stack"].get(
                                     "return_class") else False,
            "vm_tables": len(snap.get("vm_tables") or []),
        }
        snap["healthy"] = bool(snap["health"]["rip_mapped"]
                               and snap["health"]["rip_executable"])
        self.snapshots.append(snap)
        if len(self.snapshots) > MAX_SNAPSHOTS:
            # keep the healthy baseline and the newest snapshots
            keep = self.snapshots[:1] + self.snapshots[-(MAX_SNAPSHOTS - 1):]
            self.snapshots = keep
        return snap

    # ------------------------------------------- exception handler observation
    def note_handler_observation(self, handler: int, kind: str,
                                 pre_ctx: bytes, post_ctx: bytes,
                                 continuation_target: int = 0,
                                 continuation_valid: Optional[bool] = None,
                                 extra: Optional[Dict[str, Any]] = None
                                 ) -> Dict[str, Any]:
        """Record what a guest exception "language handler" actually did.

        The handler is handed a CONTEXT; a real SEH language handler may
        rewrite it, but a VM handler rewritten as an exception handler exploits
        that to redirect the emulation.  We diff the CONTEXT before/after so the
        report can say *which* slot the shell rewrote and whether the new RIP is
        executable at all.
        """
        record: Dict[str, Any] = {
            "handler": _hex(handler),
            "handler_class": self.classify(handler),
            "kind": kind,
            "changed": [],
            "continuation_target": _hex(continuation_target) if
            continuation_target else None,
            "continuation_valid": continuation_valid,
            "insn": int(getattr(self.host, "_insn", 0) or 0),
        }
        try:
            in_prot, sec = self._in_protector(int(handler))
            record["handler_in_protector"] = bool(in_prot)
            if sec:
                record["handler_section"] = sec
        except Exception:
            pass
        if pre_ctx and post_ctx and len(pre_ctx) >= 0x100 \
                and len(post_ctx) >= 0x100:
            for name, offset in CONTEXT64_OFFSETS.items():
                if offset + 8 > min(len(pre_ctx), len(post_ctx)):
                    continue
                before = struct.unpack_from("<Q", pre_ctx, offset)[0]
                after = struct.unpack_from("<Q", post_ctx, offset)[0]
                if before == after:
                    continue
                entry = {"field": name, "before": _hex(before),
                         "after": _hex(after)}
                if name in ("rip", "rsp"):
                    entry["class"] = self.classify(after)
                record["changed"].append(entry)
                if len(self.context_writes) < MAX_CONTEXT_WRITES:
                    self.context_writes.append(
                        {"handler": _hex(handler), "field": name,
                         "before": _hex(before), "after": _hex(after),
                         "insn": record["insn"]})
            if continuation_target:
                valid = continuation_valid
                if valid is None:
                    cls = self.classify(continuation_target)
                    valid = bool(cls.get("mapped") and cls.get("executable"))
                record["continuation_valid"] = bool(valid)
                record["continuation_class"] = self.classify(
                    continuation_target)
        if extra:
            record.update(extra)
        self.handler_observations.append(record)
        if len(self.handler_observations) > 32:
            del self.handler_observations[:16]
        return record

    def note_decoy(self, record: Dict[str, Any]) -> None:
        self.decoy_frames.append(record)
        if len(self.decoy_frames) > 32:
            del self.decoy_frames[:16]

    def _image_references(self, lo: int, hi: int
                          ) -> Tuple[int, List[int]]:
        """Count qwords in the (non-protector) image that point into [lo,hi).

        Used to prove that the shell expects a memory region the PE loader (and
        therefore the emulation) never materialised: e.g. a VM heap at
        0x150000000 that the handler's continuation target lies in but that was
        never allocated.
        """
        key = (int(lo), int(hi))
        cached = self._ref_cache.get(key)
        if cached is not None:
            return cached
        count = 0
        samples: List[int] = []
        pe = getattr(self.host, "pe", None)
        base, image_end = self._image_span()
        try:
            for sec in (getattr(pe, "sections", []) if pe is not None else []):
                is_prot, _ = self._in_protector(base + int(sec.va))
                if is_prot:
                    continue
                span = max(int(getattr(sec, "vsize", 0) or 0),
                           int(getattr(sec, "raw_size", 0) or 0))
                start = base + int(getattr(sec, "va", 0) or 0)
                if span <= 0 or start >= image_end:
                    continue
                data = self._read(start, min(span, 8 << 20))
                usable = len(data) - (len(data) % 8)
                for off in range(0, usable, 8):
                    value = struct.unpack_from("<Q", data, off)[0]
                    if lo <= value < hi:
                        count += 1
                        if len(samples) < 6:
                            samples.append((start + off, value))
        except Exception as exc:  # pragma: no cover
            self.errors.append(f"_image_references: "
                               f"{type(exc).__name__}: {exc}")
        result = (count, samples)
        self._ref_cache[key] = result
        return result

    # -------------------------------------------------------- consistency
    # -------------------------------------------------------- consistency
    def _item(self, name: str, source: str, value: Any, expected: str,
              ok: bool, severity: str, detail: str = "") -> Dict[str, Any]:
        return {"name": name, "source": source, "value": _hex(value)
                if isinstance(value, int) else value,
                "expected": expected, "ok": bool(ok), "severity": severity,
                "detail": detail}

    def consistency(self) -> Dict[str, Any]:
        """Compare the current/last state with the healthy baseline."""
        items: List[Dict[str, Any]] = []
        try:
            last = self.snapshots[-1] if self.snapshots else self.snapshot(
                "consistency")
            regs = {name: _as_int(value)
                    for name, value in (last.get("registers") or {}).items()}
            rip = regs.get("rip") or 0
            rip_cls = self.classify(rip)
            items.append(self._item(
                "instruction_pointer", "RIP", rip,
                "mapped executable page (image/heap/synth)", 
                bool(rip_cls.get("executable")),
                "critical" if not rip_cls.get("executable") else "info",
                f"kind={rip_cls.get('kind')} section="
                f"{rip_cls.get('section') or '-'}"))
            # guest stack pointer
            sp = regs.get("rsp") or 0
            sp_cls = self.classify(sp)
            items.append(self._item(
                "stack_pointer", "RSP", sp, "guest stack mapping",
                sp_cls.get("kind") == "stack", "high" if
                sp_cls.get("kind") != "stack" else "info",
                f"kind={sp_cls.get('kind')}"))
            # shell-modified TEB slots (VM context kept in the TEB)
            teb = last.get("teb") or {}
            for slot in (teb.get("modified") or [])[:8]:
                items.append(self._item(
                    f"teb_slot_{slot.get('offset')}", 
                    f"TEB+{slot.get('offset')} ({slot.get('name')})",
                    _as_int(slot.get("after")),
                    "unchanged since loader baseline",
                    False, "high",
                    f"before={slot.get('before')} after={slot.get('after')} "
                    f"class={slot.get('class', {}).get('kind')}"))
            # virtual pointers: registers pointing into the decrypted protector
            for vp in (last.get("virtual_pointers") or [])[:8]:
                items.append(self._item(
                    "virtual_pointer", f"{vp.get('source')} -> "
                    f"{vp.get('value')}", _as_int(vp.get("value")),
                    "VM virtual pointer into decrypted protector section "
                    "(not a loader-initialised address)",
                    True, "notice",
                    f"section={vp.get('section')} kind={vp.get('kind')}"))
            # exception CONTEXT rewrites by the shell's exception handler
            for obs in self.handler_observations[-4:]:
                for change in obs.get("changed") or []:
                    field = change.get("field")
                    after = _as_int(change.get("after"))
                    ok = True
                    severity = "info"
                    expected = "handler-modified CONTEXT field"
                    if field == "rip":
                        cls = change.get("class") or self.classify(after)
                        ok = bool(cls.get("mapped") and cls.get("executable"))
                        severity = "critical" if not ok else "info"
                        expected = "mapped executable target"
                    if obs.get("handler_in_protector"):
                        zone = "VM handler in " + str(
                            obs.get("handler_section"))
                    else:
                        zone = str(
                            obs.get("handler_class", {}).get("kind"))
                    items.append(self._item(
                        f"context_{field}_rewritten",
                        f"language handler {obs.get('handler')} ({zone})",
                        after, expected, ok, severity,
                        f"before={change.get('before')} "
                        f"after={change.get('after')}"))
            # handler classification: VM handler standing in for a SEH handler
            for obs in self.handler_observations[-4:]:
                if obs.get("handler_in_protector"):
                    items.append(self._item(
                        "exception_handler_zone", 
                        f"handler {obs.get('handler')}",
                        _as_int(obs.get("handler")),
                        "real .pdata language handler in image code",
                        False, "high",
                        f"handler lies in protector section "
                        f"{obs.get('handler_section')} -> VM handler used as "
                        f"exception handler"))
            # VM handler table evidence
            tables = self.vm_tables
            if tables:
                top = tables[0]
                items.append(self._item(
                    "vm_handler_table", f"{top.get('kind')} at "
                    f"{top.get('table_va')}", str(top.get("entries")),
                    "handler pointer table covering the VM handlers",
                    top.get("kind") == "vm-handler-table", "notice",
                    f"{top.get('ratio_protector')} of sampled entries -> "
                    f"protector section {top.get('section')}"))
                for obs in self.handler_observations[-4:]:
                    handler = _as_int(obs.get("handler"))
                    if not handler:
                        continue
                    found = False
                    for table in tables:
                        if table.get("kind") != "vm-handler-table":
                            continue
                        # table entries are tagged/obfuscated; compare masked
                        for entry in (table.get("sample") or []):
                            if abs(_as_int(entry) - handler) < 0x40:
                                found = True
                                break
                    items.append(self._item(
                        "handler_in_vm_table",
                        f"exception handler {obs.get('handler')}",
                        handler,
                        "present in a detected VM handler table",
                        found, "notice" if found else "high",
                        "not found in the decoded VM handler table "
                        "(stale/tagged pointer)" if not found else ""))
            # the handler's continue-execution target may be a legitimate
            # address inside a VM heap / second image the shell expects but that
            # was never materialised (VirtualAlloc never reached, allocation
            # failed, ...).  Prove it with image references into that region.
            targets: List[int] = []
            for obs in self.handler_observations[-4:]:
                target = _as_int(obs.get("continuation_target"))
                if target and not obs.get("continuation_valid", True):
                    targets.append(target)
            for target in targets[-2:]:
                region = target & ~0x0FFFFFFF
                refs, samples = self._image_references(
                    region, region + (16 << 20))
                in_image_span = False
                try:
                    base2, end2 = self._image_span()
                    in_image_span = base2 <= target < end2
                except Exception:
                    pass
                if in_image_span:
                    continue
                items.append(self._item(
                    "unmapped_expected_region",
                    f"handler continuation target {hex(target)}",
                    region,
                    "mapped guest memory (the shell expects this region to "
                    "exist before it can continue)",
                    False, "high",
                    f"continuation target {hex(target)} lies in an unmapped "
                    f"region; {refs} qword(s) in the loaded image reference "
                    f"{hex(region)}"
                    + (f" (e.g. {', '.join(hex(v) for _a, v in samples[:3])})"
                       if samples else "")
                    + " -- the VM heap/second image was never materialised in "
                      "this emulation, so the handler cannot continue there"))
            # fault address that is not a real user-mode address
            for exc in (getattr(self.host, "_exceptions", []) or [])[-4:]:
                addr = _as_int(exc.get("address"))
                if not addr:
                    continue
                cls = self.classify(addr)
                if cls.get("mapped"):
                    continue
                items.append(self._item(
                    "fault_address",
                    f"exception {exc.get('kind')} at {exc.get('pc')}",
                    addr, "mapped guest address", False, "high",
                    f"faulting {exc.get('access')} address is outside every "
                    f"mapped region (kind={cls.get('kind')}); it looks like an "
                    f"encoded/stale VM pointer, not a decoded guest pointer"))
        except Exception as exc:  # pragma: no cover - diagnostic helper
            self.errors.append(f"consistency: {type(exc).__name__}: {exc}")
        inconsistent = [item for item in items
                        if not item["ok"] and item["severity"] in
                        ("critical", "high")]
        notices = [item for item in items
                   if not item["ok"] and item["severity"] == "notice"]
        penalties = {"critical": 0.5, "high": 0.25, "notice": 0.05,
                     "info": 0.0}
        score = 1.0
        for item in inconsistent + notices:
            score -= penalties.get(item["severity"], 0.05)
        score = max(0.0, min(1.0, score))
        first = inconsistent[0] if inconsistent else (
            notices[0] if notices else None)
        return {
            "checked": len(items),
            "ok": not inconsistent,
            "score": round(score, 3),
            "inconsistent": inconsistent,
            "notices": notices,
            "all": items,
            "first_divergence": first,
        }

    # --------------------------------------------------------------- report
    def healthy_summary(self) -> Dict[str, Any]:
        if not self.healthy:
            return {}
        return {
            "insn": self.healthy.get("insn"),
            "rip": self.healthy.get("rip"),
            "stack": {"rsp": self.healthy.get("stack", {}).get("rsp")},
            "teb_slots": len((self.healthy.get("teb") or {}).get("slots", [])),
            "vm_tables": [{"kind": t.get("kind"), "table_va": t.get("table_va"),
                           "entries": t.get("entries")}
                          for t in (self.healthy.get("vm_tables") or [])],
        }

    def report(self) -> Dict[str, Any]:
        """Full vm_state.json payload: baseline, snapshots, tables, checks."""
        try:
            consistency = self.consistency()
        except Exception as exc:
            consistency = {"error": f"{type(exc).__name__}: {exc}"}
        return {
            "engine": "vmstate-v1",
            "snapshots": self.snapshots,
            "healthy": self.healthy_summary(),
            "vm_tables": self.vm_tables,
            "handler_observations": self.handler_observations,
            "context_writes": self.context_writes,
            "decoy_frames": self.decoy_frames,
            "consistency": consistency,
            "errors": list(self.errors[:8]),
        }
