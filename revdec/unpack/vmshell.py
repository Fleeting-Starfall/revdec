"""Static VM-shell / protector fingerprinting.

VM-based protectors (VMProtect, Themida, WinLicense, Code Virtualizer, Enigma
Protector, EagleVM) leave a very characteristic *static* footprint: named
sections with near-random contents, product/version strings, a stub entry point
that saves all registers and transfers control through a table, TLS callbacks
that decrypt before ``main``, anti-debug imports and a large high-entropy
payload.  None of that needs the sample to run, so detection is a pure static
analysis of the PE file.

The module only *describes* what it sees.  It never claims that the original
code can be recovered -- :mod:`revdec.backends.vm_shell_backend` and
:mod:`revdec.unpack.emulate` decide what (if anything) can be dumped.
"""
from __future__ import annotations

import os
import struct
from typing import Any, Dict, List, Optional, Tuple

from ..util import entropy as _entropy
from .peinfo import (DIR_DEBUG, DIR_TLS, MACHINE_X64, MACHINE_X86, PEImage,
                     SCN_MEM_EXECUTE, SCN_MEM_WRITE)

try:  # capstone is optional: detection degrades to byte patterns without it
    import capstone
    _HAVE_CAPSTONE = True
except Exception:  # pragma: no cover
    capstone = None  # type: ignore
    _HAVE_CAPSTONE = False

MAX_SCAN_BYTES = 96 << 20          # product-string scan ceiling
MAX_ENTRY_SCAN = 0x4000            # bytes analysed at the entry point
MAX_ENTRY_INSNS = 96

# section name -> protector product (lower-case, NUL-stripped exact match)
SECTION_PRODUCTS: Dict[str, str] = {
    # VMProtect
    ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".vmp2": "VMProtect",
    ".vmp3": "VMProtect", ".vmp": "VMProtect", "vmp0": "VMProtect",
    "vmp1": "VMProtect",
    # Themida / WinLicense (same vendor; section names overlap)
    ".themida": "Themida", ".tmd": "Themida",
    ".winlice": "WinLicense",
    # Code Virtualizer
    ".cv0": "Code Virtualizer", ".cv1": "Code Virtualizer",
    ".virtualizer": "Code Virtualizer",
    # Enigma Protector
    ".enigma1": "Enigma Protector", ".enigma2": "Enigma Protector",
    ".enigma": "Enigma Protector",
    # EagleVM
    ".eagle": "EagleVM",
}

# product -> raw byte markers found in the file
PRODUCT_STRINGS: List[Tuple[str, Tuple[bytes, ...]]] = [
    ("VMProtect", (b"VMProtect", b"VMProtect Ultimate", b"VMProtect Demo",
                   b".vmp0", b".vmp1", b"VMProtectSDK")),
    ("Themida", (b"Themida", b"SecureEngine", b"Oreans",
                 b"Themida - Professional")),
    ("WinLicense", (b"WinLicense", b"WinLicense Demo")),
    ("Code Virtualizer", (b"Code Virtualizer", b"CodeVirtualizer")),
    ("Enigma Protector", (b"Enigma Protector", b"Enigma protector",
                          b"Enigma Protector x64")),
    ("EagleVM", (b"EagleVM",)),
]

ANTI_DEBUG_IMPORTS = {
    "isdebuggerpresent", "checkremotedebuggerpresent",
    "ntqueryinformationprocess", "zwqueryinformationprocess",
    "ntsetinformationthread", "zwsetinformationthread",
    "ntquerysysteminformation", "zwquerysysteminformation",
    "outputdebugstringa", "outputdebugstringw",
    "gettickcount", "gettickcount64", "queryperformancecounter",
    "virtualprotect", "virtualprotectex", "virtualalloc",
    "virtualquery", "virtualqueryex", "getthreadcontext",
    "setthreadcontext", "createToolhelp32snapshot".lower(),
    "process32first", "process32firstw", "process32next", "process32nextw",
    "findwindowa", "findwindoww", "getforegroundwindow", "blockinput",
    "ntsetinformationthread", "ldrfindentryforaddress", "ntyieldexecution",
    "getsystemtimeasfiletime", "ntqueryobject", "zwqueryobject",
    "setunhandledexceptionfilter", "unhandledexceptionfilter",
    "addvectoredexceptionhandler", "rtladdvectoredexceptionhandler",
}

SUSPICIOUS_MODULE_EXT = (".dll", ".exe", ".sys", ".ocx", ".drv", ".cpl")


def _norm_section_name(name: str) -> str:
    return (name or "").strip("\x00").strip().lower()


def _section_product(name: str) -> Optional[str]:
    norm = _norm_section_name(name)
    if not norm:
        return None
    if norm in SECTION_PRODUCTS:
        return SECTION_PRODUCTS[norm]
    # tolerate decorated names (.vmp0$1, .themida1 ...)
    for pattern, product in SECTION_PRODUCTS.items():
        if norm.startswith(pattern):
            return product
    return None


def _read_file(path: str) -> bytes:
    try:
        size = os.path.getsize(path)
        if size > MAX_SCAN_BYTES:
            # scan the head and the overlay tail: product strings usually live
            # in the headers/stub or in the appended protector payload
            with open(path, "rb") as fh:
                head = fh.read(8 << 20)
                fh.seek(max(0, size - (8 << 20)))
                tail = fh.read()
            return head + b"\x00" + tail
        with open(path, "rb") as fh:
            return fh.read()
    except OSError:
        return b""


def _file_entropy(path: str, offset: int, size: int) -> float:
    if size <= 0 or offset < 0:
        return 0.0
    try:
        with open(path, "rb") as fh:
            fh.seek(offset)
            return _entropy(fh.read(min(size, 1 << 20)))
    except OSError:
        return 0.0


def parse_tls_callbacks(pe: PEImage) -> List[Dict[str, Any]]:
    """Parse the PE TLS directory and return its callback addresses.

    Packers very often move their decryption into a TLS callback, so this list
    is both reporting material and the execution plan for the hardened
    emulator.  Returns ``[{"va": int, "rva": int, "index": int}]``.
    """
    rva, size = pe.dir(DIR_TLS)
    if not rva:
        return []
    off = pe.rva_to_offset(rva)
    if off is None or off + 24 > len(pe.data):
        return []
    ptr = 8 if pe.bits == 64 else 4
    fmt = "<Q" if ptr == 8 else "<I"
    try:
        if ptr == 8:
            (_start, _end, _index, cb_va, _zero, _chars) = struct.unpack_from(
                "<QQQQII", pe.data, off)
        else:
            (_start, _end, _index, cb_va, _zero, _chars) = struct.unpack_from(
                "<IIIIII", pe.data, off)
    except struct.error:
        return []
    if not cb_va:
        return []
    cb_rva = cb_va - pe.image_base if cb_va >= pe.image_base else cb_va
    cb_off = pe.rva_to_offset(cb_rva)
    if cb_off is None:
        return []
    out: List[Dict[str, Any]] = []
    for i in range(64):
        pos = cb_off + i * ptr
        if pos + ptr > len(pe.data):
            break
        try:
            value = struct.unpack_from(fmt, pe.data, pos)[0]
        except struct.error:
            break
        if not value:
            break
        out.append({"va": value,
                    "rva": (value - pe.image_base)
                    if value >= pe.image_base else 0,
                    "index": i})
    return out


def _entry_stub_scan(pe: PEImage) -> Dict[str, Any]:
    """Look for the classic protector entry stub at AddressOfEntryPoint.

    Records the raw prologue bytes, ``pushad``/``pushfd``/``push all`` style
    savings, ``push imm; jmp/call reg`` sequences and indirect
    ``call/jmp [mem]`` targets (the FF /2, FF /4 siblings) in the first
    :data:`MAX_ENTRY_SCAN` bytes of the entry section.
    """
    info: Dict[str, Any] = {
        "entry_va": pe.image_base + pe.entry_rva,
        "entry_rva": pe.entry_rva,
        "entry_section": "",
        "section_offset": 0,
        "prologue": [],
        "push_jmp": [],
        "indirect_branches": [],
        "scanned_bytes": 0,
        "suspicious": False,
    }
    sec = pe.entry_section()
    if sec is not None:
        info["entry_section"] = sec.name
        info["section_offset"] = pe.entry_rva - sec.va
    start = pe.rva_to_offset(pe.entry_rva)
    if start is None:
        return info
    raw = pe.data[start:start + MAX_ENTRY_SCAN]
    info["scanned_bytes"] = len(raw)
    if not raw:
        return info
    # --- raw byte prologues (work without capstone) -----------------------
    head = raw[:32]
    if head[:1] == b"\x60":
        info["prologue"].append("pushad")
    if head[:1] == b"\x9c":
        info["prologue"].append("pushfd")
    if head[:2] == b"\x60\x9c" or head[:2] == b"\x9c\x60":
        info["prologue"].append("pushad+pushfd")
    if b"\x60" in head[:8] and b"\x9c" in head[:8]:
        if "pushad+pushfd" not in info["prologue"]:
            info["prologue"].append("push-all (pushad/pushfd within 8 bytes)")
    # push imm32 + jmp/call (E9 / FF /2 / FF/4) in the first bytes
    for i in range(0, min(len(head), 24) - 5):
        if head[i] == 0x68 and head[i + 5] in (0xE9, 0xE8):
            info["prologue"].append(f"push imm; {'jmp' if head[i+5] == 0xE9 else 'call'} @+0x{i:x}")
            break

    # --- capstone structural scan ----------------------------------------
    if _HAVE_CAPSTONE and len(raw) >= 8:
        try:
            md = capstone.Cs(
                capstone.CS_ARCH_X86,
                capstone.CS_MODE_64 if pe.bits == 64 else capstone.CS_MODE_32)
            md.detail = False
            insns: List[Any] = []
            for insn in md.disasm(raw, info["entry_va"]):
                insns.append(insn)
                if len(insns) >= MAX_ENTRY_INSNS:
                    break
            regs = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
                    "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
                    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
                    "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d",
                    "r15d"}
            for idx, insn in enumerate(insns):
                mnem = insn.mnemonic
                ops = (insn.op_str or "").strip()
                if mnem in ("pushad", "pushal", "pushfd", "pushfq", "pushf"):
                    tag = mnem
                    if tag not in info["prologue"]:
                        info["prologue"].append(tag)
                # push imm; jmp/call reg -- the canonical VM entry pattern
                if mnem == "push" and idx + 1 < len(insns):
                    nxt = insns[idx + 1]
                    if (nxt.mnemonic in ("jmp", "call")
                            and nxt.op_str.split()[0] in regs):
                        info["push_jmp"].append({
                            "va": hex(insn.address),
                            "insn": f"push {ops}; {nxt.mnemonic} {nxt.op_str}",
                        })
                if mnem in ("jmp", "call") and "[" in ops:
                    info["indirect_branches"].append({
                        "va": hex(insn.address),
                        "kind": f"{mnem} [mem]",
                        "op": ops,
                        "index": idx,
                    })
                elif mnem in ("jmp", "call") and ops.split()[0] in regs:
                    info["indirect_branches"].append({
                        "va": hex(insn.address),
                        "kind": f"{mnem} reg",
                        "op": ops,
                        "index": idx,
                    })
            info["indirect_branches"] = info["indirect_branches"][:16]
            if info["prologue"] or info["push_jmp"]:
                info["suspicious"] = True
            # a very early indirect jump out of the stub is a dispatcher tell
            for br in info["indirect_branches"]:
                if br["kind"].endswith("reg") and br["index"] <= 6:
                    info["suspicious"] = True
                    break
        except Exception:
            pass
    return info


def _debug_info(pe: PEImage) -> Dict[str, Any]:
    rva, size = pe.dir(DIR_DEBUG)
    info: Dict[str, Any] = {"directory": {"rva": hex(rva) if rva else None,
                                          "size": size},
                            "pdb": "", "present": bool(rva and size),
                            "stripped": not bool(rva and size)}
    if not rva:
        return info
    off = pe.rva_to_offset(rva)
    if off is None or off + 28 > len(pe.data):
        return info
    try:
        (_chars, _ts, _maj, _min, typ, _dsize, _addr, ptr) = struct.unpack_from(
            "<IIHHIIII", pe.data, off)
    except struct.error:
        return info
    info["type"] = typ
    if typ == 2 and ptr and ptr < len(pe.data):
        raw = pe.data[ptr:ptr + 260].split(b"\x00", 1)[0]
        info["pdb"] = raw.decode("latin-1", "replace")
    return info


def _overlay(pe: PEImage) -> Optional[Dict[str, Any]]:
    if not pe.sections:
        return None
    end = max((s.raw_offset + s.raw_size for s in pe.sections),
              default=pe.size_of_headers)
    end = max(end, pe.size_of_headers)
    if len(pe.data) > end + 0x400:
        return {"offset": end, "size": len(pe.data) - end,
                "offset_hex": hex(end), "size_hex": hex(len(pe.data) - end)}
    return None


def _import_obfuscation(pe: PEImage) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    imports = pe.imports
    if not imports:
        out.append({"kind": "no-imports",
                    "detail": "import directory empty (resolved dynamically)"})
        return out
    total = len(imports)
    if total < 8:
        out.append({"kind": "tiny-imports",
                    "detail": f"only {total} imported function(s)"})
    ordinals = [i for i in imports if i.ordinal is not None]
    if ordinals:
        out.append({"kind": "ordinal-imports",
                    "detail": f"{len(ordinals)} import(s) by ordinal only"})
    weird = sorted({i.module for i in imports
                    if i.module and not i.module.lower().endswith(
                        SUSPICIOUS_MODULE_EXT)})
    if weird:
        out.append({"kind": "non-standard-module-names",
                    "detail": "modules without a normal extension: "
                              + ", ".join(weird[:8])})
    api_ms = sum(1 for i in imports
                 if (i.module or "").lower().startswith("api-ms-win-"))
    if total and api_ms * 2 >= total and total <= 16:
        out.append({"kind": "crt-only-imports",
                    "detail": f"{api_ms}/{total} imports are CRT stubs"})
    return out


def _high_entropy_sections(pe: PEImage) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for sec in pe.sections:
        if sec.raw_size <= 0x200:
            continue
        ent = sec.raw_entropy
        if ent < 7.5:
            continue
        out.append({
            "name": sec.name, "product": _section_product(sec.name),
            "rva": hex(sec.va), "vsize": sec.vsize,
            "raw_size": sec.raw_size, "entropy": round(ent, 3),
            "writable": sec.is_write, "executable": bool(
                sec.characteristics & SCN_MEM_EXECUTE),
            "wx": bool(sec.characteristics & SCN_MEM_WRITE
                       and sec.characteristics & SCN_MEM_EXECUTE),
        })
    return out


def detect_vm_shell(rep) -> Dict[str, Any]:
    """Fingerprint VM-based protectors in *rep.path* (static, never executes).

    Returns a JSON-serialisable dict; the backend stores it under
    ``rep.tool_results["vm_shell"]``.  ``detected`` is True only when a named
    protector fingerprint (section name and/or product string) is present.
    """
    path = rep.path
    info: Dict[str, Any] = {
        "path": path,
        "detected": False,
        "vm_like": False,
        "score": 0.0,
        "protections": [],
        "vm_sections": [],
        "vm_entry": None,
        "entry_scan": {},
        "anti_debug": [],
        "tls_callbacks": [],
        "tls_directory": None,
        "overlay": None,
        "rich_header": False,
        "debug": {},
        "import_obfuscation": [],
        "high_entropy_sections": [],
        "heuristics": [],
        "resolution": "",
        "rep_packed": list(getattr(rep, "packed", []) or []),
        "note": "",
        "error": "",
    }
    pe = PEImage(path)
    if pe.error:
        info["error"] = pe.error
        info["note"] = f"cannot parse PE: {pe.error}"
        return info
    data = _read_file(path)

    # ---------------------------------------------------------- sections
    vm_products: Dict[str, List[Tuple[str, str]]] = {}

    def add_product(product: str, kind: str, evidence: str) -> None:
        vm_products.setdefault(product, []).append((kind, evidence))

    for sec in pe.sections:
        ent = sec.raw_entropy
        if ent == 0.0 and sec.raw_size:
            ent = _file_entropy(path, sec.raw_offset, sec.raw_size)
        product = _section_product(sec.name)
        if product:
            info["vm_sections"].append({
                "name": sec.name, "product": product, "rva": hex(sec.va),
                "vsize": sec.vsize, "raw_size": sec.raw_size,
                "entropy": round(ent, 3), "perms": sec.perms,
                "writable": sec.is_write, "executable": sec.is_exec,
            })
            add_product(product, "section",
                        f"section {sec.name} (entropy {ent:.2f}, {sec.perms})")
    if info["vm_sections"]:
        info["score"] += 4.0

    # ---------------------------------------------------- product strings
    for product, markers in PRODUCT_STRINGS:
        hits: List[str] = []
        for marker in markers:
            if marker in data:
                hits.append(marker.decode("latin-1", "replace"))
        if hits:
            add_product(product, "string", "strings: " + ", ".join(hits[:6]))
            info["score"] += 2.0

    # ------------------------------------------------------ entry point
    entry_scan = _entry_stub_scan(pe)
    info["entry_scan"] = entry_scan
    if entry_scan.get("prologue") or entry_scan.get("push_jmp"):
        info["score"] += 1.0
    # VM entry candidate: only meaningful together with a named protector and
    # an actually suspicious stub (or an entry point living in a VM section).
    entry_section_product = _section_product(
        entry_scan.get("entry_section", ""))
    if vm_products and (entry_scan.get("suspicious")
                        or entry_section_product):
        entry_va = entry_scan.get("entry_va", 0)
        evidence = list(entry_scan.get("prologue") or [])
        evidence += [f"{b['insn']}" for b in entry_scan.get("push_jmp", [])[:4]]
        evidence += [f"{b['kind']} {b['op']}" for b in
                     entry_scan.get("indirect_branches", [])[:4]]
        if entry_section_product:
            evidence.append(
                f"entry point inside protector section "
                f"{entry_scan.get('entry_section')}")
        info["vm_entry"] = {
            "va": hex(entry_va), "rva": hex(entry_scan.get("entry_rva", 0)),
            "section": entry_scan.get("entry_section", ""),
            "evidence": evidence[:8],
        }
        info["score"] += 2.0
    elif vm_products:
        entry_scan["vm_entry_reason"] = (
            "entry stub follows a regular compiler prologue; no push-all / "
            "indirect-jump dispatcher pattern found near the entry point")

    # ------------------------------------------------------- imports
    imported: List[Dict[str, str]] = []
    for imp in pe.imports:
        low = (imp.name or "").lower()
        if low in ANTI_DEBUG_IMPORTS:
            imported.append({"module": imp.module, "name": imp.name})
    # de-duplicate while keeping order
    seen_imp = set()
    unique: List[Dict[str, str]] = []
    for item in imported:
        key = (item["module"].lower(), item["name"].lower())
        if key in seen_imp:
            continue
        seen_imp.add(key)
        unique.append(item)
    info["anti_debug"] = unique
    if len(unique) >= 2:
        info["score"] += min(2.0, 0.5 * len(unique))

    # ------------------------------------------------------- TLS callbacks
    tls_rva, tls_size = pe.dir(DIR_TLS)
    info["tls_directory"] = ({"rva": hex(tls_rva), "size": tls_size}
                             if tls_rva else None)
    callbacks = parse_tls_callbacks(pe)
    info["tls_callbacks"] = [{"va": c["va"], "rva": hex(c["rva"]),
                              "index": c["index"]} for c in callbacks]
    if callbacks:
        info["score"] += 1.0
        info["heuristics"].append(
            f"TLS directory with {len(callbacks)} callback(s) "
            "(common place to hide the decrypter)")

    # --------------------------------------------------------------- misc
    info["overlay"] = _overlay(pe)
    if info["overlay"]:
        info["score"] += 0.5
        info["heuristics"].append(
            f"overlay of {info['overlay']['size']} bytes after the last section")
    header = data[:min(pe.size_of_headers or 0x400, 0x1000)]
    info["rich_header"] = b"Rich" in header and b"DanS" in header
    info["debug"] = _debug_info(pe)
    if not info["rich_header"]:
        info["heuristics"].append("no Rich header (not built by MSVC linker)")
    if info["debug"].get("stripped"):
        info["heuristics"].append("PE debug directory stripped (no PDB)")
    info["high_entropy_sections"] = _high_entropy_sections(pe)
    if info["high_entropy_sections"]:
        info["score"] += 1.0
        for sec in info["high_entropy_sections"]:
            info["heuristics"].append(
                f"high-entropy section {sec['name']} (entropy "
                f"{sec['entropy']:.2f}{', wx' if sec['wx'] else ''})")
    info["import_obfuscation"] = _import_obfuscation(pe)
    if info["import_obfuscation"]:
        info["score"] += 1.0
        info["heuristics"].append(
            "import obfuscation: " + "; ".join(
                f"{i['kind']} ({i['detail']})"
                for i in info["import_obfuscation"][:4]))
    if pe.entry_rva and pe.sections:
        entry_idx = pe.entry_section_index
        if entry_idx == len(pe.sections) - 1:
            info["score"] += 1.0
            info["heuristics"].append("entry point lies in the last section")

    # -------------------------------------------------------- protections
    protections: List[Dict[str, Any]] = []
    for product, events in vm_products.items():
        has_section = any(kind == "section" for kind, _ in events)
        strings = [ev for kind, ev in events if kind == "string"]
        if has_section and strings:
            conf = 0.95
        elif has_section:
            conf = 0.90
        elif len(strings) >= 2:
            conf = 0.72
        else:
            conf = 0.55
        if info["vm_entry"]:
            conf = min(0.98, conf + 0.03)
        evidence: List[str] = []
        for kind, ev in events:
            evidence.append(ev)
        if info["vm_entry"]:
            evidence.append(f"VM entry candidate {info['vm_entry']['va']}")
        protections.append({"product": product,
                            "confidence": round(conf, 2),
                            "evidence": evidence})
    protections.sort(key=lambda p: -p["confidence"])
    info["protections"] = protections
    if protections:
        info["detected"] = any(p["confidence"] >= 0.60 for p in protections)
    info["vm_like"] = bool(info["detected"]) or info["score"] >= 6.0

    # -------------------------------------------------------------- note
    if info["detected"]:
        top = protections[0]
        info["resolution"] = top["product"]
        info["note"] = (f"{top['product']} fingerprint(s) present "
                        f"(confidence {top['confidence']:.2f}); dynamic "
                        "unpacking can at best recover the packer's outer layer")
    elif info["vm_like"]:
        info["note"] = ("VM-like traits without a named protector fingerprint; "
                        "not classified as a VM shell")
    else:
        info["note"] = "no VM shell fingerprint detected"
    return info


__all__ = ["detect_vm_shell", "parse_tls_callbacks", "SECTION_PRODUCTS",
           "PRODUCT_STRINGS", "ANTI_DEBUG_IMPORTS"]
