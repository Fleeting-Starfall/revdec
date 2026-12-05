"""Format triage: cheap magic/header sniffing to route a file to backends.

This is intentionally dependency-free and never raises: whatever it cannot
identify is reported as ``unknown`` and the pipeline falls back to generic
inspection (strings/entropy) plus any backend that wants to try.
"""
from __future__ import annotations

import json
import os
import struct
import zipfile
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

PE_MACHINES = {
    0x014C: "x86", 0x8664: "x86_64", 0xAA64: "arm64", 0x01C0: "arm",
    0x01C4: "armv7", 0x0200: "ia64", 0x5032: "riscv32", 0x5064: "riscv64",
    0x6264: "loongarch64", 0xA641: "arm64ec", 0x01F1: "amd64",
}
ELF_MACHINES = {
    0: "none", 3: "x86", 8: "mips", 20: "ppc", 21: "ppc64", 22: "s390x",
    40: "arm", 42: "superh", 50: "ia64", 62: "x86_64", 183: "aarch64",
    243: "riscv", 258: "loongarch",
}
MACHO_CPUS = {
    7: "x86", 0x01000007: "x86_64", 12: "arm", 0x0100000C: "arm64",
    0x0200000C: "arm64_32", 18: "ppc", 0x01000012: "ppc64",
}
MACHO_MAGICS = {
    0xFEEDFACE: ("macho", 32, "big"),
    0xFEEDFACF: ("macho", 64, "little"),
    0xCEFAEDFE: ("macho", 32, "little"),
    0xCFFAEDFE: ("macho", 64, "big"),
}
PACKER_SIGNATURES = [
    (b"UPX!", "UPX"),
    (b"UPX0", "UPX"),
    (b".aspack", "ASPack"),
    (b"ASPack", "ASPack"),
    (b".themida", "Themida"),
    (b"Themida", "Themida"),
    (b"VMProtect", "VMProtect"),
    (b".vmp0", "VMProtect"),
    (b".enigma", "Enigma"),
    (b"MPRESS", "MPRESS"),
    (b".MPRESS", "MPRESS"),
    (b"Nullsoft", "NSIS"),
    (b"Inno Setup", "Inno Setup"),
    (b"py2exe", "py2exe"),
    (b"MEI\x0c\x0b\x0a\x0b\x0e", "PyInstaller"),
    (b"ConfuserEx", "ConfuserEx"),
    (b".NET Reactor", ".NET Reactor"),
    (b"Dotfuscator", "Dotfuscator"),
    (b"Eazfuscator", "Eazfuscator"),
    (b"SmartAssembly", "SmartAssembly"),
    (b"PKLITE", "PKLITE"),
]


@dataclass
class Triage:
    format: str = "unknown"
    subformat: str = ""
    arch: str = ""
    bits: int = 0
    endian: str = ""
    machine: str = ""
    entrypoint: Optional[int] = None
    image_base: Optional[int] = None
    subsystem: str = ""
    packed_hint: str = ""
    notes: list = field(default_factory=list)
    extra: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.__dict__)


def _read(path: str, offset: int = 0, size: int = 4096) -> bytes:
    try:
        with open(path, "rb") as fh:
            fh.seek(offset)
            return fh.read(size)
    except OSError:
        return b""


PE_SUBSYSTEMS = {1: "native", 2: "gui", 3: "console", 5: "os2", 7: "posix",
                 9: "windows-ce", 10: "efi-app", 11: "efi-boot", 14: "xbox"}


def detect(path: str) -> Triage:
    t = Triage()
    if os.path.isdir(path):
        return _detect_bundle(path, t)
    head = _read(path, 0, 4096)
    if not head:
        return t
    size = os.path.getsize(path)
    t.extra["size"] = size

    if head.startswith(b"MZ"):
        _parse_pe(path, head, t)
    elif head.startswith(b"\x7fELF"):
        _parse_elf(head, t)
    elif head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
                      b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        _parse_macho(head, t)
    elif head[:4] in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
        _parse_cafebabe(path, head, t)
    elif head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        _parse_zip(path, head, t)
    elif head.startswith(b"dex\n"):
        t.format, t.subformat = "dex", head[4:8].decode("latin-1")
        t.arch = "dalvik"
        t.bits = 32
    elif _is_asar(path, head):
        t.format = "asar"
    elif head.startswith(b"7z\xbc\xaf\x27\x1c"):
        t.format = "7z"
    elif head.startswith(b"Rar!\x1a\x07"):
        t.format = "rar"
    elif head.startswith(b"MSCF"):
        t.format = "cab"
    elif head.startswith(b"\xd0\xcf\x11\xe0"):
        t.format = "cfb"  # MSI / OLE compound file
        if size > 8 and b"_Tables" in _read(path, 0, 65536):
            t.subformat = "msi"
        elif b"Visio" in _read(path, 0, 65536):
            t.subformat = "visio"
        elif b"WordDocument" in _read(path, 0, 65536):
            t.subformat = "doc"
    elif head.startswith(b"\x1f\x8b"):
        t.format = "gzip"
    elif head.startswith(b"BZh"):
        t.format = "bzip2"
    elif head.startswith(b"\xfd7zXZ\x00"):
        t.format = "xz"
    elif head[:4] == b"\x28\xb5\x2f\xfd":
        t.format = "zstd"
    elif head.startswith(b"koly") or (size > 512 and _read(path, size - 512, 4) == b"koly"):
        t.format = "dmg"
    elif head[257:262] == b"ustar":
        t.format = "tar"
    elif head.startswith(b"%PDF"):
        t.format = "pdf"
    else:
        # raw scan for known overlay markers (PyInstaller, UPX)
        marker = _scan_packer(path, size)
        if marker == "PyInstaller":
            t.format, t.subformat, t.packed_hint = "pe", "pyinstaller", marker
            if not head.startswith(b"MZ"):
                t.format = "executable"
        elif marker == "UPX":
            t.packed_hint = "UPX"
            t.notes.append("UPX signature found in overlay/stub")
    if t.format in ("pe", "elf", "macho", "dex", "jar", "unknown"):
        marker = _scan_packer(None, None, _read(path, 0, min(2 << 20, size)))
        if marker and marker not in t.notes and marker != t.packed_hint:
            t.packed_hint = marker
            t.notes.append(f"packer signature: {marker}")
        if t.format != "unknown" and _has_mei_cookie(path, size):
            t.extra["pyinstaller"] = True
            if "pyinstaller" not in (t.subformat or ""):
                t.subformat = (t.subformat + "+pyinstaller").lstrip("+")
            t.notes.append("PyInstaller CArchive cookie found")
            t.packed_hint = t.packed_hint or "PyInstaller"
    return t


def _has_mei_cookie(path: str, size: int) -> bool:
    """PyInstaller appends its CArchive at EOF, so scan the tail."""
    try:
        with open(path, "rb") as fh:
            fh.seek(max(0, size - (4 << 20)))
            return b"MEI\x0c\x0b\x0a\x0b\x0e" in fh.read()
    except OSError:
        return False


def _detect_bundle(path: str, t: Triage) -> Triage:
    # 动态内存转储目录 / 脱壳快照目录：交给 dump/snapshot 后端，而不是应用包
    for marker, kind in (("memory_map.json", "memory_dump"),
                         ("memory_map.json", "memory_dump"),
                         ("stage_dumps.json", "unpack_snapshot"),
                         ("dump_manifest.json", "memory_dump")):
        if os.path.isfile(os.path.join(path, marker)):
            t.format = "dump"
            t.subformat = kind
            t.notes.append(f"memory dump directory ({marker})")
            t.extra["dump_dir"] = True
            t.extra["dump_marker"] = marker
            return t
    t.format = "bundle"
    if os.path.isdir(os.path.join(path, "Contents")):
        t.subformat = "app"
        t.notes.append("macOS .app bundle")
        exe_dir = os.path.join(path, "Contents", "MacOS")
        if os.path.isdir(exe_dir):
            t.extra["main_executables"] = sorted(os.listdir(exe_dir))
    return t


def _parse_pe(path: str, head: bytes, t: Triage) -> None:
    try:
        off = struct.unpack_from("<I", head, 0x3C)[0]
    except struct.error:
        t.format = "pe"
        return
    if off + 24 > len(head) or _read(path, off, 4) != b"PE\x00\x00":
        t.format = "dos-mz"
        return
    machine, nsect, _ts, _symp, _nsym, opt_size, chars = struct.unpack_from(
        "<HHIIIHH", head, off + 4)
    t.format = "pe"
    t.machine = PE_MACHINES.get(machine, f"machine-0x{machine:x}")
    t.arch = t.machine
    opt = off + 24
    t.bits = 32
    if opt + 2 <= len(head):
        magic = struct.unpack_from("<H", head, opt)[0]
        if magic == 0x20B:
            t.bits = 64
        elif magic == 0x10B:
            t.bits = 32
        else:
            t.notes.append(f"unexpected optional header magic 0x{magic:x}")
    # subsystem
    try:
        sub = struct.unpack_from("<H", head, opt + 68)[0]
        t.subsystem = PE_SUBSYSTEMS.get(sub, f"subsystem-{sub}")
    except struct.error:
        pass
    # .NET check: data directory 14 (CLR header) RVA/size
    dd_off = opt + (112 if t.bits == 64 else 96)
    clr_rva = 0
    if dd_off + 14 * 8 + 8 <= len(head):
        clr_rva = struct.unpack_from("<I", head, dd_off + 14 * 8)[0]
    t.extra["nsections"] = nsect
    t.extra["clr_rva"] = clr_rva
    if clr_rva:
        t.subformat = "dotnet"
        t.notes.append("CLR runtime header -> .NET assembly")
    else:
        body = _read(path, 0, min(1 << 20, os.path.getsize(path)))
        if b"BSJB" in body:
            t.subformat = "dotnet"
            t.notes.append("BSJB metadata signature found")
    # entry point RVA (valid only if opt_size >= 20)
    try:
        if t.bits == 64:
            entry = struct.unpack_from("<I", head, opt + 16)[0]
            image_base = struct.unpack_from("<Q", head, opt + 24)[0]
        else:
            entry = struct.unpack_from("<I", head, opt + 16)[0]
            image_base = struct.unpack_from("<I", head, opt + 28)[0]
        t.entrypoint = entry or None
        t.image_base = image_base or None
    except struct.error:
        pass
    # packed / overlay hints
    body = _read(path, 0, min(2 << 20, os.path.getsize(path)))
    marker = _scan_packer(None, None, body)
    if marker:
        if marker == "PyInstaller":
            t.subformat = (t.subformat + "+pyinstaller").lstrip("+")
        else:
            t.notes.append(f"packer signature: {marker}")
        t.packed_hint = marker
    if b"PyInstaller" in body or b"MEI\x0c\x0b\x0a\x0b\x0e" in body:
        t.extra["pyinstaller"] = True


def _parse_elf(head: bytes, t: Triage) -> None:
    t.format = "elf"
    t.bits = 64 if head[4] == 2 else 32
    t.endian = "little" if head[5] == 1 else "big"
    fmt = "<" if t.endian == "little" else ">"
    try:
        machine = struct.unpack_from(fmt + "H", head, 18)[0]
    except struct.error:
        machine = 0
    t.machine = ELF_MACHINES.get(machine, f"machine-{machine}")
    t.arch = t.machine
    try:
        etype = struct.unpack_from(fmt + "H", head, 16)[0]
        t.extra["elf_type"] = {1: "rel", 2: "exec", 3: "dyn", 4: "core"}.get(etype, etype)
    except struct.error:
        pass


def _parse_macho(head: bytes, t: Triage) -> None:
    magic = struct.unpack_from("<I", head, 0)[0]
    key = magic if magic in MACHO_MAGICS else struct.unpack_from(">I", head, 0)[0]
    kind, bits, endian = MACHO_MAGICS.get(key, ("macho", 64, "little"))
    t.format, t.bits, t.endian = kind, bits, endian
    fmt = "<" if endian == "little" else ">"
    try:
        cputype = struct.unpack_from(fmt + "i", head, 4)[0]
        t.machine = MACHO_CPUS.get(cputype & 0xFFFFFFFF, f"cpu-{cputype}")
        t.arch = t.machine
    except struct.error:
        pass


def _parse_cafebabe(path: str, head: bytes, t: Triage) -> None:
    be = struct.unpack_from(">I", head, 0)[0]
    if be == 0xCAFEBABE:
        # Either Mach-O fat binary or Java class file: a class file has
        # minor/major version where major is in 45..70.
        major = struct.unpack_from(">H", head, 6)[0] if len(head) >= 8 else 0
        nfat = struct.unpack_from(">I", head, 4)[0]
        if 45 <= major <= 80:
            t.format, t.subformat = "javaclass", f"class/{major}"
            t.arch = "jvm"
        elif 1 <= nfat <= 64:
            t.format, t.subformat = "macho", "fat"
            _parse_fat(path, head, t, nfat)
        else:
            t.format = "cafebabe"
    else:  # 0xBEBAFECA little-endian fat
        nfat = struct.unpack_from("<I", head, 4)[0]
        t.format, t.subformat = "macho", "fat-le"
        _parse_fat(path, head, t, nfat)


def _parse_fat(path: str, head: bytes, t: Triage, nfat: int) -> None:
    arches = []
    for i in range(min(nfat, 16)):
        base = 8 + i * 20
        if base + 20 > len(head):
            break
        cputype, _sub, off, size, align = struct.unpack_from(">iiIII", head, base)
        name = MACHO_CPUS.get(cputype & 0xFFFFFFFF, f"cpu-{cputype}")
        arches.append({"cpu": name, "offset": off, "size": size, "align": align})
        if i == 0:
            t.arch = name
            t.bits = 64 if os.path.getsize(path) and off + 4 <= os.path.getsize(path) \
                and _read(path, off + 3, 1) == b"\xcf" else 64
    t.extra["fat_arches"] = arches
    t.machine = ",".join(a["cpu"] for a in arches)


def _parse_zip(path: str, head: bytes, t: Triage) -> None:
    t.format = "zip"
    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
            t.extra["zip_entries"] = len(names)
            lower = [n.lower() for n in names]
            if "androidmanifest.xml" in lower and any(n.startswith("classes") and n.endswith(".dex") for n in lower):
                t.format = "apk"
            elif "androidmanifest.xml" in lower:
                t.format = "apk"
                t.notes.append("AndroidManifest.xml but no classes.dex")
            elif any(n.endswith((".class", ".java")) for n in lower) or \
                    "meta-inf/manifest.mf" in lower:
                t.format, t.subformat = "jar", "jar"
            elif any(n.endswith(".nuspec") for n in lower):
                t.format, t.subformat = "zip", "nupkg"
            elif any(n.startswith("apple-app-site") for n in lower):
                t.subformat = "ios-payload"
            elif any(n.endswith(".xpi") for n in lower):
                t.subformat = "xpi"
            t.extra["sample_entries"] = names[:40]
            if "app.asar" in lower:
                t.notes.append("contains app.asar (Electron)")
    except (zipfile.BadZipFile, OSError) as exc:
        t.format = "zip"
        t.extra["zip_error"] = str(exc)[:200]


def _is_asar(path: str, head: bytes) -> bool:
    try:
        size = struct.unpack_from("<I", head, 0)[0]
    except struct.error:
        return False
    total = os.path.getsize(path)
    if not (4 < size < total):
        return False
    probe = _read(path, 4, 64)
    return probe.lstrip()[:1] in (b"{", b"\x00")


def _sig_in(data: bytes, sig: bytes) -> bool:
    """Substring search that rejects matches glued to alphanumerics.

    Prevents classic false positives such as "MPRESS" inside
    "COMPRESSION_ERROR" or "nsis" inside unrelated identifiers.
    """
    start = 0
    while True:
        i = data.find(sig, start)
        if i < 0:
            return False
        before = data[i - 1:i]
        after = data[i + len(sig):i + len(sig) + 1]
        if not (before.isalnum() if before else False) and \
                not (after.isalnum() if after else False):
            return True
        start = i + 1


def _scan_packer(_path, _size, body: Optional[bytes] = None) -> str:
    if body is None:
        return ""
    for sig, name in PACKER_SIGNATURES:
        if name and _sig_in(body, sig):
            return name
    return ""


def scan_known_markers(data: bytes) -> list:
    """Return all packer/compiler markers found in a blob."""
    found = []
    for sig, name in PACKER_SIGNATURES:
        if not name or name in found:
            continue
        if _sig_in(data, sig):
            found.append(name)
    return found


def detect_overlay(path: str, size: int) -> list:
    """Cheap overlay scan for truncated/embedded payload markers."""
    markers = []
    chunk = _read(path, 0, min(size, 4 << 20))
    for sig, name in PACKER_SIGNATURES:
        if name and sig in chunk:
            markers.append(name)
    return markers
