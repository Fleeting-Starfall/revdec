"""Generic analysis backend: strings, entropy, mitigations, embedded payloads.

Runs for every file and has no external dependencies, so there is always at
least a useful baseline report even when radare2/Ghidra/jadx are missing.
"""
from __future__ import annotations

import os
import re
import struct
from typing import Dict, List, Optional, Tuple

from ..model import Report
from ..util import entropy, file_entropy
from .base import STAGE_ANALYSIS, Backend, Context

ASCII_RE = re.compile(rb"[\x20-\x7e\t]{4,}")
UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
INTERESTING = {
    "url": re.compile(r"^(?:https?|ftp|ws|wss)://", re.I),
    "email": re.compile(r"^[\w.+-]+@[\w-]+\.[\w.]+$"),
    "ipv4": re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$"),
    "win_path": re.compile(r"^[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n]+\\?)+", re.I),
    "unix_path": re.compile(r"^/(?:usr|etc|var|tmp|home|opt|bin|sbin|private)/"),
    "registry": re.compile(r"^(?:HKEY_|HKLM|HKCU|SOFTWARE\\|SYSTEM\\CurrentControlSet)", re.I),
    "domain": re.compile(r"^(?:[a-z0-9-]+\.)+(?:com|net|org|io|ru|cn|info|xyz|top|onion)$", re.I),
    "dll": re.compile(r"^[\w.-]+\.dll$", re.I),
    "apk_class": re.compile(r"^L[\w/$]+;$"),
    "ipc": re.compile(r"^(?:com|org|io)\.[\w.]+", re.I),
    "format": re.compile(r"^%[-+ #0-9.*]*[diouxXeEfgGcsSpn]$"),
    "guid": re.compile(r"^\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?$", re.I),
    "base64": re.compile(r"^[A-Za-z0-9+/]{40,}={0,2}$"),
    "cmd": re.compile(r"^(?:cmd(?:\.exe)?|powershell|/bin/(?:ba)?sh|wscript|cscript)\b", re.I),
}
SUSPICIOUS_API = re.compile(
    r"(?i)^(?:VirtualAlloc(?:Ex)?|VirtualProtect|WriteProcessMemory|CreateRemoteThread|"
    r"LoadLibrary[AW]?|GetProcAddress|SetWindowsHookEx|NtUnmapViewOfSection|"
    r"Crypt(?:Encrypt|Decrypt|GenKey)|Internet(?:Open|Read|Connect)|URLDownloadToFile|"
    r"WinExec|ShellExecute[AW]?|Reg(?:Open|Set|Create)Key|CreateService|"
    r"AdjustTokenPrivileges|IsDebuggerPresent|CheckRemoteDebuggerPresent|"
    r"ptrace|dlopen|dlsym|fork|execve|system|popen|socket|connect)$")
CARVE_SIGNATURES = [
    (b"PK\x03\x04", "zip"),
    (b"\x7fELF", "elf"),
    (b"MEI\x0c\x0b\x0a\x0b\x0e", "pyinstaller"),
    (b"dex\n", "dex"),
    (b"{\"files\"", "asar-json"),
]


class StringsBackend(Backend):
    name = "strings"
    stage = STAGE_ANALYSIS
    priority = 5
    description = "strings / entropy / mitigation / embedded-payload heuristics"

    # These are archives/containers: their bytes are compressed junk for a
    # strings/entropy pass - dedicated container backends handle them.
    CONTAINER_FORMATS = {
        "bundle", "zip", "jar", "apk", "asar", "gzip", "bzip2", "xz",
        "zstd", "dmg", "7z", "rar", "cab", "cfb", "tar", "pdf", "dump",
    }

    def supports(self, rep: Report) -> bool:
        return rep.format not in self.CONTAINER_FORMATS

    def apply(self, rep: Report, ctx: Context) -> None:
        path = rep.path
        try:
            data = _load(path, _scan_limit(rep, ctx))
        except OSError as exc:
            rep.error(self.name, f"read failed: {exc}")
            return

        self._strings(rep, data, ctx.opts.strings_limit)
        self._entropy(rep, data)
        info = self._mitigations(rep, data)
        if info:
            rep.tool_results["security"] = info
            _add_security_findings(rep, info)
        self._carve(rep, ctx, data)
        self._packer_heuristics(rep, data)
        if ctx.tc.has("file"):
            res = ctx.tc.get("file").run(rep.path, timeout=20)
            out = (res.stdout or b"").decode("utf-8", "replace").strip()
            if out:
                rep.tool_results["file"] = out.split(": ", 1)[-1]

    # ---------------------------------------------------------------- strings
    def _strings(self, rep: Report, data: bytes, limit: int = 300) -> None:
        limit = max(20, limit)
        found: List[Tuple[int, str, str]] = []
        seen = set()
        for m in ASCII_RE.finditer(data):
            s = m.group().decode("latin-1")
            if s in seen:
                continue
            seen.add(s)
            found.append((m.start(), s, _classify(s)))
        for m in UTF16_RE.finditer(data):
            s = m.group().decode("utf-16-le", "replace")
            if s in seen:
                continue
            seen.add(s)
            found.append((m.start(), s, _classify(s) + "+utf16"))
        # interesting first, then the rest in file order
        interesting = [f for f in found if f[2]]
        plain = [f for f in found if not f[2]]
        selected = interesting[:limit]
        if len(selected) < limit:
            selected += plain[: limit - len(selected)]
        rep.strings = [
            {"offset": off, "value": s[:400], "kind": kind}
            for off, s, kind in selected
        ]
        if interesting:
            counts: Dict[str, int] = {}
            for _o, _s, kind in interesting:
                for part in kind.split("+"):
                    counts[part] = counts.get(part, 0) + 1
            rep.tool_results["strings_categories"] = counts
            if counts.get("url") or counts.get("domain"):
                rep.add_finding(
                    "info", "network indicators",
                    ", ".join(f"{k}={v}" for k, v in sorted(counts.items())
                              if k in ("url", "domain", "email", "ipv4")),
                    self.name)

    # ---------------------------------------------------------------- entropy
    def _entropy(self, rep: Report, data: bytes) -> None:
        rep.tool_results["entropy_total"] = round(entropy(data[: 16 << 20]), 3)
        if rep.sections:
            total = 0
            for section in rep.sections:
                raw = data[section.raw_offset: section.raw_offset + section.raw_size]
                if raw and section.raw_size:
                    section.entropy = round(entropy(raw[: 4 << 20]), 3)
                    total += section.raw_size
            high = [s for s in rep.sections if s.entropy > 7.2 and s.raw_size > 1024]
            if high:
                rep.add_finding(
                    "notice", "high-entropy sections",
                    "compressed/encrypted data likely: " + ", ".join(
                        f"{s.name}={s.entropy}" for s in high[:8]), self.name)
            # overlay = bytes after the last raw section end
            end = max((s.raw_offset + s.raw_size for s in rep.sections), default=0)
            if end and end < len(data) - 512:
                overlay = data[end:]
                rep.tool_results["overlay"] = {
                    "offset": end, "size": len(overlay),
                    "entropy": round(entropy(overlay[: 4 << 20]), 3),
                }
                rep.add_finding("info", "overlay data",
                                f"{len(overlay)} bytes after section table "
                                f"(entropy {rep.tool_results['overlay']['entropy']})",
                                self.name)

    # ------------------------------------------------------------ mitigations
    def _mitigations(self, rep: Report, data: bytes) -> Dict[str, object]:
        info: Dict[str, object] = {}
        try:
            if rep.format == "pe" and data[:2] == b"MZ" and len(data) > 0x40:
                info.update(_pe_mitigations(data))
            elif rep.format == "elf" and data[:4] == b"\x7fELF":
                info.update(_elf_mitigations(data))
            elif rep.format == "macho":
                info.update(_macho_mitigations(data, rep))
        except Exception:
            pass
        return info

    # ---------------------------------------------------------------- carving
    def _carve(self, rep: Report, ctx: Context, data: bytes) -> None:
        if rep.format not in ("pe", "elf", "macho", "dex", "unknown"):
            return
        hits: List[Dict[str, object]] = []
        sub = (rep.subformat or "").lower()
        skip = {"pyinstaller"} if "pyinstaller" in sub else set()
        for sig, kind in CARVE_SIGNATURES:
            if kind in skip:
                continue
            start = 0
            count = 0
            while count < 8:
                idx = data.find(sig, start)
                if idx < 0:
                    break
                # ignore the signature at offset 0 (it is the file itself)
                if idx > 0:
                    hits.append({"offset": idx, "kind": kind})
                    count += 1
                start = idx + 1
        if hits:
            rep.tool_results["embedded_candidates"] = hits[:24]
            kinds = sorted({h["kind"] for h in hits})
            rep.add_finding("notice", "embedded payload candidates",
                            f"{len(hits)} signatures ({', '.join(kinds)}) at offsets "
                            + ", ".join(hex(int(h["offset"])) for h in hits[:6]),
                            self.name)

    # --------------------------------------------------------------- packers
    def _packer_heuristics(self, rep: Report, data: bytes) -> None:
        from ..triage import scan_known_markers
        markers = scan_known_markers(data[: 8 << 20])
        for marker in markers:
            if marker and marker not in rep.packed:
                rep.packed.append(marker)
        if rep.packed:
            rep.add_finding("notice", "packer/protector signature",
                            "Detected: " + ", ".join(sorted(set(rep.packed))),
                            self.name)
        # typical packing tells
        if rep.format == "pe" and rep.sections:
            names = [s.name for s in rep.sections]
            if any(n.startswith("UPX") for n in names):
                rep.add_finding("notice", "UPX sections",
                                "section layout looks UPX-packed", self.name)
            if len(names) <= 2 and rep.size > 20000:
                rep.add_finding("notice", "suspicious section count",
                                f"only {len(names)} sections: {names}", self.name)
        if rep.format == "pe" and b"MEI\x0c\x0b\x0a\x0b\x0e" in data:
            rep.add_finding("info", "PyInstaller archive",
                            "embedded PyInstaller CArchive (Python application)",
                            self.name)


# --------------------------------------------------------------------- helpers
MAX_SCAN_BYTES = 64 << 20  # huge binaries: strings/entropy on the first 64MB


def _load(path: str, limit: int = MAX_SCAN_BYTES) -> bytes:
    with open(path, "rb") as fh:
        return fh.read(limit)


def _scan_limit(rep: Report, ctx: Context) -> int:
    """Bound the strings/entropy pass on huge inputs."""
    size_class = (ctx.plan or {}).get("size_class")
    profile = getattr(ctx.opts, "profile", "balanced")
    if ctx.installer and profile == "fast":
        return 4 << 20           # installers: payload extraction matters, not strings
    if size_class == "huge":
        return 16 << 20 if profile == "fast" else 64 << 20
    if size_class == "large":
        return 32 << 20
    return MAX_SCAN_BYTES


def _classify(s: str) -> str:
    for kind, rx in INTERESTING.items():
        if rx.match(s.strip()):
            return kind
    if SUSPICIOUS_API.match(s.strip()):
        return "api"
    return ""


def _pe_mitigations(data: bytes) -> Dict[str, object]:
    off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[off:off + 4] != b"PE\x00\x00" or off + 24 > len(data):
        return {}
    machine, nsect, _ts, _sp, _ns, opt_size, chars = struct.unpack_from(
        "<HHIIIHH", data, off + 4)
    opt = off + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    bits = 64 if magic == 0x20B else 32
    dll_chars = struct.unpack_from("<H", data, opt + 70)[0]
    info: Dict[str, object] = {
        "pe_bits": bits,
        "machine": hex(machine),
        "dll_characteristics": hex(dll_chars),
        "aslr": bool(dll_chars & 0x40),
        "dep": bool(dll_chars & 0x100),
        "cfg": bool(dll_chars & 0x4000),
        "high_entropy_va": bool(dll_chars & 0x20),
        "nx": bool(dll_chars & 0x100),
    }
    dd_off = opt + (112 if bits == 64 else 96)
    if dd_off + 16 * 8 <= len(data):
        loadcfg = struct.unpack_from("<II", data, dd_off + 10 * 8)
        info["load_config"] = bool(loadcfg[0])          # /GS, SafeSEH info
        sec_cfg = struct.unpack_from("<II", data, dd_off + 4 * 8)
        info["security_cookie"] = bool(sec_cfg[0])
        clr = struct.unpack_from("<II", data, dd_off + 14 * 8)
        info["dotnet"] = bool(clr[0])
        debug = struct.unpack_from("<I", data, dd_off + 6 * 8)[0]
        info["debug_directory"] = bool(debug)
    # Rich header
    info["rich_header"] = b"Rich" in data[:0x400]
    # section entropy flag for entry-section packing
    return info


def _elf_mitigations(data: bytes) -> Dict[str, object]:
    bits = 64 if data[4] == 2 else 32
    endian = "<" if data[5] == 1 else ">"
    etype = struct.unpack_from(endian + "H", data, 16)[0]
    info: Dict[str, object] = {
        "elf_type": {1: "rel", 2: "exec", 3: "dyn", 4: "core"}.get(etype, etype),
        "pie": etype == 3,
    }
    try:
        if bits == 64:
            phoff = struct.unpack_from(endian + "Q", data, 32)[0]
            phentsize, phnum = struct.unpack_from(endian + "HH", data, 54)
        else:
            phoff = struct.unpack_from(endian + "I", data, 28)[0]
            phentsize, phnum = struct.unpack_from(endian + "HH", data, 42)
        relro = nx = False
        for i in range(min(phnum, 128)):
            base = phoff + i * phentsize
            if base + 4 > len(data):
                break
            ptype = struct.unpack_from(endian + "I", data, base)[0]
            if ptype == 0x6474E551:  # PT_GNU_STACK
                flags = struct.unpack_from(endian + "I", data, base + 4)[0] \
                    if bits == 64 else struct.unpack_from(endian + "I", data, base + 24)[0]
                # p_flags is at +4 for 64-bit, +24 for 32-bit
                flags = struct.unpack_from(endian + "I", data,
                                           base + (4 if bits == 64 else 24))[0]
                nx = not bool(flags & 1)
            elif ptype == 0x6474E552:  # PT_GNU_RELRO
                relro = True
        info["nx_stack"] = nx
        info["relro"] = relro
    except struct.error:
        pass
    return info


def _macho_mitigations(data: bytes, rep: Report) -> Dict[str, object]:
    info: Dict[str, object] = {}
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic not in (0xFEEDFACF, 0xFEEDFACE, 0xCEFAEDFE, 0xCFFAEDFE):
        return info
    endian = "<" if magic in (0xFEEDFACE, 0xFEEDFACF) else ">"
    try:
        ncmds = struct.unpack_from(endian + "I", data, 16)[0]
        off = 32 if (magic in (0xFEEDFACF, 0xCFFAEDFE)) else 28
        for _ in range(min(ncmds, 128)):
            if off + 8 > len(data):
                break
            cmd, cmdsize = struct.unpack_from(endian + "II", data, off)
            if cmd == 0x1D:  # LC_CODE_SIGNATURE
                info["code_signature"] = True
            elif cmd == 0x80000022:  # LC_MAIN
                info["has_main"] = True
            off += cmdsize or 8
        info["pie"] = bool(struct.unpack_from(endian + "I", data, 24)[0] & 0x200000)
    except struct.error:
        pass
    return info


def _add_security_findings(rep: Report, info: Dict[str, object]) -> None:
    weak = []
    if "aslr" in info and not info["aslr"]:
        weak.append("ASLR off")
    if "dep" in info and not info["dep"]:
        weak.append("DEP/NX off")
    if info.get("nx_stack") is False:
        weak.append("executable stack")
    if info.get("pie") is False:
        weak.append("no PIE")
    if weak:
        rep.add_finding("notice", "weak hardening",
                        ", ".join(weak), "strings")
    if info.get("dotnet"):
        rep.add_finding("info", "managed .NET assembly",
                        "CLR metadata present", "strings")


BACKENDS = [StringsBackend]
