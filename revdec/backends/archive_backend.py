"""7-Zip archive / installer container backend (stage ``container``).

Many real-world "executables" are not code but wrappers around a payload:
NSIS/Inno Setup/InstallShield installers, 7-Zip/WinRAR self-extracting
archives, MSI/CAB packages, DMG disk images and plain archives.  Analysing the
stub alone is useless - the interesting binaries live inside the archive.

This backend drives the vendored 7-Zip (``tools/7z/7zz``, toolchain name
``"7z"``):

1. ``7zz l -slt``        - list the archive and detect its real type
   (``Type = Nsis`` / ``Inno`` / ``7z`` / ``Cab`` / ...).  Executables are
   also *listable* by 7-Zip (``Type = PE``/``ELF``/``MachO``) which is why the
   type whitelist below exists - a plain PE is not an archive.
2. ``7zz x -y -o<dir>``  - extract into the run's scratch directory.
3. recurse into extracted executables / nested archives through the regular
   pipeline (:meth:`revdec.backends.base.Context.analyze_child`), so an EXE
   that is itself an installer is unpacked by this very backend one level
   deeper.

Safety rails: entry/file caps, a total extraction-byte budget (oversized
archives are extracted selectively), a wall-clock budget for child analyses,
and 7-Zip is never allowed to prompt (stdin is closed).  Every failure is
recorded in ``rep.tool_results["archive"]`` - the pipeline keeps going.
"""
from __future__ import annotations

import os
import re
import shutil
import struct
import time
from typing import Any, Dict, List, Optional, Tuple

from ..model import Report
from ..util import decode, human_size, run_cmd, safe_name
from .base import STAGE_CONTAINER, Backend, Context

# ---------------------------------------------------------------- limits
MAX_LIST_ENTRIES = 100_000        # refuse to even track bigger listings
MAX_EXTRACT_FILES = 2000          # max files we accept from one archive
MAX_SINGLE_BYTES = 200 * 1024 * 1024   # skip/refuse single members above this
MAX_EXTRACT_BYTES = 512 * 1024 * 1024  # total bytes we are willing to unpack
MAX_SELECTIVE = 48                # members extracted from an oversized archive
MAX_CHILDREN = 5                  # child analyses per archive
CHILD_TIME_BUDGET = 150.0         # seconds spent on recursion in one run
LIST_TIMEOUT = 90.0
EXTRACT_TIMEOUT = 180.0
PROBE_TIMEOUT = 30.0
MAX_PROBE_BYTES = 256 * 1024 * 1024   # don't probe absurdly large files

# v1.1: recursion budget for extracted children.  A 283 MiB NSIS installer can
# carry a 97 MiB DLL: fully analysing it (LIEF + pefile + strings) costs tens of
# seconds and hundreds of MiB of RSS, which makes `--profile fast` useless on
# installers.  Children above the profile cap are *triaged only* (format, size,
# sections) and reported, never handed to the full pipeline.
CHILD_LIMITS: Dict[str, Dict[str, Any]] = {
    "fast": {"max_bytes": 32 << 20, "max_children": 6,
             "timeout": 8.0, "max_functions": 3,
             "recursion_seconds": 15.0, "decompile": "none",
             "extract": False},
    "balanced": {"max_bytes": 64 << 20, "max_children": 8,
                 "timeout": 60.0, "max_functions": 10,
                 "recursion_seconds": 90.0, "decompile": "r2",
                 "extract": True},
    # deep keeps the historical behaviour (only the absolute byte cap applies)
    "deep": {"max_bytes": MAX_SINGLE_BYTES,
             "max_children": MAX_CHILDREN,
             "timeout": None, "max_functions": None,
             "recursion_seconds": None, "decompile": None,
             "extract": True},
}
DEFAULT_PROFILE = "balanced"
#: extraction wall-clock caps per profile.  A solid NSIS stream can need >16 s
#: to reach the last member; on a fast run we keep whatever was extracted
#: before the cap (the early, usually important payloads) instead of blocking.
EXTRACT_TIMEOUT_PROFILE: Dict[str, Any] = {
    "fast": 6.0, "balanced": 90.0, "deep": None,
}

# 7-Zip archive types we know how to unpack.  Everything else 7-Zip reports
# (PE / ELF / MachO / NULL / ...) is an *executable* it can merely inspect.
ARCHIVE_TYPES = {
    "7z", "zip", "rar", "rar5", "cab", "tar", "gzip", "xz", "bzip2",
    "dmg", "iso", "wim", "swm", "nsis", "inno", "msi", "compound", "cpio",
    "arj", "lzh", "z", "lzma", "zstd", "squashfs", "hfs", "apm", "vhd",
    "vhdx", "vmdk", "qcow", "fat", "ntfs", "ext", "ext2", "ext3", "ext4",
    "chm", "udf", "xar", "pkg", "rpm", "deb", "ar", "xar",
}
INSTALLER_TYPES = {"nsis", "inno", "msi", "installshield", "cab"}
SFX_MARKERS = (
    b"Nullsoft", b"NSIS", b"Inno Setup", b"InstallShield", b"7z SFX",
    b"WinRAR SFX", b"SFXSetup", b"Self-Extracting", b"7-Zip SFX",
)
EXEC_EXTS = (".exe", ".dll", ".so", ".dylib", ".sys", ".ocx", ".cpl",
             ".scr", ".node", ".efi", ".drv", ".bin", ".elf")
ARCHIVE_EXTS = (".zip", ".7z", ".rar", ".cab", ".msi", ".tar", ".gz",
                ".tgz", ".xz", ".bz2", ".tbz", ".dmg", ".iso", ".jar",
                ".apk", ".nupkg", ".whl", ".xar", ".pkg", ".deb", ".rpm",
                ".cpio", ".wim", ".zst", ".lzh", ".arj")
README_RE = re.compile(r"(licen[cs]e|copying|readme|changelog|history|"
                       r"eula|notice|authors|copyright)", re.I)
PRODUCT_RE = re.compile(
    r"(?:(?:product|application|app|program)\s*name\s*[:=]\s*)([^\r\n\t]{2,80})",
    re.I)

# 7z `Type =` values that we consider clean aliases.
TYPE_ALIASES = {
    "nsis": "nsis",
    "inno": "inno",
    "inno setup": "inno",
    "msi": "msi",
    "compound": "compound",
    "cab": "cab",
    "7z": "7z",
    "zip": "zip",
    "rar": "rar",
    "rar5": "rar",
    "tar": "tar",
    "gzip": "gzip",
    "xz": "xz",
    "bzip2": "bzip2",
    "dmg": "dmg",
    "iso": "iso",
    "wim": "wim",
    "chm": "chm",
    "squashfs": "squashfs",
    "hfs": "hfs",
    "xar": "xar",
    "zstd": "zstd",
}
FORMAT_HINTS = {
    "zip": "zip", "7z": "7z", "rar": "rar", "cab": "cab", "dmg": "dmg",
    "tar": "tar", "gzip": "gzip", "xz": "xz", "bzip2": "bzip2",
    "zstd": "zstd",
}
# formats owned by other container backends; never re-extract here
OTHER_CONTAINER_FORMATS = {
    "apk", "jar", "dex", "asar", "bundle", "javaclass", "pdf", "doc",
    "visio", "cafebabe",
}


class ArchiveBackend(Backend):
    """Installer/archive extractor built on the vendored 7-Zip."""

    name = "archive"
    stage = STAGE_CONTAINER
    priority = 5
    description = ("7-Zip: NSIS/Inno/MSI/CAB installers, 7z/rar/zip/tar/dmg "
                   "archives - list, extract, recurse into payloads")

    def __init__(self, tc) -> None:
        super().__init__(tc)
        # one-entry cache so `supports()` can probe once and `apply()` reuses
        self._probe_path = ""
        self._probe: Optional[Dict[str, Any]] = None

    # ------------------------------------------------------------- capability
    def available(self) -> bool:
        return self.tc.has("7z")

    def unavailable_reason(self) -> str:
        return "7-Zip not found (expected tools/7z/7zz or $REVDEC_7Z)"

    def supports(self, rep: Report) -> bool:
        if not os.path.isfile(rep.path):
            return False
        if rep.format in OTHER_CONTAINER_FORMATS:
            return False
        if isinstance(rep.tool_results.get("archive"), dict):
            return False  # already handled this file
        fmt = rep.format
        if fmt in FORMAT_HINTS:
            if fmt == "cfb":
                return False
            return True
        if fmt == "cfb":
            sub = (rep.subformat or "").lower()
            if sub and sub not in ("msi", "compound"):
                return False
            return True
        if fmt == "pe":
            if rep.size < 200 * 1024:
                return False
            if self._installer_markers(rep):
                return True
            probe = self._probe_listing(rep.path)
            return self._archive_type_from(self._parse_listing(probe)) is not None
        if fmt in ("unknown", "executable", "dos-mz"):
            probe = self._probe_listing(rep.path, timeout=PROBE_TIMEOUT)
            if not probe or probe.get("returncode") not in (0, 1):
                return False
            return self._archive_type_from(self._parse_listing(probe)) is not None
        return False

    # ---------------------------------------------------------------- probes
    def _installer_markers(self, rep: Report) -> bool:
        sub = (rep.subformat or "").lower()
        if "installer" in sub or "msi" in sub or "nsis" in sub or "inno" in sub:
            return True
        for marker in rep.packed:
            low = marker.lower()
            if "nsis" in low or "inno" in low or "installshield" in low:
                return True
        try:
            with open(rep.path, "rb") as fh:
                head = fh.read(min(rep.size, 2 << 20))
        except OSError:
            return False
        return any(marker in head for marker in SFX_MARKERS)

    def _probe_listing(self, path: str, timeout: float = PROBE_TIMEOUT) -> Dict[str, Any]:
        if path == self._probe_path and self._probe is not None:
            return self._probe
        try:
            if os.path.getsize(path) > MAX_PROBE_BYTES:
                return {}
        except OSError:
            return {}
        result = self._run_list(path, timeout=timeout)
        self._probe_path, self._probe = path, result
        return result

    def _run_list(self, path: str, timeout: float = LIST_TIMEOUT) -> Dict[str, Any]:
        tool = self.tc.get("7z")
        if tool is None or not tool.available:
            return {"returncode": 127, "stdout": b"", "stderr": b"7z missing"}
        try:
            res = run_cmd(tool.cmd("l", "-slt", "-bd", path),
                          timeout=timeout, stdin_data=b"")
        except Exception as exc:  # defensive (run_cmd normally never raises)
            return {"returncode": -1, "stdout": b"", "stderr": str(exc).encode()}
        return {
            "returncode": res.returncode,
            "stdout": res.stdout or b"",
            "stderr": res.stderr or b"",
        }

    # --------------------------------------------------------------- parsing
    def _parse_listing(self, listing: Dict[str, Any]) -> Dict[str, Any]:
        """Parse ``7zz l -slt`` output into header + member blocks.

        7-Zip delimiters: the archive header starts after the first ``--``
        line, and nested archive headers are introduced by their own dashed
        separators.  Both blank lines and dashed lines close a block.
        """
        text = decode((listing or {}).get("stdout", b""))
        all_blocks: List[Dict[str, str]] = []
        cur: Dict[str, str] = {}
        started = False
        for raw_line in text.splitlines():
            line = raw_line.rstrip("\r")
            stripped = line.strip()
            dashed = len(stripped) >= 2 and set(stripped) == {"-"}
            if dashed:
                if started and cur:
                    all_blocks.append(cur)
                cur = {}
                started = True
                continue
            if not started:
                continue
            if not stripped:
                if cur:
                    all_blocks.append(cur)
                    cur = {}
                continue
            if " = " in line:
                key, value = line.split(" = ", 1)
                if key not in cur:
                    cur[key] = value
        if cur:
            all_blocks.append(cur)

        head = all_blocks[0] if all_blocks else {}
        head_type = head.get("Type", "")
        types: List[str] = [head_type] if head_type else []
        nested_headers: List[Dict[str, str]] = []
        members: List[Dict[str, Any]] = []
        for block in all_blocks[1:]:
            btype = block.get("Type", "")
            if btype:
                types.append(btype)
                nested_headers.append(dict(block))
                continue
            if "Path" not in block:
                continue
            if not any(key in block for key in ("Size", "Attributes", "CRC",
                                                "Folder", "Encrypted",
                                                "Method")):
                continue
            try:
                size = int(block.get("Size") or 0)
            except ValueError:
                size = 0
            members.append({
                "path": block.get("Path", ""),
                "size": size,
                "folder": block.get("Folder") == "+",
                "encrypted": block.get("Encrypted") == "+",
                "crc": block.get("CRC", ""),
            })
        try:
            offset = int(head.get("Offset") or 0)
        except ValueError:
            offset = 0
        try:
            physical = int(head.get("Physical Size") or 0)
        except ValueError:
            physical = 0
        version_info: Dict[str, str] = {}
        for raw_line in text.splitlines():
            match = re.match(r"^(ProductName|ProductVersion|FileVersion|"
                            r"FileDescription|CompanyName):\s*(.+?)\s*$",
                            raw_line.strip())
            if match and match.group(1) not in version_info:
                version_info[match.group(1)] = match.group(2)
        return {
            "header": head,
            "head_type": head_type,
            "types": types,
            "offset": offset,
            "physical_size": physical,
            "members": members,
            "nested_headers": nested_headers,
            "version_info": version_info,
            "returncode": (listing or {}).get("returncode", -1),
            "stderr": decode((listing or {}).get("stderr", b"")).strip()[:2000],
        }

    def _archive_type_from(self, parsed: Dict[str, Any]) -> Optional[str]:
        """Pick the most specific *archive* type out of everything 7-Zip saw."""
        if not parsed:
            return None
        head = (parsed.get("header") or {})
        extension = (head.get("Extension") or "").lower()
        types = [t.strip().lower() for t in parsed.get("types") or []]
        # An MSI is a CFB ("Compound") whose payload is a CAB: 7-Zip reports
        # the compound type first and the nested cabinet second.
        if "compound" in types and (extension == "msi" or "msi" in types):
            return "msi"
        # Preferences: installer-ish and real archive containers first.
        preference = ["nsis", "inno", "msi", "cab", "compound", "7z", "zip",
                      "rar", "rar5", "tar", "dmg", "iso", "wim", "squashfs",
                      "hfs", "xar", "gzip", "xz", "bzip2", "zstd"]
        for want in preference:
            for found in types:
                if found == want:
                    if found == "compound":
                        if extension == "msi" or "msi" in types:
                            return "msi"
                        continue  # generic OLE container: not an archive
                    return TYPE_ALIASES.get(found, found)
        if "msi" in extension and "compound" in types:
            return "msi"
        return None

    # ------------------------------------------------------------------ work
    def apply(self, rep: Report, ctx: Context) -> None:
        tool = self.tc.get("7z")
        if tool is None or not tool.available:
            rep.tool_results["archive"] = {"error": "7-Zip not installed"}
            return
        started = time.monotonic()
        workdir = ctx.workdir("archive")
        outdir = os.path.join(workdir, "archive")
        os.makedirs(outdir, exist_ok=True)
        block: Dict[str, Any] = {
            "extracted_dir": outdir,
            "files_sample": [],
            "warnings": [],
        }
        rep.tool_results["archive"] = block

        listing = self._probe_listing(rep.path, timeout=min(
            LIST_TIMEOUT, max(15.0, float(ctx.opts.timeout or 240) / 2)))
        if not listing:
            listing = self._run_list(rep.path, timeout=LIST_TIMEOUT)
        parsed = self._parse_listing(listing)
        archive_type = self._archive_type_from(parsed)

        raw_listing = decode(listing.get("stdout", b""))
        if raw_listing:
            saved = ctx.save_text(
                f"{safe_name(os.path.basename(rep.path))}-7z-listing.txt",
                raw_listing[:8 << 20])
            rep.add_artifact("archive-listing", saved, self.name,
                             f"7-Zip -slt listing ({archive_type or 'unknown'})")
        block["types"] = list(dict.fromkeys(t.lower() for t in parsed["types"]))
        block["head_type"] = parsed.get("head_type", "")
        block["offset"] = parsed.get("offset", 0)
        members = parsed.get("members") or []
        if len(members) > MAX_LIST_ENTRIES:
            block["warnings"].append(
                f"listing truncated at {MAX_LIST_ENTRIES} entries")
            members = members[:MAX_LIST_ENTRIES]
            parsed["members"] = members
        block["entries"] = len(members)
        block["nested_archives"] = [
            h.get("Type", "").lower() for h in parsed.get("nested_headers") or []
            if h.get("Type", "").lower() in ARCHIVE_TYPES
        ]

        if archive_type is None:
            if parsed.get("returncode") not in (0, 1):
                err = parsed.get("stderr", "") or f"7z exit {parsed.get('returncode')}"
                block["warnings"].append(err[:500])
            block["type"] = ""
            block["error"] = "not a recognised archive/installer"
            if self._installer_markers(rep):
                rep.add_finding(
                    "notice", "installer marker without readable archive",
                    "the file advertises an installer/self-extracting stub but "
                    "7-Zip could not list a payload container (unknown or "
                    "custom packer)", self.name)
            return

        fmt = (rep.format or "").lower()
        is_installer = archive_type in INSTALLER_TYPES or "installer" in (
            rep.subformat or "").lower()
        sfx = fmt in ("pe", "dos-mz", "unknown") and (
            parsed.get("offset", 0) > 0 or bool(rep.packed))
        if fmt == "pe" and not is_installer and archive_type in ("7z", "rar", "zip"):
            sfx = True
        block.update({
            "type": archive_type,
            "installer": is_installer,
            "sfx": sfx,
            "format": rep.format,
        })
        ctx.emit(f"archive: type={archive_type} entries={block['entries']} "
                 f"installer={is_installer}")

        # ---- extract -----------------------------------------------------
        extraction = self._extract(rep, ctx, tool, parsed, outdir, workdir)
        block.update(extraction)
        if extraction.get("error"):
            rep.add_finding("notice", "archive extraction failed",
                            str(extraction["error"])[:400], self.name)
            return

        # ---- inventory ---------------------------------------------------
        files = self._walk(outdir)
        if extraction.get("timed_out"):
            block.setdefault("warnings", []).append(
                "extraction truncated by profile time budget "
                f"({extraction.get('timeout_seconds', 0):.0f}s); "
                f"{len(files)} member(s) recovered")
        block["extracted_files"] = len(files)
        block["extracted_bytes"] = sum(f[1] for f in files)
        block["files_sample"] = [f[0] for f in files[:24]]
        if len(files) > MAX_EXTRACT_FILES:
            block["warnings"].append(
                f"file cap reached: {len(files)} > {MAX_EXTRACT_FILES}")
        if not files:
            block["warnings"].append("archive listed entries but no files "
                                     "were extracted")
            rep.add_finding("notice", "archive contained no extractable files",
                            f"{archive_type} archive reported "
                            f"{block['entries']} entries", self.name)
            return

        payloads = [f for f in files if self._is_executable(outdir, f[0])]
        nested = [f for f in files if self._is_archive(f[0])]
        block["executables"] = len(payloads)
        block["nested_archive_files"] = len(nested)
        licenses = [f[0] for f in files if README_RE.search(os.path.basename(f[0]))]
        block["license_files"] = licenses[:10]
        block["version_info"] = parsed.get("version_info") or {}
        block["product"] = self._product_hint(outdir, licenses, files,
                                              block["version_info"])
        if block["product"]:
            block["msi_product"] = block["product"]

        # ---- findings ----------------------------------------------------
        label = {
            "nsis": "NSIS installer", "inno": "Inno Setup installer",
            "msi": "MSI package", "cab": "CAB package",
            "7z": "7-Zip archive", "zip": "ZIP archive", "rar": "RAR archive",
            "dmg": "DMG disk image", "iso": "ISO image", "tar": "TAR archive",
        }.get(archive_type, f"{archive_type.upper()} archive")
        if is_installer:
            rep.add_finding(
                "notice", f"installer package ({label})",
                f"7-Zip detected {label}"
                + (" (self-extracting)" if sfx else "")
                + f" with {block['entries']} entries; "
                f"{len(files)} files / {human_size(block['extracted_bytes'])} "
                f"extracted to {outdir}",
                self.name)
        else:
            rep.add_finding(
                "info", f"archive extracted ({label})",
                f"{block['entries']} entries -> {len(files)} files / "
                f"{human_size(block['extracted_bytes'])}"
                + (" (self-extracting)" if sfx else "")
                + (f"; offset 0x{parsed.get('offset', 0):x}"
                   if sfx and parsed.get("offset") else ""),
                self.name)
        if sfx and not is_installer:
            rep.add_finding(
                "notice", f"self-extracting executable ({label})",
                f"PE stub wraps a {label} payload at offset "
                f"0x{parsed.get('offset', 0):x}; {block['entries']} entries, "
                f"{len(files)} files extracted", self.name)
        if payloads:
            rep.add_finding(
                "notice", "embedded executables in archive",
                f"{len(payloads)} executable payload(s): "
                + ", ".join(f[0] for f in payloads[:8])
                + ("..." if len(payloads) > 8 else ""),
                self.name)
        if nested:
            rep.add_finding(
                "info", "nested archives in archive",
                f"{len(nested)} nested archive(s): "
                + ", ".join(f[0] for f in nested[:8]),
                self.name)
        if block["product"]:
            rep.add_finding("info", "product name from package metadata",
                            block["product"][:300], self.name)
        lic_hint = self._license_hint(outdir, licenses)
        if lic_hint:
            block["license_hint"] = lic_hint
            rep.add_finding("info", "license/readme hint",
                            lic_hint[:400], self.name)

        # ---- recurse -----------------------------------------------------
        children = self._recurse(rep, ctx, outdir, payloads, nested, started)
        block["children_analyzed"] = children
        if children:
            block["child_formats"] = [c.format for c in rep.children]
        ctx.emit(f"archive: extracted={len(files)} payloads={len(payloads)} "
                 f"children={children}")

    # ----------------------------------------------------------- extraction
    def _extract(self, rep: Report, ctx: Context, tool, parsed: Dict[str, Any],
                 outdir: str, workdir: str) -> Dict[str, Any]:
        info: Dict[str, Any] = {}
        members = parsed.get("members") or []
        total = sum(m["size"] for m in members)
        oversized = (total > MAX_EXTRACT_BYTES
                     or len(members) > MAX_EXTRACT_FILES
                     or any(m["size"] > MAX_SINGLE_BYTES for m in members))
        timeout = min(EXTRACT_TIMEOUT,
                      max(20.0, float(ctx.opts.timeout or 240)))
        try:
            profile = str(getattr(ctx.opts, "profile", "") or "").lower()
        except Exception:
            profile = ""
        cap = EXTRACT_TIMEOUT_PROFILE.get(profile)
        if cap is not None:
            # a solid archive may only release its last members after the cap;
            # keep the partial extraction rather than overshooting the profile
            timeout = max(2.0, min(timeout, float(cap)))
        # 7z syntax: `7z x <switches> <archive> [members...]` - the archive MUST
        # come before the member names, otherwise 7z treats the first member as
        # the archive path (this only showed up for oversized archives, where
        # selective extraction passes member names).
        args: List[str] = ["x", "-y", f"-o{outdir}", "-bd", rep.path]
        if oversized:
            chosen = self._selective_members(members)
            if not chosen:
                info["error"] = (f"archive too large ({human_size(total)}, "
                                 f"{len(members)} members) and no small payload")
                info["selective"] = True
                return info
            args.extend(chosen)
            info["selective"] = True
            info["selected_members"] = chosen[:MAX_SELECTIVE]
            ctx.emit(f"archive: oversized ({human_size(total)}), extracting "
                     f"{len(chosen)} selected members")
        try:
            res = run_cmd(tool.cmd(*args), timeout=timeout, cwd=workdir,
                          stdin_data=b"")
        except Exception as exc:  # defensive
            info["error"] = f"{type(exc).__name__}: {exc}"
            return info
        stderr = decode(res.stderr).strip()
        stdout = decode(res.stdout).strip()
        info["returncode"] = res.returncode
        if res.returncode == 124:
            # timeout: 7z was killed mid-write; earlier members are still on
            # disk.  Use the partial extraction and say so in the report.
            info["timed_out"] = True
            info["timeout_seconds"] = timeout
            info.setdefault("warnings", []).append(
                f"extraction stopped after {timeout:.0f}s (partial output "
                f"kept)")
            return info
        if res.returncode not in (0, 1, 2):
            info["error"] = (stderr or stdout or
                             f"7z exit code {res.returncode}")[-1500:]
            return info
        if res.returncode in (1, 2):
            tail = (stderr or stdout)[-1200:]
            info["warnings"] = [ln for ln in tail.splitlines()
                                if "ERROR" in ln or "Warning" in ln][:8]
        return info

    def _selective_members(self, members: List[Dict[str, Any]]) -> List[str]:
        interesting: List[Tuple[int, str]] = []
        for m in members:
            name = m["path"]
            if not name or name.startswith("[") or m["folder"]:
                continue
            low = name.lower()
            score = 0
            if low.endswith(EXEC_EXTS):
                score = 4
            elif low.endswith(ARCHIVE_EXTS):
                score = 3
            elif README_RE.search(os.path.basename(low)):
                score = 2
            elif low.endswith((".txt", ".json", ".xml", ".ini", ".chm",
                               ".dat", ".bin", ".db", ".sqlite")):
                score = 1
            if score and m["size"] <= MAX_SINGLE_BYTES:
                interesting.append((score, name))
        interesting.sort(key=lambda item: (-item[0], item[1]))
        chosen: List[str] = []
        budget = MAX_EXTRACT_BYTES
        sizes = {m["path"]: m["size"] for m in members}
        for _score, name in interesting:
            if len(chosen) >= MAX_SELECTIVE:
                break
            size = sizes.get(name, 0)
            if size > budget:
                continue
            chosen.append(name)
            budget -= size
        return chosen

    # ------------------------------------------------------------- inventory
    def _walk(self, root: str) -> List[Tuple[str, int]]:
        out: List[Tuple[str, int]] = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames.sort()
            for name in sorted(filenames):
                full = os.path.join(dirpath, name)
                if os.path.islink(full) or not os.path.isfile(full):
                    continue  # never follow extracted symlinks / stale paths
                try:
                    size = os.path.getsize(full)
                except OSError:
                    continue
                if size > MAX_SINGLE_BYTES:
                    continue
                rel = os.path.relpath(full, root).replace(os.sep, "/")
                out.append((rel, size))
                if len(out) >= MAX_EXTRACT_FILES * 2:
                    return out
        out.sort(key=lambda item: -item[1])
        return out

    @staticmethod
    def _is_executable(root: str, rel: str) -> bool:
        low = rel.lower()
        if low.endswith(EXEC_EXTS):
            return True
        try:
            with open(os.path.join(root, rel), "rb") as fh:
                head = fh.read(8)
        except OSError:
            return False
        return head.startswith(b"MZ") or head.startswith(b"\x7fELF") or \
            head[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe",
                         b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf")

    @staticmethod
    def _is_archive(rel: str) -> bool:
        return rel.lower().endswith(ARCHIVE_EXTS)

    def _product_hint(self, root: str, licenses: List[str],
                      files: List[Tuple[str, int]],
                      version_info: Optional[Dict[str, str]] = None) -> str:
        """Cheap product name: PE version info, ProductName= lines, readme title."""
        version_info = version_info or {}
        noise = re.compile(
            r"licen|copy|gnu|gpl|distribut|warrant|terms|permission|appended|"
            r"free software|redistribution|disclaim|copyright|all rights",
            re.I)
        product = (version_info.get("ProductName") or "").strip()
        if product and not noise.search(product):
            version = (version_info.get("ProductVersion") or
                       version_info.get("FileVersion") or "").strip()
            if version and version not in product:
                return f"{product} {version}"[:120]
            return product[:120]
        # readme/history before licenses (licenses usually start with legalese)
        ordered = sorted(
            licenses,
            key=lambda rel: (0 if re.search(r"readme|history|changelog",
                                            os.path.basename(rel), re.I) else 1,
                             len(rel)))
        for rel in ordered[:6]:
            full = os.path.join(root, rel)
            try:
                if os.path.getsize(full) > 1 << 20:
                    continue
                with open(full, "r", encoding="utf-8", errors="replace") as fh:
                    text = fh.read(1 << 20)
            except OSError:
                continue
            for match in PRODUCT_RE.finditer(text[:65536]):
                value = match.group(1).strip()
                if value and not noise.search(value):
                    return value[:120]
            base = os.path.basename(rel).lower()
            for line in text.splitlines()[:40]:
                line = line.strip()
                if not line or len(line) > 80 or noise.search(line):
                    continue
                if re.match(r"^[A-Za-z0-9][\w.+\- ]{1,60}\s+v?\d+\.\d+",
                            line):
                    return line[:120]
                if base.startswith("readme") and \
                        re.match(r"^[A-Z][\w.+\- ]{2,60}$", line):
                    return line[:120]
        return ""

    def _license_hint(self, root: str, licenses: List[str]) -> str:
        for rel in licenses[:3]:
            try:
                full = os.path.join(root, rel)
                if os.path.getsize(full) > 1 << 20:
                    continue
                with open(full, "r", encoding="utf-8", errors="replace") as fh:
                    text = fh.read(4096)
            except OSError:
                continue
            lines = [ln.strip() for ln in text.splitlines()
                     if ln.strip() and not ln.strip().startswith(("#", ";" "="))]
            if lines:
                return f"{rel}: " + " | ".join(lines[:4])[:350]
        return ""

    # ------------------------------------------------------------- recursion
    @staticmethod
    def _payload_priority(rel: str) -> int:
        """Lower is more interesting: main app/launcher/installer first."""
        low = rel.replace("\\", "/").lower()
        base = os.path.basename(low)
        score = 5
        if "wechat" in base and "install" not in base:
            score = 0
        elif "launcher" in base:
            score = 1
        elif "install" in base and base.endswith(".dll"):
            score = 2
        elif base.endswith(".exe") and "uninstall" not in base:
            score = 3
        if "uninstall" in base:
            score = 8
        if "pluginsdir" in low:
            score += 1
        if base in ("system.dll", "findprocdll.dll"):
            score += 1
        return score

    def _child_limits(self, ctx: Context) -> Dict[str, Any]:
        try:
            profile = str(getattr(ctx.opts, "profile", "") or "").lower()
        except Exception:
            profile = ""
        return CHILD_LIMITS.get(profile, CHILD_LIMITS[DEFAULT_PROFILE])

    def _recurse(self, rep: Report, ctx: Context, outdir: str,
                 payloads: List[Tuple[str, int]],
                 nested: List[Tuple[str, int]], started: float) -> int:
        """Analyse extracted children under a profile-aware budget.

        Oversized payloads are *triaged only* (format/size/sections) so a
        multi-hundred-MiB installer stays inside the fast profile's wall-clock
        and RSS budget; small, important payloads (the real application, its
        launcher, its installer DLL) are still analysed.
        """
        limits = self._child_limits(ctx)
        max_bytes = int(limits["max_bytes"])
        max_children = int(limits["max_children"])
        recursion_seconds = limits.get("recursion_seconds")
        if recursion_seconds is None:
            budget = min(CHILD_TIME_BUDGET,
                         max(20.0, float(ctx.opts.timeout or 240) * 0.6))
            deadline = started + budget
        else:
            budget = min(float(recursion_seconds),
                         max(10.0, float(ctx.opts.timeout or 240) * 0.6))
            # nested archives (installer inside an installer) inherit one global
            # deadline through the child Options, otherwise every level could
            # spend its own budget and the tree would multiply the wall clock.
            inherited = getattr(ctx.opts, "_revdec_recursion_deadline", None)
            try:
                inherited = float(inherited) if inherited else None
            except (TypeError, ValueError):
                inherited = None
            deadline = min(inherited, started + budget) if inherited \
                else started + budget
        block = rep.tool_results.setdefault("archive", {})
        block["child_budget"] = {
            "profile": str(getattr(ctx.opts, "profile", "") or "balanced"),
            "max_bytes": max_bytes,
            "max_children": max_children,
            "child_timeout": limits.get("timeout"),
        }
        oversized: List[Dict[str, Any]] = []
        candidates: List[Tuple[int, int, str]] = []
        for rel, size in payloads:
            path = os.path.join(outdir, rel)
            if size >= 512:
                candidates.append((self._payload_priority(rel), size, path))
        for rel, size in nested:
            path = os.path.join(outdir, rel)
            if size <= MAX_SINGLE_BYTES:
                candidates.append((self._payload_priority(rel) + 1, size, path))
        # important payloads (main app, launcher, installer DLL) before helper
        # DLLs / uninstallers; then smallest first so the cheap ones fit.
        candidates.sort(key=lambda item: (item[0], item[1]))

        children = 0
        analyzed: List[str] = []
        for _priority, _size, path in candidates:
            if children >= max_children:
                break
            if time.monotonic() > deadline:
                block.setdefault("warnings", []).append(
                    "child recursion wall-clock budget exhausted")
                break
            if not os.path.isfile(path):
                # NSIS-style layouts can move temporary $_NN_ directories
                # around; never hand a vanished path to the pipeline.
                block.setdefault("warnings", []).append(
                    f"extracted payload vanished before analysis: "
                    f"{os.path.basename(path)}")
                continue
            try:
                size = os.path.getsize(path)
            except OSError:
                size = 0
            if size > max_bytes:
                oversized.append(self._triage_child(path, size, limits))
                continue
            try:
                child = self._analyze_child(ctx, path, limits)
            except Exception as exc:  # never let a nested failure kill the parent
                block.setdefault("warnings", []).append(
                    f"child analysis failed for {os.path.basename(path)}: "
                    f"{type(exc).__name__}: {exc}")
                continue
            if child is None:
                break  # max depth reached; deeper children cannot run either
            rep.children.append(child)
            analyzed.append(os.path.basename(path))
            children += 1

        if oversized:
            block["oversized_children"] = oversized[:16]
            block["children_skipped_oversized"] = len(oversized)
            sample = ", ".join(
                f"{item['name']} ({human_size(item['size'])})"
                for item in oversized[:5])
            rep.add_finding(
                "notice", "oversized archive payloads triaged only",
                f"{len(oversized)} extracted payload(s) exceed the "
                f"{block['child_budget']['profile']} child cap "
                f"({human_size(max_bytes)}): {sample}"
                + (" ..." if len(oversized) > 5 else "")
                + "; metadata recorded in tool_results['archive']"
                  "['oversized_children'] (not fully analysed)",
                self.name)
        if analyzed:
            block["children_analyzed_names"] = analyzed[:16]
        return children

    # ------------------------------------------------------- oversized child
    def _triage_child(self, path: str, size: int,
                      limits: Dict[str, Any]) -> Dict[str, Any]:
        """Cheap metadata for a child that is too big to analyse under budget."""
        info: Dict[str, Any] = {
            "name": os.path.basename(path),
            "path": path,
            "size": size,
            "format": "unknown",
            "subformat": "",
            "arch": "",
            "sections": [],
            "reason": f"oversized for child budget ({human_size(size)} > "
                      f"{human_size(int(limits['max_bytes']))})",
        }
        try:
            from .. import triage as triage_mod
            tri = triage_mod.detect(path)
            info["format"] = tri.format
            info["subformat"] = tri.subformat
            info["arch"] = tri.arch
        except Exception:
            pass
        if info["format"] == "pe":
            info["sections"] = self._pe_section_names(path)
        return info

    @staticmethod
    def _pe_section_names(path: str, limit: int = 24) -> List[str]:
        """Section names straight from the PE header (no full-file parse)."""
        try:
            with open(path, "rb") as fh:
                head = fh.read(4096)
            if head[:2] != b"MZ" or len(head) < 0x40:
                return []
            import struct as _struct
            pe_off = _struct.unpack_from("<I", head, 0x3C)[0]
            if pe_off + 24 > len(head) or head[pe_off:pe_off + 4] != b"PE\x00\x00":
                return []
            nsect = _struct.unpack_from("<H", head, pe_off + 6)[0]
            opt_size = _struct.unpack_from("<H", head, pe_off + 20)[0]
            table = pe_off + 24 + opt_size
            names: List[str] = []
            for index in range(min(nsect, limit)):
                start = table + index * 40
                if start + 8 > len(head):
                    break
                name = head[start:start + 8].split(b"\x00", 1)[0]
                text = name.decode("latin-1", "replace").strip()
                if text:
                    names.append(text)
            return names
        except Exception:
            return []

    def _analyze_child(self, ctx: Context, path: str,
                       limits: Dict[str, Any]) -> Optional[Report]:
        """Run the pipeline on one child with profile-tightened options."""
        if ctx.depth >= ctx.opts.max_depth:
            ctx.emit("max depth reached, not descending into "
                     f"{os.path.basename(path)}")
            return None
        from dataclasses import replace
        from ..pipeline import analyze  # lazy import to avoid a cycle
        self._child_sequence = getattr(self, "_child_sequence", 0) + 1
        sub_out = os.path.join(ctx.outdir, "children",
                               f"{self._child_sequence:02d}-"
                               f"{os.path.basename(path)}")
        timeout = limits.get("timeout")
        max_functions = limits.get("max_functions")
        decompile = limits.get("decompile")
        changes: Dict[str, Any] = {}
        if timeout:
            changes["timeout"] = float(timeout)
        if max_functions is not None:
            current = int(getattr(ctx.opts, "max_functions", 0) or 0)
            changes["max_functions"] = (min(current, int(max_functions))
                                        if current else int(max_functions))
        if decompile:
            changes["decompile"] = (decompile
                                    if ctx.opts.decompile == "auto"
                                    else ctx.opts.decompile)
        if limits.get("extract") is False:
            changes["extract"] = False
        child_opts = replace(ctx.opts, **changes)
        deadline = getattr(ctx.opts, "_revdec_recursion_deadline", None)
        if deadline:
            try:
                setattr(child_opts, "_revdec_recursion_deadline", deadline)
            except Exception:
                pass
        return analyze(path, sub_out, child_opts, tc=ctx.tc,
                       depth=ctx.depth + 1, parent=ctx.path)


BACKENDS = [ArchiveBackend]
