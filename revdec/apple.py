"""Apple / macOS inspection helpers (standard library only).

This module backs :mod:`revdec.backends.bundle_backend` with the cheap,
"always on" pass that every ``.app`` deserves before anything expensive is
attempted:

* ``inventory`` - one ``os.scandir`` walk of the bundle that classifies every
  file from extension + a 4 KiB magic header (Mach-O thin/fat, asar, zip/apk/
  jar, dmg, dylib/bundle, plist, scripts, ``.node`` native modules, Chromium
  ``.pak``/``.bin`` blobs, images/fonts), collects sizes, the biggest files,
  embedded frameworks/helpers/plug-ins and nested ``.app`` bundles;
* ``read_plist`` / ``nested_app_info`` / ``framework_info`` - safe Info.plist
  decoding (binary, XML or JSON) with size caps;
* ``codesign_details`` / ``entitlements`` / ``otool_deps`` - parse the
  ``codesign`` and ``otool -L`` output into plain dicts (hard timeouts, no
  spctl/network calls);
* ``scan_markers`` / ``objc_swift_scan`` - bounded chunked byte scans for
  runtime/version markers and Objective-C class / Swift symbol names, safe on
  multi-hundred-MiB binaries.

Everything is defensive: a permission error, a broken plist, a missing tool or
a timeout returns an empty/partial result and never raises.  No function here
runs an expensive analyser - subprocesses are limited to ``otool``,
``codesign`` and (deep profile only) ``nm`` with small output caps.
"""
from __future__ import annotations

import os
import plistlib
import re
import struct
import subprocess
import tempfile
from typing import Any, Dict, Iterable, List, Optional, Tuple

# ---------------------------------------------------------------------------
# limits
# ---------------------------------------------------------------------------
MAX_PLIST_BYTES = 16 * 1024 * 1024     # Info.plist sanity cap
MAX_WALK_FILES = 120_000               # hard stop for pathological bundles
MAX_WALK_DEPTH = 40
MAX_NESTED_APP_DEPTH = 2               # .app inside .app inside .app
MAX_LARGEST = 25
MAX_SAMPLE = 120
MAX_NESTED_APPS = 40
MAX_FRAMEWORK_INFO = 40
MAX_LIB_SAMPLE = 200
HEAD_BYTES = 4096                      # magic sniff window
SCAN_CHUNK = 8 * 1024 * 1024

# ---------------------------------------------------------------------------
# file categories
# ---------------------------------------------------------------------------
CAT_MACHO = "mach-o"
CAT_DYLIB = "dylib"
CAT_NODE = "node"
CAT_ASAR = "asar"
CAT_ARCHIVE = "archive"
CAT_DMG = "dmg"
CAT_PLIST = "plist"
CAT_SCRIPT = "script"
CAT_PAK = "pak"
CAT_DATA = "data"
CAT_IMAGE = "image"
CAT_FONT = "font"
CAT_DOCUMENT = "document"
CAT_OTHER = "other"

IMAGE_EXT = {".png", ".jpg", ".jpeg", ".gif", ".tiff", ".tif", ".bmp",
             ".webp", ".heic", ".heif", ".icns", ".ico", ".svg", ".psd",
             ".pdf", ".tga", ".exr", ".hdr"}
FONT_EXT = {".ttf", ".otf", ".ttc", ".woff", ".woff2", ".eot", ".pfa",
            ".pfb"}
SCRIPT_EXT = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".py", ".pyc",
              ".sh", ".bash", ".zsh", ".fish", ".command", ".rb", ".lua",
              ".pl", ".php", ".tcl", ".ps1", ".bat"}
ARCHIVE_EXT = {".zip", ".jar", ".apk", ".nupkg", ".crx", ".xpi", ".aar",
               ".whl", ".egg", ".tgz", ".tar", ".gz"}
DATA_EXT = {".bin", ".dat", ".raw", ".img", ".db", ".sqlite", ".pak",
            ".wav", ".mp3", ".mp4", ".mov", ".caf", ".aiff", ".m4a", ".webm",
            ".ttc", ".strings", ".nib", ".car", ".xnet", ".onnx", ".mlmodel"}
#: extensions that always get a 4 KiB magic read (cheap, they are few)
HEAD_EXT = {".dylib", ".node", ".bundle", ".so", ".bin", ".dat", ".raw",
            ".img", ".pak", ".asar", ".zip", ".jar", ".apk", ".crx", ".xpi",
            ".o", ".a"}
KNOWN_EXT = (IMAGE_EXT | FONT_EXT | SCRIPT_EXT | ARCHIVE_EXT | DATA_EXT |
             HEAD_EXT | {".plist", ".asar", ".dmg", ".json", ".xml", ".html",
                         ".css", ".map", ".txt", ".md", ".csv", ".yml",
                         ".yaml", ".toml", ".ini", ".conf", ".cfg", ".log",
                         ".strings", ".nib", ".car", ".xib", ".storyboard",
                         ".entitlements", ".p12", ".mobileprovision",
                         ".provisionprofile", ".webloc", ".rtf", ".doc",
                         ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".zip"})

# ---------------------------------------------------------------------------
# Mach-O magic
# ---------------------------------------------------------------------------
_MACHO_THIN = {
    b"\xfe\xed\xfa\xce": (32, "big"),
    b"\xfe\xed\xfa\xcf": (64, "big"),
    b"\xce\xfa\xed\xfe": (32, "little"),
    b"\xcf\xfa\xed\xfe": (64, "little"),
}
_MACHO_FAT = {
    b"\xca\xfe\xba\xbe": (False, "big"),
    b"\xbe\xba\xfe\xca": (False, "little"),
    b"\xca\xfe\xba\xbf": (True, "big"),
    b"\xbf\xba\xfe\xca": (True, "little"),
}
CPU_NAMES = {
    7: "x86", 0x01000007: "x86_64", 12: "arm", 0x0100000C: "arm64",
    0x0200000C: "arm64_32", 18: "ppc", 0x01000012: "ppc64",
}

#: ``(marker, key)`` pairs used for bounded runtime/version sniffing
RUNTIME_MARKERS: Tuple[Tuple[bytes, str], ...] = (
    (b"Electron/", "electron_version"),
    (b"Chrome/", "chrome_version"),
    (b"Chromium/", "chromium_version"),
    (b"CEF/", "cef_version"),
    (b"HeadlessChrome/", "headless_chrome"),
    (b"libcef", "cef_library"),
    (b"node.js", "node_runtime"),
    (b"Node.js", "node_runtime"),
    (b"app.asar", "asar_reference"),
    (b"ElectronAsarIntegrity", "asar_integrity_reference"),
    (b"Electron Framework", "electron_framework_reference"),
    (b"V8 version", "v8_version"),
    (b"ReferenceError", "javascript_runtime"),
    (b"__electron", "electron_symbol"),
)

_PRINTABLE = set(range(0x20, 0x7F))


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------
def safe_size(path: str) -> int:
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def read_head(path: str, size: int = HEAD_BYTES) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(size)
    except OSError:
        return b""


def human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024.0
    return f"{n:.1f}TB"


def decode(data: Any) -> str:
    if not data:
        return ""
    if isinstance(data, str):
        return data
    return data.decode("utf-8", "replace")


def run_limited(argv: List[str], timeout: float = 10.0,
                limit: int = 2 * 1024 * 1024,
                ) -> Tuple[int, bytes, bytes, bool]:
    """Run a command, capturing at most ``limit`` bytes of stdout/stderr.

    Output is spooled to a temporary file (not a pipe) so a chatty tool cannot
    dead-lock us, the child is killed on timeout and only the first ``limit``
    bytes are read back.  Returns ``(returncode, stdout, stderr, timed_out)``.
    """
    with tempfile.TemporaryFile() as fout, tempfile.TemporaryFile() as ferr:
        try:
            proc = subprocess.Popen(
                [str(a) for a in argv],
                stdin=subprocess.DEVNULL, stdout=fout, stderr=ferr,
            )
        except (OSError, ValueError) as exc:
            return 127, b"", str(exc).encode("utf-8", "replace"), False
        timed_out = False
        try:
            rc = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            proc.kill()
            try:
                rc = proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:  # pragma: no cover - defensive
                rc = -9
        fout.seek(0)
        ferr.seek(0)
        return rc, fout.read(limit), ferr.read(min(limit, 64 * 1024)), timed_out


# ---------------------------------------------------------------------------
# plist
# ---------------------------------------------------------------------------
def read_plist(path: str, max_bytes: int = MAX_PLIST_BYTES,
               ) -> Tuple[Dict[str, Any], bytes]:
    """Load a plist file, returning ``(dict, raw_bytes)``; ``({}, b"")`` on failure."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read(max_bytes + 1)
    except OSError:
        return {}, b""
    if not raw:
        return {}, b""
    if len(raw) > max_bytes:
        return {}, raw[:4096]
    try:
        data = plistlib.loads(raw)
    except (plistlib.InvalidFileException, ValueError, TypeError,
            OverflowError, Exception):
        return {}, raw
    if not isinstance(data, dict):
        return {}, raw
    return data, raw


def string_list(value: Any) -> List[str]:
    if not isinstance(value, (list, tuple)):
        return []
    out: List[str] = []
    for item in value:
        text = str(item)
        if text and text not in out:
            out.append(text)
    return out


# ---------------------------------------------------------------------------
# Mach-O header parsing (thin + fat)
# ---------------------------------------------------------------------------
def is_macho(head: bytes) -> bool:
    return len(head) >= 8 and (head[:4] in _MACHO_THIN or head[:4] in _MACHO_FAT)


def macho_header(head: bytes) -> Dict[str, Any]:
    """Parse a Mach-O header from a 4 KiB prefix.

    Returns ``{"archs": [...], "fat": bool, "bits": int}`` (empty dict for
    non-Mach-O input).  Fat slices are all enumerated; no file data beyond the
    given prefix is touched.
    """
    info: Dict[str, Any] = {}
    if len(head) < 8:
        return info
    magic = head[:4]
    try:
        if magic in _MACHO_THIN:
            bits, endian = _MACHO_THIN[magic]
            fmt = "<" if endian == "little" else ">"
            cputype = struct.unpack_from(fmt + "I", head, 4)[0]
            info = {"archs": [CPU_NAMES.get(cputype, f"cpu-0x{cputype:x}")],
                    "fat": False, "bits": bits}
            return info
        if magic in _MACHO_FAT:
            fat64, endian = _MACHO_FAT[magic]
            fmt = ">" if endian == "big" else "<"
            nfat = struct.unpack_from(fmt + "I", head, 4)[0]
            if not 1 <= nfat <= 64:
                return {"archs": [], "fat": True, "bits": 0}
            entry = 32 if fat64 else 20
            archs: List[str] = []
            bits = 0
            for i in range(min(nfat, 32)):
                base = 8 + i * entry
                if base + 12 > len(head):
                    break
                cputype = struct.unpack_from(fmt + "I", head, base)[0]
                name = CPU_NAMES.get(cputype, f"cpu-0x{cputype:x}")
                if name not in archs:
                    archs.append(name)
                if not bits and name in ("x86_64", "arm64", "ppc64"):
                    bits = 64
                elif not bits:
                    bits = 32
            info = {"archs": archs, "fat": True, "bits": bits}
            return info
    except struct.error:
        return {"archs": [], "fat": magic in _MACHO_FAT, "bits": 0}
    return info


# ---------------------------------------------------------------------------
# asar / generic magic sniffing
# ---------------------------------------------------------------------------
def looks_like_asar(head: bytes, total: int = 0) -> bool:
    """Cheap asar sniff: classic JSON header or Electron's pickled header."""
    if len(head) < 20:
        return False
    try:
        first = struct.unpack_from("<I", head, 0)[0]
    except struct.error:
        return False
    if first < 4:
        return False
    limit = total or (1 << 32)
    for pos in (4, 8, 12, 16, 20):
        if pos >= len(head) or head[pos:pos + 1] != b"{":
            continue
        for field in (pos - 4, pos - 8, pos - 12, 0):
            if field < 0 or field + 4 > len(head):
                continue
            value = struct.unpack_from("<I", head, field)[0]
            if 8 < value <= limit and pos + value >= pos:
                return True
    return False


def _zip_magic(head: bytes) -> bool:
    return head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06") \
        or head.startswith(b"PK\x07\x08")


def _archive_detail(name: str) -> str:
    ext = os.path.splitext(name)[1].lower().lstrip(".")
    return ext or "zip"


# ---------------------------------------------------------------------------
# single-file classification
# ---------------------------------------------------------------------------
def classify_file(path: str, name: str, size: int) -> Dict[str, Any]:
    """Classify one file cheaply from its name + 4 KiB magic prefix.

    Returns ``{"category", "detail", "archs", "fat", "bits", "head"}`` where
    ``category`` is one of the ``CAT_*`` constants.
    """
    ext = os.path.splitext(name)[1].lower()
    doc: Dict[str, Any] = {"category": CAT_OTHER, "detail": "", "archs": [],
                           "fat": False, "bits": 0, "head": b""}

    def _from_head() -> bool:
        head = read_head(path)
        doc["head"] = head
        if is_macho(head):
            info = macho_header(head)
            doc.update({"category": CAT_MACHO,
                        "detail": "fat" if info.get("fat") else "thin",
                        "archs": info.get("archs") or [],
                        "fat": bool(info.get("fat")),
                        "bits": int(info.get("bits") or 0)})
            return True
        if _zip_magic(head):
            doc.update(category=CAT_ARCHIVE, detail=_archive_detail(name))
            return True
        if looks_like_asar(head, size):
            doc.update(category=CAT_ASAR, detail="asar")
            return True
        if head.startswith(b"\x7fELF") or head.startswith(b"MZ"):
            doc.update(category=CAT_OTHER, detail="foreign-executable")
            return True
        return False

    if ext in IMAGE_EXT:
        doc.update(category=CAT_IMAGE, detail=ext.lstrip("."))
        return doc
    if ext in FONT_EXT:
        doc.update(category=CAT_FONT, detail=ext.lstrip("."))
        return doc
    if ext in SCRIPT_EXT:
        doc.update(category=CAT_SCRIPT, detail=ext.lstrip("."))
        return doc
    if ext == ".plist":
        doc.update(category=CAT_PLIST, detail="plist")
        return doc
    if ext == ".asar":
        _from_head()
        if doc["category"] != CAT_ASAR:
            doc.update(category=CAT_ASAR, detail="asar")
        return doc
    if ext in ARCHIVE_EXT:
        _from_head()
        if doc["category"] != CAT_ARCHIVE:
            doc.update(category=CAT_ARCHIVE, detail=ext.lstrip("."))
        return doc
    if ext == ".dmg":
        doc.update(category=CAT_DMG, detail="dmg")
        return doc
    if ext == ".dylib":
        _from_head()
        if doc["category"] != CAT_MACHO:
            doc.update(category=CAT_DYLIB, detail="dylib")
        else:
            doc.update(category=CAT_DYLIB, detail="dylib-" + str(doc["detail"]))
        return doc
    if ext == ".node":
        _from_head()
        doc.update(category=CAT_NODE if doc["category"] == CAT_MACHO
                   else CAT_OTHER, detail="node-addon")
        return doc
    if ext == ".pak":
        doc.update(category=CAT_PAK, detail="chromium-pak")
        return doc
    if ext in DATA_EXT:
        # .bin/.dat blobs are usually data, but Electron ships a few Mach-O
        # helpers without an extension - only pay for the header read when the
        # file could be native code (small unknown blobs are cheap either way).
        _from_head()
        if doc["category"] == CAT_MACHO:
            return doc
        doc.update(category=CAT_PAK if ext == ".pak" else CAT_DATA,
                   detail=ext.lstrip(".") or "blob")
        return doc
    if ext in HEAD_EXT or ext not in KNOWN_EXT:
        if _from_head():
            if doc["category"] == CAT_MACHO and ext == ".bundle":
                doc.update(category=CAT_DYLIB, detail="bundle")
            return doc
        if not ext:
            doc.update(category=CAT_OTHER, detail="no-extension")
        else:
            doc.update(category=CAT_OTHER, detail=ext.lstrip("."))
        return doc
    if ext in (".json", ".xml", ".html", ".css", ".map", ".txt", ".md",
               ".csv", ".yml", ".yaml", ".toml", ".ini", ".conf", ".cfg",
               ".log", ".rtf", ".doc", ".docx", ".xls", ".xlsx", ".ppt",
               ".pptx", ".webloc", ".entitlements", ".p12",
               ".mobileprovision", ".provisionprofile"):
        doc.update(category=CAT_DOCUMENT, detail=ext.lstrip("."))
        return doc
    _from_head()
    if doc["category"] == CAT_OTHER and ext:
        doc["detail"] = ext.lstrip(".")
    return doc


# ---------------------------------------------------------------------------
# framework / nested app metadata
# ---------------------------------------------------------------------------
def framework_info(fw_dir: str, rel: str = "") -> Dict[str, Any]:
    """Best-effort metadata for a ``*.framework`` directory."""
    name = os.path.basename(fw_dir.rstrip("/"))
    base = name[:-len(".framework")] if name.endswith(".framework") else name
    doc: Dict[str, Any] = {"rel": rel, "name": base, "bundle_id": "",
                           "version": "", "binary": "", "binary_size": 0,
                           "archs": []}
    plist_candidates = [
        os.path.join(fw_dir, "Versions", "Current", "Resources", "Info.plist"),
        os.path.join(fw_dir, "Resources", "Info.plist"),
        os.path.join(fw_dir, "Info.plist"),
        os.path.join(fw_dir, "Versions", "Current", "Info.plist"),
    ]
    for cand in plist_candidates:
        if os.path.isfile(cand):
            data, _raw = read_plist(cand)
            if data:
                doc["bundle_id"] = str(data.get("CFBundleIdentifier") or "")
                doc["version"] = str(data.get("CFBundleShortVersionString")
                                     or data.get("CFBundleVersion") or "")
                doc["plist"] = cand
                break
    binary = ""
    versions_dir = os.path.join(fw_dir, "Versions")
    if os.path.isdir(versions_dir):
        try:
            entries = sorted(os.scandir(versions_dir), key=lambda e: e.name)
        except OSError:
            entries = []
        for entry in entries:
            if entry.name == "Current" or entry.is_symlink():
                continue
            try:
                if not entry.is_dir(follow_symlinks=False):
                    continue
            except OSError:
                continue
            cand = os.path.join(entry.path, base)
            if os.path.isfile(cand):
                binary = cand
                break
    if not binary:
        cand = os.path.join(fw_dir, base)
        if os.path.isfile(cand):
            binary = cand
    if binary:
        doc["binary"] = binary
        doc["binary_size"] = safe_size(binary)
        doc["archs"] = macho_header(read_head(binary)).get("archs", [])
    return doc


def nested_app_info(app_dir: str, rel: str = "") -> Dict[str, Any]:
    """Read the identity fields of a nested ``.app``/``.appex`` bundle."""
    contents = os.path.join(app_dir, "Contents")
    exe = ""
    info: Dict[str, Any] = {"rel": rel, "bundle_id": "", "version": "",
                            "executable": "", "binary": "", "kind": "app"}
    for kind, marker in (("appex", ".appex"), ("xpc", ".xpc"),
                         ("app", ".app")):
        if app_dir.endswith(marker):
            info["kind"] = kind
            break
    plist_path = os.path.join(contents, "Info.plist")
    data, _raw = read_plist(plist_path)
    if data:
        info["bundle_id"] = str(data.get("CFBundleIdentifier") or "")
        info["version"] = str(data.get("CFBundleShortVersionString")
                              or data.get("CFBundleVersion") or "")
        exe = str(data.get("CFBundleExecutable") or "")
        info["executable"] = exe
    if not exe:
        exe = os.path.splitext(os.path.basename(app_dir))[0]
    for base in ("MacOS", "XPCServices", "Helpers"):
        cand = os.path.join(contents, base, exe)
        if os.path.isfile(cand):
            info["binary"] = cand
            break
    if not info["binary"]:
        macos = os.path.join(contents, "MacOS")
        try:
            entries = sorted(os.scandir(macos), key=lambda e: e.name)
        except OSError:
            entries = []
        for entry in entries:
            try:
                if entry.is_file(follow_symlinks=False):
                    info["binary"] = entry.path
                    break
            except OSError:
                continue
    return info


#: well-known Electron/Chromium payload files used as runtime evidence
_SPECIAL_NAMES = {
    "icudtl.dat", "v8_context_snapshot.bin", "natives_blob.bin",
    "snapshot_blob.bin", "resources.pak", "chrome_100_percent.pak",
    "chrome_200_percent.pak", "app.asar", "default_app.asar",
    "libffmpeg.dylib", "libEGL.dylib", "libGLESv2.dylib",
    "libvk_swiftshader.dylib", "WidevineCdm", "manifest.json",
    "LICENSES.chromium.html", "electron.icns", "default_app.asar",
}


# ---------------------------------------------------------------------------
# app inventory walk
# ---------------------------------------------------------------------------
def inventory(root: str, max_files: int = MAX_WALK_FILES) -> Dict[str, Any]:
    """Walk an ``.app`` tree once and classify every file.

    Cheap by design: ``os.scandir`` only, cached ``stat`` sizes, one 4 KiB
    read per ambiguous file, symlinks are recorded but never followed, and a
    realpath set guards against directory loops.
    """
    result: Dict[str, Any] = {
        "files": 0, "bytes": 0, "dirs": 0, "symlinks": 0,
        "permission_errors": 0, "truncated": False, "elapsed": 0.0,
        "categories": {}, "largest": [], "sample_entries": [],
        "binaries": [], "asars": [], "archives": [], "plists": [],
        "framework_dirs": [], "nested_apps": [], "plugins": [],
        "nested_app_dirs": [], "top_dirs": {}, "symlink_sample": [],
        "special_files": {},
    }
    import heapq
    import time
    started = time.time()
    categories: Dict[str, Dict[str, int]] = {}
    largest: List[Tuple[int, int, str, str]] = []   # heap of (size, -i, ...)
    sample: List[Dict[str, Any]] = []
    binaries: List[Dict[str, Any]] = []
    asars: List[Dict[str, Any]] = []
    archives: List[Dict[str, Any]] = []
    plists: List[Dict[str, Any]] = []
    framework_dirs: List[Dict[str, Any]] = []
    nested_app_dirs: List[Dict[str, Any]] = []
    special_files: Dict[str, List[str]] = {}
    top_dirs: Dict[str, Dict[str, int]] = {}
    visited = set()
    counter = 0
    stack: List[Tuple[str, str, int]] = [(root, "", 0)]
    files = 0
    total_bytes = 0
    dirs = 0
    symlinks = 0
    perm_errors = 0
    truncated = False

    while stack:
        if files >= max_files:
            truncated = True
            break
        abs_dir, rel_dir, depth = stack.pop()
        try:
            real = os.path.realpath(abs_dir)
        except OSError:
            real = abs_dir
        if real in visited:
            continue
        visited.add(real)
        if depth > MAX_WALK_DEPTH:
            truncated = True
            continue
        try:
            entries = sorted(os.scandir(abs_dir), key=lambda e: e.name)
        except OSError:
            perm_errors += 1
            continue
        for entry in entries:
            if files >= max_files:
                truncated = True
                break
            rel = f"{rel_dir}/{entry.name}" if rel_dir else entry.name
            try:
                is_link = entry.is_symlink()
            except OSError:
                is_link = False
            if is_link:
                symlinks += 1
                if len(result["symlink_sample"]) < 10:
                    result["symlink_sample"].append(rel)
                continue
            try:
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError:
                perm_errors += 1
                continue
            if is_dir:
                dirs += 1
                name = entry.name
                nested_depth = rel.count(".app/") + (1 if rel.endswith(".app")
                                                     else 0)
                if name.endswith(".app"):
                    nested_app_dirs.append({"rel": rel, "depth": nested_depth})
                elif name.endswith(".framework"):
                    framework_dirs.append({"rel": rel,
                                           "path": entry.path})
                elif name.endswith((".appex", ".xpc", ".bundle")):
                    result["plugins"].append({"rel": rel,
                                              "kind": name.rsplit(".", 1)[-1]})
                if name.endswith(".app"):
                    # honour the nested-app depth budget
                    if nested_depth > MAX_NESTED_APP_DEPTH:
                        truncated = True
                        continue
                stack.append((entry.path, rel, depth + 1))
                continue
            try:
                if not entry.is_file(follow_symlinks=False):
                    continue
                size = entry.stat(follow_symlinks=False).st_size
            except OSError:
                perm_errors += 1
                continue
            files += 1
            total_bytes += size
            counter += 1
            # per top-level directory statistics (MacOS/Frameworks/Resources/..)
            if rel_dir:
                key = rel.split("/", 1)[0]
                stats = top_dirs.setdefault(key, {"files": 0, "bytes": 0})
                stats["files"] += 1
                stats["bytes"] += size
            if entry.name in _SPECIAL_NAMES:
                bucket = special_files.setdefault(entry.name, [])
                if len(bucket) < 8:
                    bucket.append(rel)
            doc = classify_file(entry.path, entry.name, size)
            category = doc["category"]
            cat = categories.setdefault(category, {"count": 0, "bytes": 0})
            cat["count"] += 1
            cat["bytes"] += size
            item = {
                "rel": rel, "size": size, "category": category,
                "detail": doc.get("detail", ""),
                "archs": doc.get("archs") or [],
                "fat": bool(doc.get("fat")),
            }
            if category in (CAT_MACHO, CAT_DYLIB, CAT_NODE):
                if len(binaries) < 4000:
                    item["path"] = entry.path
                    binaries.append(item)
            elif category == CAT_ASAR:
                if len(asars) < 32:
                    asars.append(dict(item, path=entry.path))
            elif category == CAT_ARCHIVE:
                if len(archives) < 200:
                    archives.append(dict(item, path=entry.path))
            elif category == CAT_PLIST:
                if len(plists) < 400:
                    plists.append(dict(item, path=entry.path))
            if len(sample) < MAX_SAMPLE and (category in (
                    CAT_MACHO, CAT_DYLIB, CAT_NODE, CAT_ASAR, CAT_ARCHIVE,
                    CAT_DMG, CAT_PAK) or size > 4 * 1024 * 1024):
                sample.append({"rel": rel, "category": category,
                               "size": size})
            for candidate in (CAT_MACHO, CAT_DYLIB, CAT_NODE, CAT_ASAR,
                              CAT_ARCHIVE, CAT_PAK):
                if category == candidate or size > 50 * 1024 * 1024:
                    heapq.heappush(largest, (size, counter, rel, category))
                    if len(largest) > MAX_LARGEST:
                        heapq.heappop(largest)
                    break

    # -------------------------------------------------------- post-process
    framework_meta: List[Dict[str, Any]] = []
    seen_fw = set()
    for fw in framework_dirs:
        if len(framework_meta) >= MAX_FRAMEWORK_INFO:
            break
        if fw["rel"] in seen_fw:
            continue
        seen_fw.add(fw["rel"])
        meta = framework_info(fw["path"], fw["rel"])
        framework_meta.append(meta)
    nested_meta: List[Dict[str, Any]] = []
    seen_apps = set()
    for app in nested_app_dirs:
        if len(nested_meta) >= MAX_NESTED_APPS:
            break
        if app["rel"] in seen_apps:
            continue
        seen_apps.add(app["rel"])
        abs_path = os.path.join(root, app["rel"])
        meta = nested_app_info(abs_path, app["rel"])
        meta["depth"] = app["depth"]
        nested_meta.append(meta)
    plugins = sorted(result["plugins"], key=lambda p: p["rel"])
    result.update({
        "files": files, "bytes": total_bytes, "dirs": dirs,
        "symlinks": symlinks, "permission_errors": perm_errors,
        "truncated": truncated,
        "categories": categories,
        "largest": [
            {"rel": rel, "size": size, "category": cat}
            for size, _i, rel, cat in sorted(largest, reverse=True)
        ],
        "sample_entries": sample,
        "binaries": binaries,
        "asars": asars,
        "archives": archives,
        "plists": plists,
        "frameworks": framework_meta,
        "nested_apps": nested_meta,
        "plugins": plugins[:120],
        "top_dirs": top_dirs,
        "special_files": special_files,
        "elapsed": round(time.time() - started, 3),
    })
    return result


# ---------------------------------------------------------------------------
# codesign / entitlements / otool
# ---------------------------------------------------------------------------
def codesign_details(tool: Any, path: str, timeout: float = 10.0) -> Dict[str, Any]:
    """Parse ``codesign -d --verbose=4`` into a plain dict."""
    details: Dict[str, Any] = {}
    if tool is None:
        details["error"] = "codesign not available"
        return details
    try:
        res = tool.run("-d", "--verbose=4", path, timeout=timeout)
    except Exception as exc:  # pragma: no cover - defensive
        details["error"] = f"{type(exc).__name__}: {exc}"
        return details
    text = decode(res.stderr) + "\n" + decode(res.stdout)
    details["raw_sample"] = text[:4000]
    authorities: List[str] = []
    flags_hex = ""
    flags_text = ""
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if key == "Identifier":
            details["identifier"] = value
        elif key == "Authority":
            if value not in authorities:
                authorities.append(value)
        elif key == "TeamIdentifier":
            details["team_id"] = value
        elif key == "Timestamp":
            details["timestamp"] = value
        elif key == "Runtime Version":
            details["runtime_version"] = value
        elif key == "CDHash":
            details["cdhash"] = value
        elif key == "Notarization Ticket":
            details["notarization_ticket"] = value
        elif key == "Signature":
            details["signature"] = value
            if value.lower() == "adhoc":
                details["adhoc"] = True
        elif key == "Format":
            details["format"] = value
        elif key == "Executable":
            details["executable"] = value
        elif key == "Flags":
            flags_text = value
        elif key.startswith("CodeDirectory"):
            match = re.search(r"flags=0x([0-9a-fA-F]+)(?:\(([^)]*)\))?", line)
            if match:
                flags_hex = match.group(1)
                flags_text = (match.group(2) or "").strip()
    details["authorities"] = authorities
    if authorities:
        details["authority"] = authorities[0]
    details["flags_hex"] = flags_hex
    details["flags_text"] = flags_text
    if not flags_text and "Flags" in details:
        pass
    flag_tokens = [t for t in flags_text.split(",") if t]
    details["flag_tokens"] = flag_tokens
    details["hardened_runtime"] = "runtime" in flag_tokens or \
        (flags_hex.lower().endswith("10000") and False)
    details["library_validation"] = "library-validation" in flag_tokens
    details["restrict"] = "restrict" in flag_tokens
    details["kill"] = "kill" in flag_tokens
    details["get_task_allow_flag"] = "get-task-allow" in flag_tokens
    details["signed"] = bool(authorities) or bool(details.get("cdhash")) or \
        bool(details.get("signature")) or bool(flags_hex)
    return details


def entitlements(tool: Any, path: str, timeout: float = 10.0) -> Dict[str, Any]:
    """Return the parsed entitlements dictionary (``{}`` when none)."""
    if tool is None:
        return {}
    blob = b""
    try:
        res = tool.run("-d", "--entitlements", "-", "--xml", path,
                       timeout=timeout)
        blob = (res.stdout or b"") + (res.stderr or b"")
        if b"<?xml" not in blob and b"<plist" not in blob:
            # older codesign builds only support the deprecated ':-' spelling
            res = tool.run("-d", "--entitlements", ":-", path, timeout=timeout)
            blob = (res.stdout or b"") + (res.stderr or b"")
    except Exception:
        return {}
    text = decode(blob)
    start = text.find("<?xml")
    if start < 0:
        start = text.find("<plist")
    if start < 0:
        return {}
    end = text.rfind("</plist>")
    if end < 0:
        return {}
    try:
        data = plistlib.loads(text[start:end + len("</plist>")]
                              .encode("utf-8", "replace"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def otool_deps(tool: Any, path: str, timeout: float = 10.0) -> Dict[str, Any]:
    """Parse ``otool -L`` into a dependency list with link-kind classes."""
    info: Dict[str, Any] = {"libs": [], "system": 0, "rpath": 0,
                            "executable_path": 0, "loader_path": 0,
                            "absolute": 0, "other": 0}
    if tool is None:
        info["error"] = "otool not available"
        return info
    try:
        res = tool.run("-L", path, timeout=timeout)
    except Exception as exc:  # pragma: no cover
        info["error"] = f"{type(exc).__name__}: {exc}"
        return info
    text = decode(res.stdout) + "\n" + decode(res.stderr)
    libs: List[Dict[str, str]] = []
    arch = ""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("(architecture"):
            arch = stripped.strip("()")
            continue
        if "(compatibility version" not in stripped:
            continue
        lib, _, rest = stripped.partition(" (compatibility version")
        compat = ""
        current = ""
        match = re.search(r"compatibility version ([^),]+)", rest)
        if match:
            compat = match.group(1).strip()
        match = re.search(r"current version ([^)]+)", rest)
        if match:
            current = match.group(1).strip()
        if lib.startswith(("/usr/lib/", "/System/")):
            kind = "system"
        elif lib.startswith("@rpath/"):
            kind = "rpath"
        elif lib.startswith("@executable_path/"):
            kind = "executable_path"
        elif lib.startswith("@loader_path/"):
            kind = "loader_path"
        elif lib.startswith("/"):
            kind = "absolute"
        else:
            kind = "other"
        info[kind] = int(info.get(kind, 0)) + 1
        if len(libs) < MAX_LIB_SAMPLE:
            libs.append({"path": lib, "compat": compat, "current": current,
                         "kind": kind})
    info["libs"] = libs
    if arch:
        info["arch"] = arch
    return info


# ---------------------------------------------------------------------------
# bounded marker / symbol scans
# ---------------------------------------------------------------------------
def _printable_run(data: bytes, start: int, limit: int = 96) -> str:
    out = bytearray()
    for i in range(start, min(len(data), start + limit)):
        byte = data[i]
        if byte in _PRINTABLE:
            out.append(byte)
        else:
            break
    return out.decode("ascii", "replace")


def scan_markers(path: str, markers: Iterable[Tuple[bytes, str]] = RUNTIME_MARKERS,
                 max_bytes: int = 32 * 1024 * 1024,
                 max_samples: int = 3) -> Dict[str, Any]:
    """Count runtime/version markers in a binary without reading it all.

    Scans from the start of the file up to ``max_bytes`` in 8 MiB chunks with a
    small overlap (so markers spanning a chunk boundary are still found) and
    keeps printable text samples next to each hit.
    """
    found: Dict[str, Dict[str, Any]] = {}
    marker_list = [(m, k) for m, k in markers if m]
    if not marker_list:
        return found
    overlap = max(len(m) for m, _k in marker_list) + 8
    consumed = 0
    tail = b""
    try:
        with open(path, "rb") as fh:
            while consumed < max_bytes:
                chunk = fh.read(min(SCAN_CHUNK, max_bytes - consumed))
                if not chunk:
                    break
                data = tail + chunk
                base = consumed - len(tail)
                for marker, key in marker_list:
                    start = 0
                    while True:
                        idx = data.find(marker, start)
                        if idx < 0:
                            break
                        start = idx + 1
                        entry = found.setdefault(
                            key, {"count": 0, "samples": []})
                        entry["count"] += 1
                        if len(entry["samples"]) < max_samples:
                            text = _printable_run(data, idx)
                            if text and text not in entry["samples"]:
                                entry["samples"].append(text)
                consumed += len(chunk)
                tail = data[-overlap:]
    except OSError:
        return found
    return found


def objc_swift_scan(path: str, max_bytes: int = 256 * 1024 * 1024,
                    max_names: int = 200) -> Dict[str, Any]:
    """Extract Objective-C class names + Swift symbol hints by byte scanning.

    Class names live in ``__objc_classname`` (``__OBJC_CLASS_$_<name>``) and
    survive ``strip``, unlike the symbol table.  Swift mangled symbols use the
    ``_$s`` prefix.  The file is scanned in chunks so a huge framework cannot
    blow up memory.
    """
    result: Dict[str, Any] = {
        "method": "byte-scan", "objc_classes": [], "objc_class_count": 0,
        "objc_marker_hits": 0, "swift_symbols": 0, "swift_sample": [],
        "bytes_scanned": 0,
    }
    classes: List[str] = []
    seen = set()
    swift_keys: List[str] = []
    swift_seen = set()
    markers = ((b"__OBJC_CLASS_$_", "objc"), (b"__OBJC_METACLASS_$_", "meta"),
               (b"_$s", "swift"), (b"_$S", "swift_old"))
    overlap = 256
    consumed = 0
    tail = b""
    try:
        with open(path, "rb") as fh:
            while consumed < max_bytes:
                chunk = fh.read(min(SCAN_CHUNK, max_bytes - consumed))
                if not chunk:
                    break
                data = tail + chunk
                for marker, kind in markers:
                    start = 0
                    while True:
                        idx = data.find(marker, start)
                        if idx < 0:
                            break
                        start = idx + 1
                        if kind in ("objc", "meta"):
                            result["objc_marker_hits"] += 1
                            name_start = idx + len(marker)
                            name = _printable_run(data, name_start, 160)
                            name = name.split()[0].rstrip(".") if name else ""
                            if name and name not in seen and \
                                    name.isascii():
                                seen.add(name)
                                if len(classes) < max_names:
                                    classes.append(name)
                        else:
                            result["swift_symbols"] += 1
                            name = _printable_run(data, idx, 140)
                            if name and name not in swift_seen:
                                swift_seen.add(name)
                                if len(swift_keys) < max_names:
                                    swift_keys.append(name)
                consumed += len(chunk)
                tail = data[-overlap:]
    except OSError:
        pass
    result["objc_classes"] = classes
    result["objc_class_count"] = len(seen)
    result["swift_sample"] = swift_keys[:max_names]
    result["bytes_scanned"] = consumed
    return result


def nm_symbol_sample(tool: Any, path: str, timeout: float = 15.0,
                     max_output: int = 4 * 1024 * 1024) -> Dict[str, Any]:
    """Bounded ``nm -m`` pass (deep profile only) for ObjC/Swift symbols."""
    info: Dict[str, Any] = {"method": "nm", "symbols": 0,
                            "objc_classes": [], "swift_symbols": 0,
                            "swift_sample": [], "timed_out": False}
    if tool is None:
        info["error"] = "nm not available"
        return info
    rc, out, err, timed_out = run_limited(
        tool.cmd("-m", path), timeout=timeout, limit=max_output)
    info["timed_out"] = timed_out
    text = decode(out)
    if not text.strip():
        info["error"] = decode(err)[:200] or f"nm rc={rc}"
        return info
    classes: List[str] = []
    seen = set()
    swift: List[str] = []
    swift_seen = set()
    count = 0
    for line in text.splitlines():
        count += 1
        if "__OBJC_CLASS_$_" in line:
            name = line.split("__OBJC_CLASS_$_", 1)[1].split()[0]
            if name and name not in seen and len(classes) < 200:
                seen.add(name)
                classes.append(name)
        elif "_$s" in line or "_$S" in line:
            info["swift_symbols"] += 1
            name = line.strip().split()[-1]
            if name not in swift_seen and len(swift) < 200:
                swift_seen.add(name)
                swift.append(name)
    info.update({"symbols": count, "objc_classes": classes,
                 "objc_class_count": len(classes),
                 "swift_sample": swift})
    return info


# ---------------------------------------------------------------------------
# electron detection
# ---------------------------------------------------------------------------
def electron_info(contents: str, inv: Dict[str, Any],
                  plist: Dict[str, Any]) -> Dict[str, Any]:
    """Work out whether the bundle is Electron (or another Chromium runtime)."""
    import glob
    info: Dict[str, Any] = {
        "is_electron": False, "version": "", "version_source": "",
        "asar_files": [], "app_asar": "", "app_asar_size": 0,
        "asar_integrity": {}, "asar_integrity_covers_app_asar": False,
        "unpacked_dir": False, "runtime": "", "runtime_evidence": [],
    }
    resources = os.path.join(contents, "Resources")
    asars = [a for a in inv.get("asars", []) if a.get("rel")]
    info["asar_files"] = [{"rel": a["rel"], "size": a["size"]}
                          for a in asars[:16]]
    app_asar = os.path.join(resources, "app.asar")
    if os.path.isfile(app_asar):
        info["app_asar"] = app_asar
        info["app_asar_size"] = safe_size(app_asar)
    info["unpacked_dir"] = os.path.isdir(os.path.join(resources,
                                                      "app.asar.unpacked"))
    integrity = plist.get("ElectronAsarIntegrity")
    if isinstance(integrity, dict):
        info["asar_integrity"] = {
            str(k): {str(k2): str(v2) for k2, v2 in
                     (v.items() if isinstance(v, dict) else [])}
            for k, v in integrity.items() if isinstance(v, dict)
        }
        covered = [str(k) for k in integrity]
        info["asar_integrity_covers_app_asar"] = any(
            os.path.basename(k.replace("\\", "/")) == "app.asar"
            for k in covered)
    # -- Electron Framework version (most reliable source) ----------------
    fw_glob = os.path.join(contents, "Frameworks", "Electron*.framework")
    for fw in sorted(glob.glob(fw_glob)):
        meta = framework_info(fw, os.path.relpath(fw, contents))
        if meta.get("version"):
            info["is_electron"] = True
            info["version"] = meta["version"]
            info["version_source"] = "Electron Framework Info.plist"
            info["framework"] = {
                "rel": meta.get("rel"), "bundle_id": meta.get("bundle_id"),
                "binary": meta.get("binary"),
                "binary_size": meta.get("binary_size"),
            }
            break
    nested = [fw for fw in inv.get("frameworks", [])
              if "electron" in str(fw.get("name", "")).lower()]
    if nested and not info["version"]:
        info["version"] = str(nested[0].get("version") or "")
        info["version_source"] = "nested Electron framework"
    # nested Electron frameworks (Electron helper apps are nested .app)
    if info["is_electron"] and not info["asar_files"]:
        # even without app.asar an Electron bundle has the runtime
        info["framework"] = info.get("framework", {})
    if info["app_asar"] or info["is_electron"]:
        info["is_electron"] = True
    # -- Chromium / CEF runtime hints -------------------------------------
    categories = inv.get("categories", {})
    pak_count = categories.get(CAT_PAK, {}).get("count", 0)
    special = inv.get("special_files") or {}
    evidence: List[str] = []
    if pak_count:
        evidence.append(f"{pak_count} Chromium .pak resource(s)")
    for name in ("icudtl.dat", "v8_context_snapshot.bin",
                 "natives_blob.bin", "snapshot_blob.bin",
                 "libffmpeg.dylib", "libEGL.dylib", "libGLESv2.dylib",
                 "libvk_swiftshader.dylib", "LICENSES.chromium.html"):
        if name in special:
            evidence.append(name)
    if "WidevineCdm" in special:
        evidence.append("Widevine CDM")
    info["special_files"] = {name: rels[:4]
                             for name, rels in list(special.items())[:24]}
    if any(a.get("rel", "").endswith("app.asar") for a in asars):
        evidence.append("app.asar")
    if info["unpacked_dir"]:
        evidence.append("app.asar.unpacked")
    if info["is_electron"]:
        info["runtime"] = "electron"
    elif pak_count or len(evidence) > 1:
        info["runtime"] = "chromium"
    elif evidence:
        info["runtime"] = "chromium"
    info["runtime_evidence"] = evidence[:12]
    info["chromium_evidence"] = evidence[:12]
    return info


# ---------------------------------------------------------------------------
# misc
# ---------------------------------------------------------------------------
def executable_size(path: str) -> int:
    return safe_size(path)


def pick_main_executable(contents: str, plist: Dict[str, Any]) -> str:
    """Return the ``Contents/MacOS`` main executable path (best effort)."""
    macos = os.path.join(contents, "MacOS")
    name = str(plist.get("CFBundleExecutable") or "")
    if name:
        cand = os.path.join(macos, name)
        if os.path.isfile(cand):
            return cand
    try:
        entries = sorted(os.scandir(macos), key=lambda e: e.name)
    except OSError:
        return ""
    candidates: List[Tuple[int, str]] = []
    for entry in entries:
        try:
            if not entry.is_file(follow_symlinks=False):
                continue
            size = entry.stat(follow_symlinks=False).st_size
        except OSError:
            continue
        candidates.append((size, entry.path))
    if not candidates:
        return ""
    candidates.sort(reverse=True)
    return candidates[0][1]


# ---------------------------------------------------------------------------
# asar header parsing + corrected extraction (compatibility shim)
# ---------------------------------------------------------------------------
MAX_ASAR_HEADER = 512 * 1024 * 1024
MAX_ASAR_ENTRY = 200 * 1024 * 1024
ASAR_EXTRACT_FILES = 4000


def _u32(data: bytes, offset: int) -> int:
    try:
        return struct.unpack_from("<I", data, offset)[0]
    except struct.error:
        return 0


def _asar_brace_end(data: bytes, start: int, limit: int = MAX_ASAR_HEADER) -> int:
    depth = 0
    in_str = False
    esc = False
    for index in range(start, min(len(data), start + limit)):
        byte = data[index]
        if in_str:
            if esc:
                esc = False
            elif byte == 0x5C:
                esc = True
            elif byte == 0x22:
                in_str = False
            continue
        if byte == 0x22:
            in_str = True
        elif byte == 0x7B:
            depth += 1
        elif byte == 0x7D:
            depth -= 1
            if depth == 0:
                return index - start + 1
    return 0


def asar_header(path: str) -> Dict[str, Any]:
    """Parse an Electron asar header, returning the *correct* data offset.

    Handles both the classic layout (``u32 size`` at 0, JSON at 4) and the
    modern Chromium-Pickle layout (``u32 4``, ``u32 header_size``, pickle
    payload, JSON at 16, then 4-byte alignment padding).  The historical
    asar backend computes ``start + json_length`` for the pickled variant,
    which lands 1-3 bytes early on real archives; this parser exists so the
    bundle backend can detect and compensate for that.
    """
    out: Dict[str, Any] = {
        "format": "", "json_start": 0, "json_length": 0,
        "data_offset": 0, "header": None, "error": "",
        "file_size": 0,
    }
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        out["error"] = f"{type(exc).__name__}: {exc}"
        return out
    out["file_size"] = size
    try:
        with open(path, "rb") as fh:
            head = fh.read(32)
    except OSError as exc:
        out["error"] = f"{type(exc).__name__}: {exc}"
        return out
    if len(head) < 16:
        out["error"] = "file too small for an asar header"
        return out
    first = _u32(head, 0)
    fmt = ""
    json_start = 0
    json_length = 0
    data_offset = 0
    if first == 4 and 8 <= _u32(head, 4) <= size - 8 and head[16:17] == b"{":
        fmt = "pickle"
        json_start = 16
        data_offset = 8 + _u32(head, 4)
        candidate = _u32(head, 12)
        if 4 <= candidate <= size:
            json_length = candidate
    elif 4 < first <= size - 4 and head[4:5] == b"{":
        fmt = "legacy"
        json_start = 4
        json_length = first
        data_offset = 4 + first
    else:
        for pos in (16, 12, 8, 4, 20, 24):
            if pos < len(head) and head[pos:pos + 1] == b"{":
                json_start = pos
                break
        if not json_start:
            out["error"] = "unrecognised asar header"
            return out
        # try the pickle size fields around the JSON start
        for field in (4, 0):
            value = _u32(head, field)
            if 8 < value < size:
                data_offset = 8 + value
                fmt = "pickle"
                break
        if not data_offset:
            data_offset = json_start
            fmt = "unknown"
    if not json_length:
        json_length = data_offset - json_start if data_offset > json_start else 0
    if json_length <= 0:
        try:
            with open(path, "rb") as fh:
                fh.seek(json_start)
                probe = fh.read(min(8 * 1024 * 1024, size - json_start))
            json_length = _asar_brace_end(probe, 0)
        except OSError:
            json_length = 0
        if json_length and data_offset <= json_start:
            data_offset = json_start + json_length
    if json_length <= 0 or json_start + json_length > size:
        out["error"] = "unreasonable asar JSON header length"
        return out
    try:
        with open(path, "rb") as fh:
            fh.seek(json_start)
            raw = fh.read(json_length)
        header = __import__("json").loads(raw.decode("utf-8", "replace"))
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        out["error"] = f"header JSON parse failed: {type(exc).__name__}: {exc}"
        return out
    if not isinstance(header, dict) or not isinstance(header.get("files"), dict):
        out["error"] = "asar header has no file tree"
        return out
    out.update({"format": fmt, "json_start": json_start,
                "json_length": json_length, "data_offset": data_offset,
                "header": header})
    return out


def _asar_nodes(root: Dict[str, Any]) -> Iterable[Tuple[str, str, Dict[str, Any]]]:
    """Yield ``(kind, rel, node)`` for an asar file tree (root files first)."""
    stack: List[Tuple[Dict[str, Any], str]] = [(root, "")]
    while stack:
        node, prefix = stack.pop()
        for name, child in node.items():
            rel = f"{prefix}/{name}" if prefix else name
            if not isinstance(child, dict):
                continue
            if isinstance(child.get("files"), dict):
                stack.append((child["files"], rel))
                yield ("dir", rel, child)
            elif "link" in child:
                yield ("link", rel, child)
            elif child.get("unpacked"):
                yield ("unpacked", rel, child)
            elif "size" in child or "offset" in child:
                yield ("file", rel, child)
            else:
                yield ("unpacked", rel, child)


def _asar_safe_join(root: str, rel: str) -> Optional[str]:
    rel = rel.replace("\\", "/").lstrip("/")
    parts = [part for part in rel.split("/") if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts):
        return None
    target = os.path.join(root, *parts)
    root_abs = os.path.abspath(root)
    if not os.path.abspath(target).startswith(root_abs + os.sep):
        return None
    return target


def extract_asar(path: str, header_info: Dict[str, Any], outdir: str,
                 max_files: int = ASAR_EXTRACT_FILES,
                 max_entry: int = MAX_ASAR_ENTRY,
                 ) -> Dict[str, Any]:
    """Extract an asar archive using the *correct* ``data_offset``.

    Used only when the generic asar backend produced nothing or an offset
    mismatch was detected.  Root-level ``package.json`` is always extracted,
    even past the file cap, so the Electron package identity survives.
    """
    import json as _json
    stats: Dict[str, Any] = {
        "files_total": 0, "files_extracted": 0, "files_failed": 0,
        "files_truncated": False, "extracted_js": 0, "extracted_json": 0,
        "extracted_native": 0, "extracted_dir": outdir, "package": {},
        "main_entry": "", "main_entry_exists": False,
        "data_offset": header_info.get("data_offset", 0),
        "header_format": header_info.get("format", ""),
    }
    header = header_info.get("header") or {}
    files_node = header.get("files")
    if not isinstance(files_node, dict):
        stats["error"] = "no asar file tree"
        return stats
    data_offset = int(header_info.get("data_offset") or 0)
    file_size = int(header_info.get("file_size") or 0)
    package_node: Optional[Dict[str, Any]] = None
    extracted_paths: Dict[str, str] = {}
    targets: List[Tuple[str, str]] = []
    try:
        os.makedirs(outdir, exist_ok=True)
    except OSError as exc:
        stats["error"] = f"cannot create extraction dir: {exc}"
        return stats
    try:
        fh = open(path, "rb")
    except OSError as exc:
        stats["error"] = f"cannot open asar: {exc}"
        return stats
    with fh:
        for kind, rel, node in _asar_nodes(files_node):
            if kind != "file":
                continue
            stats["files_total"] += 1
            rel_norm = rel.replace("\\", "/")
            basename = rel_norm.rsplit("/", 1)[-1]
            if basename == "package.json" and rel_norm.count("/") <= 1:
                package_node = node
            force = basename == "package.json" and rel_norm.count("/") <= 1
            if stats["files_extracted"] >= max_files and not force:
                stats["files_truncated"] = True
                continue
            try:
                entry_size = int(node.get("size"))
                entry_offset = int(node.get("offset"))
            except (TypeError, ValueError):
                stats["files_failed"] += 1
                continue
            if entry_size < 0 or entry_offset < 0 or entry_size > max_entry:
                stats["files_failed"] += 1
                continue
            start = data_offset + entry_offset
            if start < data_offset or start + entry_size > file_size:
                stats["files_failed"] += 1
                continue
            target = _asar_safe_join(outdir, rel_norm)
            if target is None:
                stats["files_failed"] += 1
                continue
            try:
                os.makedirs(os.path.dirname(target) or outdir, exist_ok=True)
                fh.seek(start)
                payload = fh.read(entry_size)
                with open(target, "wb") as out:
                    out.write(payload)
            except OSError:
                stats["files_failed"] += 1
                continue
            stats["files_extracted"] += 1
            low = basename.lower()
            if low.endswith((".js", ".mjs", ".cjs", ".jsx", ".ts")):
                stats["extracted_js"] += 1
            elif low.endswith(".json"):
                stats["extracted_json"] += 1
            elif low.endswith(".node"):
                stats["extracted_native"] += 1
            extracted_paths[rel_norm] = target
            if len(targets) < 500 and (
                    low.endswith((".js", ".mjs", ".cjs")) or
                    low in ("package.json", "index.js")):
                targets.append((target, rel_norm))
    # ------------------------------------------------------ package summary
    package: Dict[str, Any] = {}
    pkg_path = extracted_paths.get("package.json")
    if pkg_path:
        try:
            with open(pkg_path, "r", encoding="utf-8", errors="replace") as fh:
                data = _json.load(fh)
            if isinstance(data, dict):
                deps = data.get("dependencies")
                dev = data.get("devDependencies")
                electron = ""
                for table in (deps, dev):
                    if isinstance(table, dict) and table.get("electron"):
                        electron = str(table["electron"])
                package = {
                    "name": str(data.get("name") or ""),
                    "version": str(data.get("version") or ""),
                    "main": str(data.get("main") or ""),
                    "product_name": str(data.get("productName") or ""),
                    "appname": str(data.get("appname") or ""),
                    "description": str(data.get("description") or "")[:300],
                    "electron": electron,
                    "dependencies": list(deps.keys())[:120]
                    if isinstance(deps, dict) else [],
                }
        except (OSError, ValueError):
            package = {}
    stats["package"] = package
    main_rel = str(package.get("main") or "").replace("\\", "/").lstrip("./")
    if main_rel:
        for suffix in ("", ".js", ".mjs", ".cjs", "/index.js"):
            candidate = main_rel + suffix
            if candidate in extracted_paths:
                stats["main_entry"] = candidate
                stats["main_entry_exists"] = True
                break
        if not stats["main_entry_exists"] and package_node is not None:
            stats["package_json_bytes"] = int(package_node.get("size") or 0)
    stats["artifact_targets"] = targets
    return stats


def extract_asar_selected(path: str, header_info: Dict[str, Any], outdir: str,
                          rels: Iterable[str],
                          max_entry: int = MAX_ASAR_ENTRY,
                          ) -> Dict[str, Any]:
    """Extract only the requested asar entries (e.g. the Electron main file)."""
    wanted = {str(rel).replace("\\", "/").lstrip("./") for rel in rels if rel}
    stats: Dict[str, Any] = {"extracted": [], "failed": [], "missing": []}
    header = header_info.get("header") or {}
    files_node = header.get("files")
    if not isinstance(files_node, dict) or not wanted:
        stats["missing"] = sorted(wanted)
        return stats
    data_offset = int(header_info.get("data_offset") or 0)
    file_size = int(header_info.get("file_size") or 0)
    found = set()
    try:
        os.makedirs(outdir, exist_ok=True)
        fh = open(path, "rb")
    except OSError as exc:
        stats["error"] = str(exc)
        return stats
    with fh:
        for kind, rel, node in _asar_nodes(files_node):
            if kind != "file":
                continue
            rel_norm = rel.replace("\\", "/").lstrip("./")
            if rel_norm not in wanted or rel_norm in found:
                continue
            found.add(rel_norm)
            try:
                entry_size = int(node.get("size"))
                entry_offset = int(node.get("offset"))
                start = data_offset + entry_offset
                if entry_size < 0 or entry_size > max_entry or \
                        start + entry_size > file_size:
                    stats["failed"].append(rel_norm)
                    continue
                target = _asar_safe_join(outdir, rel_norm)
                if target is None:
                    stats["failed"].append(rel_norm)
                    continue
                os.makedirs(os.path.dirname(target) or outdir, exist_ok=True)
                fh.seek(start)
                payload = fh.read(entry_size)
                with open(target, "wb") as out:
                    out.write(payload)
            except (OSError, TypeError, ValueError):
                stats["failed"].append(rel_norm)
                continue
            stats["extracted"].append({"rel": rel_norm, "path": target,
                                       "size": entry_size})
    stats["missing"] = sorted(wanted - found)
    return stats
