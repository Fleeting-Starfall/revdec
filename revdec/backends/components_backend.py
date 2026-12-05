"""Third-party component / SBOM fingerprinting (stage ``analysis``).

v1.1 feature: recognise the widely deployed third-party libraries and runtimes
carried inside a binary and report the versions found (SBOM-lite).

Evidence is cheap.  The strings/symbols/libraries/sections/format metadata that
earlier stages already put on the report is scanned first; only when that is not
enough do we touch the file, through a strictly bounded raw scan (head + tail of
huge objects plus their read-only data sections, capped at ~30 MiB - a 500 MiB
framework is never re-read).

Every fingerprint **requires an explicit anchor pattern**: a component is never
reported from a bare version-looking string.  Confidence is:

* ``high``   - a version was extracted from a strong, component-specific
               version pattern next to (or derived from) a real anchor,
* ``medium`` - a strong anchor matched but no version could be extracted, or
               the version came from a weak/loose pattern,
* ``low``    - only generic/weak anchors matched (repeatedly).

Output (``rep.tool_results["components"]``)::

    {"components": [{"name", "version", "confidence", "evidence", "source"}],
     "count": N, "by_name": {"OpenSSL": ["1.1.1k", ...], ...}}

plus one ``info`` finding summarising the result.  Container reports
(installers, APKs, asar, ...) aggregate the components of their already
analysed children, so ``analyze WeChatSetup.exe`` also lists what the bundled
payloads carry.
"""
from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..model import Report
from .base import STAGE_ANALYSIS, Backend, Context

# ------------------------------------------------------------------- limits
MAX_EVIDENCE = 4000               # evidence strings digested from the report
EV_TEXT = 480                     # bytes kept per evidence string
MAX_WHOLE_FILE = 8 * 1024 * 1024  # small objects: one full scan
#: bounded raw-scan budget per profile (head/tail + read-only data sections).
#: The whole raw scan of one report never exceeds ``head + tail + sections``.
SCAN_BUDGET = {
    "fast": {"head": 4 << 20, "tail": 2 << 20,
             "slice": 8 << 20, "sections": 12 << 20,
             "coarse_start": 2, "coarse_chunk": 4 << 20,
             "coarse_total": 48 << 20, "coarse_min_components": 12},
    "balanced": {"head": 8 << 20, "tail": 4 << 20,
                 "slice": 12 << 20, "sections": 18 << 20,
                 "coarse_start": 3, "coarse_chunk": 4 << 20,
                 "coarse_total": 96 << 20, "coarse_min_components": 16},
    "deep": {"head": 8 << 20, "tail": 4 << 20,
             "slice": 16 << 20, "sections": 28 << 20,
             "coarse_start": 8, "coarse_chunk": 8 << 20,
             "coarse_total": 192 << 20, "coarse_min_components": 999},
}
DEFAULT_PROFILE = "balanced"
HIT_CAP = 48                      # windows kept per fingerprint
MAX_TOTAL_HITS = 20000            # hard stop for degenerate inputs
WINDOW_BEFORE = 160               # bytes of context before an anchor hit
WINDOW_AFTER = 320                # bytes of context after an anchor hit
MAX_COMPONENTS = 64
MAX_CHILD_COMPONENTS = 32
EVIDENCE_LEN = 160                # evidence text reported per component

#: how many occurrences of one primary hint are inspected per scan region
HINT_SCAN_CAP = 2000

#: extra raw-scan hints for components whose main token varies by build
_RAW_HINTS_EXTRA: Dict[str, Tuple[bytes, ...]] = {
    "Chromium/Chrome": (b"chrome/",),
}

CODE_FORMATS = ("pe", "elf", "macho", "dex")
#: never aggregate from the .app bundle itself (bundle_backend owns that report)
NO_AGGREGATE_FORMATS = ("bundle",)
#: tool_results keys that hold timings/logs/tool paths, not component evidence
SKIP_TOOL_KEYS = {
    "host", "timings", "log", "skipped", "budget", "strings_categories",
    "entropy_total", "overlay", "embedded_candidates", "archive",
    "bundle", "apk", "asar", "pyinstaller", "carve", "crypto", "raw",
    "vm_shell", "vm_devirt", "unpack_force", "ilspy", "components", "risk",
    "funcbounds", "go", "gore", "gosym", "dotnet", "lief", "pefile",
    "elftools", "macho", "security", "file", "triage",
}

#: Section names holding string/version data are scanned first; pure code,
#: relocations and debug data are skipped (the head/tail scan covers the rest).
_SECTION_DATA_HINT = ("rdata", "rodata", "cstring", "const", "literal",
                      "data", "rsrc", "resource")
_SECTION_SKIP = ("text", "code", "pdata", "reloc", "eh_frame", "debug",
                 "bss", "symtab", "strtab", "gcc_except", "unwind",
                 "init_array", "fini_array", "plt")


# ---------------------------------------------------------------------------
# fingerprint table
#
# Each entry:
#   name      component name
#   category  coarse kind (library / crypto / runtime / framework / toolchain)
#   strong    anchors that are specific enough to identify the component
#   weak      generic anchors that only count when repeated (>= min_weak)
#   versions  ordered (regex, strong, fix) - first match wins.  A regex has
#             exactly one capture group unless ``fix`` consumes more.
#   min_weak  how many weak hits are required to accept a weak-only detection
# ---------------------------------------------------------------------------
_FINGERPRINTS: List[Dict[str, Any]] = []
_ANCHORS: List[Tuple[int, bool, bytes]] = []   # (fp index, strong?, pattern)
#: lowercase literal prefixes used to pre-filter evidence/raw bytes before the
#: (much more expensive) anchor regexes run.  ``_HINTS`` is the single primary
#: token per fingerprint used by the raw byte scan (raw scans are the expensive
#: part, so keep this list short); ``_EVIDENCE_HINTS`` may hold more per
#: fingerprint and is only applied to the already-cheap report strings.
_HINTS: List[Tuple[int, bytes]] = []
_EVIDENCE_HINTS: List[Tuple[int, bytes]] = []
#: byte strings used for the cheap middle-of-file streaming pass: only the
#: components that matter most, so a 32 MiB sample stays under ~0.5 s.
_COARSE_NAMES = {
    "OpenSSL", "zlib", "FFmpeg", "libcurl", "protobuf", "Boost", "libpng",
    "libjpeg-turbo", "SQLite", "ICU", "Chromium/Chrome", "Electron",
    "Node.js", "Go", "Rust", "glibc", "mbedTLS", "Qt", "libxml2",
    "OpenJDK", "Python", "zstd", "BoringSSL", "libssh2", "nghttp2",
    "libwebp", "expat", "harfbuzz", "brotli", "lz4",
}

#: explicit hint literals for names that do not lower-case into a useful token
_EXPLICIT_HINTS: Dict[str, Tuple[bytes, ...]] = {
    "OpenSSL": (b"openssl", b"libssl", b"libcrypto"),
    "BoringSSL": (b"boringssl", b"openssl_internal"),
    "libsodium": (b"libsodium", b"sodium_init"),
    "zlib": (b"deflate ", b"zlib", b"inflate "),
    "xz/liblzma": (b"liblzma", b"xz utils", b"lzma_"),
    "FFmpeg": (b"ffmpeg", b"libavcodec", b"libavformat", b"lavf"),
    "libjpeg-turbo": (b"libjpeg", b"jpeglib"),
    "SQLite": (b"sqlite",),
    "ICU": (b"icu ", b"icudt", b"libicu"),
    "protobuf": (b"protobuf", b"google/protobuf"),
    "Boost": (b"boost", b"boost_1_"),
    "Qt": (b"qtcore", b"qapplication", b"qt5core", b"qt6core"),
    "Chromium/Chrome": (b"google chrome framework", b"chromium", b"chrome"),
    "Node.js": (b"node.js", b"node_"),
    "V8": (b"v8 version", b"v8::", b"v8_", b"libv8"),
    "OpenJDK": (b"openjdk", b"hotspot", b"libjvm"),
    ".NET runtime": (b".netcore.app", b"coreclr", b"mscorlib",
                     b"system.private.corelib"),
    "Python": (b"python", b"libpython", b"cpython", b"pyinstaller"),
    "Go": (b"go1.", b"go build id", b"runtime.gopanic", b"gopclntab"),
    "Rust": (b"rustc", b"rust_panic", b"rust_begin_unwind",
             b"rust_eh_personality"),
    "Android NDK": (b"android", b"__android_log", b"libc++_shared",
                    b"android_ndk"),
    "glibc": (b"glibc", b"gnu c library", b"__libc_start_main", b"libc.so.6"),
    "Microsoft VC++ runtime": (b"vcruntime", b"microsoft visual c", b"msvcp"),
    "libxml2": (b"libxml2", b"xmlreadmemory"),
    "libcurl": (b"libcurl", b"curl_easy_", b"curl_version"),
    "freetype": (b"freetype", b"ft_init_freetype"),
    "harfbuzz": (b"harfbuzz", b"hb_buffer"),
    "nghttp2": (b"nghttp2",),
    "libuv": (b"libuv", b"uv_loop"),
    "libwebp": (b"libwebp", b"webpdecode"),
    "libssh2": (b"libssh2",),
    "BusyBox": (b"busybox",),
    "mbedTLS": (b"mbedtls",),
    "wolfSSL": (b"wolfssl",),
    "musl": (b"musl",),
    "LibreSSL": (b"libressl",),
}


def _version_fix(replacements: Sequence[Tuple[str, str]] = ()):
    def fix(match: "re.Match[bytes]") -> Optional[str]:
        value = match.group(1)
        for old, new in replacements:
            value = value.replace(old, new)
        return value
    return fix


def _boost_fix(match: "re.Match[bytes]") -> Optional[str]:
    major = match.group(1)
    minor = match.group(2) if match.lastindex and match.lastindex >= 2 else "0"
    try:
        return f"1.{int(major)}.{int(minor or 0)}"
    except (TypeError, ValueError):
        return None


def _chrome_fix(match: "re.Match[bytes]") -> Optional[str]:
    value = match.group(1)
    try:
        major = int(value.split(b".", 1)[0])
    except (TypeError, ValueError):
        return None
    # Chrome desktop/mobile majors are well above 60 now; keeps random
    # "123.0.4567.89" build numbers from being reported as Chrome.
    if 60 <= major <= 400:
        return value
    return None


def _icu_fix(match: "re.Match[bytes]") -> Optional[str]:
    value = match.group(1)
    return value if value else None


def _hints_for(name: str) -> Tuple[bytes, ...]:
    hints = _EXPLICIT_HINTS.get(name)
    if hints:
        return hints
    slug = re.sub(rb"[^a-z0-9.+_:/-]+", b"", name.lower().encode("latin-1"))
    return (slug,) if len(slug) >= 3 else ()


def _add_fingerprint(name: str, category: str,
                     strong: Sequence[bytes],
                     versions: Sequence[Tuple[bytes, bool, Any]] = (),
                     weak: Sequence[bytes] = (),
                     min_weak: int = 2) -> None:
    index = len(_FINGERPRINTS)
    hints = _hints_for(name)
    if hints:
        if hints[0] != hints[0].lower():
            raise ValueError(f"hint for {name} is not lowercase: {hints[0]!r}")
        _HINTS.append((index, hints[0]))
    for hint in _RAW_HINTS_EXTRA.get(name, ()):
        _HINTS.append((index, hint))
    for hint in hints:
        if hint and hint == hint.lower():
            _EVIDENCE_HINTS.append((index, hint))
    for pattern in strong:
        compiled = re.compile(pattern)
        if compiled.groups:
            raise ValueError(f"anchor for {name} has capture groups: {pattern!r}")
        _ANCHORS.append((index, True, pattern))
    for pattern in weak:
        compiled = re.compile(pattern)
        if compiled.groups:
            raise ValueError(f"weak anchor for {name} has groups: {pattern!r}")
        _ANCHORS.append((index, False, pattern))
    _FINGERPRINTS.append({
        "name": name,
        "category": category,
        "strong": list(strong),
        "weak": list(weak),
        "versions": [(_compile_version(pat), strong_ver, fix)
                     for pat, strong_ver, fix in versions],
        "min_weak": max(1, int(min_weak)),
    })


def _compile_version(pattern: bytes) -> "re.Pattern[bytes]":
    compiled = re.compile(pattern, re.IGNORECASE)
    if compiled.groups < 1:
        raise ValueError(f"version pattern without capture group: {pattern!r}")
    return compiled


def _build_fingerprints() -> None:
    A = _add_fingerprint

    # ---- crypto / TLS -----------------------------------------------------
    A("OpenSSL", "crypto",
      [rb"OpenSSL", rb"openssl_", rb"libssl[-_.]", rb"libcrypto[-_.]",
       rb"OPENSSL_VERSION_NUMBER"],
      [(rb"OpenSSL\s+(\d+\.\d+\.\d+[a-z]?)", True, None),
       (rb"openssl-(\d+\.\d+\.\d+[a-z]?)", True, None),
       (rb"OpenSSL_(\d+_\d+_\d+[a-z]?)", True, _version_fix((("_", "."),))),
       (rb"OpenSSL\s+(\d+\.\d+[a-z])", False, None)])
    A("LibreSSL", "crypto", [rb"LibreSSL"],
      [(rb"LibreSSL\s+(\d+\.\d+\.\d+)", True, None)])
    A("BoringSSL", "crypto",
      [rb"BoringSSL", rb"OPENSSL_internal", rb"boringssl"],
      [])
    A("mbedTLS", "crypto",
      [rb"mbedTLS", rb"mbedtls_", rb"MBEDTLS_"],
      [(rb"mbedTLS[- ]v?(\d+\.\d+\.\d+)", True, None),
       (rb"mbedtls-(\d+\.\d+\.\d+)", True, None)])
    A("wolfSSL", "crypto",
      [rb"wolfSSL", rb"wolfssl", rb"WOLFSSL_"],
      [(rb"wolfSSL[- ]v?(\d+\.\d+\.\d+)", True, None)])
    A("libsodium", "crypto",
      [rb"libsodium", rb"sodium_init", rb"crypto_secretbox"],
      [(rb"libsodium/(\d+\.\d+\.\d+)", True, None),
       (rb"libsodium[- ](\d+\.\d+\.\d+)", True, None)])
    A("libssh2", "library",
      [rb"libssh2", rb"libssh2_"],
      [(rb"libssh2/(\d+\.\d+\.\d+)", True, None),
       (rb"libssh2[- ](\d+\.\d+\.\d+)", True, None)])

    # ---- compression ------------------------------------------------------
    A("zlib", "compression",
      [rb"zlib", rb"deflateInit_", rb"inflate_fast", rb"deflate \d+\.\d+",
       rb"inflate \d+\.\d+"],
      [(rb"(?:deflate|inflate)\s+(\d+\.\d+\.\d+)", True, None),
       (rb"zlib[- ]v?(\d+\.\d+\.\d+)", True, None),
       (rb"\b(1\.2\.1\d)\b", False, None)])
    A("zstd", "compression",
      [rb"zstd", rb"ZSTD_", rb"Zstandard"],
      [(rb"ZSTD version (\d+\.\d+\.\d+)", True, None),
       (rb"zstd[- ]v?(\d+\.\d+\.\d+)", True, None)])
    A("lz4", "compression",
      [rb"LZ4_", rb"lz4frame", rb"lz4hc", rb"LZ4_version"],
      [(rb"lz4[-_ ]v?(\d+\.\d+\.\d+)", True, None)])
    A("xz/liblzma", "compression",
      [rb"liblzma", rb"XZ_", rb"xz_", rb"XZ Utils"],
      [(rb"liblzma[- ](\d+\.\d+\.\d+)", True, None),
       (rb"XZ Utils (\d+\.\d+\.\d+)", True, None)])
    A("brotli", "compression",
      [rb"brotli", rb"BrotliDecoder", rb"BrotliEncoder"],
      [(rb"brotli[- ]v?(\d+\.\d+\.\d+)", True, None)])
    A("snappy", "compression", [rb"snappy", rb"Snappy"],
      [(rb"snappy[- ]v?(\d+\.\d+\.\d+)", True, None)])

    # ---- media / image ----------------------------------------------------
    A("FFmpeg", "media",
      [rb"ffmpeg", rb"libavcodec", rb"libavformat", rb"libavutil", rb"Lavf",
       rb"Lavc"],
      [(rb"ffmpeg version (\d+(?:\.\d+)+)", True, None),
       (rb"Lavf(\d+\.\d+\.\d+)", True, None),
       (rb"libavcodec[^\d]{0,12}(\d+\.\d+(?:\.\d+)?)", True, None)])
    A("libpng", "image",
      [rb"libpng", rb"png_get_libpng_ver", rb"png_create_read_struct"],
      [(rb"libpng[- ]v?(\d+\.\d+\.\d+)", True, None),
       (rb"libpng version (\d+\.\d+\.\d+)", True, None),
       (rb"\b(1\.6\.\d{1,2})\b", False, None)])
    A("libjpeg-turbo", "image",
      [rb"libjpeg-turbo", rb"libjpeg", rb"jpeglib", rb"jpeg_[a-z]"],
      [(rb"libjpeg-turbo[- ]v?(\d+\.\d+\.\d+)", True, None),
       (rb"libjpeg[- ](\d+[a-z]?)", False, None)])
    A("libwebp", "image",
      [rb"libwebp", rb"WebPDecode", rb"WebPGetInfo"],
      [(rb"libwebp[- ](\d+\.\d+\.\d+)", True, None)])

    # ---- text / data ------------------------------------------------------
    A("SQLite", "database",
      [rb"SQLite", rb"sqlite3_", rb"sqlite3\.h"],
      [(rb"SQLite (\d+\.\d+\.\d+)", True, None),
       (rb"sqlite3?[ -]version[ :]*(\d+\.\d+\.\d+)", True, None),
       (rb"\b(3\.\d{1,2}\.\d)\b", False, None)])
    A("ICU", "unicode",
      [rb"\bICU \d+\.\d+", rb"icu_\d+", rb"icudt\d+l", rb"icuuc\.",
       rb"libicu"],
      [(rb"\bICU (\d+\.\d+)", True, None),
       (rb"icudt(\d+)l", True, None),
       (rb"libicu(?:uc|in|i18n)[^0-9]{0,4}(\d+\.\d+)", True, None)])
    A("libxml2", "xml",
      [rb"libxml2", rb"xmlReadMemory", rb"xmlParseDocument", rb"xmlXPath"],
      [(rb"libxml2[- ]v?(\d+\.\d+\.\d+)", True, None)])
    A("expat", "xml",
      [rb"expat_", rb"XML_ParserCreate", rb"expat\.h", rb"expat: "],
      [(rb"expat[-_](\d+\.\d+\.\d+)", True, None)])
    A("protobuf", "serialization",
      [rb"libprotobuf", rb"google/protobuf/", rb"protobuf::",
       rb"CodedInputStream"],
      [(rb"libprotobuf[- ]v?(\d+\.\d+\.\d+)", True, None),
       (rb"protobuf[- ]v?(\d+\.\d+\.\d+)", True, None)])
    A("Boost", "library",
      [rb"boost::", rb"BOOST_", rb"boost_1_", rb"libboost"],
      [(rb"boost_1_(\d{1,2})(?:_(\d{1,2}))?", True, _boost_fix),
       (rb"Boost (\d+\.\d+\.\d+)", True, None)])

    # ---- GUI / app frameworks --------------------------------------------
    A("Qt", "framework",
      [rb"Qt \d+\.\d+", rb"QApplication", rb"QtCore", rb"Qt5Core",
       rb"Qt6Core", rb"libQt"],
      [(rb"Qt (\d+\.\d+\.\d+)", True, None),
       (rb"Qt version (\d+\.\d+\.\d+)", True, None)])
    A("Chromium/Chrome", "browser",
      [rb"Google Chrome Framework", rb"Chromium", rb"chrome://", rb"Chrome/",
       rb"chrome_elf"],
      [(rb"Chrome/(\d+\.\d+\.\d+\.\d+)", True, None),
       (rb"Chromium/(\d+\.\d+\.\d+\.\d+)", True, None),
       (rb"(?<![0-9])(\d{2,3}\.0\.\d{4}\.\d{1,3})(?![0-9])", False, _chrome_fix)])
    A("Electron", "framework",
      [rb"Electron/", rb"electron\.asar", rb"ELECTRON_RUN_AS_NODE",
       rb"electron/js2c", rb"Electron Framework"],
      [(rb"Electron/(\d+\.\d+\.\d+)", True, None),
       (rb"electron[- ]v?(\d+\.\d+\.\d+)", True, None)])
    A("Node.js", "runtime",
      [rb"Node\.js", rb"node\.js/v", rb"NODE_MODULE_VERSION", rb"libnode",
       rb"node_js"],
      [(rb"node\.js/v?(\d+\.\d+\.\d+)", True, None),
       (rb"Node\.js/(\d+\.\d+\.\d+)", True, None),
       (rb"node-v(\d+\.\d+\.\d+)", True, None)])
    A("V8", "runtime",
      [rb"V8 version", rb"v8::", rb"V8_Fatal", rb"v8_", rb"libv8"],
      [(rb"V8 version (\d+\.\d+\.\d+)", True, None),
       (rb"v8[- ](\d+\.\d+\.\d+)", True, None)])
    A("libuv", "library",
      [rb"libuv", rb"uv_loop_init", rb"uv_version"],
      [(rb"libuv[- ]v?(\d+\.\d+\.\d+)", True, None)])

    # ---- runtimes / toolchains -------------------------------------------
    A("OpenJDK", "runtime",
      [rb"OpenJDK", rb"openjdk", rb"HotSpot", rb"java\.lang", rb"libjvm"],
      [(rb"OpenJDK Runtime Environment[^\d]{0,20}(\d+[.0-9_]*)", True, None),
       (rb"OpenJDK (\d+\.\d+\.\d+)", True, None),
       (rb"java version \"(\d+[^\"]*)\"", True, None)])
    A(".NET runtime", "runtime",
      [rb"Microsoft\.NETCore\.App", rb"System\.Private\.CoreLib", rb"coreclr",
       rb"\.NETCoreApp", rb"mscorlib"],
      [(rb"Microsoft\.NETCore\.App/(\d+\.\d+\.\d+)", True, None),
       (rb"\.NETCoreApp,Version=v(\d+\.\d+)", True, None)])
    A("Python", "runtime",
      [rb"Python \d+\.\d+", rb"libpython", rb"PyInstaller", rb"CPython",
       rb"python-\d+\.\d+"],
      [(rb"Python (\d+\.\d+\.\d+)", True, None),
       (rb"libpython(\d+\.\d+)", True, None),
       (rb"python-(\d+\.\d+(?:\.\d+)?)", True, None)])
    A("Go", "runtime",
      [rb"go1\.", rb"Go build ID", rb"runtime\.gopanic", rb"runtime\.main",
       rb"go:buildid", rb"\.gopclntab"],
      [(rb"\bgo(1\.\d+(?:\.\d+)?)\b", True, None),
       (rb"go version go(\d+\.\d+(?:\.\d+)?)", True, None)])
    A("Rust", "runtime",
      [rb"rustc \d+\.\d+", rb"rust_panic", rb"rust_begin_unwind",
       rb"core::panicking", rb"rust_eh_personality", rb"cargo/registry"],
      [(rb"rustc (\d+\.\d+\.\d+)", True, None),
       (rb"rustc-(\d+\.\d+\.\d+)", True, None),
       (rb"rustc (\d+\.\d+)", False, None)])
    A("Android NDK", "toolchain",
      [rb"__android_log_print", rb"android/log\.h", rb"libc\+\+_shared",
       rb"ANDROID_NDK", rb"Android NDK"],
      [(rb"Android NDK r?(\d+[a-z]?)", True, None)])
    A("musl", "libc",
      [rb"musl libc", rb"musl-", rb"libc\.musl"],
      [(rb"musl libc (\d+\.\d+\.\d+)", True, None),
       (rb"musl-(\d+\.\d+\.\d+)", True, None)])
    A("glibc", "libc",
      [rb"GNU C Library", rb"GLIBC_\d\.", rb"glibc", rb"__libc_start_main",
       rb"libc\.so\.6"],
      [(rb"GNU C Library[^\r\n]{0,80}?release version (\d+\.\d+)", True, None),
       (rb"glibc[- ](\d+\.\d+(?:\.\d+)?)", True, None),
       (rb"GLIBC_(\d+\.\d+)\b", False, None)])
    A("BusyBox", "library", [rb"BusyBox", rb"busybox"],
      [(rb"BusyBox v(\d+\.\d+\.\d+)", True, None)])
    A("nghttp2", "network",
      [rb"nghttp2", rb"nghttp2_"],
      [(rb"nghttp2/(\d+\.\d+\.\d+)", True, None)])
    A("libcurl", "network",
      [rb"libcurl", rb"curl_easy_", rb"curl_version", rb"curl/"],
      [(rb"libcurl/(\d+\.\d+\.\d+)", True, None),
       (rb"curl (\d+\.\d+\.\d+)", True, None)])
    A("freetype", "image",
      [rb"freetype", rb"FT_Init_FreeType", rb"FT_New_Face"],
      [(rb"freetype[- ](\d+\.\d+\.\d+)", True, None),
       (rb"FreeType (\d+\.\d+\.\d+)", True, None)])
    A("harfbuzz", "image",
      [rb"harfbuzz", rb"hb_buffer", rb"harfbuzz_"],
      [(rb"harfbuzz[- ](\d+\.\d+\.\d+)", True, None)])
    A("Microsoft VC++ runtime", "runtime",
      [rb"Microsoft Visual C\+\+", rb"msvcp\d+\.dll", rb"vcruntime"],
      [])


_build_fingerprints()

#: coarse hint tier derived from the completed fingerprint table
_HINTS_COARSE: List[Tuple[int, bytes]] = [
    (fp_index, hint) for fp_index, hint in _HINTS
    if _FINGERPRINTS[fp_index]["name"] in _COARSE_NAMES]



def _anchor_res(fp_index: int) -> Tuple[List["re.Pattern[bytes]"],
                                         List["re.Pattern[bytes]"]]:
    fp = _FINGERPRINTS[fp_index]
    strong = fp.get("_strong_rx")
    if strong is None:
        strong = fp["_strong_rx"] = [re.compile(p, re.IGNORECASE)
                                     for p in fp["strong"]]
        fp["_weak_rx"] = [re.compile(p, re.IGNORECASE)
                          for p in fp["weak"]]
    return strong, fp["_weak_rx"]


def _scan_profile(profile: str) -> Dict[str, int]:
    key = str(profile or "").lower()
    return SCAN_BUDGET.get(key, SCAN_BUDGET[DEFAULT_PROFILE])


# ---------------------------------------------------------------------------
# evidence collection
# ---------------------------------------------------------------------------
def _evidence_strings(rep: Report) -> List[Tuple[str, bytes]]:
    """(source, text-bytes) pairs from data already present on the report."""
    items: List[Tuple[str, bytes]] = []
    seen = set()

    def add(source: str, text: Any) -> None:
        if len(items) >= MAX_EVIDENCE:
            return
        if isinstance(text, (bytes, bytearray)):
            raw = bytes(text)
        elif isinstance(text, str):
            raw = text.encode("latin-1", "replace")
        else:
            return
        raw = raw.strip()
        if len(raw) < 3 or raw in seen:
            return
        seen.add(raw)
        items.append((source, raw[:EV_TEXT]))

    for entry in (rep.strings or [])[:MAX_EVIDENCE]:
        if isinstance(entry, dict):
            add("strings", entry.get("value") or "")
    for symbol in (rep.symbols or [])[:MAX_EVIDENCE]:
        add("symbols", getattr(symbol, "name", "") or "")
    for lib in (rep.libraries or [])[:MAX_EVIDENCE]:
        add("libraries", lib if isinstance(lib, str) else str(lib))
    for section in (rep.sections or [])[:512]:
        add("sections", getattr(section, "name", "") or "")
    for imp in (rep.imports or [])[:MAX_EVIDENCE]:
        module = getattr(imp, "module", "") or ""
        name = getattr(imp, "name", "") or ""
        if module or name:
            add("imports", f"{module}!{name}")
    for exp in (rep.exports or [])[:MAX_EVIDENCE]:
        add("exports", getattr(exp, "name", "") or "")
    for field in ("compiler", "subformat", "machine", "arch"):
        add("report", getattr(rep, field, "") or "")
    flat: List[Tuple[str, str]] = []
    for key, value in (rep.tool_results or {}).items():
        if key in SKIP_TOOL_KEYS:
            continue
        _flatten_tool(key, value, 0, flat)
    for source, text in flat[:1200]:
        add(source, text)
    return items


def _flatten_tool(key: str, value: Any, depth: int,
                  sink: List[Tuple[str, str]]) -> None:
    if depth > 3 or len(sink) >= 1200:
        return
    if isinstance(value, dict):
        for sub_key, sub_value in list(value.items())[:64]:
            if isinstance(sub_key, str):
                _flatten_tool(f"{key}.{sub_key}", sub_value, depth + 1, sink)
    elif isinstance(value, (list, tuple)):
        for item in list(value)[:64]:
            _flatten_tool(key, item, depth + 1, sink)
    elif isinstance(value, str):
        if value:
            sink.append((f"tool_results:{key}", value))
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        low = key.lower()
        if low.endswith(("version", "release", "rev")):
            sink.append((f"tool_results:{key}", str(value)))


def _read_region(path: str, offset: int, length: int) -> bytes:
    if length <= 0:
        return b""
    try:
        with open(path, "rb") as fh:
            fh.seek(offset)
            return fh.read(length)
    except OSError:
        return b""


def _section_priority(name: str) -> int:
    low = (name or "").lower()
    for rank, hint in enumerate(_SECTION_DATA_HINT):
        if hint in low:
            return rank
    return len(_SECTION_DATA_HINT)


def _regions(rep: Report,
             profile: str = DEFAULT_PROFILE) -> List[Tuple[str, int, int, bool]]:
    """Bounded raw-scan regions: (label, offset, length, coarse?).

    ``coarse`` regions are scanned with the small high-value hint tier only -
    they are the cheap middle-of-file streaming pass that finds components in
    objects whose read-only data sections are not available or are huge.
    """
    try:
        size = int(rep.size or 0)
    except (TypeError, ValueError):
        size = 0
    if size <= 0 or not os.path.isfile(rep.path):
        return []
    if size <= MAX_WHOLE_FILE:
        return [("file", 0, size, False)]
    limits = _scan_profile(profile)
    head = int(limits["head"])
    tail = int(limits["tail"])
    regions: List[Tuple[str, int, int, bool]] = [
        ("head", 0, min(head, size), False)]
    if size > tail:
        regions.append(("tail", size - tail, tail, False))
    # ---- read-only data sections (best hit density) ----------------------
    budget = int(limits["sections"])
    slice_bytes = int(limits["slice"])
    candidates: List[Tuple[int, int, str, int]] = []
    seen = set()
    for section in rep.sections or []:
        name = getattr(section, "name", "") or ""
        low = name.lower()
        try:
            off = int(getattr(section, "raw_offset", 0) or 0)
            raw_size = int(getattr(section, "raw_size", 0) or 0)
        except (TypeError, ValueError):
            continue
        if off <= 0 or raw_size <= 512 or off >= size:
            continue
        if any(skip in low for skip in _SECTION_SKIP):
            continue
        if off < head:            # already covered by the head scan
            continue
        key = (off, raw_size)
        if key in seen:
            continue
        seen.add(key)
        length = min(raw_size, slice_bytes, size - off)
        if length <= 512:
            continue
        candidates.append((_section_priority(name), off, name, length))
    candidates.sort(key=lambda item: (item[0], -item[3], item[1]))
    for _priority, off, name, length in candidates:
        if budget <= 0:
            break
        take = min(length, budget)
        if take <= 512:
            break
        regions.append((f"section:{name}", off, take, False))
        budget -= take
    # ---- middle streaming pass ------------------------------------------
    divisor = max(1, int(limits["coarse_start"]))
    chunk = max(1 << 20, int(limits["coarse_chunk"]))
    coarse_budget = int(limits["coarse_total"])
    position = max(head, size // divisor)
    end_limit = max(position, size - tail)
    while position < end_limit and coarse_budget > 0:
        take = min(chunk, end_limit - position, coarse_budget)
        if take <= 1024:
            break
        regions.append((f"middle@{position // (1 << 20)}M", position, take,
                        True))
        position += take
        coarse_budget -= take
    return regions


def _raw_hits(rep: Report,
              profile: str = DEFAULT_PROFILE) -> Dict[int, List[Dict[str, Any]]]:
    """Anchor windows found by the bounded raw scan, keyed by fingerprint.

    ``bytes.find`` is an order of magnitude faster here than a 40+ alternative
    regex, so each region is lowercased once and a small hint tier locates
    candidate windows; only those small windows run the real anchor regexes.
    The middle-of-file pass uses an even smaller hint tier and stops as soon as
    enough components were seen, keeping a fast scan on a 500 MiB object to
    well under a second.
    """
    hits: Dict[int, List[Dict[str, Any]]] = {}
    regions = _regions(rep, profile)
    if not regions or not _HINTS:
        return hits
    limits = _scan_profile(profile)
    min_components = int(limits.get("coarse_min_components", 999))
    total = 0
    for label, offset, length, coarse in regions:
        data = _read_region(rep.path, offset, length)
        if not data:
            continue
        lowered = data.lower()
        hints = _HINTS_COARSE if coarse else _HINTS
        for fp_index, hint in hints:
            if not hint:
                continue
            fp = _FINGERPRINTS[fp_index]
            start = 0
            examined = 0
            while examined < HINT_SCAN_CAP:
                index = lowered.find(hint, start)
                if index < 0:
                    break
                examined += 1
                start = index + 1
                window_start = max(0, index - WINDOW_BEFORE)
                window_end = min(len(data), index + len(hint) + WINDOW_AFTER)
                window = data[window_start:window_end]
                strong_rx, weak_rx = _anchor_res(fp_index)
                strong = any(rx.search(window) for rx in strong_rx)
                if not strong and not any(rx.search(window) for rx in weak_rx):
                    continue  # hint was only a substring of a larger token
                bucket = hits.get(fp_index)
                if bucket is None:
                    bucket = hits[fp_index] = []
                entry = {"source": f"scan:{label}", "text": window,
                         "strong": strong}
                version, version_strong = _best_version(fp, [window])
                if version and version_strong:
                    # a version-bearing occurrence wins over earlier banners
                    bucket.insert(0, entry)
                    total += 1
                    break
                if len(bucket) < HIT_CAP:
                    bucket.append(entry)
                    total += 1
                    if total >= MAX_TOTAL_HITS:
                        return hits
        if coarse and len(hits) >= min_components:
            # enough evidence for the cheap profile: stop streaming the middle
            break
    return hits


# ---------------------------------------------------------------------------
# detection
# ---------------------------------------------------------------------------
def _evidence_hits(rep: Report) -> Dict[int, List[Dict[str, Any]]]:
    """Anchor hits in the strings/symbols/metadata already on the report."""
    evidence = _evidence_strings(rep)
    if not evidence:
        return {}
    hits: Dict[int, List[Dict[str, Any]]] = {}
    for source, raw in evidence:
        lowered = raw.lower()
        candidates = {fp_index for fp_index, hint in _EVIDENCE_HINTS
                      if hint in lowered}
        for fp_index in candidates:
            strong_rx, weak_rx = _anchor_res(fp_index)
            strong = any(rx.search(raw) for rx in strong_rx)
            if not strong and not any(rx.search(raw) for rx in weak_rx):
                continue
            bucket = hits.get(fp_index)
            if bucket is None:
                bucket = hits[fp_index] = []
            if len(bucket) >= HIT_CAP:
                continue
            bucket.append({"source": source, "text": raw, "strong": strong})
    return hits


def _clean(value: str, limit: int = EVIDENCE_LEN) -> str:
    text = " ".join(value.split())
    return text[:limit]


_PRINTABLE = re.compile(rb"[\x20-\x7e\t]{4,}")


def _evidence_snippet(window: bytes, fp_index: int) -> str:
    """Printable run around the anchor match inside a raw evidence window."""
    strong_rx, weak_rx = _anchor_res(fp_index)
    for rx in list(strong_rx) + list(weak_rx):
        match = rx.search(window)
        if not match:
            continue
        start, end = match.start(), match.end()
        while start > 0 and 0x20 <= window[start - 1] <= 0x7e:
            start -= 1
        while end < len(window) and 0x20 <= window[end] <= 0x7e:
            end += 1
        text = window[start:end].decode("latin-1", "replace")
        cleaned = _clean(text)
        if cleaned:
            return cleaned
    runs = _PRINTABLE.findall(window)
    if runs:
        return _clean(max(runs, key=len).decode("latin-1", "replace"))
    return _clean(window.decode("latin-1", "replace"))


def _best_version(fp: Dict[str, Any],
                  texts: Sequence[bytes]) -> Tuple[str, bool]:
    """Return (version, strong?) - first ordered version pattern that matches."""
    for pattern, strong, fix in fp["versions"]:
        for raw in texts[:96]:
            match = pattern.search(raw)
            if not match:
                continue
            try:
                version = fix(match) if fix is not None else match.group(1)
            except (IndexError, TypeError, ValueError):
                continue
            if not version:
                continue
            value = version.decode("latin-1", "replace").strip()
            if value and len(value) <= 40:
                return value, strong
    return "", False


def _detect(rep: Report,
            profile: str = DEFAULT_PROFILE) -> List[Dict[str, Any]]:
    evidence = _evidence_hits(rep)
    raw = _raw_hits(rep, profile)
    entries: List[Dict[str, Any]] = []
    for fp_index, fp in enumerate(_FINGERPRINTS):
        ev_hits = evidence.get(fp_index) or []
        raw_hits = raw.get(fp_index) or []
        strong_hits = [h for h in ev_hits if h["strong"]] + \
                      [h for h in raw_hits if h["strong"]]
        weak_hits = [h for h in ev_hits if not h["strong"]] + \
                    [h for h in raw_hits if not h["strong"]]
        if not strong_hits and len(weak_hits) < int(fp["min_weak"]):
            continue
        texts: List[bytes] = []
        for hit in strong_hits[:32] + weak_hits[:16]:
            texts.append(hit["text"])
        version, version_strong = _best_version(fp, texts)
        if version and version_strong:
            confidence = "high"
        elif strong_hits:
            confidence = "medium"
        else:
            confidence = "low"
        first = (strong_hits or weak_hits)[0]
        snippet = _evidence_snippet(first["text"], fp_index)
        entries.append({
            "name": fp["name"],
            "version": version,
            "confidence": confidence,
            "evidence": snippet,
            "source": first["source"],
            "_order": fp_index,
        })
    return entries


_SEMVER = re.compile(r"\d+(?:\.\d+){1,3}")


def _container_components(rep: Report) -> List[Dict[str, Any]]:
    """Components declared by container metadata (Electron runtime in asar)."""
    entries: List[Dict[str, Any]] = []
    asar = (rep.tool_results or {}).get("asar")
    if isinstance(asar, dict):
        electron = str(asar.get("electron_version") or "").strip()
        version = _SEMVER.search(electron)
        if version:
            entries.append({
                "name": "Electron",
                "version": version.group(0),
                "confidence": "high",
                "evidence": _clean(f"app.asar package.json electron "
                                   f"{electron}"),
                "source": "tool_results:asar",
                "_order": 9_000,
            })
    return entries


def _aggregate(rep: Report) -> List[Dict[str, Any]]:
    """Components reported by already-analysed children of a container."""
    entries: List[Dict[str, Any]] = []
    if not rep.children:
        return entries
    if (rep.format or "") in NO_AGGREGATE_FORMATS:
        return entries
    seen_children = 0
    for child in rep.children:
        if seen_children >= 24:
            break
        seen_children += 1
        block = (getattr(child, "tool_results", {}) or {}).get("components")
        if not isinstance(block, dict):
            continue
        items = block.get("components") or []
        if not isinstance(items, list):
            continue
        child_name = os.path.basename(getattr(child, "path", "") or "child")
        for item in items[:MAX_CHILD_COMPONENTS]:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "")
            if not name:
                continue
            entries.append({
                "name": name,
                "version": str(item.get("version") or ""),
                "confidence": str(item.get("confidence") or "low"),
                "evidence": _clean(f"child {child_name}: "
                                   + str(item.get("evidence") or "")),
                "source": f"child:{child_name}",
                "_order": 10_000 + len(_FINGERPRINTS),
            })
    return entries


_CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}


def _merge(entries: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    merged: Dict[Tuple[str, str], Dict[str, Any]] = {}
    order: List[Tuple[str, str]] = []
    for entry in entries:
        name = str(entry.get("name") or "").strip()
        if not name:
            continue
        version = str(entry.get("version") or "").strip()
        key = (name.lower(), version)
        current = merged.get(key)
        if current is None:
            merged[key] = dict(entry)
            order.append(key)
            continue
        if _CONFIDENCE_RANK.get(entry.get("confidence", ""), 0) > \
                _CONFIDENCE_RANK.get(current.get("confidence", ""), 0):
            current["confidence"] = entry["confidence"]
        if entry.get("source") not in current.get("source", ""):
            current["source"] = (current.get("source", "") + "," +
                                 entry.get("source", "")).strip(",")
    result = []
    for key in order:
        entry = merged[key]
        entry.pop("_order", None)
        result.append(entry)
    result.sort(key=lambda item: (item["name"].lower(), item["version"]))
    return result[:MAX_COMPONENTS]


def _by_name(components: Sequence[Dict[str, Any]]) -> Dict[str, List[str]]:
    by_name: Dict[str, List[str]] = {}
    for item in components:
        versions = by_name.setdefault(item["name"], [])
        version = item.get("version") or ""
        if version and version not in versions:
            versions.append(version)
    return {name: by_name[name] for name in sorted(by_name)}


# ---------------------------------------------------------------------------
# backend
# ---------------------------------------------------------------------------
class ComponentsBackend(Backend):
    name = "components"
    stage = STAGE_ANALYSIS
    priority = 18
    description = ("third-party component / SBOM fingerprinting: OpenSSL, zlib, "
                   "FFmpeg, Qt, Chromium, Electron, Go, Rust, glibc, ...")

    def supports(self, rep: Report) -> bool:
        if os.path.isdir(rep.path):
            return False
        if rep.format in CODE_FORMATS:
            return True
        if (rep.format or "") in NO_AGGREGATE_FORMATS:
            return False
        # container report (installer / APK / asar / ...): only useful when the
        # container stage already analysed children we can aggregate.
        return bool(rep.children)

    def apply(self, rep: Report, ctx: Context) -> None:
        try:
            entries = self._components(rep, ctx)
        except Exception as exc:  # never break the pipeline
            rep.error(self.name, f"{type(exc).__name__}: {exc}")
            return
        components = _merge(entries)
        result = {
            "components": components,
            "count": len(components),
            "by_name": _by_name(components),
        }
        rep.tool_results["components"] = result
        if components:
            summary = ", ".join(
                item["name"] + (f" {item['version']}" if item["version"] else "")
                for item in components[:8])
            rep.add_finding(
                "info",
                f"{len(components)} third-party components",
                f"{len(components)} components: {summary}"
                + (" ..." if len(components) > 8 else ""),
                self.name)

    def _components(self, rep: Report,
                    ctx: Context) -> List[Dict[str, Any]]:
        entries: List[Dict[str, Any]] = []
        if rep.format in CODE_FORMATS:
            profile = getattr(ctx.opts, "profile", DEFAULT_PROFILE) \
                or DEFAULT_PROFILE
            entries.extend(_detect(rep, profile))
        entries.extend(_container_components(rep))
        entries.extend(_aggregate(rep))
        return entries


BACKENDS = [ComponentsBackend]
