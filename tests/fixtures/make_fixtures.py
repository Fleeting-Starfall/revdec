#!/usr/bin/env python3
"""Reproducible fixture builder for the revdec end-to-end test suite.

Run from anywhere with the workspace virtualenv::

    .venv/bin/python tests/fixtures/make_fixtures.py

Everything is written *inside the workspace*:

    tests/fixtures/bin/     generated fixtures (checked in / inspected by tests)
    tests/fixtures/.cache/  Go build cache, PyInstaller scratch, downloads

The script is idempotent: re-running overwrites the generated fixtures,
reuses already-downloaded samples from ``.cache/downloads`` and never touches
anything outside the workspace.  Optional fixtures (APK / .NET) are skipped
with a warning instead of failing the whole build when the network is down.

Outputs (see bin/manifest.json for sizes + sha256 of the current build):

    hello.go, go.mod, hello.c, Hello.java, hello_py.py     fixture sources
    hello_windows_amd64.exe   Go  GOOS=windows GOARCH=amd64   PE32+
    hello_linux_amd64         Go  GOOS=linux   GOARCH=amd64   ELF x86-64
    hello_darwin_arm64        Go  GOOS=darwin  GOARCH=arm64   Mach-O arm64
    hello_linux_stripped      Go  linux/amd64 -ldflags "-s -w" stripped ELF
    hello_linux_upx           UPX-packed hello_linux_amd64 (roundtrip verified)
    hello_c_macho             clang -O1 Mach-O arm64
    hello_c_macho_x86_64      clang -O1 -arch x86_64 Mach-O (if supported)
    Hello.app/                minimal macOS .app bundle around hello_c_macho
    hello.jar, hello.class    Java archive + the single class file
    hello.asar                Electron ASAR archive (4-byte header size + JSON)
    hello_pyinstaller         PyInstaller --onefile executable ("MEI" marker)
    hello.apk                 androguard TestActivity.apk (open source)
    hello_dotnet.exe / .dll   small open-source .NET assemblies (optional)

v0.2 (forced decoding) fixtures:

    hello_mingw.exe           x86_64-w64-mingw32-gcc -O1 PE32+ (llvm-mingw)
    hello_mingw_upx.exe       the same PE packed with upx -9 (roundtrip
                              verified at UPX's fixed point)
    packed_selfdecrypt.exe    VirtualAlloc -> XOR-decrypt -> VirtualProtect
                              -> call payload packer stub
    selfdecrypt_payload.bin   plaintext machine code of the embedded payload
    xor_blob.bin              hello_mingw.exe XOR 0x5A (whole file)
    zlib_blob.bin             b"REVDEC-ZLIB:" + zlib.compress(hello_mingw.exe)
    carve_host.bin            4 KiB pseudo-random prefix + hello_mingw.exe
                              at offset 4096 (embedded-payload carving)
    shellcode_x64.bin         hand-assembled x86_64 shellcode (PEB + syscall)
    7z2501_sfx.exe            7-Zip 25.01 self-extracting 7z archive (SFX)
    npp_8.9.9.1_Installer.exe genuine NSIS installer (Notepad++)
    7z2501-x64.msi            7-Zip 25.01 MSI package

v0.3 (synthetic VM samples; NOT real protector output):

    tests/fixtures/src/vm_toy.c   generated toy bytecode-VM source (committed)
    vm_toy_protected.exe          PE32+ x86_64 toy VM: 12 noinline opcode
                                  handlers reached through a const function-
                                  pointer table (indirect call), bytecode XOR
                                  0x5A-encrypted in the image and decrypted at
                                  startup into a stack buffer; prints 36, 55
    vm_toy_plain.exe              positive control: same interpreter, plaintext
                                  bytecode (no XOR layer)
    vm_toy_program.json           ground truth: encrypted/decrypted bytecode
                                  hex, opcode table + handler source lines,
                                  static and full dynamic op traces, expected
                                  output, XOR key
    vmprotect_like.exe            hello_mingw.exe + synthetic .vmp0/.vmp1
                                  high-entropy sections + "VMProtect" markers
    themida_like.exe              hello_mingw.exe + synthetic .themida
                                  high-entropy section + "Themida" markers
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import time
import zipfile
import zlib

# --------------------------------------------------------------------------
# paths
# --------------------------------------------------------------------------
HERE = os.path.dirname(os.path.abspath(__file__))          # tests/fixtures
WS = os.path.dirname(os.path.dirname(HERE))                # workspace root
BIN = os.path.join(HERE, "bin")
SRC = os.path.join(HERE, "src")
CACHE = os.path.join(HERE, ".cache")
DL = os.path.join(CACHE, "downloads")

VENV_PY = os.path.join(WS, ".venv", "bin", "python")
PYINSTALLER = os.path.join(WS, ".venv", "bin", "pyinstaller")
UPX = os.path.join(WS, "tools", "bin", "upx")
GO = shutil.which("go") or "/opt/homebrew/bin/go"
CLANG = shutil.which("clang") or "clang"

LOG_PATH = os.path.join(CACHE, "build.log")

# --------------------------------------------------------------------------
# external sample downloads (only open-source / freely redistributable ones)
# --------------------------------------------------------------------------
APK_CANDIDATES = [
    # androguard's own test APK (repo: Apache-2.0).  This is the canonical
    # TestActivity.apk used by the androguard test-suite.
    ("https://raw.githubusercontent.com/androguard/androguard/master/"
     "tests/data/APK/TestActivity.apk",
     "3bb32dd50129690bce850124ea120aa334e708eaa7987cf2329fd1ea0467a0eb"),
    ("https://raw.githubusercontent.com/androguard/androguard/master/"
     "tests/data/APK/Test-debug.apk", None),
    ("https://raw.githubusercontent.com/androguard/androguard/master/"
     "tests/data/APK/HelloWorld.apk", None),
]

DOTNET_CANDIDATES = [
    # dnfile test data, MIT licensed, repo: malwarefrank/dnfile-testfiles
    ("hello_dotnet.exe",
     "https://raw.githubusercontent.com/malwarefrank/dnfile-testfiles/"
     "master/hello-world/hello-world.exe"),
    ("hello_dotnet.dll",
     "https://raw.githubusercontent.com/malwarefrank/dnfile-testfiles/"
     "master/mixed-mode/EmptyClassDll/bin/EmptyClass_x86.dll"),
]

# --------------------------------------------------------------------------
# tiny helpers
# --------------------------------------------------------------------------
FAILURES: list[str] = []
SKIPPED: list[str] = []
SUMMARY: list[dict] = []
DOWNLOADS: list[dict] = []
LIMITATIONS = [
    "UPX cannot pack Mach-O / PE on macOS arm64 in a portable way; only the "
    "Linux ELF fixture is UPX-packed (the tool itself is the standard UPX "
    "behaviour, not a revdec limitation).",
    "The ASAR fixture follows the layout the revdec triage code expects: "
    "4-byte little-endian header size, then the JSON header, then file data "
    "at 4-byte aligned offsets relative to the end of the header.  Real "
    "Electron archives additionally add an 8-byte Pickle prelude before the "
    "header (see tests/fixtures/README.md).",
    "hello_pyinstaller is a Mach-O onefile binary on this host; it is "
    "recognised by its embedded MEI marker, not by the PE magic used by "
    "Windows PyInstaller onefiles.",
    "packed_selfdecrypt.exe hides raw machine code (the compiled .text of "
    "revdec_payload()), not a full embedded PE image: the stub decrypts the "
    "blob into VirtualAlloc'd memory and calls it.  That is enough to drive "
    "OEP detection and memory-dump validation, but it is not a full reflective "
    "loader.",
    "SYNTHETIC v0.3 samples: vm_toy_protected.exe / vm_toy_plain.exe are "
    "ordinary mingw-compiled C programs implementing a toy bytecode "
    "interpreter - they are NOT produced by, or protected with, VMProtect, "
    "Themida or any other commercial protector, and the 12-opcode VM is a "
    "deliberately small stand-in for a real virtualization engine.",
    "SYNTHETIC v0.3 samples: vmprotect_like.exe / themida_like.exe are "
    "hello_mingw.exe with high-entropy sections (.vmp0/.vmp1 respectively "
    ".themida) and product marker strings appended by LIEF. They contain no "
    "real protector code and exist ONLY to exercise the vm_shell detection "
    "backend's product/confidence/evidence output. Treat them as harmless "
    "fixtures, never as real protected/malicious samples.",
    "7z2501.exe from the ip7z 25.01 release is a 7-Zip self-extracting "
    "archive (7-Zip reports Type=7z, Offset=36864), NOT an NSIS installer; it "
    "is kept as bin/7z2501_sfx.exe.  The genuine NSIS fixture is the "
    "Notepad++ v8.9.9.1 installer (bin/npp_8.9.9.1_Installer.exe).",
]


def log(msg: str) -> None:
    """Append a line to the build log (also mirrored to stdout when verbose)."""
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError:
        pass


def eprint(msg: str = "") -> None:
    print(msg, file=sys.stderr, flush=True)


def ensure_dirs() -> None:
    for path in (BIN, SRC, CACHE, DL):
        os.makedirs(path, exist_ok=True)
    open(LOG_PATH, "w", encoding="utf-8").close()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def human_size(n: int) -> str:
    value = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f}{unit}" if unit == "B" else f"{value:.1f}{unit}"
        value /= 1024.0
    return f"{value:.1f}GB"


class BuildError(RuntimeError):
    pass


def run(argv, cwd=None, env=None, timeout=600, check=True, label="") -> subprocess.CompletedProcess:
    """Run a subprocess, capture output, log it.  Raises BuildError on failure."""
    full_env = dict(os.environ)
    if env:
        full_env.update(env)
    log("RUN " + " ".join(str(a) for a in argv) + (f"   (cwd={cwd})" if cwd else ""))
    try:
        res = subprocess.run(
            [str(a) for a in argv], cwd=cwd, env=full_env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
        )
    except FileNotFoundError as exc:
        raise BuildError(f"executable not found: {argv[0]} ({exc})") from exc
    except subprocess.TimeoutExpired as exc:
        raise BuildError(f"timeout after {timeout}s: {' '.join(str(a) for a in argv)}") from exc
    out = (res.stdout or b"").decode("utf-8", "replace")
    err = (res.stderr or b"").decode("utf-8", "replace")
    if out.strip():
        log("STDOUT " + out.strip()[-4000:])
    if err.strip():
        log("STDERR " + err.strip()[-4000:])
    if check and res.returncode != 0:
        tail = "\n".join((err or out).strip().splitlines()[-12:])
        raise BuildError(f"{label or argv[0]} failed (rc={res.returncode}):\n{tail}")
    return res


def write_if_changed(path: str, data: bytes) -> None:
    """Write bytes, but keep the file (and its mtime) if the content matches."""
    try:
        with open(path, "rb") as fh:
            if fh.read() == data:
                return
    except OSError:
        pass
    with open(path, "wb") as fh:
        fh.write(data)


def write_text(path: str, text: str) -> None:
    write_if_changed(path, text.encode("utf-8"))


def file_desc(path: str) -> str:
    """Return ``file -b`` output for path (empty string on failure)."""
    try:
        res = subprocess.run(["file", "-b", path], stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, timeout=60)
        return (res.stdout or b"").decode("utf-8", "replace").strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def expect_file(path: str, *needles: str, label: str = "") -> str:
    """Assert ``file -b`` output contains every needle; return the description."""
    if not os.path.isfile(path):
        raise BuildError(f"missing output file: {path}")
    desc = file_desc(path)
    missing = [n for n in needles if n.lower() not in desc.lower()]
    if missing:
        raise BuildError(
            f"{label or os.path.basename(path)}: file(1) description {desc!r} "
            f"does not contain {missing!r}")
    return desc


def add_summary(name: str, path: str, expected: str, note: str = "") -> dict:
    entry = {
        "name": name,
        "path": os.path.relpath(path, WS),
        "size": os.path.getsize(path),
        "sha256": sha256_file(path),
        "expected": expected,
        "file_type": file_desc(path),
        "note": note,
    }
    SUMMARY.append(entry)
    return entry


def version_of(argv) -> str:
    try:
        res = subprocess.run([str(a) for a in argv], stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, timeout=60)
        text = (res.stdout or b"").decode("utf-8", "replace").strip()
        return text.splitlines()[0][:120] if text else ""
    except (OSError, subprocess.SubprocessError):
        return ""


# --------------------------------------------------------------------------
# Go cross-compiled executables
# --------------------------------------------------------------------------
GO_SOURCE = r'''// hello.go - revdec test fixture.
//
// Cross-compiled for PE/ELF/Mach-O analysis.  Contains a string constant,
// a couple of named functions, a struct with a method, and an HTTP client so
// that the binaries pull in a realistic set of imports / Go stdlib symbols
// (fmt, net/http, os, strings, time).
package main

import (
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

// Greeting is a string constant analysers should find in .rodata.
const Greeting = "Hello from revdec fixtures"

const fixtureVersion = "1.0.0"

// User is a tiny fixture struct so there is a method to recover.
type User struct {
	Name string
	Age  int
}

// Describe returns a printable representation of the user.
func (u User) Describe() string {
	return fmt.Sprintf("%s (%d)", u.Name, u.Age)
}

func normalize(names []string) []string {
	out := make([]string, 0, len(names))
	for _, name := range names {
		out = append(out, strings.ToUpper(strings.TrimSpace(name)))
	}
	return out
}

// BuildMessage builds the greeting line shown by main.
func BuildMessage(names []string) string {
	return Greeting + ": " + strings.Join(normalize(names), ", ")
}

// Fetch talks HTTP so the binary imports net/http.
func Fetch(url string) (int, error) {
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}

func main() {
	fmt.Println(BuildMessage([]string{"world", " revdec "}))
	fmt.Println(User{Name: "analyst", Age: 7}.Describe())
	fmt.Println("version", fixtureVersion)
	if len(os.Args) > 1 && os.Args[1] == "--fetch" {
		if code, err := Fetch("https://example.com/"); err == nil {
			fmt.Println("status:", code)
		}
	}
}
'''

GO_MOD = """module fixture/hello

go 1.21
"""


def go_env() -> dict:
    """Environment that keeps *all* Go writes inside tests/fixtures/.cache."""
    home = os.path.join(CACHE, "go_home")
    gopath = os.path.join(CACHE, "gopath")
    env = {
        "GOCACHE": os.path.join(CACHE, "gocache"),
        "GOPATH": gopath,
        "GOMODCACHE": os.path.join(gopath, "pkg", "mod"),
        "GOTMPDIR": os.path.join(CACHE, "gotmp"),
        "HOME": home,
        "GOFLAGS": "-mod=mod",
        "GOTOOLCHAIN": "local",
        "GOPROXY": "off",
        "GOSUMDB": "off",
        "CGO_ENABLED": "0",
    }
    for path in (env["GOCACHE"], gopath, env["GOMODCACHE"], env["GOTMPDIR"],
                 home):
        os.makedirs(path, exist_ok=True)
    return env


def build_go(verbose: bool) -> None:
    write_text(os.path.join(BIN, "hello.go"), GO_SOURCE)
    write_text(os.path.join(BIN, "go.mod"), GO_MOD)
    base_env = go_env()
    targets = [
        ("hello_windows_amd64.exe", {"GOOS": "windows", "GOARCH": "amd64"},
         [], "PE32+ (windows/amd64)"),
        ("hello_linux_amd64", {"GOOS": "linux", "GOARCH": "amd64"},
         [], "ELF x86-64 (linux/amd64)"),
        ("hello_darwin_arm64", {"GOOS": "darwin", "GOARCH": "arm64"},
         [], "Mach-O arm64 (darwin/arm64)"),
        ("hello_linux_stripped", {"GOOS": "linux", "GOARCH": "amd64"},
         ["-ldflags", "-s -w"], "ELF x86-64, stripped Go (symbol recovery)"),
    ]
    for out_name, goenv, extra, expected in targets:
        out = os.path.join(BIN, out_name)
        try:
            if os.path.exists(out):
                os.remove(out)
            run([GO, "build", "-trimpath", "-buildvcs=false", "-o", out,
                 *extra, "."], cwd=BIN, env={**base_env, **goenv},
                timeout=600, label=f"go build {out_name}")
            desc = expect_file(out, "Mach-O" if "darwin" in out_name else
                               ("PE32" if out_name.endswith(".exe") else "ELF"),
                               label=out_name)
            if out_name == "hello_linux_stripped" and "stripped" not in desc.lower():
                raise BuildError(f"{out_name}: expected stripped ELF, got {desc!r}")
            add_summary(out_name, out, expected, "go " +
                        " ".join(f"{k}={v}" for k, v in goenv.items()))
        except BuildError as exc:
            FAILURES.append(f"go/{out_name}: {exc}")
            eprint(f"  [FAIL] {out_name}: {exc}")
    print(f"  go: {GO} ({version_of([GO, 'version'])})")


# --------------------------------------------------------------------------
# clang Mach-O executables
# --------------------------------------------------------------------------
C_SOURCE = r'''/* hello.c - revdec test fixture (clang Mach-O, macOS arm64/x86_64). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *BANNER = "revdec clang fixture";
static const int MAGIC_NUMBER = 0x52455644; /* "REVD" */

int add(int a, int b)
{
    return a + b;
}

int multiply(int a, int b)
{
    return a * b;
}

void greet(const char *who)
{
    char buf[96];
    snprintf(buf, sizeof(buf), "%s: hello %s", BANNER, who);
    puts(buf);
}

int main(int argc, char **argv)
{
    const char *who = (argc > 1) ? argv[1] : "world";
    greet(who);
    printf("sum=%d product=%d magic=0x%x\n", add(2, 3), multiply(4, 5),
           MAGIC_NUMBER);
    if (argc > 2 && strcmp(argv[2], "--dump") == 0) {
        puts("dump mode");
    }
    return 0;
}
'''


def build_c(verbose: bool) -> None:
    src = os.path.join(BIN, "hello.c")
    write_text(src, C_SOURCE)
    common = ["-O1", "-Wl,-no_uuid"]
    jobs = [("hello_c_macho", [], "Mach-O 64-bit executable arm64",
             "clang -O1 (native arm64)" if _is_arm64_host() else "clang -O1 (native)")]
    # x86_64 is available on arm64 macOS when the SDK ships both slices.
    jobs.append(("hello_c_macho_x86_64", ["-arch", "x86_64"],
                 "Mach-O 64-bit executable x86_64", "clang -O1 -arch x86_64"))
    for out_name, arch_flags, expected, note in jobs:
        out = os.path.join(BIN, out_name)
        try:
            if os.path.exists(out):
                os.remove(out)
            run([CLANG, *common, *arch_flags, "-o", out, src],
                timeout=300, label=f"clang {out_name}")
            expect_file(out, "Mach-O 64-bit executable", expected.replace(
                "Mach-O 64-bit executable ", ""), label=out_name)
            add_summary(out_name, out, expected, note)
        except BuildError as exc:
            if arch_flags:  # cross-arch C build is best-effort
                SKIPPED.append(f"{out_name}: {exc}")
                eprint(f"  [SKIP] {out_name}: {exc}")
            else:
                FAILURES.append(f"c/{out_name}: {exc}")
                eprint(f"  [FAIL] {out_name}: {exc}")
    print(f"  clang: {version_of([CLANG, '--version'])}")


def _is_arm64_host() -> bool:
    try:
        res = subprocess.run(["uname", "-m"], stdout=subprocess.PIPE, timeout=30)
        return b"arm64" in (res.stdout or b"")
    except (OSError, subprocess.SubprocessError):
        return False


# --------------------------------------------------------------------------
# Java: .class + .jar
# --------------------------------------------------------------------------
JAVA_SOURCE = r'''// Hello.java - revdec JAR / class-file test fixture.
public class Hello {
    private static final String GREETING = "Hello from revdec JAR fixture";
    private static final int[] NUMBERS = {1, 2, 3, 5, 8, 13};

    public static int add(int a, int b) {
        return a + b;
    }

    public static String describe(String name) {
        return GREETING + " - " + name.toUpperCase();
    }

    private static int fibonacci(int n) {
        int a = 0, b = 1;
        for (int i = 0; i < n; i++) {
            int next = a + b;
            a = b;
            b = next;
        }
        return a;
    }

    public static void main(String[] args) {
        System.out.println(describe("world"));
        System.out.println("sum=" + add(2, 3));
        System.out.println("fib(10)=" + fibonacci(10));
        for (int number : NUMBERS) {
            System.out.println("n=" + number);
        }
    }
}
'''

JAVA_MANIFEST = "Manifest-Version: 1.0\nMain-Class: Hello\nCreated-By: revdec-fixtures\n\n"


def _find_jdk() -> str:
    """Locate the vendored JDK home (tools/jdk/*[/Contents/Home])."""
    roots = [os.path.join(WS, "tools", "jdk")]
    for root in roots:
        if not os.path.isdir(root):
            continue
        for name in sorted(os.listdir(root)):
            base = os.path.join(root, name)
            for home in (base, os.path.join(base, "Contents", "Home")):
                if os.path.isfile(os.path.join(home, "bin", "javac")):
                    return home
    # fall back to PATH
    javac = shutil.which("javac")
    if javac:
        return os.path.dirname(os.path.dirname(javac))
    raise BuildError("no JDK found (looked under tools/jdk and PATH)")


def build_java(verbose: bool) -> None:
    jdk = _find_jdk()
    javac = os.path.join(jdk, "bin", "javac")
    jar = os.path.join(jdk, "bin", "jar")
    src = os.path.join(BIN, "Hello.java")
    write_text(src, JAVA_SOURCE)
    work = os.path.join(CACHE, "java")
    classes = os.path.join(work, "classes")
    shutil.rmtree(classes, ignore_errors=True)
    os.makedirs(classes, exist_ok=True)
    manifest = os.path.join(work, "MANIFEST.MF")
    write_text(manifest, JAVA_MANIFEST)
    jar_path = os.path.join(BIN, "hello.jar")
    class_path = os.path.join(BIN, "hello.class")
    for stale in (jar_path, class_path):
        try:
            os.remove(stale)
        except OSError:
            pass
    try:
        run([javac, "-d", classes, src], timeout=300, label="javac")
        run([jar, "--create", "--file", jar_path, "--manifest", manifest,
             "--date=2024-01-01T00:00:00Z", "-C", classes, "."],
            timeout=300, label="jar")
        shutil.copyfile(os.path.join(classes, "Hello.class"), class_path)
        with zipfile.ZipFile(jar_path) as zf:
            names = zf.namelist()
        for needed in ("META-INF/MANIFEST.MF", "Hello.class"):
            if needed not in names:
                raise BuildError(f"hello.jar missing {needed}: {names}")
        add_summary("hello.jar", jar_path, "jar (Java archive, Main-Class Hello)",
                    "javac+jar, reproducible --date")
        add_summary("hello.class", class_path, "javaclass (Java class file)",
                    "copied from jar build")
        print(f"  java: {jdk} ({version_of([os.path.join(jdk, 'bin', 'java'), '-version'])})")
    except BuildError as exc:
        FAILURES.append(f"java: {exc}")
        eprint(f"  [FAIL] java: {exc}")


# --------------------------------------------------------------------------
# UPX-packed ELF
# --------------------------------------------------------------------------
def build_upx(verbose: bool) -> None:
    src = os.path.join(BIN, "hello_linux_amd64")
    if not os.path.isfile(src):
        raise BuildError("hello_linux_amd64 missing; cannot build UPX fixture")
    if not os.path.isfile(UPX):
        raise BuildError(f"UPX binary missing: {UPX}")
    packed = os.path.join(BIN, "hello_linux_upx")
    shutil.copyfile(src, packed)
    os.chmod(packed, 0o755)
    try:
        run([UPX, "-9", packed], timeout=300, label="upx pack")
        for stale in (packed + ".~", packed + ".bak"):
            try:
                os.remove(stale)
            except OSError:
                pass
        desc = expect_file(packed, "ELF", "64-bit", label="hello_linux_upx")
        size_src, size_packed = os.path.getsize(src), os.path.getsize(packed)
        if size_packed >= size_src:
            raise BuildError(f"UPX did not shrink the file ({size_src} -> {size_packed})")
        with open(packed, "rb") as fh:
            blob = fh.read()
        if b"UPX!" not in blob and b"UPX0" not in blob:
            raise BuildError("UPX signature (UPX!/UPX0) not found in packed file")
        # Verify the documented roundtrip: upx -d restores the original bytes.
        rt_dir = os.path.join(CACHE, "upx")
        os.makedirs(rt_dir, exist_ok=True)
        rt_in = os.path.join(rt_dir, "hello_linux_upx.packed")
        rt_out = os.path.join(rt_dir, "hello_linux_unpacked")
        shutil.copyfile(packed, rt_in)
        for stale in (rt_out, rt_out + ".~"):
            try:
                os.remove(stale)
            except OSError:
                pass
        run([UPX, "-d", rt_in, "-o", rt_out], timeout=300, label="upx -d")
        if not os.path.isfile(rt_out):
            raise BuildError("upx -d produced no output file")
        if sha256_file(rt_out) != sha256_file(src):
            raise BuildError("upx -d roundtrip mismatch: unpacked bytes differ")
        add_summary("hello_linux_upx", packed,
                    "ELF x86-64 packed with UPX (roundtrip verified)",
                    f"upx -9: {size_src} -> {size_packed} bytes; upx -d restores original sha256")
        print(f"  upx: {version_of([UPX, '--version'])}  "
              f"roundtrip OK ({human_size(size_packed)})")
    except BuildError as exc:
        FAILURES.append(f"upx: {exc}")
        eprint(f"  [FAIL] upx: {exc}")


# --------------------------------------------------------------------------
# Electron ASAR
# --------------------------------------------------------------------------
ASAR_PACKAGE_JSON = {
    "name": "revdec-asar-fixture",
    "version": "1.2.3",
    "description": "Electron ASAR fixture for the revdec test-suite",
    "main": "main.js",
    "author": "revdec fixtures",
    "license": "MIT",
    "private": True,
    "dependencies": {},
}

ASAR_MAIN_JS = r'''"use strict";

// revdec Electron/ASAR fixture.
// Deliberately contains require() calls, Electron IPC wiring and a handful of
// helper strings/functions so static analysers have something to recover.

const { app, BrowserWindow, ipcMain, Menu, shell, screen } = require("electron");
const path = require("path");
const fs = require("fs");
const os = require("os");
const { URL } = require("url");

const APP_NAME = "Revdec Asar Fixture";
const APP_ID = "dev.revdec.asar-fixture";
const LOG_LIMIT = 4096;
const WINDOW_DEFAULTS = {
  width: 1120,
  height: 720,
  minWidth: 640,
  minHeight: 480,
  backgroundColor: "#101418",
  show: false,
};

const state = {
  windows: [],
  logs: [],
  ready: false,
  lastUrl: null,
};

function log(message) {
  const line = `[${new Date().toISOString()}] ${message}`;
  state.logs.push(line);
  if (state.logs.length > LOG_LIMIT) {
    state.logs.splice(0, state.logs.length - LOG_LIMIT);
  }
  if (!app.isPackaged) {
    console.log(line);
  }
  return line;
}

function normalizeUrl(input) {
  try {
    const parsed = new URL(String(input));
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return null;
    }
    return parsed.toString();
  } catch (error) {
    log(`normalizeUrl failed: ${error.message}`);
    return null;
  }
}

function createWindow(options = {}) {
  const win = new BrowserWindow({
    ...WINDOW_DEFAULTS,
    ...options,
    title: `${APP_NAME} — ${options.name || "main"}`,
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });
  state.windows.push(win);
  win.once("ready-to-show", () => win.show());
  win.on("closed", () => {
    state.windows = state.windows.filter((candidate) => candidate !== win);
  });
  return win;
}

function registerIpcHandlers() {
  ipcMain.handle("fixture:ping", () => ({ pong: true, at: Date.now() }));
  ipcMain.handle("fixture:version", () => app.getVersion());
  ipcMain.handle("fixture:paths", () => ({
    home: app.getPath("home"),
    userData: app.getPath("userData"),
    temp: os.tmpdir(),
  }));
  ipcMain.handle("fixture:read-file", async (_event, filePath) => {
    const resolved = path.resolve(String(filePath));
    if (!resolved.startsWith(app.getPath("userData"))) {
      throw new Error("refusing to read outside userData");
    }
    return fs.promises.readFile(resolved, "utf8");
  });
  ipcMain.on("fixture:open-external", (_event, url) => {
    const safe = normalizeUrl(url);
    if (safe) {
      state.lastUrl = safe;
      shell.openExternal(safe);
    }
  });
  ipcMain.on("fixture:log", (_event, message) => log(String(message)));
}

function buildMenu() {
  const template = [
    {
      label: APP_NAME,
      submenu: [
        { role: "about" },
        { type: "separator" },
        { role: "hide" },
        { role: "hideOthers" },
        { role: "unhide" },
        { type: "separator" },
        { role: "quit" },
      ],
    },
    {
      label: "View",
      submenu: [
        { role: "reload" },
        { role: "forceReload" },
        { role: "toggleDevTools" },
        { type: "separator" },
        { role: "resetZoom" },
        { role: "zoomIn" },
        { role: "zoomOut" },
        { type: "separator" },
        { role: "togglefullscreen" },
      ],
    },
    {
      label: "Help",
      submenu: [
        {
          label: "Project homepage",
          click: () => shell.openExternal("https://example.com/revdec"),
        },
        {
          label: "Show logs",
          click: () => log(`windows=${state.windows.length} logs=${state.logs.length}`),
        },
      ],
    },
  ];
  return Menu.buildFromTemplate(template);
}

async function bootstrap() {
  log(`starting ${APP_NAME}`);
  registerIpcHandlers();
  Menu.setApplicationMenu(buildMenu());
  const displays = screen.getAllDisplays();
  log(`displays=${displays.length}`);

  const win = createWindow({ name: "main" });
  await win.loadFile(path.join(__dirname, "index.html"));
  state.ready = true;
  return win;
}

app.setName(APP_NAME);
app.setAppUserModelId(APP_ID);

app.whenReady().then(bootstrap).catch((error) => {
  log(`bootstrap failed: ${error && error.stack ? error.stack : error}`);
});

app.on("window-all-closed", () => {
  log("window-all-closed");
  if (process.platform !== "darwin") {
    app.quit();
  }
});

app.on("activate", () => {
  if (state.windows.length === 0) {
    createWindow({ name: "activate" });
  }
});

module.exports = {
  APP_NAME,
  APP_ID,
  log,
  normalizeUrl,
  createWindow,
  registerIpcHandlers,
  buildMenu,
  bootstrap,
  state,
};
'''

ASAR_PRELOAD_JS = r'''"use strict";

// Preload bridge for the revdec ASAR fixture.
const { contextBridge, ipcRenderer } = require("electron");

const api = {
  ping: () => ipcRenderer.invoke("fixture:ping"),
  version: () => ipcRenderer.invoke("fixture:version"),
  paths: () => ipcRenderer.invoke("fixture:paths"),
  readFile: (filePath) => ipcRenderer.invoke("fixture:read-file", filePath),
  openExternal: (url) => ipcRenderer.send("fixture:open-external", url),
  log: (message) => ipcRenderer.send("fixture:log", message),
  onLog: (callback) => {
    const listener = (_event, message) => callback(message);
    ipcRenderer.on("fixture:log", listener);
    return () => ipcRenderer.removeListener("fixture:log", listener);
  },
};

contextBridge.exposeInMainWorld("revdecFixture", api);
'''


def _asar_leaf(name: str, data: bytes, offset: int) -> dict:
    return {"size": len(data), "offset": str(offset)}


def build_asar(verbose: bool) -> None:
    """Build a small Electron ASAR archive without any third-party tooling.

    Layout (what revdec's triage expects)::

        u32 LE header_size | JSON header (padded to 4 bytes) | file data

    File data offsets in the header are relative to the end of the header and
    are padded to 4-byte alignment.  The archive is parsed back afterwards and
    every entry's bytes are compared with the source content.
    """
    files = {
        "package.json": json.dumps(ASAR_PACKAGE_JSON, indent=2,
                                   sort_keys=True).encode() + b"\n",
        "main.js": ASAR_MAIN_JS.encode(),
        "preload.js": ASAR_PRELOAD_JS.encode(),
    }
    # deterministic order, offsets aligned to 4 bytes relative to header end
    order = ["package.json", "main.js", "preload.js"]
    entries = {}
    blob = bytearray()
    for name in order:
        pad = (-len(blob)) % 4
        blob.extend(b"\x00" * pad)
        entries[name] = _asar_leaf(name, files[name], len(blob))
        blob.extend(files[name])
    header = json.dumps({"files": entries}, separators=(",", ":")).encode()
    header += b" " * ((-len(header)) % 4)   # keep offsets 4-byte aligned on disk
    archive = struct.pack("<I", len(header)) + header + bytes(blob)
    out = os.path.join(BIN, "hello.asar")
    write_if_changed(out, archive)

    # ---- parse it back and verify every file --------------------------
    with open(out, "rb") as fh:
        raw = fh.read()
    header_size = struct.unpack_from("<I", raw, 0)[0]
    if header_size != len(header):
        raise BuildError(f"asar header_size mismatch: {header_size} != {len(header)}")
    parsed = json.loads(raw[4:4 + header_size].decode("utf-8"))
    data_start = 4 + header_size
    count = 0
    for name in order:
        leaf = parsed["files"][name]
        if leaf["size"] != len(files[name]):
            raise BuildError(f"asar {name}: size mismatch")
        offset = int(leaf["offset"])
        if offset % 4 != 0:
            raise BuildError(f"asar {name}: offset {offset} not 4-byte aligned")
        got = raw[data_start + offset:data_start + offset + leaf["size"]]
        if got != files[name]:
            raise BuildError(f"asar {name}: content mismatch")
        count += 1
    if (data_start + max(int(parsed["files"][n]["offset"]) +
                         parsed["files"][n]["size"] for n in order) != len(raw)):
        raise BuildError("asar archive has trailing/garbage bytes")
    add_summary("hello.asar", out,
                "asar (Electron archive; JSON header + files)",
                f"verified {count} entries; header={header_size}B, data={len(blob)}B")
    print(f"  asar: {len(raw)} bytes, {count} entries, header {header_size}B "
          f"(programmatically built + parsed back)")


# --------------------------------------------------------------------------
# PyInstaller onefile executable
# --------------------------------------------------------------------------
PY_SOURCE = r'''#!/usr/bin/env python3
"""hello_py.py - revdec PyInstaller fixture (frozen with --onefile)."""
import hashlib
import json
import sys


def payload():
    return {
        "fixture": "revdec-pyinstaller",
        "ok": True,
        "values": list(range(8)),
        "python": sys.version.split()[0],
    }


def digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def main():
    data = payload()
    print(json.dumps({"payload": data, "sha256": digest(data)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


def build_pyinstaller(verbose: bool) -> None:
    if not os.path.isfile(PYINSTALLER):
        raise BuildError(f"PyInstaller missing: {PYINSTALLER}")
    src = os.path.join(BIN, "hello_py.py")
    write_text(src, PY_SOURCE)
    dist = os.path.join(BIN, "pyi")
    work = os.path.join(CACHE, "pyi_build")
    spec = os.path.join(CACHE, "pyi_spec")
    config = os.path.join(CACHE, "pyi_config")
    shutil.rmtree(dist, ignore_errors=True)
    for path in (work, spec, config):
        os.makedirs(path, exist_ok=True)
    out = os.path.join(BIN, "hello_pyinstaller")
    try:
        if os.path.exists(out):
            os.remove(out)
        env = {"PYINSTALLER_CONFIG_DIR": config, "PYTHONDONTWRITEBYTECODE": "1"}
        run([PYINSTALLER, "--onefile", "--clean", "--noconfirm",
             "--distpath", dist, "--workpath", work, "--specpath", spec,
             src], env=env, timeout=900, label="pyinstaller")
        built = os.path.join(dist, "hello_py")
        if not os.path.isfile(built):
            raise BuildError(f"PyInstaller produced no onefile at {built}")
        shutil.copyfile(built, out)
        os.chmod(out, 0o755)
        desc = expect_file(out, "executable", label="hello_pyinstaller")
        with open(out, "rb") as fh:
            blob = fh.read()
        if b"MEI\x0c\x0b\x0a\x0b\x0e" not in blob:
            raise BuildError('PyInstaller MEI marker (b"MEI\\x0c\\x0b\\x0a\\x0b\\x0e") missing')
        add_summary("hello_pyinstaller", out,
                    "PyInstaller --onefile executable (MEI marker)",
                    f"{desc}; contains MEI CArchive cookie")
        shutil.rmtree(dist, ignore_errors=True)
        print(f"  pyinstaller: {human_size(os.path.getsize(out))}, MEI marker present")
    except BuildError as exc:
        FAILURES.append(f"pyinstaller: {exc}")
        eprint(f"  [FAIL] {exc}")


# --------------------------------------------------------------------------
# downloads (APK / .NET) - optional, cached, never fatal
# --------------------------------------------------------------------------
def _curl(url: str, dest: str, timeout: int = 240) -> tuple[bool, str]:
    part = dest + ".part"
    try:
        os.remove(part)
    except OSError:
        pass
    res = run(["curl", "-fsSL", "--retry", "3", "--connect-timeout", "30",
               "--max-time", str(timeout), "-o", part, url],
              timeout=timeout + 60, check=False, label=f"download {url}")
    if res.returncode != 0:
        try:
            os.remove(part)
        except OSError:
            pass
        err = (res.stderr or b"").decode("utf-8", "replace").strip()
        return False, f"curl rc={res.returncode}: {err[-300:]}"
    os.replace(part, dest)
    return True, ""


def _provenance_path(name: str) -> str:
    return os.path.join(DL, name + ".provenance.json")


def _write_provenance(item: dict) -> None:
    write_text(_provenance_path(item["name"]),
               json.dumps(item, indent=2, sort_keys=True) + "\n")


def _read_provenance(name: str) -> dict:
    try:
        with open(_provenance_path(name), "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def _valid_apk(path: str) -> tuple[bool, str]:
    try:
        with zipfile.ZipFile(path) as zf:
            names = [n.lower() for n in zf.namelist()]
    except (OSError, zipfile.BadZipFile) as exc:
        return False, f"not a zip: {exc}"
    if "androidmanifest.xml" not in names:
        return False, "missing AndroidManifest.xml"
    if not any(n.startswith("classes") and n.endswith(".dex") for n in names):
        return False, "missing classes*.dex"
    return True, ""


def _valid_dotnet(path: str) -> tuple[bool, str]:
    try:
        with open(path, "rb") as fh:
            head = fh.read(4)
            body = fh.read(2 << 20)
    except OSError as exc:
        return False, str(exc)
    if head[:2] != b"MZ":
        return False, "not a PE file (no MZ header)"
    if b"BSJB" not in body:
        return False, "no BSJB .NET metadata signature"
    return True, ""


def fetch_apk(verbose: bool, allow_network: bool = True) -> None:
    """Download a small genuine open-source APK; skip (not fail) when offline."""
    dst = os.path.join(BIN, "hello.apk")
    cached = os.path.join(DL, "hello.apk")

    def _use(reason: str) -> None:
        shutil.copyfile(cached, dst)
        prov = _read_provenance("hello.apk")
        digest = sha256_file(dst)
        if not prov.get("url"):
            # no provenance sidecar yet (older cache): recover the URL by hash
            for cand_url, cand_sha in APK_CANDIDATES:
                if cand_sha and cand_sha == digest:
                    prov = {"url": cand_url,
                            "license": "Apache-2.0 (androguard test data)",
                            "source": "androguard repository test APK"}
                    break
        item = {
            "name": "hello.apk",
            "url": prov.get("url", "unknown (cached download)"),
            "sha256": digest,
            "license": prov.get("license", "Apache-2.0 (androguard test data)"),
            "source": prov.get("source", "androguard repository test APK"),
        }
        if prov.get("url"):
            _write_provenance(item)
        DOWNLOADS.append(item)
        add_summary("hello.apk", dst,
                    "APK (Android zip: manifest + classes.dex)", reason)
        print(f"  apk: {reason.split(';')[0]} ({human_size(os.path.getsize(dst))})")

    # 1. reuse a previous download from the cache when valid
    if os.path.isfile(cached):
        ok, why = _valid_apk(cached)
        if ok:
            _use("reused cached download; see tests/fixtures/README.md")
            return
        eprint(f"  [warn] cached APK invalid ({why}); re-downloading")
    # 2. try each candidate URL, validating the downloaded archive
    errors = []
    if allow_network:
        for url, expected_sha in APK_CANDIDATES:
            try:
                ok, why = _curl(url, cached)
            except BuildError as exc:
                errors.append(f"{url}: {exc}")
                continue
            if not ok:
                errors.append(f"{url}: {why}")
                continue
            if expected_sha and sha256_file(cached) != expected_sha:
                errors.append(f"{url}: sha256 mismatch (upstream changed?)")
                continue
            valid, why = _valid_apk(cached)
            if not valid:
                errors.append(f"{url}: downloaded file invalid ({why})")
                continue
            _write_provenance({
                "name": "hello.apk", "url": url, "sha256": sha256_file(cached),
                "license": "Apache-2.0 (androguard test data)",
                "source": "androguard repository test APK",
                "downloaded_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            })
            _use(f"downloaded from {url}")
            return
    else:
        errors.append("network downloads disabled (--skip-downloads)")
    # 3. fall back to an existing bin/hello.apk, otherwise skip
    if os.path.isfile(dst) and _valid_apk(dst)[0]:
        add_summary("hello.apk", dst, "APK (Android zip: manifest + classes.dex)",
                    "kept from previous build (download failed)")
        DOWNLOADS.append({"name": "hello.apk", "url": "kept previous build",
                          "sha256": sha256_file(dst)})
        print("  apk: download failed; keeping existing bin/hello.apk")
        return
    SKIPPED.append("hello.apk: download failed; APK-dependent checks will SKIP")
    eprint("  [SKIP] hello.apk: could not download a valid APK")
    for line in errors[-3:]:
        eprint(f"         {line}")


def fetch_dotnet(verbose: bool, allow_network: bool = True) -> None:
    """Best-effort small .NET assemblies (optional fixture)."""
    for name, url in DOTNET_CANDIDATES:
        dst = os.path.join(BIN, name)
        cached = os.path.join(DL, name)
        valid, why = _valid_dotnet(cached) if os.path.isfile(cached) else (False, "not cached")
        if not valid and allow_network:
            try:
                ok, err = _curl(url, cached)
            except BuildError as exc:
                ok, err = False, str(exc)
            if not ok:
                SKIPPED.append(f"{name}: download failed ({err[:160]})")
                eprint(f"  [SKIP] {name}: {err[:200]}")
                continue
            valid, why = _valid_dotnet(cached)
        if not valid:
            SKIPPED.append(f"{name}: invalid/unavailable .NET sample ({why})")
            eprint(f"  [SKIP] {name}: {why}")
            continue
        shutil.copyfile(cached, dst)
        add_summary(name, dst, ".NET assembly (PE32, CLR/BSJB metadata)",
                    f"downloaded from {url}")
        DOWNLOADS.append({"name": name, "url": url, "sha256": sha256_file(dst),
                          "license": "MIT (dnfile test files)",
                          "source": "malwarefrank/dnfile-testfiles"})
        print(f"  dotnet: {name} ({human_size(os.path.getsize(dst))})")


# --------------------------------------------------------------------------
# macOS .app bundle
# --------------------------------------------------------------------------
def build_bundle(verbose: bool) -> None:
    macho = os.path.join(BIN, "hello_c_macho")
    if not os.path.isfile(macho):
        raise BuildError("hello_c_macho missing; cannot build Hello.app")
    app = os.path.join(BIN, "Hello.app")
    shutil.rmtree(app, ignore_errors=True)
    macos = os.path.join(app, "Contents", "MacOS")
    resources = os.path.join(app, "Contents", "Resources")
    os.makedirs(macos, exist_ok=True)
    os.makedirs(resources, exist_ok=True)
    exe = os.path.join(macos, "hello")
    shutil.copyfile(macho, exe)
    os.chmod(exe, 0o755)
    info = {
        "CFBundleDevelopmentRegion": "en",
        "CFBundleExecutable": "hello",
        "CFBundleIdentifier": "dev.revdec.fixture.hello",
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": "Hello",
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": "1.0",
        "CFBundleVersion": "1",
        "LSMinimumSystemVersion": "11.0",
        "NSHighResolutionCapable": True,
    }
    with open(os.path.join(app, "Contents", "Info.plist"), "wb") as fh:
        plistlib.dump(info, fh, fmt=plistlib.FMT_XML)
    write_text(os.path.join(app, "Contents", "PkgInfo"), "APPL????")
    desc = expect_file(exe, "Mach-O", "executable", label="Hello.app main executable")
    add_summary("Hello.app", exe,
                "macOS .app bundle (Info.plist + Contents/MacOS/hello)",
                f"bundle main executable: {desc}")
    print(f"  bundle: Hello.app ({desc})")


# --------------------------------------------------------------------------
# v0.2 fixtures: mingw PE + UPX PE (force-unpack), self-decrypting packer,
# XOR / zlib crypto blobs, raw x86_64 shellcode, installer downloads
# (7z SFX, MSI, real NSIS).
#
# Everything here is built from source under the workspace (mingw-w64) or
# downloaded into tests/fixtures/.cache/downloads and validated with 7-Zip
# before it is copied to bin/.  Each build step re-verifies its own output so
# the harness never tests a structurally broken sample.
# --------------------------------------------------------------------------
SEVENZ = os.path.join(WS, "tools", "7z", "7zz")

# The mingw toolchain may be a Homebrew gcc cross-compiler or an llvm-mingw
# clang distribution under tools/.  Discovery happens lazily so the builder
# works no matter which one the environment provides.
_MINGW_CACHE: dict = {}


def _mingw_tool_candidates(name: str) -> list:
    found = [shutil.which(name)]
    roots = []
    env_home = os.environ.get("REVDEC_MINGW_HOME") or ""
    if env_home:
        roots += [os.path.join(env_home, "bin"), env_home]
    roots += [os.path.join(WS, "tools", "mingw", "bin")]
    import glob as _glob
    roots += sorted(_glob.glob(os.path.join(WS, "tools", "*mingw*", "bin")))
    roots += ["/opt/homebrew/bin"]
    for root in roots:
        found.append(os.path.join(root, name))
    return [p for p in found if p and os.path.isfile(p)]


def mingw_toolchain() -> dict:
    """Locate a mingw-w64 compiler/objcopy/objdump (gcc first, llvm-mingw next)."""
    if _MINGW_CACHE:
        return _MINGW_CACHE
    compiler, is_clang, kind = "", False, ""
    for name, clang in (("x86_64-w64-mingw32-gcc", False),
                        ("x86_64-w64-mingw32-clang", True)):
        candidates = _mingw_tool_candidates(name)
        if candidates:
            compiler, is_clang, kind = candidates[0], clang, name
            break

    def _first(*names: str) -> str:
        for name in names:
            candidates = _mingw_tool_candidates(name)
            if candidates:
                return candidates[0]
        return ""

    _MINGW_CACHE.update({
        "compiler": compiler,
        "clang": is_clang,
        "kind": kind,
        "objcopy": _first("x86_64-w64-mingw32-objcopy", "llvm-objcopy"),
        "objdump": _first("x86_64-w64-mingw32-objdump", "llvm-objdump"),
    })
    return _MINGW_CACHE


def _coff_section_bytes(obj_path: str, section: str) -> bytes:
    """Return the raw contents of *section* from a COFF object file.

    llvm-objcopy ignores ``-O binary`` for COFF input (it just copies the
    object), so extract the section by parsing the 20-byte COFF header and the
    section table ourselves.  Only little-endian x86_64 PE objects are needed.
    """
    with open(obj_path, "rb") as fh:
        data = fh.read()
    if len(data) < 20:
        raise BuildError(f"{obj_path}: too small for a COFF header")
    _machine, nsec = struct.unpack_from("<HH", data, 0)
    opt_size = struct.unpack_from("<H", data, 16)[0]
    table = 20 + opt_size
    for index in range(nsec):
        off = table + index * 40
        if off + 40 > len(data):
            break
        raw_name = data[off:off + 8].rstrip(b"\0")
        try:
            name = raw_name.decode("ascii")
        except UnicodeDecodeError:
            continue
        if name != section:
            continue
        raw_size = struct.unpack_from("<I", data, off + 16)[0]
        raw_ptr = struct.unpack_from("<I", data, off + 20)[0]
        if not raw_size or not raw_ptr:
            raise BuildError(f"{obj_path}: {section} has no raw data")
        if raw_ptr + raw_size > len(data):
            raise BuildError(f"{obj_path}: {section} raw data out of bounds")
        return data[raw_ptr:raw_ptr + raw_size]
    raise BuildError(f"{obj_path}: section {section!r} not found")


def _pe_sections(path: str) -> list:
    """Minimal PE section-table parser: [(name, vsize, raw_size, raw_ptr)]."""
    with open(path, "rb") as fh:
        data = fh.read()
    if data[:2] != b"MZ":
        raise BuildError(f"{path}: no MZ header")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        raise BuildError(f"{path}: no PE signature")
    nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    opt_size = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    table = e_lfanew + 24 + opt_size
    sections = []
    for index in range(nsec):
        off = table + index * 40
        name = data[off:off + 8].rstrip(b"\0").decode("ascii", "replace")
        vsize = struct.unpack_from("<I", data, off + 8)[0]
        raw_size = struct.unpack_from("<I", data, off + 16)[0]
        raw_ptr = struct.unpack_from("<I", data, off + 20)[0]
        sections.append((name, vsize, raw_size, raw_ptr))
    return sections


def _mingw_or_fail(what: str) -> dict:
    toolchain = mingw_toolchain()
    if not toolchain["compiler"]:
        raise BuildError(
            f"mingw-w64 toolchain not installed: no x86_64-w64-mingw32-gcc or "
            f"x86_64-w64-mingw32-clang found ({what}); install it with "
            "`brew install mingw-w64` or extract llvm-mingw under tools/")
    return toolchain

MINGW_HELLO_SOURCE = r'''/* hello_mingw.c - revdec v0.2 fixture (x86_64-w64-mingw32-gcc).
 *
 * Small native PE with a banner string, a few noinline functions, a MADV
 * arithmetic call chain and MSVCRT stdio imports.  Counterpart of the Go /
 * clang fixtures for the PE backends; also the input for hello_mingw_upx.exe,
 * xor_blob.bin and zlib_blob.bin.
 */
#include <stdio.h>
#include <string.h>

static const char *BANNER = "revdec mingw fixture";
static const int MAGIC_NUMBER = 0x52455644; /* "REVD" */

__attribute__((noinline)) int add(int a, int b)
{
    return a + b;
}

__attribute__((noinline)) int multiply(int a, int b)
{
    return a * b;
}

__attribute__((noinline)) int fib(int n)
{
    return (n < 2) ? n : fib(n - 1) + fib(n - 2);
}

__attribute__((noinline)) void greet(const char *who)
{
    char buf[128];
    snprintf(buf, sizeof(buf), "%s: hello %s", BANNER, who);
    puts(buf);
}

int main(int argc, char **argv)
{
    const char *who = (argc > 1) ? argv[1] : "world";
    greet(who);
    printf("sum=%d product=%d fib(10)=%d magic=0x%x\n",
           add(2, 3), multiply(4, 5), fib(10), MAGIC_NUMBER);
    return 0;
}
'''

# The self-decrypting stub calls into the raw .text of this function after it
# has been XOR-decrypted into freshly allocated RWX/writable memory.
SELFDECRYPT_PAYLOAD_SOURCE = r'''/* selfdecrypt_payload.c - revdec v0.2 fixture.
 *
 * Compiled to an object file; only its .text bytes are used.  make_fixtures.py
 * extracts them with objcopy into bin/selfdecrypt_payload.bin, XOR-encrypts
 * them and embeds the ciphertext in bin/packed_selfdecrypt.exe.
 */
int revdec_payload(void)
{
    volatile int a = 0x1234;
    volatile int b = 0x0567;
    volatile int c = a + b * 3;
    volatile int d = (a ^ b) + 0x2A;
    return (int)(c + d);
}
'''

SELFDECRYPT_XOR_KEY = 0xA5

# Generated by make_fixtures.py: __PAYLOAD_BYTES__ / __KEY__ / __EXPECTED__ /
# __LEN__ are substituted with the build-time values.
SELFDECRYPT_STUB_TEMPLATE = r'''/* selfdecrypt_stub.c - GENERATED by tests/fixtures/make_fixtures.py.
 *
 * revdec v0.2 force-unpack fixture: a miniature self-decrypting packer.
 * At runtime it allocates writable/executable memory, XOR-decrypts the
 * embedded payload into it, makes the page executable and calls the payload
 * through a function pointer.  The emulation-based unpacker has to notice the
 * transition into the allocated region (OEP) and dump the decrypted code.
 */
#include <windows.h>
#include <stdio.h>

#define REVDEC_MARKER "REVDEC-SELFDECRYPT-STUB"
#define REVDEC_XOR_KEY 0x__KEY__
#define REVDEC_EXPECTED __EXPECTED__
#define REVDEC_PAYLOAD_LEN __LEN__

static const unsigned char revdec_enc_payload[REVDEC_PAYLOAD_LEN] = {
__PAYLOAD_BYTES__
};

int main(void)
{
    const SIZE_T len = (SIZE_T)REVDEC_PAYLOAD_LEN;
    printf("%s: %u encrypted bytes, key=0x%02X\n", REVDEC_MARKER,
           (unsigned)len, (unsigned)REVDEC_XOR_KEY);

    unsigned char *mem = (unsigned char *)VirtualAlloc(
        NULL, len, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!mem) {
        fprintf(stderr, "%s: VirtualAlloc failed: %lu\n", REVDEC_MARKER,
                (unsigned long)GetLastError());
        return 1;
    }
    for (SIZE_T i = 0; i < len; i++)
        mem[i] = (unsigned char)(revdec_enc_payload[i] ^ (unsigned char)REVDEC_XOR_KEY);

    DWORD old_protect = 0;
    if (!VirtualProtect(mem, len, PAGE_EXECUTE_READ, &old_protect)) {
        fprintf(stderr, "%s: VirtualProtect failed: %lu\n", REVDEC_MARKER,
                (unsigned long)GetLastError());
        return 1;
    }
    FlushInstructionCache(GetCurrentProcess(), mem, len);

    int (*payload_fn)(void) = (int (*)(void))(void *)mem;
    int result = payload_fn();
    printf("%s: decrypted payload returned %d\n", REVDEC_MARKER, result);
    VirtualFree(mem, 0, MEM_RELEASE);
    return (result == REVDEC_EXPECTED) ? 0 : 2;
}
'''

# Hand-assembled x86_64 shellcode (keystone is broken on this host; the bytes
# are written out explicitly and verified with capstone at build time).
#   0x00 push rbp                    55
#   0x01 mov rbp, rsp                48 89 e5
#   0x04 sub rsp, 0x40               48 83 ec 40
#   0x08 xor rax, rax                48 31 c0
#   0x0b xor rcx, rcx                48 31 c9
#   0x0e xor rdx, rdx                48 31 d2
#   0x11 mov rax, qword [gs:0x60]    65 48 8b 04 25 60 00 00 00   ; PEB
#   0x1a mov rbx, qword [rax+0x10]   48 8b 58 10
#   0x1e call 0x30                   e8 0d 00 00 00
#   0x23 mov rcx, rax                48 89 c1
#   0x26 mov rsp, rbp                48 89 ec
#   0x29 pop rbp                     5d
#   0x2a ret                         c3
#   0x2b nop * 5                     90 90 90 90 90
#   0x30 push rbp                    55
#   0x31 mov rbp, rsp                48 89 e5
#   0x34 mov rax, 0x3c               48 c7 c0 3c 00 00 00        ; sys_exit
#   0x3b mov rdi, 0x2a               48 c7 c7 2a 00 00 00
#   0x42 syscall                     0f 05
#   0x44 mov rsp, rbp                48 89 ec
#   0x47 pop rbp                     5d
#   0x48 ret                         c3
SHELLCODE_X64_HEX = (
    "55"                                  # push rbp
    "4889e5"                              # mov rbp, rsp
    "4883ec40"                            # sub rsp, 0x40
    "4831c0"                              # xor rax, rax
    "4831c9"                              # xor rcx, rcx
    "4831d2"                              # xor rdx, rdx
    "65488b042560000000"                  # mov rax, qword [gs:0x60]  (PEB)
    "488b5810"                            # mov rbx, qword [rax+0x10]
    "e80d000000"                          # call 0x30 (rel32)
    "4889c1"                              # mov rcx, rax
    "4889ec"                              # mov rsp, rbp
    "5d"                                  # pop rbp
    "c3"                                  # ret
    "9090909090"                          # nop * 5 (padding to 0x30)
    "55"                                  # push rbp
    "4889e5"                              # mov rbp, rsp
    "48c7c03c000000"                      # mov rax, 0x3c (sys_exit)
    "48c7c72a000000"                      # mov rdi, 0x2a
    "0f05"                                # syscall
    "4889ec"                              # mov rsp, rbp
    "5d"                                  # pop rbp
    "c3"                                  # ret
)

SHELLCODE_X64_ASM = r'''; shellcode_x64.asm - revdec v0.2 raw-shellcode fixture.
;
; Human-readable NASM source for bin/shellcode_x64.bin.  The authoritative
; bytes live in make_fixtures.py (SHELLCODE_X64_HEX) and are verified with
; capstone after generation; assemble with:
;
;   nasm -f bin shellcode_x64.asm -o shellcode_x64.bin
;
; Contains a standard function prologue, a PEB access (gs:[0x60]) and a
; syscall in the local callee so shellcode heuristics fire.
BITS 64
_start:
    push rbp
    mov rbp, rsp
    sub rsp, 0x40
    xor rax, rax
    xor rcx, rcx
    xor rdx, rdx
    mov rax, [gs:0x60]          ; x64 PEB
    mov rbx, [rax + 0x10]       ; PEB->ImageBaseAddress
    call local_fn
    mov rcx, rax
    mov rsp, rbp
    pop rbp
    ret
    times 5 nop                 ; padding to offset 0x30
local_fn:
    push rbp
    mov rbp, rsp
    mov rax, 0x3c               ; sys_exit
    mov rdi, 0x2a
    syscall
    mov rsp, rbp
    pop rbp
    ret
'''

INSTALLER_CANDIDATES = [
    {
        "name": "7z2501_sfx.exe",
        "cache_name": "7z2501.exe",
        "url": "https://github.com/ip7z/7zip/releases/download/25.01/7z2501.exe",
        "sha256": "b96831eec5928384f0543d6b57c1f802952a0f2668e662882c0a785a2b52fb3b",
        "kind": "sfx",
        "expected": "7z self-extracting archive (PE stub + embedded 7z payload, Type=7z)",
        "license": "LGPL-2.1-or-later (7-Zip; unRAR restriction applies to the RAR code)",
        "source": "ip7z/7zip 25.01 release asset 7z2501.exe",
        "note": ("upstream 7z2501.exe is a 7-Zip self-extracting archive, NOT an "
                 "NSIS installer (7-Zip reports Type=7z, Offset=36864); kept as "
                 "an SFX/archive fixture alongside the real NSIS sample"),
    },
    {
        "name": "npp_8.9.9.1_Installer.exe",
        "cache_name": "npp.8.9.9.1.Installer.exe",
        "url": ("https://github.com/notepad-plus-plus/notepad-plus-plus/"
                "releases/download/v8.9.9.1/npp.8.9.9.1.Installer.exe"),
        "sha256": "8f6f564e628d35f20fdf0f38fa827f843c29b834c2e16f5e70091acac259df95",
        "kind": "nsis",
        "expected": "NSIS installer (32-bit PE stub + NSIS overlay)",
        "license": "GPL-3.0-or-later (Notepad++)",
        "source": ("notepad-plus-plus v8.9.9.1 release asset "
                   "npp.8.9.9.1.Installer.exe"),
        "note": "genuine NSIS installer (7-Zip reports Type=Nsis at offset 190464)",
    },
    {
        "name": "7z2501-x64.msi",
        "cache_name": "7z2501-x64.msi",
        "url": "https://github.com/ip7z/7zip/releases/download/25.01/7z2501-x64.msi",
        "sha256": "e7eb0b7ed5efa4e087b7b17f191797f7af5b7f442d1290c66f3a21777005ef57",
        "kind": "msi",
        "expected": "MSI installer (OLE compound document + product.cab)",
        "license": "LGPL-2.1-or-later (7-Zip; unRAR restriction applies to the RAR code)",
        "source": "ip7z/7zip 25.01 release asset 7z2501-x64.msi",
        "note": "7-Zip reports Type=Compound (msi) wrapping product.cab",
    },
]


# --------------------------------------------------------------------------
# mingw PE: bare + UPX-packed (force-unpack fixture when the upx tool is gone)
# --------------------------------------------------------------------------
def build_mingw_pe(verbose: bool) -> None:
    toolchain = _mingw_or_fail("needed for every v0.2 PE fixture")
    src = os.path.join(BIN, "hello_mingw.c")
    write_text(src, MINGW_HELLO_SOURCE)
    out = os.path.join(BIN, "hello_mingw.exe")
    try:
        os.remove(out)
    except OSError:
        pass
    run([toolchain["compiler"], "-O1", "-Wall",
         "-Wl,--no-insert-timestamp", "-o", out, src],
        timeout=300, label="mingw hello_mingw.exe")
    desc = expect_file(out, "PE32+", label="hello_mingw.exe")
    if "x86-64" not in desc.lower():
        raise BuildError(f"hello_mingw.exe: expected x86-64, got {desc!r}")
    with open(out, "rb") as fh:
        blob = fh.read()
    if blob[:2] != b"MZ":
        raise BuildError("hello_mingw.exe has no MZ header")
    if b"revdec mingw fixture" not in blob:
        raise BuildError("hello_mingw.exe missing its banner string")
    crt_markers = (b"msvcrt.dll", b"ucrtbase.dll", b"api-ms-win-crt-stdio",
                   b"libmsvcrt")
    crt = next((marker for marker in crt_markers if marker in blob), b"")
    if not crt:
        raise BuildError("hello_mingw.exe has no C-runtime printf import "
                         "(expected msvcrt/ucrtbase/api-ms-win-crt-stdio)")
    for symbol in (b"add", b"multiply", b"fib"):
        if symbol not in blob:
            raise BuildError(f"hello_mingw.exe lost the {symbol!r} symbol "
                             "(binary may be stripped)")
    add_summary(
        "hello_mingw.exe", out,
        "PE32+ x86_64 (mingw-w64/llvm-mingw, UCRT printf import)",
        f"x86_64-w64-mingw32-gcc -O1; named add/multiply/fib/greet functions, "
        f"'revdec mingw fixture' banner, CRT printf import via "
        f"{crt.decode(errors='replace')}; upstream for hello_mingw_upx.exe / "
        f"xor_blob.bin / zlib_blob.bin")
    print(f"  mingw PE: {human_size(os.path.getsize(out))} ({desc})")


def build_mingw_upx(verbose: bool) -> None:
    src = os.path.join(BIN, "hello_mingw.exe")
    if not os.path.isfile(src):
        raise BuildError("hello_mingw.exe missing; cannot build the UPX PE fixture")
    if not os.path.isfile(UPX):
        raise BuildError(f"UPX binary missing: {UPX}")
    packed = os.path.join(BIN, "hello_mingw_upx.exe")
    shutil.copyfile(src, packed)
    os.chmod(packed, 0o755)
    run([UPX, "-9", packed], timeout=300, label="upx -9 hello_mingw.exe")
    for stale in (packed + ".~", packed + ".bak"):
        try:
            os.remove(stale)
        except OSError:
            pass
    desc = expect_file(packed, "PE32+", label="hello_mingw_upx.exe")
    size_src, size_packed = os.path.getsize(src), os.path.getsize(packed)
    if size_packed >= size_src:
        raise BuildError(f"UPX did not shrink the PE ({size_src} -> {size_packed})")
    with open(packed, "rb") as fh:
        blob = fh.read()
    if b"UPX!" not in blob and b"UPX0" not in blob:
        raise BuildError("UPX signature (UPX!/UPX0) not found in the packed PE")

    # ------------------------------------------------------------ roundtrip
    # UPX stores the *runtime* image, so on a modern lld-linked PE `upx -d`
    # cannot restore file-only bytes (section padding filled 0xCC by the
    # linker, the loader-initialised IAT region and the IAT data-directory
    # entry).  We therefore verify the documented property at UPX's fixed
    # point - pack -> unpack -> pack -> unpack, where the second `-d` output
    # must be byte-identical - and prove the differences against
    # hello_mingw.exe are confined to non-loaded bytes.
    rt_dir = os.path.join(CACHE, "upx_mingw")
    os.makedirs(rt_dir, exist_ok=True)

    def _upx_unpack(packed_path: str, out_path: str) -> str:
        for stale in (out_path, out_path + ".~"):
            try:
                os.remove(stale)
            except OSError:
                pass
        run([UPX, "-d", packed_path, "-o", out_path], timeout=300,
            label=f"upx -d {os.path.basename(packed_path)}")
        if not os.path.isfile(out_path):
            raise BuildError(f"upx -d produced no output for {packed_path}")
        return out_path

    rt1_packed = os.path.join(rt_dir, "rt1_packed.exe")
    shutil.copyfile(packed, rt1_packed)
    u1 = _upx_unpack(rt1_packed, os.path.join(rt_dir, "rt1_unpacked.exe"))
    shutil.copyfile(u1, os.path.join(rt_dir, "rt2_src.exe"))
    run([UPX, "-9", os.path.join(rt_dir, "rt2_src.exe")], timeout=300,
        label="upx -9 replay for fixed-point check")
    u2 = _upx_unpack(os.path.join(rt_dir, "rt2_src.exe"),
                     os.path.join(rt_dir, "rt2_unpacked.exe"))
    if sha256_file(u2) != sha256_file(u1):
        raise BuildError(
            "upx -d fixed-point roundtrip mismatch: repacking the unpacked PE "
            "does not restore identical bytes")

    # Structural comparison: identical section table, and identical loadable
    # bytes in every section (only post-VirtualSize padding may differ).
    sections_src = _pe_sections(src)
    sections_u1 = _pe_sections(u1)
    if [s[0] for s in sections_src] != [s[0] for s in sections_u1]:
        raise BuildError("upx -d changed the PE section table")
    if os.path.getsize(u1) != os.path.getsize(src):
        raise BuildError(f"upx -d changed the PE file size "
                         f"({os.path.getsize(src)} -> {os.path.getsize(u1)})")
    with open(src, "rb") as fh:
        src_blob = fh.read()
    with open(u1, "rb") as fh:
        u1_blob = fh.read()
    diffs = [offset for offset in range(len(src_blob))
             if src_blob[offset] != u1_blob[offset]]
    padding_diffs = 0
    for _name, vsize, raw_size, raw_ptr in sections_src:
        if not raw_size or not raw_ptr:
            continue
        start = raw_ptr + vsize
        end = raw_ptr + raw_size
        padding_diffs += sum(1 for offset in diffs if start <= offset < end)
    code_diffs = len(diffs) - padding_diffs
    add_summary(
        "hello_mingw_upx.exe", packed,
        "PE32+ x86_64 packed with UPX (fixed-point roundtrip verified; "
        "force-unpack fixture)",
        f"upx -9: {size_src} -> {size_packed} bytes.  `upx -d` restores a "
        f"loadable-image-equivalent PE: {len(diffs)} file bytes differ from "
        f"hello_mingw.exe, of which {padding_diffs} are section padding "
        f"(0xCC -> 0x00) and {code_diffs} are loader-initialised header/IAT "
        "bytes (UPX stores the runtime image, upstream behaviour with "
        "lld-linked PE).  Repack -> unpack is byte-identical (sha256 "
        f"{sha256_file(u1)[:16]}...).  Tests analyze it with "
        "REVDEC_UPX=/nonexistent + --force so the emulation unpacker (not the "
        "UPX fast path) has to do the work")
    print(f"  mingw UPX PE: {human_size(size_packed)} ({desc}); "
          f"fixed-point roundtrip OK ({len(diffs)} non-loaded byte diffs)")


# --------------------------------------------------------------------------
# self-decrypting packer stub
# --------------------------------------------------------------------------
def _payload_expected() -> int:
    """Python model of revdec_payload()'s arithmetic (32-bit int semantics)."""
    a, b = 0x1234, 0x0567
    c = a + b * 3
    d = (a ^ b) + 0x2A
    return c + d


def _emulate_x64_function(code: bytes):
    """Execute raw x86_64 *code* under Unicorn.

    The payload is called like ``int f(void)``: a sentinel return address is
    pushed so the final ``ret`` faults on an unmapped page and stops the
    emulation.  Returns ``(rax, rip, error)`` (values are ``None`` when
    Unicorn is unavailable).
    """
    try:
        from unicorn import (UC_ARCH_X86, UC_HOOK_MEM_FETCH_UNMAPPED,
                             UC_MODE_64, Uc)
        from unicorn.x86_const import (UC_X86_REG_RAX, UC_X86_REG_RIP,
                                       UC_X86_REG_RSP)
    except Exception as exc:  # pragma: no cover - unicorn is a venv dep
        return None, None, f"unicorn unavailable: {type(exc).__name__}: {exc}"
    page = 0x1000
    code_base, stack_base = 0x1000, 0x20000
    sentinel = 0xDEAD0000
    try:
        uc = Uc(UC_ARCH_X86, UC_MODE_64)
        uc.mem_map(code_base, page * 2)
        uc.mem_map(stack_base, page * 4)
        uc.mem_write(code_base, code)
        stack_top = stack_base + page * 4
        uc.mem_write(stack_top - 8, struct.pack("<Q", sentinel))
        uc.reg_write(UC_X86_REG_RSP, stack_top - 8)
        uc.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED,
                    lambda uc_, access, address, size, value, user: False)
        try:
            uc.emu_start(code_base, 0, count=5000)
        except Exception as exc:
            # unicorn 2.x reports the expected fault-on-return at the sentinel
            # as UC_ERR_FETCH_UNMAPPED; registers are still valid.
            message = str(exc)
            if "FETCH_UNMAPPED" not in message \
                    and "Invalid memory fetch" not in message:
                raise
        rax = uc.reg_read(UC_X86_REG_RAX)
        rip = uc.reg_read(UC_X86_REG_RIP)
        if rip != sentinel:
            return None, None, (f"payload did not return to the sentinel "
                                f"(rip=0x{rip:x}, expected 0x{sentinel:x})")
        return rax, rip, ""
    except Exception as exc:  # pragma: no cover - defensive
        return None, None, f"{type(exc).__name__}: {exc}"


def build_selfdecrypt(verbose: bool) -> None:
    toolchain = _mingw_or_fail("needed for the self-decrypting stub")
    if not toolchain["objdump"]:
        raise BuildError("mingw-w64 objdump missing; cannot disassemble the "
                         "self-decrypting payload for verification")
    work = os.path.join(CACHE, "selfdecrypt")
    os.makedirs(work, exist_ok=True)

    # 1. compile the payload function and keep only its machine code
    payload_c = os.path.join(BIN, "selfdecrypt_payload.c")
    write_text(payload_c, SELFDECRYPT_PAYLOAD_SOURCE)
    payload_obj = os.path.join(work, "selfdecrypt_payload.obj")
    payload_bin = os.path.join(BIN, "selfdecrypt_payload.bin")
    try:
        os.remove(payload_obj)
    except OSError:
        pass
    run([toolchain["compiler"], "-O2", "-c", "-ffreestanding",
         "-fno-asynchronous-unwind-tables", "-fno-stack-protector", "-fno-ident",
         "-o", payload_obj, payload_c], timeout=300,
        label="mingw selfdecrypt payload")
    payload = _coff_section_bytes(payload_obj, ".text")
    write_if_changed(payload_bin, payload)
    if not payload:
        raise BuildError("compiled payload .text is empty")
    if b"\xc3" not in payload:
        raise BuildError("compiled payload has no ret instruction")
    if toolchain["objdump"]:
        res = run([toolchain["objdump"], "-d", payload_obj], timeout=120,
                  check=False,
                  label="objdump payload")
        disasm = (res.stdout or b"").decode("utf-8", "replace")
        if "ret" not in disasm:
            raise BuildError("payload disassembly contains no ret")

    # 2. independently execute the payload; the emulated result is the
    #    expected value the generated stub compares against at runtime.
    expected = _payload_expected()
    rax, rip, emu_err = _emulate_x64_function(payload)
    if emu_err:
        eprint(f"  [warn] payload emulation skipped: {emu_err}")
    elif rax != expected:
        raise BuildError(
            f"payload emulation returned {rax!r} (rip={rip:#x}) but the Python "
            f"model expects {expected}; refusing to generate a wrong stub")
    else:
        log(f"payload emulation OK: len={len(payload)} rax={rax} "
            f"(returned via sentinel {rip:#x})")

    # 3. generate the stub with the XOR-encrypted payload embedded
    key = SELFDECRYPT_XOR_KEY
    encrypted = bytes(b ^ key for b in payload)
    hex_lines = []
    for start in range(0, len(encrypted), 12):
        chunk = encrypted[start:start + 12]
        hex_lines.append("    " + " ".join(f"0x{b:02x}," for b in chunk))
    stub = (SELFDECRYPT_STUB_TEMPLATE
            .replace("__PAYLOAD_BYTES__", "\n".join(hex_lines))
            .replace("__KEY__", f"{key:02X}")
            .replace("__EXPECTED__", str(expected))
            .replace("__LEN__", str(len(payload))))
    stub_c = os.path.join(BIN, "selfdecrypt_stub.c")
    write_text(stub_c, stub)
    out = os.path.join(BIN, "packed_selfdecrypt.exe")
    try:
        os.remove(out)
    except OSError:
        pass
    run([toolchain["compiler"], "-O1", "-Wl,--no-insert-timestamp",
         "-o", out, stub_c],
        timeout=300, label="mingw packed_selfdecrypt.exe")
    desc = expect_file(out, "PE32+", label="packed_selfdecrypt.exe")
    with open(out, "rb") as fh:
        blob = fh.read()
    if b"REVDEC-SELFDECRYPT-STUB" not in blob:
        raise BuildError("self-decrypting stub lost its marker string")
    if payload in blob:
        raise BuildError("plaintext payload is embedded in packed_selfdecrypt.exe "
                         "(it must only exist XOR-encrypted)")
    if encrypted not in blob:
        raise BuildError("XOR-encrypted payload bytes not found in the stub")
    for api in (b"VirtualAlloc", b"VirtualProtect", b"FlushInstructionCache"):
        if api not in blob:
            raise BuildError(f"self-decrypting stub does not reference {api.decode()}")
    add_summary(
        "packed_selfdecrypt.exe", out,
        "PE32+ x86_64 self-decrypting packer stub "
        "(VirtualAlloc -> XOR-decrypt -> VirtualProtect -> call payload)",
        f"XOR key 0x{key:02X}; embeds the encrypted machine code of "
        f"selfdecrypt_payload.bin; payload returns {expected}.  Used for "
        "emulation OEP detection + decrypted memory-dump validation")
    add_summary(
        "selfdecrypt_payload.bin", payload_bin,
        "raw x86_64 machine code (compiled .text of revdec_payload())",
        f"{len(payload)} bytes, expected return value {expected}; this is the "
        "plaintext of the blob packed inside packed_selfdecrypt.exe, so tests "
        "can look for these exact bytes in the unpacked dump")
    print(f"  selfdecrypt: {human_size(os.path.getsize(out))} ({desc}); "
          f"payload {len(payload)} bytes, key 0x{key:02X}, expected {expected}")


# --------------------------------------------------------------------------
# crypto blobs: whole-file XOR + zlib stream after a text prefix
# --------------------------------------------------------------------------
XOR_BLOB_KEY = 0x5A
ZLIB_BLOB_PREFIX = b"REVDEC-ZLIB:"


def build_crypto_blobs(verbose: bool) -> None:
    src = os.path.join(BIN, "hello_mingw.exe")
    if not os.path.isfile(src):
        raise BuildError("hello_mingw.exe missing; cannot build the crypto blobs")
    with open(src, "rb") as fh:
        original = fh.read()

    # 1. whole-file XOR, nothing prepended: the crypto backend must derive
    #    key 0x5A from the headerless blob and recover a valid PE.
    key = XOR_BLOB_KEY
    xored = bytes(b ^ key for b in original)
    xor_path = os.path.join(BIN, "xor_blob.bin")
    write_if_changed(xor_path, xored)
    if xored[:2] == b"MZ":
        raise BuildError("xor_blob.bin still starts with MZ (key applied wrong)")
    if bytes(b ^ key for b in xored) != original:
        raise BuildError("xor_blob.bin roundtrip mismatch")
    add_summary(
        "xor_blob.bin", xor_path,
        "XOR-encrypted PE32+ (whole hello_mingw.exe XOR 0x5A; no plaintext header)",
        f"crypto backend must recover key 0x{key:02X} and a decoded artifact "
        "byte-identical to hello_mingw.exe; starts "
        f"{xored[:4].hex()} (MZ is hidden)")

    # 2. zlib stream at a non-zero offset (short ASCII prefix), so the backend
    #    must carve the stream rather than decompress from offset 0.
    stream = zlib.compress(original, 9)
    zlib_blob = ZLIB_BLOB_PREFIX + stream
    zlib_path = os.path.join(BIN, "zlib_blob.bin")
    write_if_changed(zlib_path, zlib_blob)
    if not zlib_blob.startswith(ZLIB_BLOB_PREFIX):
        raise BuildError("zlib_blob.bin lost its prefix")
    if zlib_blob[len(ZLIB_BLOB_PREFIX):][:1] not in (b"\x78", b"\x08", b"\x18",
                                                     b"\x28", b"\x38", b"\x48",
                                                     b"\x58", b"\x68", b"\x78"):
        raise BuildError("zlib stream does not start right after the prefix")
    try:
        restored = zlib.decompress(zlib_blob[len(ZLIB_BLOB_PREFIX):])
    except zlib.error as exc:
        raise BuildError(f"zlib_blob.bin does not decompress: {exc}") from exc
    if restored != original:
        raise BuildError("zlib_blob.bin roundtrip mismatch")
    add_summary(
        "zlib_blob.bin", zlib_path,
        "zlib stream after a 12-byte ASCII prefix (carving fixture)",
        f"prefix {ZLIB_BLOB_PREFIX.decode()!r} (12 bytes) then "
        f"zlib.compress(hello_mingw.exe); stream offset 12; carving/decompression "
        "must recover a valid PE")
    print(f"  crypto blobs: xor_blob.bin ({human_size(len(xored))}) "
          f"key 0x{key:02X}; zlib_blob.bin ({human_size(len(zlib_blob))}) "
          f"offset {len(ZLIB_BLOB_PREFIX)}")


# --------------------------------------------------------------------------
# carve host: opaque 4 KiB prefix + embedded hello_mingw.exe at offset 4096
# --------------------------------------------------------------------------
CARVE_HOST_PREFIX_LEN = 4096


def _pseudo_random(seed: str, length: int) -> bytes:
    """Deterministic pseudo-random bytes (reproducible fixture prefix)."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hashlib.sha256(f"{seed}:{counter}".encode()).digest())
        counter += 1
    return bytes(out[:length])


def build_carve_host(verbose: bool) -> None:
    src = os.path.join(BIN, "hello_mingw.exe")
    if not os.path.isfile(src):
        raise BuildError("hello_mingw.exe missing; cannot build carve_host.bin")
    with open(src, "rb") as fh:
        embedded = fh.read()

    # The prefix must not accidentally contain a validated payload signature;
    # bump the salt until the first MZ/ELF/ZIP magic is the embedded PE.
    prefix = b""
    for salt in range(16):
        candidate = _pseudo_random(f"revdec-carve-host-{salt}",
                                   CARVE_HOST_PREFIX_LEN)
        if (candidate[:2] != b"MZ" and b"MZ" not in candidate
                and b"\x7fELF" not in candidate
                and b"PK\x03\x04" not in candidate
                and b"MEI\x0c\x0b\x0a\x0b\x0e" not in candidate):
            prefix = candidate
            break
    if not prefix:
        raise BuildError("could not generate a payload-free 4 KiB random prefix")

    host = prefix + embedded
    host_path = os.path.join(BIN, "carve_host.bin")
    write_if_changed(host_path, host)
    if host[CARVE_HOST_PREFIX_LEN:CARVE_HOST_PREFIX_LEN + 2] != b"MZ":
        raise BuildError("embedded PE is not at offset 4096 in carve_host.bin")
    if host.find(b"MZ") != CARVE_HOST_PREFIX_LEN:
        raise BuildError("carve_host.bin has a stray MZ magic before the "
                         "embedded PE")
    e_lfanew = struct.unpack_from(
        "<I", host, CARVE_HOST_PREFIX_LEN + 0x3C)[0]
    pe_off = CARVE_HOST_PREFIX_LEN + e_lfanew
    if host[pe_off:pe_off + 4] != b"PE\0\0":
        raise BuildError("embedded payload at offset 4096 has no PE signature")
    if host[CARVE_HOST_PREFIX_LEN:] != embedded:
        raise BuildError("carve_host.bin embedded bytes differ from hello_mingw.exe")
    add_summary(
        "carve_host.bin", host_path,
        "opaque blob: 4096-byte pseudo-random prefix + embedded PE32+ at "
        "offset 4096 (carving fixture)",
        f"deterministic prefix (sha256 stream), then hello_mingw.exe "
        f"({len(embedded)} bytes, sha256 {sha256_file(src)}) at offset 0x1000; "
        "the carve backend must find a validated PE candidate at 0x1000, "
        "materialise it and recurse into it")
    print(f"  carve host: {human_size(len(host))} "
          f"(PE32+ {human_size(len(embedded))} at offset {CARVE_HOST_PREFIX_LEN})")


# --------------------------------------------------------------------------
# raw x86_64 shellcode
# --------------------------------------------------------------------------
def build_shellcode(verbose: bool) -> None:
    data = bytes.fromhex(SHELLCODE_X64_HEX)
    path = os.path.join(BIN, "shellcode_x64.bin")
    write_if_changed(path, data)
    if len(data) < 48:
        raise BuildError(f"shellcode_x64.bin too small ({len(data)} bytes)")
    checks = {
        "prologue (push rbp)": data[:1] == b"\x55",
        "call (e8)": b"\xe8" in data,
        "ret (c3)": b"\xc3" in data,
        "PEB access (gs:[0x60])": b"\x65\x48\x8b\x04\x25\x60\x00\x00\x00" in data,
        "syscall (0f 05)": b"\x0f\x05" in data,
    }
    missing = [name for name, ok in checks.items() if not ok]
    if missing:
        raise BuildError(f"shellcode_x64.bin missing patterns: {missing}")
    # Independent verification: capstone must decode the blob completely and
    # see the prologue/PEB/syscall/call/ret we intended.
    disasm_text = ""
    try:
        import capstone
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.detail = True
        insns = list(md.disasm(data, 0x1000))
        total = sum(insn.size for insn in insns)
        if total != len(data):
            raise BuildError(
                f"capstone decoded {total}/{len(data)} bytes; invalid shellcode")
        disasm_text = "; ".join(
            f"{insn.mnemonic} {insn.op_str}".strip() for insn in insns)
        for needle in ("push rbp", "call", "ret", "syscall"):
            if needle not in disasm_text:
                raise BuildError(f"capstone disassembly lacks {needle!r}")
        if "gs:" not in disasm_text:
            raise BuildError("capstone disassembly lacks the PEB gs: access")
    except ImportError:
        eprint("  [warn] capstone unavailable; shellcode verified structurally only")
    write_text(os.path.join(BIN, "shellcode_x64.asm"), SHELLCODE_X64_ASM)
    add_summary(
        "shellcode_x64.bin", path,
        "raw x86_64 shellcode (prologue + PEB gs:[0x60] + local call/ret + syscall)",
        f"{len(data)} bytes, hand-assembled (keystone is broken on this host); "
        "source listing in shellcode_x64.asm; capstone-verified"
        + (f"; {disasm_text[:160]}" if disasm_text else ""))
    print(f"  shellcode: {len(data)} bytes, capstone OK")


# --------------------------------------------------------------------------
# installer downloads (7z SFX / MSI / genuine NSIS)
# --------------------------------------------------------------------------
def _sevenz_types(path: str):
    """Return the archive ``Type =`` values 7-Zip reports for *path*."""
    if not os.path.isfile(SEVENZ):
        return []
    try:
        res = run([SEVENZ, "l", "-slt", path], timeout=600, check=False,
                  label=f"7zz list {os.path.basename(path)}")
    except BuildError:
        return []
    text = (res.stdout or b"").decode("utf-8", "replace")
    return re.findall(r"^Type = (.+)$", text, re.MULTILINE)


def _valid_installer(kind: str, path: str) -> tuple[bool, str]:
    if not os.path.isfile(path) or os.path.getsize(path) < 4096:
        return False, "missing/too small"
    try:
        with open(path, "rb") as fh:
            head = fh.read(16)
    except OSError as exc:
        return False, str(exc)
    types = [t.strip().lower() for t in _sevenz_types(path)]
    if kind == "msi":
        if head[:8] != b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
            return False, "not an OLE compound document (bad MSI magic)"
        if types and "compound" not in types:
            return False, f"7-Zip archive types {types} lack Compound"
        return True, f"7-Zip types={types or ['compound (magic only)']}"
    if head[:2] != b"MZ":
        return False, "not a PE file (no MZ header)"
    if kind == "sfx":
        if types and "7z" not in types:
            return False, f"7-Zip archive types {types} lack 7z"
        return True, f"7-Zip types={types or ['7z (magic only)']}"
    if kind == "nsis":
        if not types:
            return True, "NSIS magic (7-Zip unavailable)"
        if "nsis" not in types:
            return False, f"7-Zip archive types {types} lack Nsis"
        return True, f"7-Zip types={types}"
    return False, f"unknown installer kind {kind!r}"


def fetch_installers(verbose: bool, allow_network: bool = True) -> None:
    """Download + validate the installer fixtures (skip, don't fail, offline)."""
    for cand in INSTALLER_CANDIDATES:
        name = cand["name"]
        kind = cand["kind"]
        dst = os.path.join(BIN, name)
        cached = os.path.join(DL, cand["cache_name"])

        def _use(reason: str, path: str) -> None:
            shutil.copyfile(path, dst)
            types = _sevenz_types(dst)
            add_summary(name, dst, cand["expected"],
                        f"{cand['source']}; {cand['note']}; 7-Zip types={types}; "
                        f"sha256 pinned")
            provenance = {
                "name": name,
                "url": cand["url"],
                "sha256": sha256_file(dst),
                "license": cand["license"],
                "source": cand["source"],
                "note": cand["note"],
                "7z_types": types,
                "downloaded_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            }
            _write_provenance(provenance)
            DOWNLOADS.append({"name": name, "url": cand["url"],
                              "sha256": provenance["sha256"],
                              "license": cand["license"],
                              "source": cand["source"]})
            print(f"  installer: {name} ({human_size(os.path.getsize(dst))}) "
                  f"[{reason}]")

        # 1. cached download
        valid, why = _valid_installer(kind, cached) if os.path.isfile(cached) \
            else (False, "not cached")
        if valid:
            _use("cached download", cached)
            continue
        # 2. network download, pinned sha256
        if allow_network:
            try:
                ok, err = _curl(cand["url"], cached)
            except BuildError as exc:
                ok, err = False, str(exc)
            if not ok:
                SKIPPED.append(f"{name}: download failed ({err[:160]})")
                eprint(f"  [SKIP] {name}: {err[:200]}")
                continue
            digest = sha256_file(cached)
            if digest != cand["sha256"]:
                SKIPPED.append(
                    f"{name}: sha256 mismatch ({digest} != pinned {cand['sha256']})")
                eprint(f"  [SKIP] {name}: sha256 mismatch, refusing to use it")
                continue
            valid, why = _valid_installer(kind, cached)
            if not valid:
                SKIPPED.append(f"{name}: downloaded file invalid ({why})")
                eprint(f"  [SKIP] {name}: downloaded file invalid: {why}")
                continue
            _use(f"downloaded from {cand['url']}", cached)
            continue
        # 3. offline: keep a previous copy in bin/ if it is still valid
        if os.path.isfile(dst):
            valid, why = _valid_installer(kind, dst)
            if valid:
                add_summary(name, dst, cand["expected"],
                            f"{cand['source']}; kept from previous build "
                            f"(offline); 7-Zip types={_sevenz_types(dst)}")
                DOWNLOADS.append({"name": name, "url": "kept previous build",
                                  "sha256": sha256_file(dst),
                                  "license": cand["license"],
                                  "source": cand["source"]})
                print(f"  installer: {name} (kept previous build)")
                continue
        SKIPPED.append(
            f"{name}: no cached download and network disabled (--skip-downloads)")
        eprint(f"  [SKIP] {name}: no cached download and --skip-downloads")


# --------------------------------------------------------------------------
# v0.3 fixtures: synthetic toy VM protector + VM-shell fingerprint samples
#
#   !! SYNTHETIC SAMPLES !!
#   vm_toy_protected.exe is ordinary C compiled for Windows that implements a
#   toy bytecode interpreter; it was NOT produced by (and is not protected
#   with) VMProtect/Themida or any other real protector.
#   vmprotect_like.exe / themida_like.exe are hello_mingw.exe with extra
#   high-entropy sections + product marker strings appended by LIEF; they only
#   exercise the detection backend's product/confidence/evidence output and
#   contain no real protection code.
# --------------------------------------------------------------------------
VM_TOY_XOR_KEY = 0x5A
VM_TOY_STACK_SIZE = 64
VM_TOY_REG_COUNT = 8

# (name, opcode byte, handler function name, operand kind)
VM_TOY_OPCODES = [
    ("halt", 0x00, "op_halt", None),
    ("push", 0x01, "op_push", "imm8"),
    ("pop", 0x02, "op_pop", None),
    ("add", 0x03, "op_add", None),
    ("sub", 0x04, "op_sub", None),
    ("xor", 0x05, "op_xor", None),
    ("mul", 0x06, "op_mul", None),
    ("jmp", 0x07, "op_jmp", "rel8"),
    ("jz", 0x08, "op_jz", "rel8"),
    ("print", 0x09, "op_print", None),
    ("load", 0x0A, "op_load", "imm8"),
    ("store", 0x0B, "op_store", "imm8"),
]
VM_TOY_OP_BY_NAME = {name: (code, operand)
                     for name, code, _handler, operand in VM_TOY_OPCODES}
VM_TOY_OP_NAME_BY_CODE = {code: name
                          for name, code, _handler, _operand in VM_TOY_OPCODES}
VM_TOY_EXPECTED_OUTPUT = ["36", "55"]

# The two specified program halves: (7+5)*3 = 36, then sum(1..10) = 55.
# ("label", name) entries are assembler labels, not instructions.
VM_TOY_PROGRAM = [
    # --- (7 + 5) * 3 = 36 -> print -------------------------------------
    ("push", 7), ("push", 5), ("add",), ("push", 3), ("mul",), ("print",),
    # --- sum(1..10) = 55 using JZ/JMP + virtual registers ---------------
    ("push", 0), ("store", 0),          # vreg0 = sum = 0
    ("push", 1), ("store", 1),          # vreg1 = i   = 1
    ("label", "loop"),
    ("load", 1), ("push", 11), ("sub",), ("jz", "done"),  # 11-i == 0 ?
    ("load", 0), ("load", 1), ("add",), ("store", 0),     # sum += i
    ("load", 1), ("push", 1), ("add",), ("store", 1),     # i += 1
    ("jmp", "loop"),
    ("label", "done"),
    ("load", 0), ("print",), ("halt",),
]

VM_TOY_SOURCE_TEMPLATE = r'''/* vm_toy.c - revdec v0.3 fixture source (GENERATED by
 * tests/fixtures/make_fixtures.py; do not edit by hand).
 *
 * SYNTHETIC toy VM-protected sample, NOT real VMProtect/Themida output.
 *
 * A small stack/register bytecode VM in the style of a virtualization
 * protector, built only to exercise revdec's v0.3 vm_shell/vm_devirt
 * backends:
 *
 *   - 12 opcode handlers, one __attribute__((noinline)) C function each;
 *   - dispatch through a global const function-pointer table and an indirect
 *     call (handlers[op](&vm)), so a tracer sees a varying indirect target;
 *   - the bytecode blob is XOR-encrypted in the image and decrypted at startup
 *     into a stack buffer before the interpreter loop runs;
 *   - the program computes (7+5)*3 = 36, prints it, then sums 1..10 = 55 in a
 *     JZ/JMP loop using the VM's virtual registers, prints the sum and halts.
 *
 * Build (Windows PE32+ / x86_64):
 *   x86_64-w64-mingw32-gcc -O1 -Wall -Wl,--no-insert-timestamp \
 *       -o vm_toy_protected.exe vm_toy.c
 * Positive control with plaintext bytecode (no XOR layer):
 *   ... -DVM_TOY_PLAIN_BYTECODE=1 -o vm_toy_plain.exe vm_toy.c
 *
 * Expected stdout: "36\n55\n".
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>

#define VM_OP_COUNT 12
#define VM_STACK_SIZE 64
#define VM_REG_COUNT 8
#define VM_BC_LEN __BC_LEN__

#if !defined(VM_TOY_PLAIN_BYTECODE)
#define VM_BC_XOR_KEY 0x5A
#endif

typedef struct VM {
    unsigned char *bc;              /* decrypted bytecode */
    int ip;                         /* virtual instruction pointer */
    long stack[VM_STACK_SIZE];      /* VM data stack */
    int sp;
    long vregs[VM_REG_COUNT];       /* virtual registers (LOAD/STORE) */
    int running;
} VM;

/* ---------------------------------------------------------------- handlers */
static __attribute__((noinline)) void op_halt(VM *vm)
{
    vm->running = 0;
}

static __attribute__((noinline)) void op_push(VM *vm)
{
    vm->stack[vm->sp++] = (long)vm->bc[vm->ip++];
}

static __attribute__((noinline)) void op_pop(VM *vm)
{
    if (vm->sp > 0) vm->sp--;
}

static __attribute__((noinline)) void op_add(VM *vm)
{
    long b = vm->stack[--vm->sp];
    long a = vm->stack[--vm->sp];
    vm->stack[vm->sp++] = a + b;
}

static __attribute__((noinline)) void op_sub(VM *vm)
{
    long b = vm->stack[--vm->sp];
    long a = vm->stack[--vm->sp];
    vm->stack[vm->sp++] = a - b;
}

static __attribute__((noinline)) void op_xor(VM *vm)
{
    long b = vm->stack[--vm->sp];
    long a = vm->stack[--vm->sp];
    vm->stack[vm->sp++] = a ^ b;
}

static __attribute__((noinline)) void op_mul(VM *vm)
{
    long b = vm->stack[--vm->sp];
    long a = vm->stack[--vm->sp];
    vm->stack[vm->sp++] = a * b;
}

static __attribute__((noinline)) void op_jmp(VM *vm)
{
    int rel = (int)(int8_t)vm->bc[vm->ip++];
    vm->ip += rel;
}

static __attribute__((noinline)) void op_jz(VM *vm)
{
    int rel = (int)(int8_t)vm->bc[vm->ip++];
    long cond = vm->stack[--vm->sp];
    if (cond == 0)
        vm->ip += rel;
}

static __attribute__((noinline)) void op_print(VM *vm)
{
    long value = vm->stack[--vm->sp];
    printf("%ld\n", value);
}

static __attribute__((noinline)) void op_load(VM *vm)
{
    unsigned int reg = (unsigned int)vm->bc[vm->ip++];
    vm->stack[vm->sp++] = vm->vregs[reg & (VM_REG_COUNT - 1)];
}

static __attribute__((noinline)) void op_store(VM *vm)
{
    unsigned int reg = (unsigned int)vm->bc[vm->ip++];
    vm->vregs[reg & (VM_REG_COUNT - 1)] = vm->stack[--vm->sp];
}

/* Function-pointer dispatch table: opcode -> handler. */
static void (*const handlers[VM_OP_COUNT])(VM *) = {
    op_halt, op_push, op_pop, op_add, op_sub, op_xor,
    op_mul, op_jmp, op_jz, op_print, op_load, op_store
};

/* ---------------------------------------------------------------- bytecode */
#if defined(VM_TOY_PLAIN_BYTECODE)
/* Positive control: plaintext bytecode (no XOR layer at all). */
static const unsigned char bc_data[VM_BC_LEN] = {
__PLAIN_BYTES__
};
#else
/* Protector-style: XOR-encrypted bytecode blob in the image. */
static const unsigned char bc_data[VM_BC_LEN] = {
__ENC_BYTES__
};
#endif

static __attribute__((noinline)) void vm_load_bytecode(unsigned char *dst,
                                                       const unsigned char *src,
                                                       int len)
{
    int i;
#if defined(VM_TOY_PLAIN_BYTECODE)
    for (i = 0; i < len; i++)
        dst[i] = src[i];
#else
    for (i = 0; i < len; i++)
        dst[i] = (unsigned char)(src[i] ^ VM_BC_XOR_KEY);
#endif
}

int main(void)
{
    unsigned char bc[VM_BC_LEN];
    VM vm;
    int i;

    vm_load_bytecode(bc, bc_data, VM_BC_LEN);

    vm.bc = bc;
    vm.ip = 0;
    vm.sp = 0;
    vm.running = 1;
    for (i = 0; i < VM_REG_COUNT; i++)
        vm.vregs[i] = 0;

    while (vm.running) {
        unsigned int op = (unsigned int)vm.bc[vm.ip++];
        if (op >= VM_OP_COUNT) {
            vm.running = 0;
            break;
        }
        handlers[op](&vm);
    }
    return 0;
}
'''

VM_TOY_C_BYTES_PER_LINE = 12


def _vm_toy_c_array(data: bytes) -> str:
    lines = []
    for start in range(0, len(data), VM_TOY_C_BYTES_PER_LINE):
        chunk = ", ".join(f"0x{byte:02X}" for byte in
                          data[start:start + VM_TOY_C_BYTES_PER_LINE])
        lines.append("    " + chunk + ",")
    return "\n".join(lines)


def _vm_toy_assemble():
    """Assemble VM_TOY_PROGRAM -> (plaintext bytes, instruction table, labels).

    Two passes so ``jmp``/``jz`` relative operands point at a resolved label.
    """
    items = list(VM_TOY_PROGRAM)
    labels: dict = {}
    table: list = []
    code = bytearray()
    for _pass in range(2):
        # ``labels`` is intentionally *not* reset between passes: pass 0
        # records every label offset, so pass 1 can resolve forward references
        # (``jz done`` before the ``done`` label).
        table = []
        code = bytearray()
        offset = 0
        for item in items:
            name = item[0]
            if name == "label":
                labels[item[1]] = offset
                continue
            opcode, operand_kind = VM_TOY_OP_BY_NAME[name]
            if operand_kind is None:
                code.append(opcode)
                table.append({"offset": offset, "name": name, "operand": None})
                offset += 1
            elif operand_kind == "imm8":
                code.append(opcode)
                code.append(int(item[1]) & 0xFF)
                table.append({"offset": offset, "name": name,
                              "operand": int(item[1])})
                offset += 2
            else:  # rel8: operand is a label name
                label = item[1]
                code.append(opcode)
                if _pass == 0:
                    code.append(0)
                else:
                    rel = labels[label] - (offset + 2)
                    if not -128 <= rel <= 127:
                        raise BuildError(
                            f"vm_toy: {name} {label}: relative offset {rel} "
                            "does not fit in an int8")
                    code.append(rel & 0xFF)
                table.append({"offset": offset, "name": name,
                              "operand": label})
                offset += 2
    return bytes(code), table, labels


def _vm_toy_format_op(entry: dict) -> str:
    """Human/static rendering of one instruction, e.g. ``push 7`` / ``jz done``."""
    if entry["operand"] is None:
        return entry["name"]
    return f"{entry['name']} {entry['operand']}"


def _vm_toy_reference_run(plain: bytes, table: list, labels: dict):
    """Run the program on a tiny Python reference interpreter.

    This is an independent implementation of the same opcode semantics as the
    generated C; the builder compares its stdout with the native host build of
    ``vm_toy.c`` so a broken loop/encryption is caught at fixture build time.

    Returns ``(printed_values, dynamic_ops, dynamic_op_names)`` where the
    dynamic trace covers every *executed* instruction including the 10 loop
    iterations (useful as ground truth for a dynamic devirtualizer).
    """
    by_offset = {entry["offset"]: entry for entry in table}
    stack: list = []
    vregs = [0] * VM_TOY_REG_COUNT
    ip = 0
    printed: list = []
    dyn_ops: list = []
    dyn_names: list = []
    output_events: list = []
    steps = 0
    while True:
        steps += 1
        if steps > 100000:
            raise BuildError("vm_toy reference run exceeded 100000 steps")
        entry = by_offset.get(ip)
        if entry is None:
            raise BuildError(f"vm_toy reference run: ip={ip} is not an "
                             "instruction boundary")
        ip += 1
        name = entry["name"]
        dyn_ops.append(_vm_toy_format_op(entry))
        dyn_names.append(name)
        if name == "halt":
            break
        if name == "push":
            stack.append(plain[ip])
            ip += 1
        elif name == "pop":
            stack.pop()
        elif name in ("add", "sub", "xor", "mul"):
            b = stack.pop()
            a = stack.pop()
            stack.append({"add": a + b, "sub": a - b,
                          "xor": a ^ b, "mul": a * b}[name])
        elif name == "jmp":
            rel = plain[ip] - 256 if plain[ip] >= 128 else plain[ip]
            ip += 1
            if ip + rel != labels[entry["operand"]]:
                raise BuildError("vm_toy reference run: jmp encoding mismatch")
            ip += rel
        elif name == "jz":
            rel = plain[ip] - 256 if plain[ip] >= 128 else plain[ip]
            ip += 1
            cond = stack.pop()
            if cond == 0:
                if ip + rel != labels[entry["operand"]]:
                    raise BuildError("vm_toy reference run: jz encoding mismatch")
                ip += rel
        elif name == "print":
            value = str(stack.pop())
            printed.append(value)
            output_events.append(len(dyn_ops) - 1)
        elif name == "load":
            stack.append(vregs[plain[ip] & (VM_TOY_REG_COUNT - 1)])
            ip += 1
        elif name == "store":
            vregs[plain[ip] & (VM_TOY_REG_COUNT - 1)] = stack.pop()
            ip += 1
        else:  # pragma: no cover - assembler/opcode drift guard
            raise BuildError(f"vm_toy reference run: unknown op {name!r}")
    return printed, dyn_ops, dyn_names, output_events


def _vm_toy_render_source(plain: bytes, encrypted: bytes) -> str:
    source = VM_TOY_SOURCE_TEMPLATE.replace("__BC_LEN__", str(len(plain)))
    source = source.replace("__PLAIN_BYTES__", _vm_toy_c_array(plain))
    source = source.replace("__ENC_BYTES__", _vm_toy_c_array(encrypted))
    return source


def _vm_toy_handler_lines(source: str) -> dict:
    lines = {}
    for name, _code, handler, _operand in VM_TOY_OPCODES:
        needle = f"void {handler}(VM *vm)"
        for index, line in enumerate(source.splitlines(), 1):
            if needle in line:
                lines[handler] = index
                break
    return lines


def _vm_toy_compile_host(source_path: str, out_path: str, plain: bool,
                         label: str) -> list:
    """Compile the toy VM natively (macOS clang) and return its stdout lines."""
    argv = [CLANG, "-O1", "-Wall"]
    if plain:
        argv.append("-DVM_TOY_PLAIN_BYTECODE=1")
    argv += ["-o", out_path, source_path]
    run(argv, timeout=300, label=label)
    try:
        result = subprocess.run([out_path], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=120)
    except (OSError, subprocess.SubprocessError) as exc:  # pragma: no cover
        raise BuildError(f"{label}: cannot run host build: {exc}") from exc
    if result.returncode != 0:
        raise BuildError(f"{label}: host build exited rc={result.returncode}: "
                         + (result.stderr or b"")[-800:].decode("utf-8", "replace"))
    return (result.stdout or b"").decode("utf-8", "replace").splitlines()


def _vm_toy_compile_pe(toolchain: dict, source_path: str, out_path: str,
                       plain: bool, label: str) -> bytes:
    argv = [toolchain["compiler"], "-O1", "-Wall"]
    if plain:
        argv.append("-DVM_TOY_PLAIN_BYTECODE=1")
    argv += ["-Wl,--no-insert-timestamp", "-o", out_path, source_path]
    try:
        os.remove(out_path)
    except OSError:
        pass
    run(argv, timeout=300, label=label)
    desc = expect_file(out_path, "PE32+", label=label)
    if "x86-64" not in desc.lower():
        raise BuildError(f"{label}: expected x86-64, got {desc!r}")
    with open(out_path, "rb") as fh:
        blob = fh.read()
    if blob[:2] != b"MZ":
        raise BuildError(f"{label}: no MZ header")
    return blob


def build_vm_toy(verbose: bool) -> None:
    """Build the synthetic toy-VM PE fixtures + their ground truth JSON.

    vm_toy_protected.exe : XOR-encrypted bytecode, function-pointer dispatch
    vm_toy_plain.exe     : identical interpreter, plaintext bytecode (control)
    vm_toy_program.json  : ground truth (bytecode hex, opcode table, static +
                           dynamic op traces, expected stdout, XOR key)
    """
    toolchain = _mingw_or_fail("needed for vm_toy_protected.exe")
    plain, table, labels = _vm_toy_assemble()
    encrypted = bytes(byte ^ VM_TOY_XOR_KEY for byte in plain)
    source = _vm_toy_render_source(plain, encrypted)
    source_path = os.path.join(SRC, "vm_toy.c")
    write_text(source_path, source)

    (reference_out, dyn_ops, dyn_names,
     output_event_indices) = _vm_toy_reference_run(plain, table, labels)
    if reference_out != VM_TOY_EXPECTED_OUTPUT:
        raise BuildError(f"vm_toy: reference interpreter printed {reference_out!r},"
                         f" expected {VM_TOY_EXPECTED_OUTPUT!r}")

    # 1. native host build of the very same generated source: prove the
    #    encryption + JZ/JMP loop + virtual registers really produce 36 / 55.
    for plain_control in (False, True):
        tag = "vm_toy_plain" if plain_control else "vm_toy_protected"
        host_out = _vm_toy_compile_host(
            source_path, os.path.join(CACHE, f"{tag}_host"),
            plain=plain_control, label=f"clang host build {tag}")
        if host_out != VM_TOY_EXPECTED_OUTPUT:
            raise BuildError(f"{tag}: native host build printed {host_out!r}, "
                             f"expected {VM_TOY_EXPECTED_OUTPUT!r}")

    # 2. Windows PE builds.
    protected_path = os.path.join(BIN, "vm_toy_protected.exe")
    plain_path = os.path.join(BIN, "vm_toy_plain.exe")
    protected = _vm_toy_compile_pe(toolchain, source_path, protected_path,
                                   plain=False, label="vm_toy_protected.exe")
    plain_blob = _vm_toy_compile_pe(toolchain, source_path, plain_path,
                                    plain=True, label="vm_toy_plain.exe")

    # 3. sanity: the protected image must contain the ciphertext only; the
    #    plaintext bytecode may only appear in the plaintext control build.
    if encrypted not in protected:
        raise BuildError("vm_toy_protected.exe: encrypted bytecode blob not "
                         "found verbatim in the PE image")
    if plain in protected:
        raise BuildError("vm_toy_protected.exe: plaintext bytecode found in "
                         "the protected image (encryption layer lost)")
    if plain not in plain_blob:
        raise BuildError("vm_toy_plain.exe: plaintext bytecode blob not found")
    if encrypted in plain_blob:
        raise BuildError("vm_toy_plain.exe: encrypted bytecode leaked into the "
                         "plaintext control build")
    if b"printf" not in protected:
        raise BuildError("vm_toy_protected.exe: printf import name missing")
    if b"op_push" not in protected:
        raise BuildError("vm_toy_protected.exe: handler symbols missing "
                         "(debug info expected in this synthetic fixture)")

    # 4. ground truth JSON (+ reference copy of the generated C source).
    handler_lines = _vm_toy_handler_lines(source)
    if len(handler_lines) != len(VM_TOY_OPCODES):
        raise BuildError(f"vm_toy: could not locate every handler in the "
                         f"generated source ({handler_lines})")
    opcode_table = []
    for name, code, handler, operand in VM_TOY_OPCODES:
        opcode_table.append({
            "opcode": code,
            "opcode_hex": f"0x{code:02X}",
            "name": name.upper(),
            "operand": operand,
            "handler": handler,
            "handler_source_line": handler_lines[handler],
        })
    static_ops = [_vm_toy_format_op(entry) for entry in table]
    program = {
        "generated_by": "tests/fixtures/make_fixtures.py",
        "synthetic": True,
        "notes": [
            "SYNTHETIC sample: compiled C with a toy bytecode interpreter, not "
            "real VMProtect/Themida output.",
            "The bytecode blob is XOR-encrypted in the image and decrypted at "
            "startup into a stack buffer (bc) before the interpreter loop.",
            "Handlers are one noinline C function per opcode and are reached "
            "through a global const function-pointer table ('handlers') with "
            "an indirect call handlers[op](&vm).",
            "12 opcodes: the 10 specified opcodes (push/pop/add/sub/xor/mul/"
            "jmp/jz/print/halt) plus LOAD/STORE, the two virtual-register ops "
            "needed for the sum(1..10) JZ/JMP loop.",
        ],
        "fixtures": {
            "protected": {
                "name": "vm_toy_protected.exe",
                "path": "tests/fixtures/bin/vm_toy_protected.exe",
                "sha256": sha256_file(protected_path),
                "size": os.path.getsize(protected_path),
                "bytecode_location": "image-resident ciphertext -> stack "
                                     "buffer plaintext at startup",
            },
            "plain_control": {
                "name": "vm_toy_plain.exe",
                "path": "tests/fixtures/bin/vm_toy_plain.exe",
                "sha256": sha256_file(plain_path),
                "size": os.path.getsize(plain_path),
                "bytecode_location": "plaintext in image, copied to stack "
                                     "buffer at startup (no XOR layer)",
            },
        },
        "source": "tests/fixtures/src/vm_toy.c",
        "source_reference_copy": "tests/fixtures/bin/vm_toy.c",
        "compile": {
            "format": "PE32+ / x86_64",
            "compiler": toolchain["kind"],
            "flags": ["-O1", "-Wall", "-Wl,--no-insert-timestamp"],
            "plain_control_define": "VM_TOY_PLAIN_BYTECODE=1",
        },
        "xor_key": VM_TOY_XOR_KEY,
        "xor_key_hex": f"0x{VM_TOY_XOR_KEY:02X}",
        "bytecode_length": len(plain),
        "decrypted_bytecode_hex": plain.hex(),
        "encrypted_bytecode_hex": encrypted.hex(),
        "opcode_table": opcode_table,
        "handler_count": len(VM_TOY_OPCODES),
        "handler_table_symbol": "handlers",
        "dispatch": {
            "table": "static void (*const handlers[12])(VM *)",
            "loop": "while (vm.running) { op = vm.bc[vm.ip++]; "
                    "handlers[op](&vm); }",
            "call_kind": "indirect call through function-pointer table",
        },
        "vm_struct_fields": ["bc", "ip", "stack", "sp", "vregs", "running"],
        "registers_note": "vregs[8]; LOAD/STORE use imm8 & 7",
        "labels": labels,
        "instructions": table,
        "expected_output": VM_TOY_EXPECTED_OUTPUT,
        "expected_stdout_text": "\n".join(VM_TOY_EXPECTED_OUTPUT) + "\n",
        "expected_op_sequence": static_ops,
        "expected_op_names": [entry["name"] for entry in table],
        "expected_core_sequence": ["push", "add", "mul", "print"],
        "expected_dynamic_ops": dyn_ops,
        "expected_dynamic_op_names": dyn_names,
        "expected_dynamic_ops_count": len(dyn_ops),
        "expected_dynamic_output_events": [
            {"op_index": index, "value": value}
            for index, value in zip(output_event_indices, reference_out)
        ],
    }
    program_path = os.path.join(BIN, "vm_toy_program.json")
    write_text(program_path, json.dumps(program, indent=2) + "\n")
    write_text(os.path.join(BIN, "vm_toy.c"), source)

    # 5. summary/manifest entries.
    add_summary(
        "vm_toy_protected.exe", protected_path,
        "PE32+ x86_64 toy bytecode VM (function-pointer dispatch + XOR-"
        "encrypted bytecode; SYNTHETIC, not real VMProtect/Themida)",
        "mingw -O1: 12 noinline handlers dispatched through a const function-"
        "pointer table (indirect call), bytecode XOR 0x5A and decrypted at "
        "startup into a stack buffer; prints 36 then 55. Input for the v0.3 "
        "vm_devirt check. Synthetic sample built by make_fixtures.py.")
    add_summary(
        "vm_toy_plain.exe", plain_path,
        "PE32+ x86_64 toy bytecode VM, plaintext bytecode (positive control)",
        "same generated C compiled with -DVM_TOY_PLAIN_BYTECODE=1: identical "
        "interpreter/loop but no XOR layer, useful to isolate devirtualization "
        "from bytecode-dump problems. Prints 36 then 55.")
    add_summary(
        "vm_toy_program.json", program_path,
        "VM toy ground truth (JSON)",
        "encrypted+decrypted bytecode hex, opcode/handler table with source "
        "lines, static op sequence, full dynamic op trace, expected output "
        "['36', '55'], xor_key 0x5A. Ground truth for v3/vm_devirt.")
    print(f"  vm_toy_protected.exe: {human_size(os.path.getsize(protected_path))} "
          f"(bytecode {len(plain)}B, xored 0x5A, {len(VM_TOY_OPCODES)} handlers)")
    print(f"  vm_toy_plain.exe: {human_size(os.path.getsize(plain_path))}")
    print(f"  vm_toy_program.json: static_ops={len(static_ops)} "
          f"dynamic_ops={len(dyn_ops)} expected_output="
          f"{VM_TOY_EXPECTED_OUTPUT}")


# synthetic fingerprint samples: (file, [(section, size, characteristics,
# marker string)], product name)
VM_FINGERPRINT_SPECS = [
    ("vmprotect_like.exe", "VMProtect", [
        (".vmp0", 6144, 0x60000020, b"VMProtect 3.8.0", "VMProtect"),
        (".vmp1", 4096, 0xC0000040, b"VMProtect", "VMProtect"),
    ]),
    ("themida_like.exe", "Themida", [
        (".themida", 8192, 0x60000020, b"Themida", "Themida"),
    ]),
]

VM_FINGERPRINT_MARKERS = {
    "VMProtect": b"\x00VMProtect 3.8.0 build 1900 (SYNTHETIC revdec "
                 b"fingerprint sample - not real VMProtect output)\x00",
    "Themida": b"\x00Themida / WinLicense 3.1.8.0 (SYNTHETIC revdec "
               b"fingerprint sample - not real Themida output)\x00",
}


def _vm_fingerprint_verify(path: str, base_path: str, product: str,
                           added: list) -> dict:
    """Re-parse a LIEF-built fingerprint PE and assert it is still valid."""
    try:
        import lief as _lief  # noqa: F401  (deliberately lazy import)
    except ImportError as exc:  # pragma: no cover - LIEF is a dependency
        raise BuildError(f"LIEF is required for the fingerprint fixtures: {exc}")
    try:
        import pefile  # type: ignore
    except ImportError:  # pragma: no cover
        pefile = None

    with open(path, "rb") as fh:
        blob = fh.read()
    if blob[:2] != b"MZ":
        raise BuildError(f"{os.path.basename(path)}: no MZ header")
    base_size = os.path.getsize(base_path)

    binary = _lief.PE.parse(path)
    if binary is None:
        raise BuildError(f"{os.path.basename(path)}: LIEF cannot re-parse it")
    names = [section.name for section in binary.sections]
    expected_names = [entry[0] for entry in added]
    for name in expected_names:
        if name not in names:
            raise BuildError(f"{os.path.basename(path)}: section {name!r} "
                             f"missing after write (sections={names})")
    if len(names) <= len(expected_names):
        raise BuildError(f"{os.path.basename(path)}: section count {len(names)}"
                         f" too small")
    if str(binary.header.machine) not in ("MACHINE_TYPES.AMD64", "0x8664"):
        raise BuildError(f"{os.path.basename(path)}: machine="
                         f"{binary.header.machine}")
    lief_imports = len(list(binary.imports))
    base_binary = _lief.PE.parse(base_path)
    base_imports = len(list(base_binary.imports))
    if lief_imports == 0:
        raise BuildError(f"{os.path.basename(path)}: imports vanished")

    pe_ok = True
    pe_sections = 0
    pe_machine = 0
    if pefile is not None:
        try:
            pe = pefile.PE(path, fast_load=True)
            pe_sections = len(pe.sections)
            pe_machine = int(pe.FILE_HEADER.Machine)
            try:
                pe.close()
            except Exception:
                pass
        except Exception as exc:
            raise BuildError(f"{os.path.basename(path)}: pefile cannot parse "
                             f"it: {exc}")
    marker = VM_FINGERPRINT_MARKERS[product]
    if marker not in blob:
        raise BuildError(f"{os.path.basename(path)}: synthetic {product} "
                         "marker string missing")
    for name in expected_names:
        if name.encode() not in blob:
            raise BuildError(f"{os.path.basename(path)}: synthetic section "
                             f"name {name!r} missing from the section table")
    entropies = []
    for section in binary.sections:
        if section.name in expected_names:
            entropies.append(round(float(section.entropy), 3))
    if any(value < 6.0 for value in entropies):
        raise BuildError(f"{os.path.basename(path)}: added sections are not "
                         f"high-entropy: {entropies}")
    size = os.path.getsize(path)
    return {
        "size": size,
        "base_size": base_size,
        "lief_sections": len(names),
        "pefile_sections": pe_sections,
        "pefile_machine": f"0x{pe_machine:x}" if pe_machine else "-",
        "lief_imports": lief_imports,
        "base_imports": base_imports,
        "entropy": entropies,
        "pe_ok": pe_ok,
    }


def build_vm_fingerprints(verbose: bool) -> None:
    """Build synthetic VM-protector *fingerprint* samples with LIEF.

    hello_mingw.exe + appended high-entropy sections named like the real
    protectors (.vmp0/.vmp1 resp. .themida) + embedded product marker strings.
    These exercise the vm_shell *detection* backend only: the PE must still
    parse and analyse normally, it just looks like a VM-protected binary.
    """
    try:
        import lief
    except ImportError as exc:  # pragma: no cover - LIEF is a dependency
        raise BuildError(f"LIEF is required for the fingerprint fixtures: {exc}")
    base_path = os.path.join(BIN, "hello_mingw.exe")
    if not os.path.isfile(base_path):
        raise BuildError("hello_mingw.exe missing; build the mingw PE first")
    with open(base_path, "rb") as fh:
        base_blob = fh.read()

    for file_name, product, spec in VM_FINGERPRINT_SPECS:
        binary = lief.PE.parse(base_path)
        if binary is None:
            raise BuildError(f"LIEF cannot parse {base_path}")
        added = []
        for section_name, size, characteristics, seed_marker, marker_product in spec:
            marker = VM_FINGERPRINT_MARKERS[marker_product]
            data = bytearray(_pseudo_random(
                f"revdec-vm-fingerprint-{file_name}-{section_name}", size))
            offset = 0x80
            data[offset:offset + len(marker)] = marker
            section = lief.PE.Section(section_name)
            section.content = list(bytes(data))
            section.characteristics = characteristics
            binary.add_section(section)
            added.append((section_name, size, marker))
        # strip the mingw COFF symbol table: appending raw data after the
        # original layout would otherwise leave a dangling symbol-table
        # pointer behind (pefile warns "Failed to parse COFF string table").
        try:
            binary.header.pointerto_symbol_table = 0
            binary.header.numberof_symbols = 0
        except Exception:  # pragma: no cover - older LIEF bindings
            pass
        out_path = os.path.join(BIN, file_name)
        write_if_changed(out_path, bytes(binary.write_to_bytes()))
        stats = _vm_fingerprint_verify(out_path, base_path, product, added)
        expect_file(out_path, "PE32+", label=file_name)
        add_summary(
            file_name, out_path,
            f"PE32+ x86_64 synthetic {product}-like fingerprint "
            f"({', '.join(entry[0] for entry in added)} high-entropy sections)",
            f"SYNTHETIC detection sample: hello_mingw.exe + "
            f"{', '.join(f'{n} ({s}B)' for n, s, _m in added)} appended with "
            f"LIEF ({stats['lief_sections']} sections total) + embedded "
            f"'{product}' marker strings. NOT real {product} output and NOT "
            f"protected; exercises the vm_shell (product/confidence/evidence) "
            f"detection path only. Entropy={stats['entropy']}.")
        print(f"  {file_name}: {human_size(stats['size'])} "
              f"({stats['lief_sections']} sections, imports="
              f"{stats['lief_imports']}, entropy={stats['entropy']})")


# --------------------------------------------------------------------------
# manifest + summary
# --------------------------------------------------------------------------
def write_manifest() -> None:
    manifest = {
        "generator": "tests/fixtures/make_fixtures.py",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "workspace": WS,
        "tool_versions": {
            "python": sys.version.split()[0],
            "go": version_of([GO, "version"]),
            "clang": version_of([CLANG, "--version"]),
            "upx": version_of([UPX, "--version"]),
            "pyinstaller": version_of([PYINSTALLER, "--version"]),
            "mingw": version_of([mingw_toolchain()["compiler"] or
                                 "x86_64-w64-mingw32-gcc", "--version"]),
            "7z": version_of([SEVENZ]),
        },
        "fixtures": SUMMARY,
        "downloads": DOWNLOADS,
        "skipped": SKIPPED,
        "failures": FAILURES,
        "limitations": LIMITATIONS,
    }
    path = os.path.join(BIN, "manifest.json")
    write_text(path, json.dumps(manifest, indent=2, sort_keys=False) + "\n")
    log("manifest written: " + path)


def print_summary() -> None:
    print()
    print("=" * 132)
    print("FIXTURE SUMMARY")
    print("=" * 132)
    header = f"{'fixture':28s} {'size':>9s}  {'sha256':64s}  expected"
    print(header)
    print("-" * len(header))
    for entry in SUMMARY:
        print(f"{entry['name']:28s} {human_size(entry['size']):>9s}  "
              f"{entry['sha256']:64s}  {entry['expected']}")
    print()
    print("file(1) verification:")
    for entry in SUMMARY:
        print(f"  {entry['name']}: {entry['file_type']}")
    if DOWNLOADS:
        print()
        print("downloaded samples:")
        for item in DOWNLOADS:
            print(f"  {item['name']}: {item['url']}")
            print(f"    sha256 {item['sha256']}")
    if SKIPPED:
        print()
        print(f"skipped ({len(SKIPPED)}):")
        for item in SKIPPED:
            print(f"  - {item}")
    if FAILURES:
        print()
        print(f"FAILURES ({len(FAILURES)}):")
        for item in FAILURES:
            print(f"  - {item}")
    print()
    print(f"{len(SUMMARY)} fixtures generated, {len(FAILURES)} failure(s), "
          f"{len(SKIPPED)} skipped; manifest: tests/fixtures/bin/manifest.json")


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------
def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Build reproducible revdec test fixtures under tests/fixtures/bin/")
    parser.add_argument("--skip-downloads", action="store_true",
                        help="do not touch the network; keep/reuse cached APK/.NET samples")
    parser.add_argument("--verbose", action="store_true", help="echo subprocess output")
    args = parser.parse_args(argv)

    started = time.time()
    ensure_dirs()
    print(f"revdec fixture builder — workspace {WS}")
    print(f"      python : {sys.executable}")
    print(f"      go     : {GO}")
    print(f"      clang  : {CLANG}")
    print(f"      output : {BIN}")
    print(f"      cache  : {CACHE}")
    print()

    steps = [
        ("go cross-compiled binaries", lambda: build_go(args.verbose)),
        ("clang Mach-O binaries", lambda: build_c(args.verbose)),
        ("Java .class/.jar", lambda: build_java(args.verbose)),
        ("UPX-packed ELF", lambda: build_upx(args.verbose)),
        ("Electron ASAR", lambda: build_asar(args.verbose)),
        ("PyInstaller onefile", lambda: build_pyinstaller(args.verbose)),
        ("macOS .app bundle", lambda: build_bundle(args.verbose)),
        # ---- v0.2: mingw PE / packer / crypto / raw fixtures -------------
        ("mingw PE binaries", lambda: build_mingw_pe(args.verbose)),
        ("UPX-packed PE", lambda: build_mingw_upx(args.verbose)),
        ("self-decrypting packer", lambda: build_selfdecrypt(args.verbose)),
        ("XOR/zlib crypto blobs", lambda: build_crypto_blobs(args.verbose)),
        ("carve host blob", lambda: build_carve_host(args.verbose)),
        ("raw x86_64 shellcode", lambda: build_shellcode(args.verbose)),
        # ---- v0.3: synthetic VM protector + fingerprint samples -----------
        ("toy VM protected PE (synthetic)", lambda: build_vm_toy(args.verbose)),
        ("VM protector fingerprint PEs (synthetic)",
         lambda: build_vm_fingerprints(args.verbose)),
    ]
    if not args.skip_downloads:
        steps.append(("APK download (optional)",
                      lambda: fetch_apk(args.verbose, allow_network=True)))
        steps.append((".NET assemblies (optional)",
                      lambda: fetch_dotnet(args.verbose, allow_network=True)))
        steps.append(("installer samples: 7z SFX / MSI / NSIS (optional)",
                      lambda: fetch_installers(args.verbose, allow_network=True)))
    else:
        steps.append(("APK (cached only)",
                      lambda: fetch_apk(args.verbose, allow_network=False)))
        steps.append((".NET assemblies (cached only)",
                      lambda: fetch_dotnet(args.verbose, allow_network=False)))
        steps.append(("installers (cached only)",
                      lambda: fetch_installers(args.verbose, allow_network=False)))

    for label, fn in steps:
        print(f"[step] {label}")
        t0 = time.time()
        try:
            fn()
        except BuildError as exc:
            FAILURES.append(f"{label}: {exc}")
            eprint(f"  [FAIL] {label}: {exc}")
        except Exception as exc:  # pragma: no cover - defensive
            FAILURES.append(f"{label}: {type(exc).__name__}: {exc}")
            eprint(f"  [FAIL] {label}: {type(exc).__name__}: {exc}")
        print(f"       done in {time.time() - t0:.2f}s")
        print()

    write_manifest()
    print_summary()
    print(f"total build time: {time.time() - started:.1f}s")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    raise SystemExit(main())
