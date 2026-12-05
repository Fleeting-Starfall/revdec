"""Toolchain discovery.

Every external backend (radare2, Ghidra, jadx, apktool, UPX, GoReSym, pycdc,
java, go, ...) is registered here.  Lookup order: environment override ->
vendored ``tools/`` directory -> ``PATH``.  Tools are never assumed to exist;
backends degrade gracefully when a tool is missing.
"""
from __future__ import annotations

import glob
import os
import shutil
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .util import decode, run_cmd

WORKSPACE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# 桌面版把完整工具链随应用分发，路径由应用壳通过环境变量注入
TOOLS_DIR = os.environ.get("REVDEC_TOOLS_DIR") or os.path.join(WORKSPACE, "tools")


def _first_glob(pattern: str) -> Optional[str]:
    matches = sorted(glob.glob(pattern))
    return matches[0] if matches else None


def _at(env_name: str) -> Optional[str]:
    return os.environ.get(env_name)


def _xcrun(name: str) -> Optional[str]:
    """Resolve an Xcode-shipped tool (llvm-dwarfdump, swift-demangle, ...)."""
    import subprocess
    try:
        out = subprocess.run(["xcrun", "--find", name], stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, timeout=10, text=True)
        path = (out.stdout or "").strip()
        if out.returncode == 0 and path and os.path.isfile(path):
            return path
    except Exception:
        pass
    return None


def _cands(env_name: str, *defaults: Optional[str]) -> List[Optional[str]]:
    """Environment override wins; if set (even to a missing path) no fallback."""
    override = os.environ.get(env_name)
    if override is not None:
        return [override]
    return list(defaults)


@dataclass
class Tool:
    name: str
    kind: str  # "exe" | "jar" | "dir"
    path: str
    launcher: List[str] = field(default_factory=list)  # for "jar": e.g. [java]
    extra_env: Dict[str, str] = field(default_factory=dict)
    version: str = ""
    description: str = ""

    @property
    def available(self) -> bool:
        if self.kind == "dir":
            return os.path.isdir(self.path)
        return os.path.isfile(self.path)

    def env(self, base: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        env = dict(base or {})
        env.update(self.extra_env)
        return env

    def cmd(self, *args: str) -> List[str]:
        argv = [str(a) for a in args]
        if self.kind == "jar":
            return [*self.launcher, "-jar", self.path, *argv]
        return [self.path, *argv]

    def run(self, *args: str, timeout: float = 300.0, cwd: Optional[str] = None,
            env: Optional[Dict[str, str]] = None):
        return run_cmd(self.cmd(*args), timeout=timeout, cwd=cwd,
                       env=self.env(env))

    def try_version(self, *flags: str) -> str:
        if not self.available:
            return ""
        try:
            res = self.run(*(flags or ("--version",)), timeout=30)
            text = (decode(res.stdout) + decode(res.stderr)).strip()
            return text.splitlines()[0][:160] if text else ""
        except Exception:
            return ""


class Toolchain:
    """Discovers and runs external tools."""

    def __init__(self, workspace: str = WORKSPACE) -> None:
        self.workspace = workspace
        self.tools_dir = (os.environ.get("REVDEC_TOOLS_DIR")
                          or os.path.join(workspace, "tools"))
        self.bin_dir = os.path.join(self.tools_dir, "bin")
        self.java_home = self._find_java_home()
        self._tools: Dict[str, Tool] = {}
        self._discover()

    # ---------------------------------------------------------------- discovery
    def _find_java_home(self) -> str:
        env = _at("REVDEC_JAVA_HOME") or _at("JAVA_HOME")
        if env and os.path.isfile(os.path.join(env, "bin", "java")):
            return env
        patterns = [
            # Ghidra 12.x requires JDK 25+, so prefer the newer vendored JDK.
            os.path.join(self.tools_dir, "jdk25", "*", "Contents", "Home"),
            os.path.join(self.tools_dir, "jdk25", "*"),
            os.path.join(self.tools_dir, "jdk", "*", "Contents", "Home"),
            os.path.join(self.tools_dir, "jdk", "*"),
            "/opt/homebrew/opt/openjdk@21",
            "/opt/homebrew/opt/openjdk",
            "/Library/Java/JavaVirtualMachines/*/Contents/Home",
        ]
        for pattern in patterns:
            p = _first_glob(pattern)
            if p and os.path.isfile(os.path.join(p, "bin", "java")):
                return p
        java = shutil.which("java")
        if java:
            real = os.path.realpath(java)
            if os.path.isfile(real):
                return os.path.dirname(os.path.dirname(real))
        return ""

    def _r2_env(self) -> Dict[str, str]:
        root = os.path.join(self.tools_dir, "radare2")
        versions = sorted(glob.glob(os.path.join(root, "lib", "radare2", "*")))
        ver = os.path.basename(versions[-1]) if versions else ""
        env = {
            "DYLD_LIBRARY_PATH": os.path.join(root, "lib"),
            "LD_LIBRARY_PATH": os.path.join(root, "lib"),
            "R2_LIBR_PLUGINS": os.path.join(root, "lib", "radare2", ver),
            "R2_DATA": os.path.join(root, "share", "radare2", ver),
            "R2_PREFIX": root,
        }
        return {k: v for k, v in env.items() if os.path.exists(v) or k in
                ("DYLD_LIBRARY_PATH", "LD_LIBRARY_PATH")}

    def _java_env(self) -> Dict[str, str]:
        if not self.java_home:
            return {}
        # Ghidra's launch.sh prefers `java` from PATH over JAVA_HOME, and macOS
        # ships a broken /usr/bin/java stub - so prepend the vendored JDK.
        return {
            "JAVA_HOME": self.java_home,
            "PATH": os.path.join(self.java_home, "bin") + os.pathsep
                    + os.environ.get("PATH", ""),
        }

    def _ghidra_launcher(self) -> Optional[str]:
        for pattern in (
            os.path.join(self.tools_dir, "ghidra", "ghidra_*", "support", "analyzeHeadless"),
            os.path.join(self.tools_dir, "ghidra_*", "support", "analyzeHeadless"),
            os.path.join(self.tools_dir, "ghidra", "support", "analyzeHeadless"),
        ):
            p = _first_glob(pattern)
            if p and os.path.isfile(p):
                return p
        return shutil.which("analyzeHeadless")

    def _discover(self) -> None:
        T = self.tools_dir
        binp = lambda name: os.path.join(self.bin_dir, name)
        java = os.path.join(self.java_home, "bin", "java") if self.java_home else None
        if not (java and os.path.isfile(java)):
            java = shutil.which("java")
        java_env = self._java_env()

        def add_exe(name: str, candidates: List[Optional[str]],
                    env: Optional[Dict[str, str]] = None, desc: str = "") -> None:
            for cand in candidates:
                if cand and os.path.isfile(cand):
                    self._tools[name] = Tool(name, "exe", cand, [], env or {}, "", desc)
                    return

        # radare2: vendored .pkg payload needs its own dylib paths
        r2_env = self._r2_env()
        add_exe("r2", _cands("REVDEC_R2", os.path.join(T, "radare2", "bin", "r2"),
                             shutil.which("r2")), r2_env, "radare2")
        add_exe("rabin2", _cands("REVDEC_RABIN2",
                                 os.path.join(T, "radare2", "bin", "rabin2"),
                                 shutil.which("rabin2")), r2_env,
                "radare2 frontend")
        add_exe("rasm2", [os.path.join(T, "radare2", "bin", "rasm2"),
                          shutil.which("rasm2")], r2_env, "radare2 assembler")

        # unpackers
        add_exe("upx", _cands("REVDEC_UPX", binp("upx"), shutil.which("upx")), {},
                "UPX packer")
        add_exe("pycdc", _cands("REVDEC_PYCDC", binp("pycdc"),
                                shutil.which("pycdc")), {}, "pycdc (pyc -> py)")
        add_exe("pycdas", [binp("pycdas"), shutil.which("pycdas")], {},
                "pycdas (pyc disassembler)")

        # JVM
        add_exe("java", [java, shutil.which("java")], java_env, "JVM")

        # jadx ships a shell launcher
        add_exe("jadx", _cands("REVDEC_JADX", binp("jadx"),
                               os.path.join(T, "jadx", "bin", "jadx"),
                               shutil.which("jadx")), java_env, "jadx (dex -> java)")

        # apktool: jar driven by java
        for cand in _cands("REVDEC_APKTOOL", binp("apktool.jar"),
                           os.path.join(T, "apktool.jar")):
            if cand and os.path.isfile(cand):
                self._tools["apktool"] = Tool(
                    "apktool", "jar", cand,
                    [java] if java else [], java_env, "", "apktool (apk decode)")
                break

        # Ghidra headless
        ghidra = self._ghidra_launcher()
        if ghidra:
            self._tools["ghidra"] = Tool("ghidra", "exe", ghidra, [], java_env, "",
                                         "Ghidra headless analyzer + decompiler")

        # Go
        add_exe("go", [shutil.which("go"), "/opt/homebrew/bin/go"], {}, "Go toolchain")
        add_exe("gore", _cands("REVDEC_GORE", binp("gore"),
                               shutil.which("gore")), {}, "GoReSym (Go symbol recovery)")

        # Rust symbol demangler (v0 + legacy); installed by scripts/bootstrap.sh
        # when a Rust toolchain is present.
        add_exe("rustfilt", _cands("REVDEC_RUSTFILT",
                                   os.path.join(T, "cargo-tools", "bin", "rustfilt"),
                                   shutil.which("rustfilt")), {},
                "rustfilt (Rust symbol demangler)")

        # LLVM DWARF dumper: debug info for ELF / Mach-O / MinGW PE.
        add_exe("llvm-dwarfdump", _cands("REVDEC_DWARFDUMP",
                                         _xcrun("llvm-dwarfdump"),
                                         shutil.which("llvm-dwarfdump")), {},
                "LLVM DWARF dumper (debug info)")

        # PDB / MSVC debug info tooling (LLVM).  llvm-mingw ships llvm-pdbutil;
        # Homebrew LLVM ships both llvm-pdbutil and llvm-undname.
        add_exe("llvm-pdbutil", _cands("REVDEC_PDBUTIL",
                                       os.path.join(T, "llvm-mingw", "bin", "llvm-pdbutil"),
                                       os.path.join("/opt/homebrew/opt/llvm/bin", "llvm-pdbutil"),
                                       shutil.which("llvm-pdbutil")), {},
                "LLVM PDB dumper (Windows debug info)")
        add_exe("llvm-undname", _cands("REVDEC_UNDNAME",
                                       os.path.join("/opt/homebrew/opt/llvm/bin", "llvm-undname"),
                                       shutil.which("llvm-undname")), {},
                "LLVM MSVC name undecorator")

        # 7-Zip (installers: NSIS/Inno/MSI/CAB, archives, DMG ...)
        add_exe("7z", _cands("REVDEC_7Z", os.path.join(T, "7z", "7zz"),
                             os.path.join(T, "7z", "7z"), shutil.which("7zz"),
                             shutil.which("7z")), {},
                "7-Zip (installer/archive extractor)")

        # .NET SDK + ilspycmd (C# decompiler).  ilspycmd is an apphost that
        # needs DOTNET_ROOT (or dotnet on PATH) to find the runtime.
        dotnet_dir = os.path.join(T, "dotnet")
        dotnet_env = {}
        if os.path.isdir(dotnet_dir):
            dotnet_env = {
                "DOTNET_ROOT": dotnet_dir,
                "PATH": dotnet_dir + os.pathsep + os.environ.get("PATH", ""),
            }
        add_exe("dotnet", _cands("REVDEC_DOTNET", os.path.join(dotnet_dir, "dotnet"),
                                 shutil.which("dotnet")), dotnet_env, ".NET SDK")
        add_exe("ilspycmd", _cands("REVDEC_ILSPYCMD",
                                   os.path.join(T, "dotnet-tools", "ilspycmd"),
                                   shutil.which("ilspycmd")), dotnet_env,
                "ILSpy C# decompiler")

        swift_demangle = _xcrun("swift-demangle")
        if swift_demangle:
            add_exe("swift-demangle", _cands("REVDEC_SWIFT_DEMANGLE", swift_demangle),
                    {}, "swift-demangle")

        # native helpers
        for name in ("otool", "nm", "codesign", "objdump", "lldb", "file", "strings",
                     "unzip", "ditto", "c++filt", "x86_64-w64-mingw32-gcc",
                     "i686-w64-mingw32-gcc"):
            p = shutil.which(name)
            if p:
                self._tools[name] = Tool(name, "exe", p, [], {}, "", name)

        # Windows PE cross compiler (llvm-mingw, vendored): used for fixtures
        # and for building test stubs; register both common aliases.
        mingw_bin = os.path.join(T, "llvm-mingw", "bin")
        if os.path.isdir(mingw_bin):
            mingw_env = {"PATH": mingw_bin + os.pathsep + os.environ.get("PATH", "")}
            for alias in ("x86_64-w64-mingw32-gcc", "x86_64-w64-mingw32-clang",
                          "i686-w64-mingw32-gcc", "llvm-mingw"):
                cand = os.path.join(mingw_bin, alias)
                if os.path.isfile(cand):
                    self._tools[alias] = Tool(alias, "exe", cand, [], mingw_env, "",
                                              "mingw-w64 cross compiler (PE)")
            self._tools["mingw"] = Tool(
                "mingw", "dir", mingw_bin, [], mingw_env, "", "llvm-mingw toolchain")

        # cheap version probes
        probes = {
            "r2": ("-v",), "upx": ("--version",), "java": ("-version",),
            "go": ("version",), "pycdc": ("-h",), "jadx": ("--version",),
            "file": ("--version",), "gore": ("-h",),
            "7z": ("i",), "dotnet": ("--version",), "ilspycmd": ("--version",),
            "llvm-dwarfdump": ("--version",),
        }
        for name, flags in probes.items():
            tool = self._tools.get(name)
            if tool and tool.available:
                try:
                    tool.version = tool.try_version(*flags)
                except Exception:
                    tool.version = ""
        if "ghidra" in self._tools:
            self._tools["ghidra"].version = "Ghidra headless"
        if "apktool" in self._tools:
            self._tools["apktool"].version = "apktool 3.0.3"

    # -------------------------------------------------------------------- API
    def get(self, name: str) -> Optional[Tool]:
        return self._tools.get(name)

    def has(self, name: str) -> bool:
        t = self._tools.get(name)
        return bool(t and t.available)

    def require(self, name: str) -> Tool:
        t = self.get(name)
        if not t or not t.available:
            raise RuntimeError(f"tool '{name}' is not installed")
        return t

    def status(self) -> Dict[str, Dict[str, str]]:
        out = {}
        for name, tool in sorted(self._tools.items()):
            out[name] = {
                "available": "yes" if tool.available else "no",
                "path": tool.path,
                "version": tool.version,
                "description": tool.description,
            }
        return out

    def python(self) -> str:
        venv_py = os.path.join(self.workspace, ".venv", "bin", "python")
        return venv_py if os.path.isfile(venv_py) else "python3"
