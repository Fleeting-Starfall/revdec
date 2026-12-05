"""Backend registry.

Each backend lives in its own module under ``revdec/backends/`` and is
discovered automatically: a module opts in by defining ``BACKENDS = [...]``
(or simply by defining :class:`Backend` subclasses).  A module that fails to
import (missing optional dependency, partially installed tool) is skipped, so
the toolkit always runs with whatever is available.
"""
from __future__ import annotations

import importlib
from typing import Dict, List

from .base import STAGE_ORDER, Backend

# Modules are imported in this order; the order inside a stage comes from
# Backend.priority.  Files that do not exist yet are skipped silently.
BACKEND_MODULES = [
    "strings_backend",       # generic: strings, entropy, protection flags
    "funcbounds_backend",    # PE .pdata / Mach-O LC_FUNCTION_STARTS bounds
    "dump_backend",          # dynamic memory dump import (PE-sieve/Scylla/raw)
    "snapshot_backend",      # unpack stage snapshot diff / candidate rebuild
    "loadfix_backend",       # rebuilt-image loadability repair / validation
    "components_backend",    # third-party component / SBOM fingerprinting
    "lief_backend",          # LIEF: PE / ELF / Mach-O / DEX / APK universal parser
    "pefile_backend",        # PE enrichment: resources, PDB, TLS, Rich header
    "elftools_backend",      # ELF enrichment: notes, build-id, symbol versions
    "macho_backend",         # Mach-O enrichment: dylibs, entitlements, objc
    "apple_meta_backend",    # Swift 5 + ObjC runtime metadata (types/fields/selectors)
    "cxx_names_backend",     # Itanium C++/Rust symbol demangling (c++filt)
    "rust_names_backend",    # Rust v0/legacy symbol demangling (rustfilt)
    "pdb_backend",           # PDB: subprogram signatures, struct/enum layout
    "debuginfo_backend",     # DWARF: subprogram signatures, struct/enum layout
    "dotnet_backend",        # .NET metadata via dnfile
    "dotnet_csharp_backend", # .NET -> C# source via ilspycmd
    "upx_backend",           # unpack UPX
    "unpack_force_backend",  # emulation-based forced unpacking (Unicorn)
    "vm_shell_backend",      # VM shell detection (VMProtect/Themida/...)
    "vm_devirt_backend",     # VM dispatcher tracing + partial devirtualization
    "archive_backend",       # installers/archives via 7-Zip (NSIS/Inno/MSI/CAB/...)
    "carve_backend",         # embedded payload carving + recursion
    "crypto_backend",        # XOR / compressed-stream forced decoding
    "raw_backend",           # raw code / shellcode analysis
    "apk_backend",           # APK/JAR -> smali/java/resources (jadx+apktool)
    "asar_backend",          # Electron asar extraction
    "pyinstaller_backend",   # PyInstaller CArchive -> pyc -> py
    "bundle_backend",        # macOS .app bundle traversal
    "r2_backend",            # radare2 analysis / disassembly / pdc
    "ghidra_backend",        # Ghidra headless decompiler
    "gosym_backend",         # GoReSym: Go symbol recovery
]


def all_backends(tc) -> Dict[str, List[Backend]]:
    """Instantiate every importable backend, grouped by stage."""
    registry: Dict[str, List[Backend]] = {stage: [] for stage in STAGE_ORDER}
    for modname in BACKEND_MODULES:
        try:
            module = importlib.import_module(f".{modname}", __package__)
        except Exception:
            continue
        classes = getattr(module, "BACKENDS", None)
        if classes is None:
            classes = [
                obj for obj in vars(module).values()
                if isinstance(obj, type) and issubclass(obj, Backend)
                and obj is not Backend and getattr(obj, "name", "backend") != "backend"
            ]
        for cls in classes:
            try:
                backend = cls(tc)
            except Exception:
                continue
            registry.setdefault(backend.stage, []).append(backend)
    return registry
