"""Forced unpacking (强制脱壳) via CPU emulation.

``emulate`` executes a packer stub under Unicorn with stubbed WinAPI imports,
watches memory writes and control flow to find the original entry point (OEP),
then snapshots the guest address space.  ``pe_rebuild`` turns that snapshot back
into a valid, analysable PE (section overlay, appended OEP section, IAT/import
reconstruction).

Exports are resolved lazily so ``python -m revdec.unpack.emulate`` does not
double-import the module.
"""
from __future__ import annotations

from .pe_rebuild import RebuildResult, rebuild, validate_pe  # noqa: F401
from .peinfo import PEImage  # noqa: F401

_LAZY = {
    "ForceUnpacker": ".emulate",
    "Limits": ".emulate",
    "UnpackResult": ".emulate",
    "OepCandidate": ".emulate",
}


def __getattr__(name: str):
    module_name = _LAZY.get(name)
    if module_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    import importlib
    module = importlib.import_module(module_name, __name__)
    return getattr(module, name)


__all__ = ["ForceUnpacker", "Limits", "UnpackResult", "OepCandidate",
           "rebuild", "validate_pe", "RebuildResult", "PEImage"]
