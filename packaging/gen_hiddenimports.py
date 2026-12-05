"""输出 PyInstaller 需要的 --hidden-import 参数（动态加载的后端/模块）。"""
from revdec.backends import BACKEND_MODULES

mods = [f"revdec.backends.{m}" for m in BACKEND_MODULES]
mods += [
    "revdec.unpack.api", "revdec.unpack.emulate", "revdec.unpack.pe_rebuild",
    "revdec.unpack.peinfo", "revdec.unpack.vmshell",
    "revdec.vm.trace", "revdec.vm.handlers", "revdec.vm.devirt", "revdec.vmstate",
    "revdec.snapshot", "revdec.dumpimport", "revdec.loadfix",
    "revdec.macho_slice", "revdec.funcbounds_elf", "revdec.apple",
]
print(" ".join(f"--hidden-import {m}" for m in mods))
