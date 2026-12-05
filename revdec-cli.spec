# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_submodules
from PyInstaller.utils.hooks import collect_all

datas = []
binaries = []
hiddenimports = ['capstone', 'pefile', 'revdec.backends.strings_backend', 'revdec.backends.funcbounds_backend', 'revdec.backends.dump_backend', 'revdec.backends.snapshot_backend', 'revdec.backends.loadfix_backend', 'revdec.backends.components_backend', 'revdec.backends.lief_backend', 'revdec.backends.pefile_backend', 'revdec.backends.elftools_backend', 'revdec.backends.macho_backend', 'revdec.backends.dotnet_backend', 'revdec.backends.dotnet_csharp_backend', 'revdec.backends.upx_backend', 'revdec.backends.unpack_force_backend', 'revdec.backends.vm_shell_backend', 'revdec.backends.vm_devirt_backend', 'revdec.backends.archive_backend', 'revdec.backends.carve_backend', 'revdec.backends.crypto_backend', 'revdec.backends.raw_backend', 'revdec.backends.apk_backend', 'revdec.backends.asar_backend', 'revdec.backends.pyinstaller_backend', 'revdec.backends.bundle_backend', 'revdec.backends.r2_backend', 'revdec.backends.ghidra_backend', 'revdec.backends.gosym_backend', 'revdec.unpack.api', 'revdec.unpack.emulate', 'revdec.unpack.pe_rebuild', 'revdec.unpack.peinfo', 'revdec.unpack.vmshell', 'revdec.vm.trace', 'revdec.vm.handlers', 'revdec.vm.devirt', 'revdec.vmstate', 'revdec.snapshot', 'revdec.dumpimport', 'revdec.loadfix', 'revdec.macho_slice', 'revdec.funcbounds_elf', 'revdec.apple']
hiddenimports += collect_submodules('revdec')
tmp_ret = collect_all('lief')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]


a = Analysis(
    ['packaging/cli_entry.py'],
    pathex=['.'],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='revdec-cli',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='revdec-cli',
)
