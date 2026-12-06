#!/usr/bin/env bash
# 一键构建 revdec 桌面应用（macOS：revdec.app + revdec.dmg，内置完整分析工具链）
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
NODE_BIN="${NODE_BIN:-$ROOT/tools/node/bin}"
export PATH="$NODE_BIN:/opt/homebrew/bin:$PATH"
APP_DIR="$ROOT/revdec/gui/frontend/src-tauri"
APP="$APP_DIR/target/release/bundle/macos/revdec.app"
DMG="$APP_DIR/target/release/bundle/dmg/revdec_0.1.0_aarch64.dmg"

echo "[1/6] 构建前端（React → static/）"
(cd revdec/gui/frontend && npm install --no-audit --no-fund && npm run build)

echo "[2/6] PyInstaller 打包分析引擎（sidecar）"
rm -rf dist build
.venv/bin/pyinstaller --noconfirm --clean --onedir --name revdec-server \
  --paths . --add-data "revdec/gui/static:revdec/gui/static" \
  --hidden-import revdec.gui.jobs packaging/sidecar_entry.py
HIDDEN=$(.venv/bin/python packaging/gen_hiddenimports.py)
.venv/bin/pyinstaller --noconfirm --onedir --name revdec-cli \
  --paths . --collect-submodules revdec --collect-all lief \
  --hidden-import capstone --hidden-import pefile $HIDDEN packaging/cli_entry.py

echo "[3/6] 收集完整工具链（radare2/Ghidra/JDK/jadx/apktool/UPX/7z/.NET…）"
./scripts/collect_toolchain.sh

echo "[4/6] 构建 .app（大工具链在打包后注入，避免 tauri-build 复制大目录的权限问题）"
python3 - <<'PY'
import json, os
p = 'revdec/gui/frontend/src-tauri/tauri.conf.json'
d = json.load(open(p))
d['build']['frontendDist'] = os.path.abspath('revdec/gui/static')
d['bundle']['resources'] = [r for r in d['bundle']['resources'] if r != 'tools']
json.dump(d, open(p, 'w'), indent=2, ensure_ascii=False)
PY
rm -rf "$APP_DIR/sidecar/revdec-server" "$APP_DIR/sidecar/revdec-cli"
mkdir -p "$APP_DIR/sidecar"
cp -R dist/revdec-server "$APP_DIR/sidecar/revdec-server"
cp -R dist/revdec-cli "$APP_DIR/sidecar/revdec-cli"
(cd revdec/gui/frontend && npx tauri build --bundles app)

echo "[5/6] 注入完整工具链并签名"
rm -rf "$APP/Contents/Resources/tools"
cp -R "$APP_DIR/tools" "$APP/Contents/Resources/tools"
codesign --force --deep --sign - "$APP" 2>/dev/null || true

echo "[6/6] 制作安装镜像"
hdiutil detach /Volumes/revdec -force 2>/dev/null || true
rm -f "$DMG"
mkdir -p "$(dirname "$DMG")"
hdiutil create -volname "revdec" -srcfolder "$APP" -ov -format UDZO "$DMG" >/dev/null
echo "完成："
echo "  $APP"
echo "  $DMG"
