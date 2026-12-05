#!/usr/bin/env bash
# 收集完整分析工具链到 Tauri 资源目录（随桌面应用一起分发）
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
DEST="$ROOT/revdec/gui/frontend/src-tauri/tools"
SRC="$ROOT/tools"
echo "收集工具链：$SRC -> $DEST"
rm -rf "$DEST"
mkdir -p "$DEST"
# 分析工具（不含构建工具/样本下载/参考仓库）
for item in bin radare2 ghidra jdk25 jadx 7z dotnet dotnet-tools; do
  if [ -e "$SRC/$item" ]; then
    cp -R "$SRC/$item" "$DEST/$item"
    echo "  + $item"
  fi
done
[ -f "$SRC/apktool.jar" ] && cp "$SRC/apktool.jar" "$DEST/" && echo "  + apktool.jar"
# Ghidra 的 JDK 绝对路径在打包后失效：清空后由运行时 PATH/JAVA_HOME 指向内置 JDK25
for f in "$DEST"/ghidra/*/support/launch.properties; do
  [ -f "$f" ] && sed -i '' 's|^JAVA_HOME_OVERRIDE=.*|JAVA_HOME_OVERRIDE=|' "$f" 2>/dev/null || true
done
echo "完成：$(du -sh "$DEST" | cut -f1)"
