#!/usr/bin/env bash
# revdec 生产安装：把当前 checkout 装成 `revdec` 命令（使用 vendored brew Python 3.12 venv）。
#
#   ./scripts/install.sh            # editable install + 命令包装
#   ./scripts/install.sh --bin DIR  # 把 revdec 软链到自定义 bin 目录
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
PY="$ROOT/.venv/bin/python"
BIN_DIR="${2:-$ROOT/bin}"

say() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }

[[ -x "$PY" ]] || { echo "error: venv missing; run ./scripts/bootstrap.sh first" >&2; exit 1; }

say "installing revdec (editable) into $ROOT/.venv"
"$ROOT/.venv/bin/pip" install --no-build-isolation -e "$ROOT" >/dev/null
mkdir -p "$BIN_DIR"
ln -sf "$ROOT/.venv/bin/revdec" "$BIN_DIR/revdec"
say "installed: $BIN_DIR/revdec -> $ROOT/.venv/bin/revdec"
echo
echo "把下面这行加进 ~/.zshrc 就能全局用 revdec："
echo "  export PATH=\"$BIN_DIR:\$PATH\""
echo
"$BIN_DIR/revdec" doctor || true
