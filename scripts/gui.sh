#!/usr/bin/env bash
# 启动 revdec 图形界面（本地网页版，浏览器打开）
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
exec "$ROOT/.venv/bin/python" -m revdec gui "$@"
