#!/bin/sh
# revdec launcher - uses the vendored brew-Python-3.12 virtualenv.
set -e
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
export PYTHONPATH="$ROOT${PYTHONPATH:+:$PYTHONPATH}"
exec "$ROOT/.venv/bin/python" -m revdec "$@"
