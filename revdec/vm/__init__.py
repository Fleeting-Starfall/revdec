"""VM devirtualization package (v0.3).

Public entry points
-------------------
* :func:`devirtualize` - full pipeline: Unicorn trace -> dispatcher/handler
  detection -> bytecode dump -> differential handler probing -> recovered ops.
* :func:`trace_pe` - phase 1 only (trace + detection), for debugging.
* :func:`capture_snapshots` - phase 2 (clean per-handler entry states).
"""
from __future__ import annotations

from .devirt import DevirtResult, devirtualize, probe_only
from .handlers import (ProbeEngine, classify_handler, evaluate_ops,
                       reconstruct_ops)
from .trace import (TraceResult, capture_snapshots, trace_pe)

__all__ = [
    "DevirtResult", "devirtualize", "probe_only",
    "ProbeEngine", "classify_handler", "evaluate_ops", "reconstruct_ops",
    "TraceResult", "capture_snapshots", "trace_pe",
]
