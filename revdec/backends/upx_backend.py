"""UPX unpacker backend (stage ``unpack``).

UPX is by far the most common executable packer.  When the file carries a UPX
signature (triage hint, ``UPX!`` magic in the stub/header, or ``UPX0``/``UPX1``
section names) we try ``upx -d`` and, on success, recurse into the unpacked
payload with :meth:`revdec.backends.base.Context.analyze_child` so the whole
analysis pipeline runs against the real code.

If ``upx`` is missing or refuses the file (UPX cannot handle every Mach-O /
arm64 layout) the failure is recorded in ``rep.tool_results["upx"]`` and the
regular analysis backends still run against the packed file.
"""
from __future__ import annotations

import os
from typing import Optional

from ..model import Report
from ..util import decode, human_size
from .base import STAGE_UNPACK, Backend, Context

UPX_MAGIC = b"UPX!"
UPX_SECTION_MARKERS = (b"UPX0", b"UPX1", b"UPX2")
# how many bytes to inspect at the head/tail for the stub signature
_HEAD_SCAN = 1 << 20
_TAIL_SCAN = 1 << 16


class UpxBackend(Backend):
    name = "upx"
    stage = STAGE_UNPACK
    priority = 10
    description = "UPX unpacker (upx -d), recurses into the unpacked payload"

    # ------------------------------------------------------------- capability
    def available(self) -> bool:
        return self.tc.has("upx")

    def unavailable_reason(self) -> str:
        return "upx not found (expected tools/bin/upx or $REVDEC_UPX)"

    def supports(self, rep: Report) -> bool:
        if getattr(rep, "format", "") == "bundle" or os.path.isdir(rep.path):
            return False
        if not os.path.isfile(rep.path):
            return False
        previous = rep.tool_results.get("upx")
        if isinstance(previous, dict) and previous.get("unpacked_path"):
            return False  # already unpacked
        if "UPX" in (rep.packed or []):
            return True
        return self._detect(rep.path)

    # ---------------------------------------------------------------- detect
    def _detect(self, path: str) -> bool:
        """Cheap signature scan: UPX stub magic at head/tail or UPX sections."""
        try:
            size = os.path.getsize(path)
            with open(path, "rb") as fh:
                head = fh.read(min(size, _HEAD_SCAN))
                if UPX_MAGIC in head:
                    return True
                if any(marker in head for marker in UPX_SECTION_MARKERS):
                    return True
                if size > _HEAD_SCAN:
                    fh.seek(max(0, size - _TAIL_SCAN))
                    tail = fh.read(_TAIL_SCAN)
                    if UPX_MAGIC in tail:
                        return True
        except OSError:
            return False
        return False

    # ------------------------------------------------------------------ work
    def apply(self, rep: Report, ctx: Context) -> None:
        tool = self.tc.get("upx")
        if tool is None or not tool.available:
            rep.tool_results["upx"] = {"packed": True,
                                       "error": "upx not installed"}
            return
        if "UPX" not in rep.packed:
            rep.packed.append("UPX")
        workdir = ctx.workdir("upx")
        out_path = os.path.join(workdir, "unpacked.bin")
        ctx.emit(f"upx: unpacking {os.path.basename(rep.path)} -> {out_path}")
        try:
            res = tool.run("-d", "-q", "-o", out_path, rep.path,
                           timeout=min(float(ctx.opts.timeout or 240), 240.0),
                           cwd=workdir)
        except Exception as exc:  # defensive: Tool.run shouldn't raise, but be safe
            rep.tool_results["upx"] = {"packed": True,
                                       "error": f"{type(exc).__name__}: {exc}"}
            rep.error(self.name, f"upx failed: {exc}")
            return

        stderr = decode(res.stderr).strip()
        stdout = decode(res.stdout).strip()
        if res.returncode != 0 or not os.path.isfile(out_path) \
                or os.path.getsize(out_path) == 0:
            detail = (stderr or stdout or f"exit code {res.returncode}")[-3000:]
            rep.tool_results["upx"] = {
                "packed": True,
                "error": detail,
                "returncode": res.returncode,
            }
            rep.add_finding("notice", "UPX unpack failed",
                            detail.splitlines()[-1][:300] if detail else
                            "upx -d exited non-zero; payload stays packed",
                            self.name)
            ctx.emit(f"upx: failed: {detail.splitlines()[-1][:200] if detail else 'unknown error'}")
            return

        unpacked_size = os.path.getsize(out_path)
        rep.add_artifact("unpacked", out_path, self.name,
                         f"UPX payload ({human_size(rep.size)} -> "
                         f"{human_size(unpacked_size)})")
        rep.tool_results["upx"] = {
            "packed": True,
            "unpacked_path": out_path,
            "size": unpacked_size,
            "original_size": rep.size,
        }
        ctx.emit(f"upx: unpacked {human_size(rep.size)} -> "
                 f"{human_size(unpacked_size)}")

        # Recurse through the full pipeline on the real (unpacked) binary.
        child: Optional[Report] = None
        try:
            child = ctx.analyze_child(out_path)
        except Exception as exc:  # never let a nested failure kill the parent
            rep.error(self.name, f"child analysis failed: "
                                 f"{type(exc).__name__}: {exc}")
        if child is not None:
            child.parent = rep.path
            rep.children.append(child)
            rep.tool_results["upx"]["child_format"] = child.format
            rep.tool_results["upx"]["child_functions"] = len(child.functions)
            ctx.emit(f"upx: child analysis: format={child.format} "
                     f"functions={len(child.functions)}")
        rep.add_finding(
            "notice", "UPX unpacked",
            f"{human_size(rep.size)} -> {human_size(unpacked_size)}; "
            f"unpacked payload analyzed as child report"
            + (f" ({child.format}, {len(child.functions)} functions)"
               if child is not None else ""),
            self.name)


BACKENDS = [UpxBackend]
