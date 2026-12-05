"""Emulation-based forced unpacker (强制脱壳).

Most non-UPX packers are just a small PE stub that allocates memory, decrypts
or decompresses the original image, fixes protections and jumps to the
original entry point (OEP).  Instead of trying to recognise every packer we
run the stub under Unicorn with stubbed WinAPI imports, watch the memory it
writes, and detect the moment control enters freshly-written code -- that is
the OEP.  The whole guest address space is then snapshotted so
:mod:`revdec.unpack.pe_rebuild` can rebuild a analysable PE.

Safety: the sample is never executed natively, only emulated.  Instruction
count, wall clock, guest memory and API call count are all capped.

Usage (debug CLI)::

    python -m revdec.unpack.emulate sample.exe -o /tmp/unpack --trace
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import time
import traceback
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

try:  # v1.4: VM state probe (pure python helper, no Unicorn dependency)
    from ..vmstate import CONTEXT64_OFFSETS, VMStateProbe
except Exception:  # pragma: no cover - helper must never break the unpacker
    VMStateProbe = None  # type: ignore
    CONTEXT64_OFFSETS = {}  # type: ignore

from ..util import entropy, human_size
from .api import (API_BASE, API_SLOTS, PAGE_EXECUTE_READWRITE,
                  SYSCALL_STUB_BASE, SYNTH_MODULE_BASE, StopEmulation,
                  UNWIND_REG_NAMES, UWOP_ALLOC_LARGE, UWOP_ALLOC_SMALL,
                  UWOP_PUSH_NONVOL, UWOP_SAVE_NONVOL, WinAPIs, X64_SYSCALLS,
                  _HAVE_UNICORN, resolve_api_hash, x86)
from .peinfo import (DIR_EXCEPTION, DIR_IMPORT, DIR_IAT, MACHINE_X86,
                     MACHINE_X64, PEImage, align_up)

if _HAVE_UNICORN:
    from unicorn import (UC_ARCH_X86, UC_HOOK_CODE, UC_HOOK_INSN, UC_HOOK_INTR,
                         UC_HOOK_MEM_FETCH_UNMAPPED, UC_HOOK_MEM_READ_UNMAPPED,
                         UC_HOOK_MEM_WRITE, UC_HOOK_MEM_WRITE_UNMAPPED,
                         UC_MEM_FETCH_UNMAPPED, UC_MEM_READ_UNMAPPED,
                         UC_MEM_WRITE_UNMAPPED, UC_MODE_32, UC_MODE_64, Uc,
                         UcError)
else:  # pragma: no cover
    Uc = object  # type: ignore
    UcError = Exception  # type: ignore
    UC_HOOK_INSN = 0  # type: ignore
    UC_HOOK_INTR = 0  # type: ignore

try:
    import capstone
    _HAVE_CAPSTONE = True
except Exception:  # pragma: no cover
    capstone = None  # type: ignore
    _HAVE_CAPSTONE = False

PAGE = 0x1000
STACK_SIZE = 0x00100000          # 1 MiB guest stack
X86_STACK_BASE = 0x00100000
X64_STACK_BASE = 0x0000000000100000
HEAP_BASE = 0x10000000
HEAP_SIZE = 0x08000000           # 128 MiB guest heap ceiling
X86_TEB = 0x7FFDE000
X86_PEB = 0x7FFD9000
X64_TEB = 0x0000000000A00000   # real Windows x64 TEB/PEB live low
X64_PEB = 0x0000000000B00000
SENTINEL = 0xDEADBEEF
API_SPAN = API_SLOTS * PAGE
GADGET_BASE = 0x00F00000        # scratch page for WRMSR / segment-base setup


@dataclass
class Limits:
    max_insns: int = 20_000_000
    max_seconds: float = 75.0
    max_api_calls: int = 100_000
    max_candidates: int = 64
    max_guest_mem: int = 256 << 20
    # -- v0.3 anti-analysis hardening / staged dumps -----------------------
    harden: bool = True              # virtualise CPUID / RDTSC anti-VM probes
    run_tls_callbacks: bool = True   # execute TLS callbacks before the entry
    stage_snapshots: bool = False    # keep periodic memory snapshots
    snapshot_every: int = 250_000    # instructions between periodic snapshots
    max_snapshots: int = 8           # keep at most this many snapshots
    max_snapshot_bytes: int = 96 << 20
    # -- v1.2 hardening: syscalls / exceptions / hashes / stall diagnosis ---
    syscall_hooks: bool = True       # hook `syscall` / `sysenter` / `int 0x2e`
    exception_dispatch: bool = True  # minimal VEH/SEH exception dispatch
    api_hash_resolve: bool = True    # ror13/djb2/crc32 API-hash recovery
    synthetic_modules: bool = True   # PEB->Ldr + PE export table images
    stall_diagnosis: bool = True     # explain a stalled emulation
    continuation_stages: int = 8     # total insn budget = max_insns * stages
    fast_forward: bool = True        # drop per-insn hook in hot decrypt loops
    fast_chunk: int = 250_000        # instructions per unhooked fast chunk
    progress_window: int = 6_000_000  # insns without progress => stalled
    max_exceptions: int = 512        # give up after this many dispatches
    max_dispatch_insns: int = 4_000_000  # budget for one guest exception handler
    tsc_per_insn: int = 96           # virtual RDTSC step per emulated insn
    # -- v1.3: x64 table-driven exception dispatch --------------------------
    x64_exception_unwind: bool = True    # .pdata / dynamic function tables
    max_unwind_frames: int = 64          # frames walked per dispatch
    call_unhandled_filter: bool = True   # final SetUnhandledExceptionFilter
    # -- v1.4: decoy exception-table detection / VM state / multi-strategy ---
    decoy_exception_guard: bool = True   # credibility check before dispatch
    decoy_score_threshold: float = 0.5   # unwind credibility below => decoy
    probe_decoy_handlers: bool = True    # observe (but do not apply) decoys
    multi_strategy_recovery: bool = True  # try alternative recovery paths
    max_recovery_attempts: int = 12       # per emulation run
    max_recovery_per_pc: int = 2          # per faulting PC
    recovery_probe_insns: int = 600_000   # instructions per recovery probe
    recovery_seconds: float = 10.0        # wall clock for the whole recovery
    max_recovery_skips: int = 16          # exception-loop escapes per fault PC
    vm_state_snapshots: bool = True       # vm_state.json evidence
    vm_state_max_snapshots: int = 16


@dataclass
class StageSnapshot:
    """One in-memory state of the guest, kept for staged dump/rebuild."""
    tag: str
    insn: int
    seconds: float
    image_base: int
    image: bytes = b""
    regions: List["Region"] = field(default_factory=list)
    regs: Dict[str, int] = field(default_factory=dict)
    api_calls: int = 0
    written_pages: int = 0
    sha256: str = ""
    image_entropy: float = 0.0
    decrypted_sections: List[str] = field(default_factory=list)
    oep_candidate: int = 0
    score: float = 0.0

    @property
    def size(self) -> int:
        return len(self.image) + sum(len(r.data) for r in self.regions)

    def summary(self) -> Dict[str, Any]:
        return {
            "tag": self.tag,
            "insn": self.insn,
            "seconds": round(self.seconds, 3),
            "size": self.size,
            "image_size": len(self.image),
            "image_entropy": round(self.image_entropy, 3),
            "sha256": self.sha256,
            "api_calls": self.api_calls,
            "written_pages": self.written_pages,
            "regions": len(self.regions),
            "decrypted_sections": list(self.decrypted_sections),
            "oep_candidate": hex(self.oep_candidate) if self.oep_candidate else None,
            "score": round(self.score, 2),
        }


@dataclass
class Region:
    addr: int
    size: int
    perms: str
    origin: str = ""            # image | stack | teb | peb | api | heap | mapped
    written: bool = False
    data: bytes = b""

    @property
    def end(self) -> int:
        return self.addr + self.size

    def to_dict(self) -> Dict:
        return {"addr": hex(self.addr), "size": self.size,
                "end": hex(self.end), "perms": self.perms,
                "origin": self.origin, "written": self.written,
                "entropy": round(entropy(self.data[:1 << 16]), 2) if self.data else 0.0}


@dataclass
class OepCandidate:
    va: int
    rva: int
    rule: str = ""
    confidence: float = 0.0
    insn: int = 0
    plausible: bool = False
    in_image: bool = False
    section: str = ""
    detail: str = ""

    def to_dict(self) -> Dict:
        return {"va": hex(self.va), "rva": hex(self.rva), "rule": self.rule,
                "confidence": round(self.confidence, 2),
                "insn": self.insn, "plausible": self.plausible,
                "in_image": self.in_image, "section": self.section,
                "detail": self.detail}


class UnpackResult:
    """Everything the rebuild step and the report need."""

    def __init__(self) -> None:
        self.ok = False
        self.error = ""
        self.stop_reason = ""
        self.stop_detail = ""
        self.exit_code = 0
        self.oep_va = 0
        self.oep_rva = 0
        self.confidence = 0.0
        self.rule = ""
        self.candidates: List[OepCandidate] = []
        self.regions: List[Region] = []
        self.writes: List[Tuple[int, int]] = []
        self.allocations: List[Dict] = []
        self.protections: List[Tuple[int, int, int]] = []
        self.api_calls: List[Any] = []
        self.unimplemented: Dict[str, int] = {}
        self.fake_entries: Dict[int, Any] = {}
        self.insns = 0
        self.seconds = 0.0
        self.trace: List[str] = []
        self.pe: Optional[PEImage] = None
        # -- v0.3: hardening / staged dump evidence --------------------------
        self.tls_callbacks: List[Dict[str, Any]] = []
        self.tls_callback_count = 0
        self.decrypted_sections: List[Dict[str, Any]] = []
        self.stage_snapshots: List[Dict[str, Any]] = []
        self.anti_analysis_hits: Dict[str, int] = {}
        # -- v1.2 hardening evidence -----------------------------------------
        self.syscalls: Dict[str, Any] = {}
        self.exceptions: List[Dict[str, Any]] = []
        self.exception_count = 0
        self.hash_resolved: List[Dict[str, Any]] = []
        self.stall_diagnosis: Dict[str, Any] = {}
        self.stages: List[Dict[str, Any]] = []
        self.harden: Dict[str, Any] = {}
        # -- v1.3 x64 table-driven exception dispatch ------------------------
        self.exception_registrations: List[Dict[str, Any]] = []
        self.exception_stats: Dict[str, Any] = {}
        self.unwind: Dict[str, Any] = {}
        # -- v1.4 VM state probe / decoy detection / multi-strategy recovery --
        self.vm_state: Dict[str, Any] = {}
        self.strategies: Dict[str, Any] = {}

    # --------------------------------------------------------------- access
    def region_at(self, va: int) -> Optional[Region]:
        for reg in self.regions:
            if reg.addr <= va < reg.end:
                return reg
        return None

    def read_va(self, va: int, size: int) -> bytes:
        out = bytearray()
        pos = va
        end = va + size
        while pos < end:
            reg = self.region_at(pos)
            if reg is None:
                out.extend(b"\x00" * min(end - pos, 0x1000))
                pos = min(end, pos + 0x1000)
                continue
            off = pos - reg.addr
            n = min(reg.end - pos, end - pos)
            out.extend(reg.data[off:off + n])
            pos += n
        return bytes(out)

    # ---------------------------------------------------------------- report
    def to_dict(self) -> Dict:
        return {
            "ok": self.ok,
            "error": self.error,
            "stop_reason": self.stop_reason,
            "stop_detail": self.stop_detail,
            "exit_code": self.exit_code,
            "oep_va": hex(self.oep_va) if self.oep_va else None,
            "oep_rva": hex(self.oep_rva) if self.oep_rva else None,
            "confidence": round(self.confidence, 2),
            "reason": self.rule,
            "candidates": [c.to_dict() for c in self.candidates],
            "insns": self.insns,
            "seconds": round(self.seconds, 3),
            "api_calls": [
                {"api": f"{c.module}!{c.name}", "args": [hex(a) for a in c.args],
                 "ret": hex(c.ret)} for c in self.api_calls[:400]
            ],
            "api_call_count": len(self.api_calls),
            "unimplemented": dict(sorted(self.unimplemented.items(),
                                         key=lambda kv: -kv[1])[:50]),
            "writes": [[hex(a), hex(b)] for a, b in self.writes[:800]],
            "write_count": len(self.writes),
            "allocations": [{"addr": hex(a["addr"]), "size": a["size"],
                             "protect": hex(a.get("protect", 0) or 0),
                             "tag": a.get("tag", "")}
                            for a in self.allocations[:200]],
            "protections": [{"addr": hex(a), "size": s, "protect": hex(p)}
                            for a, s, p in self.protections[:200]],
            "regions": [r.to_dict() for r in self.regions],
            "fake_api_entries": [e.to_dict() for e in self.fake_entries.values()],
            "trace": self.trace[-64:],
            # v0.3 evidence
            "tls_callbacks": list(self.tls_callbacks),
            "tls_callback_count": self.tls_callback_count,
            "decrypted_sections": list(self.decrypted_sections),
            "stage_snapshots": list(self.stage_snapshots),
            "anti_analysis_hits": dict(sorted(self.anti_analysis_hits.items(),
                                             key=lambda kv: -kv[1])),
            # v1.2 hardening evidence (new keys only; old keys unchanged)
            "syscalls": dict(self.syscalls),
            "exceptions": list(self.exceptions[-100:]),
            "exception_count": self.exception_count,
            "hash_resolved": list(self.hash_resolved[:200]),
            "stall_diagnosis": dict(self.stall_diagnosis),
            "stages": list(self.stages),
            "harden": dict(self.harden),
            # v1.3 x64 table-driven exception dispatch (additive keys)
            "exception_registrations": list(self.exception_registrations),
            "exception_stats": dict(self.exception_stats),
            "unwind": dict(self.unwind),
            # v1.4 decoy detection / VM state consistency / recovery strategies
            "vm_state": dict(self.vm_state),
            "strategies": dict(self.strategies),
        }


class ForceUnpacker:
    """Emulate a PE packer stub and snapshot the rebuilt image."""

    def __init__(self, path: str, limits: Optional[Limits] = None,
                 trace: bool = False, log=None) -> None:
        self.path = os.path.abspath(path)
        self.limits = limits or Limits()
        self.trace_enabled = trace
        self._log_cb = log
        self.result = UnpackResult()
        self.uc: Optional["Uc"] = None
        self.api: Optional[WinAPIs] = None
        self.pe: Optional[PEImage] = None
        self._start = 0.0
        self._insn = 0
        self._page = -1
        self._last_page_stats = 0
        self._written: "OrderedDict[int, int]" = OrderedDict()   # page -> bytes
        self._exec_pages: set = set()
        self._md = None
        self._plausible_cache: Dict[int, bool] = {}
        self._entry_va = 0
        self._stack_base = 0
        self._stack_limit = 0
        self._api_base = API_BASE
        self._api_end = API_BASE + API_SPAN
        self._teb = 0
        self._peb = 0
        self._image_base = 0
        self._regions: List[Region] = []
        self._region_by_page: Dict[int, Region] = {}
        self._oep_hit = False
        self._halt_reason = ""
        self._ring: List[int] = []
        # ---- v0.3 hardening / staged-dump state --------------------------
        self.snapshots: List[StageSnapshot] = []          # newest last
        self._rdtsc_pages: set = set()                    # pages that may hold RDTSC
        self._tsc = 0x100000000                           # virtual time stamp counter
        self._decrypted: Dict[str, Dict[str, Any]] = {}   # section -> event
        self._entry_section_name = ""
        self._tls_callbacks: List[Dict[str, int]] = []
        self._anti_hits: Dict[str, int] = {}
        self._last_snapshot_insn = 0
        self._last_vp_snapshot_insn = 0
        self._snapshot_total_bytes = 0
        # ---- v1.2 hardening state ----------------------------------------
        self._hooks: List[Tuple[int, int]] = []           # (type, handle)
        self._hook_code_handle = 0
        self._hook_api_handle = 0
        self._fast_mode = False
        self._fast_page = -1
        self._fast_insns = 0
        self._fast_request: Optional[int] = None
        self._total_cap = 0
        self._page_entry_counts: Dict[int, int] = {}
        self._eval_pages: Dict[int, int] = {}
        self._last_snapshot_pages = -1
        self._rdtsc_scanned: set = set()
        self._fast_pages: set = set()
        self._stage_limit = 0
        self._stage_index = 0
        self._stages: List[Dict[str, Any]] = []
        self._stage_start = 0.0
        self._stage_insn_start = 0
        self._stage_pages_start = 0
        self._stage_api_start = 0
        self._stage_syscall_start = 0
        self._page_insns: Dict[int, int] = {}             # page -> insns spent
        self._page_enter_insn = 0
        self._sample: Dict[int, int] = {}                 # sampled hot addresses
        self._pending_exc: Optional[Dict[str, Any]] = None
        self._exceptions: List[Dict[str, Any]] = []
        self._exception_attempts: Dict[int, int] = {}     # pc -> dispatches
        self._dispatched_pcs: set = set()
        self._hash_resolved: List[Dict[str, Any]] = []
        self._hash_values: set = set()
        self._hash_pages: set = set()
        self._scanned_pages: set = set()
        self._last_progress_insn = 0
        self._last_progress_pages = 0
        self._last_progress_calls = 0
        self._last_progress_calls_len = 0
        self._progress_tuple = (0, 0, 0, 0)
        self._stage_exception_start = 0
        self._stall_diagnosis: Dict[str, Any] = {}
        self._protector_sections: List[str] = []
        self._vm_shell = False
        self._vm_candidates: List[Dict[str, Any]] = []
        self._in_handler = False
        self._handler_halt = ""
        self._last_continue_ctx = 0
        self._fast_restored = 0
        self._rdtsc_insn_hooked = False
        self._time_deadline = 0.0
        # ---- v1.3 x64 table-driven exception dispatch ---------------------
        self._function_table_ranges: List[Tuple[int, int]] = []
        self._unwind_stats: Dict[str, int] = {
            "dispatches": 0, "frames_unwound": 0, "handlers_found": 0,
            "handlers_called": 0, "continued": 0, "unwind_failures": 0,
        }
        self._handler_dispositions: List[Dict[str, Any]] = []
        self._null_jumps = 0
        self._halt_detail = ""
        self._last_exc_unwind: Dict[str, Any] = {}
        # ---- v1.4: VM state probe / decoy detection / recovery -------------
        self._vm_probe = None                    # VMStateProbe instance
        self._decoy_frames: List[Dict[str, Any]] = []
        self._strategy_attempts: List[Dict[str, Any]] = []
        self._strategy_succeeded = ""
        self._recovery_spent = 0.0
        self._recovery_exhausted: Dict[int, int] = {}
        self._in_recovery = False
        self._healthy_regs: Dict[str, int] = {}
        self._last_exc_ctx = (0, 0, 0)           # (record, ctx, exception pointers)
        self._last_handler_obs: Dict[str, Any] = {}
        self._last_unwind_res: Dict[str, Any] = {}
        self._decoy_handler_probes = 0
        self._vm_state_final = False

    # ------------------------------------------------------------- utilities
    def _log(self, message: str) -> None:
        if self._log_cb:
            self._log_cb(message)

    def _trace(self, message: str) -> None:
        if self.trace_enabled:
            self.result.trace.append(message)
            if len(self.result.trace) > 5000:
                del self.result.trace[:2500]

    def _register(self, addr: int, size: int, perms: str = "rwx",
                  origin: str = "mapped") -> Region:
        reg = Region(addr=(addr & ~(PAGE - 1)),
                     size=(size + PAGE - 1) & ~(PAGE - 1),
                     perms=perms, origin=origin)
        self._regions.append(reg)
        for page in range(reg.addr, reg.end, PAGE):
            self._region_by_page[page] = reg
        self.result.regions = self._regions
        return reg

    def _map(self, addr: int, size: int, perms: str = "rwx",
             origin: str = "mapped", data: bytes = b"") -> bool:
        addr &= ~(PAGE - 1)
        size = (size + PAGE - 1) & ~(PAGE - 1)
        try:
            self.uc.mem_map(addr, size)
        except UcError:
            return False
        self._register(addr, size, perms, origin)
        if data:
            self.uc.mem_write(addr, data)
        return True

    def _api_region(self, addr: int, size: int, perms: str = "rwx") -> None:
        if API_BASE <= addr < API_BASE + API_SPAN:
            origin = "api"
        elif SYSCALL_STUB_BASE <= addr < SYSCALL_STUB_BASE + 0x40000:
            origin = "syscall-stub"
        elif SYNTH_MODULE_BASE <= addr < SYNTH_MODULE_BASE + 0x200000:
            origin = "synth-module"
        else:
            origin = "heap"
        self._register(addr, size, perms, origin)

    def _guest_read(self, addr: int, size: int) -> bytes:
        try:
            return bytes(self.uc.mem_read(addr, size))
        except Exception:
            return b""

    # --------------------------------------------------------------- run
    def run(self) -> UnpackResult:
        res = self.result
        self._start = time.time()
        try:
            pe = PEImage(self.path)
        except Exception as exc:
            res.error = f"PE parse failed: {type(exc).__name__}: {exc}"
            return res
        self.pe = pe
        res.pe = pe
        if pe.error:
            res.error = pe.error
            return res
        if pe.bits not in (32, 64) or pe.machine not in (MACHINE_X86, MACHINE_X64):
            res.error = f"unsupported PE machine 0x{pe.machine:x}"
            return res
        if not _HAVE_UNICORN:
            res.error = "unicorn engine is not installed"
            return res
        try:
            self._setup()
            self._load_imports()
            self._setup_peb_ldr()
            self._setup_vm_probe()
            self._run_tls_callbacks()
            self._run_guest()
        except Exception as exc:
            res.error = f"{type(exc).__name__}: {exc}"
            res.error += "\n" + traceback.format_exc(limit=4)
        res.seconds = round(time.time() - self._start, 3)
        res.insns = self._insn
        # snapshot the live guest *before* _snapshot() rewrites region metadata
        tag = "oep" if res.ok else "stop"
        if not self.snapshots or self.snapshots[-1].insn != self._insn \
                or self.snapshots[-1].tag != tag:
            self._take_snapshot(tag)
        self._snapshot()
        res.written_pages = len(self._written)  # type: ignore[attr-defined]
        res.decrypted_sections = list(self._decrypted.values())
        res.stage_snapshots = [s.summary() for s in self.snapshots]
        res.anti_analysis_hits = dict(self._anti_hits)
        # ---- v1.2 evidence -------------------------------------------------
        res.syscalls = self.api.syscalls_summary() if self.api else {}
        res.exceptions = list(self._exceptions[-100:])
        res.exception_count = len(self._exceptions)
        res.hash_resolved = list(self._hash_resolved[:200])
        res.stages = list(self._stages)
        res.harden = self._harden_summary()
        # ---- v1.3 x64 exception dispatch evidence -------------------------
        res.exception_registrations = (
            self.api.exception_registrations_summary() if self.api else [])
        res.exception_stats = self._exception_stats()
        res.unwind = self._unwind_summary()
        if self.limits.stall_diagnosis:
            if not self._stall_diagnosis:
                self._stall_diagnosis = self._diagnose_stall(final=True)
            res.stall_diagnosis = self._stall_diagnosis
            reason = self._stall_diagnosis.get("suspected_cause", "")
            if reason:
                self._log(f"stall diagnosis: {reason}")
        # ---- v1.4 VM state / decoy / multi-strategy evidence ---------------
        self._assemble_vm_state()
        return res

    # --------------------------------------------------- v1.4 VM state probe
    def _setup_vm_probe(self) -> None:
        """Create the VM state probe and capture the post-loader baseline."""
        if not self.limits.vm_state_snapshots or VMStateProbe is None:
            return
        try:
            self._vm_probe = VMStateProbe(self, log=self._log)
            self._vm_probe.capture_healthy()
        except Exception as exc:  # pragma: no cover - evidence helper
            self._log(f"vm_state probe unavailable: "
                      f"{type(exc).__name__}: {exc}")
            self._vm_probe = None

    def _assemble_vm_state(self) -> None:
        """Build res.vm_state / res.strategies from the probe + emulator."""
        res = self.result
        probe = self._vm_probe
        try:
            if probe is not None and not self._vm_state_final:
                self._vm_state_final = True
                probe.scan_vm_tables(force=False)
                if self.limits.stall_diagnosis:
                    final_snap = probe.snapshot(
                        label="final", reason=f"stop={res.stop_reason}")
                else:
                    final_snap = None
                vm_state = probe.report()
                vm_state["snapshots"] = list(probe.snapshots)
                vm_state["decoy_frames"] = list(self._decoy_frames)
                vm_state["blocking_point"] = self._blocking_point()
                vm_state["fault_context"] = self._fault_context()
                if final_snap is not None:
                    vm_state["final_snapshot"] = final_snap
                res.vm_state = vm_state
            elif not res.vm_state:
                res.vm_state = {
                    "engine": "vmstate-v1",
                    "available": False,
                    "decoy_frames": list(self._decoy_frames),
                    "blocking_point": self._blocking_point(),
                    "errors": ["vm state probe not initialised"],
                }
        except Exception as exc:  # pragma: no cover - evidence helper
            res.vm_state = {"engine": "vmstate-v1",
                            "error": f"{type(exc).__name__}: {exc}",
                            "decoy_frames": list(self._decoy_frames)}
        try:
            consistency = {}
            if probe is not None:
                consistency = probe.report().get("consistency", {})
            res.strategies = {
                "enabled": bool(self.limits.multi_strategy_recovery),
                "attempts": list(self._strategy_attempts),
                "succeeded": self._strategy_succeeded,
                "attempt_count": len(self._strategy_attempts),
                "budget_seconds": self.limits.recovery_seconds,
                "spent_seconds": round(self._recovery_spent, 3),
                "consistency": consistency,
                "decoys": len(self._decoy_frames),
            }
        except Exception as exc:  # pragma: no cover
            res.strategies = {"error": f"{type(exc).__name__}: {exc}"}

    # ------------------------------------------------------- v1.2 reporting
    def _harden_summary(self) -> Dict[str, Any]:
        lim = self.limits
        return {
            "syscall_hooks": bool(lim.syscall_hooks),
            "exception_dispatch": bool(lim.exception_dispatch),
            "cpuid_virtualised": bool(lim.harden and self._anti_hits.get("cpuid")),
            "rdtsc_virtualised": bool(lim.harden and
                                      self._anti_hits.get("rdtsc")),
            "peb_teb_extended": True,
            "api_hash_resolve": bool(lim.api_hash_resolve),
            "hash_hits": len(self._hash_resolved),
            "synthetic_modules": len(self.api.modules) if self.api else 0,
            "synthetic_module_exports": (sum(len(m.get("exports", {}))
                                             for m in self.api.modules.values())
                                         if self.api else 0),
            "fast_forward": bool(lim.fast_forward),
            "continuation_stages": int(lim.continuation_stages),
            "stall_diagnosis": bool(lim.stall_diagnosis),
            "syscalls_total": self.api.syscall_total if self.api else 0,
            "exceptions_total": len(self._exceptions),
            # v1.3: x64 table-driven exception dispatch
            "x64_exception_unwind": bool(lim.x64_exception_unwind),
            "exception_directory_entries": (
                sum(int(t.get("count") or 0)
                    for t in self.api.function_tables) if self.api else 0),
            "unwind_calls": (self.api.unwind_calls if self.api else 0),
            "unwind_failures": (len(self.api.unwind_failures)
                                if self.api else 0),
            "handlers_called": self._unwind_stats.get("handlers_called", 0),
            "exceptions_continued": self._unwind_stats.get("continued", 0),
            # v1.4 decoy exception tables / VM state / multi-strategy recovery
            "decoy_exception_guard": bool(lim.decoy_exception_guard),
            "decoy_frames": len(self._decoy_frames),
            "vm_state_snapshots": len(self._vm_probe.snapshots)
            if self._vm_probe is not None else 0,
            "multi_strategy_recovery": bool(lim.multi_strategy_recovery),
            "strategy_attempts": len(self._strategy_attempts),
            "strategy_succeeded": self._strategy_succeeded,
        }

    def _exception_stats(self) -> Dict[str, Any]:
        """Aggregate exception evidence by kind and by dispatch outcome."""
        by_kind: Dict[str, int] = {}
        handled = 0
        unwound = 0
        handler_calls = 0
        for exc in self._exceptions:
            kind = str(exc.get("kind") or "unknown")
            by_kind[kind] = by_kind.get(kind, 0) + 1
            if exc.get("handled"):
                handled += 1
            unwind = exc.get("unwind") or {}
            if unwind.get("ok"):
                unwound += 1
            if exc.get("handler"):
                handler_calls += 1
        decoys = sum(1 for exc in self._exceptions if exc.get("decoy"))
        handler_classes: Dict[str, int] = {}
        for exc in self._exceptions:
            info = exc.get("handler_class") or {}
            kind = str(info.get("kind") or "")
            if kind:
                handler_classes[kind] = handler_classes.get(kind, 0) + 1
        recovered_by_strategy = [
            {"pc": exc.get("pc"), "strategy": exc.get("strategy")}
            for exc in self._exceptions if exc.get("strategy")]
        return {
            "total": len(self._exceptions),
            "by_kind": dict(sorted(by_kind.items(), key=lambda kv: -kv[1])),
            "handled": handled,
            "unhandled": len(self._exceptions) - handled,
            "unwound": unwound,
            "handler_calls": handler_calls,
            "registrations": len(self.api.exception_registrations)
            if self.api else 0,
            "function_tables": len(self.api.function_tables)
            if self.api else 0,
            "unwind": dict(self._unwind_stats),
            # v1.4 decoy / VM-handler / recovery evidence
            "decoy": decoys,
            "decoy_frames": len(self._decoy_frames),
            "handler_classes": dict(sorted(handler_classes.items(),
                                           key=lambda kv: -kv[1])),
            "recovered_by_strategy": recovered_by_strategy,
            "strategy_succeeded": self._strategy_succeeded,
        }

    def _unwind_summary(self) -> Dict[str, Any]:
        """x64 unwind state: tables, last failure, handler dispositions."""
        api = self.api
        if api is None:
            return {}
        tables = []
        for table in api.function_tables:
            entries = api.function_table_entries(table)
            tables.append({"label": table.get("label"),
                           "table_va": hex(int(table.get("table_va") or 0)),
                           "base": hex(int(table.get("base") or 0)),
                           "count": int(table.get("count") or 0),
                           "parsed_entries": len(entries),
                           "source": ("image" if table.get("label") == ".pdata"
                                      else "dynamic")})
        return {
            "tables": tables,
            "calls": api.unwind_calls,
            "failures": list(api.unwind_failures[-8:]),
            "last": dict(self._last_exc_unwind),
            "stats": dict(self._unwind_stats),
            "dispositions": list(self._handler_dispositions[-16:]),
            # v1.4: rejected decoy exception-table entries
            "decoys": list(self._decoy_frames[-8:]),
            "decoy_count": len(self._decoy_frames),
        }

    # ---------------------------------------------------------------- setup
    def _setup(self) -> None:
        pe = self.pe
        res = self.result
        self._image_base = pe.image_base
        self._entry_va = pe.image_base + pe.entry_rva
        entry_section = pe.entry_section()
        self._entry_section_name = entry_section.name if entry_section else ""
        mode = UC_MODE_64 if pe.bits == 64 else UC_MODE_32
        self.uc = Uc(UC_ARCH_X86, mode)
        self.api = WinAPIs(self.uc, pe.bits, pe.image_base, HEAP_BASE, HEAP_SIZE,
                           API_BASE, API_SLOTS,
                           register_region=self._api_region,
                           log=self._log,
                           event_cb=self._on_api_event)

        # ---- image: one block at ImageBase (headers + all sections + gaps)
        image_span = align_up(max(pe.size_of_image, pe.max_section_end,
                                  pe.size_of_headers), PAGE)
        if image_span > (256 << 20):
            raise RuntimeError(f"image too large to emulate ({image_span} bytes)")
        self._map(pe.image_base, image_span, "rwx", "image:whole")
        header_size = min(max(pe.size_of_headers, 0x400), len(pe.data))
        uc = self.uc
        uc.mem_write(pe.image_base, bytes(pe.data[:header_size]))
        for sec in pe.sections:
            span = max(sec.vsize, sec.raw_size)
            if span <= 0 or sec.raw_size == 0:
                continue
            raw = pe.data[sec.raw_offset:sec.raw_offset + sec.raw_size]
            if raw:
                uc.mem_write(pe.image_base + sec.va, bytes(raw[:span]))
        res.pe = pe
        # ---- x64 exception directory (.pdata) is used by the dispatcher -----
        self._install_exception_directory()

        # ---- stack
        if pe.bits == 64:
            self._stack_base = X64_STACK_BASE + STACK_SIZE
            self._stack_limit = X64_STACK_BASE
            self._teb, self._peb = X64_TEB, X64_PEB
        else:
            self._stack_base = X86_STACK_BASE + STACK_SIZE
            self._stack_limit = X86_STACK_BASE
            self._teb, self._peb = X86_TEB, X86_PEB
        self._map(self._stack_limit, STACK_SIZE, "rw-", "stack")

        # ---- TEB / PEB so anti-analysis and CRT startup code don't crash
        self._setup_teb_peb()

        # ---- sentinel return address: a stub that `ret`s ends up here
        sp = self._stack_base - 0x100
        if pe.bits == 64:
            # Windows x64 ABI: at a function entry RSP % 16 == 8 (the call
            # already pushed a return address).
            sp = ((sp & ~0xF) - 8)
            self.uc.reg_write(x86.UC_X86_REG_RSP, sp)
            self.uc.reg_write(x86.UC_X86_REG_RBP, 0)
            self.uc.reg_write(x86.UC_X86_REG_RIP, self._entry_va)
            for reg in (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX,
                        x86.UC_X86_REG_R8, x86.UC_X86_REG_R9):
                self.uc.reg_write(reg, 0)
            self.uc.mem_write(sp, struct.pack("<Q", SENTINEL))
        else:
            self.uc.reg_write(x86.UC_X86_REG_ESP, sp)
            self.uc.reg_write(x86.UC_X86_REG_EBP, 0)
            self.uc.reg_write(x86.UC_X86_REG_EIP, self._entry_va)
            for reg in (x86.UC_X86_REG_EAX, x86.UC_X86_REG_EBX,
                        x86.UC_X86_REG_ECX, x86.UC_X86_REG_EDX,
                        x86.UC_X86_REG_ESI, x86.UC_X86_REG_EDI):
                self.uc.reg_write(reg, 0)
            self.uc.mem_write(sp, struct.pack("<I", SENTINEL))

        # ---- capstone for the "is this plausible code?" test
        if _HAVE_CAPSTONE:
            md_mode = capstone.CS_MODE_64 if pe.bits == 64 else capstone.CS_MODE_32
            self._md = capstone.Cs(capstone.CS_ARCH_X86, md_mode)
            self._md.detail = False

        # ---- hooks
        uc = self.uc
        self._detect_protector()
        self._hook_code_handle = uc.hook_add(UC_HOOK_CODE, self._hook_code)
        self._hook_api_handle = uc.hook_add(
            UC_HOOK_CODE, self._hook_api,
            begin=self._api_base, end=self._api_end)
        uc.hook_add(UC_HOOK_MEM_WRITE, self._hook_mem_write)
        uc.hook_add(UC_HOOK_MEM_WRITE_UNMAPPED, self._hook_mem_write_unmapped)
        uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED, self._hook_mem_read_unmapped)
        uc.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED, self._hook_fetch_unmapped)
        try:
            uc.hook_add(UC_HOOK_INTR, self._hook_intr)
        except Exception as exc:  # pragma: no cover
            self._log(f"intr hook unavailable: {type(exc).__name__}: {exc}")
        self._install_hardening()
        self._log(f"mapped image {human_size(image_span)} at {hex(pe.image_base)}, "
                  f"entry {hex(self._entry_va)}, {pe.bits}-bit"
                  + (f", protector sections {self._protector_sections}"
                     if self._protector_sections else ""))

    # ------------------------------------------------ x64 exception directory
    def _install_exception_directory(self) -> None:
        """Register the image exception directory (.pdata) with the unwinder.

        x64 keeps the RUNTIME_FUNCTION table in the exception data directory.
        VM protectors often point that directory into a section that is only
        decrypted at runtime, so the table is parsed lazily out of guest memory
        by :class:`revdec.unpack.api.WinAPIs` when an exception is dispatched;
        here we only remember where it lives.  A dynamic table the guest
        registers later via RtlAddFunctionTable is appended as well.
        """
        pe = self.pe
        api = self.api
        if pe is None or api is None or pe.bits != 64:
            return
        if not self.limits.x64_exception_unwind:
            return
        rva, size = pe.dir(DIR_EXCEPTION)
        if not rva or size < 12:
            rva, size = 0, 0
            for sec in pe.sections:
                if (sec.name or "").strip().lower() == ".pdata" and \
                        sec.vsize >= 12:
                    rva, size = sec.va, sec.vsize
                    break
        if not rva or size < 12:
            return
        count = min(size // 12, 0x400000)
        table_va = pe.image_base + rva
        self.api.install_image_function_table(table_va, count, pe.image_base,
                                              ".pdata")
        self._function_table_ranges.append(
            (table_va, table_va + count * 12))
        self._log(f"x64 exception directory: {count} RUNTIME_FUNCTION entries "
                  f"at RVA {rva:#x} (parsed lazily from guest memory)")

    def _sync_function_table_ranges(self) -> None:
        """Track every guest-registered function table for cache invalidation."""
        api = self.api
        if api is None:
            return
        known = {self._function_table_ranges[i][0]
                 for i in range(len(self._function_table_ranges))}
        for table in api.function_tables:
            table_va = int(table.get("table_va") or 0)
            if not table_va or table_va in known:
                continue
            count = int(table.get("count") or 0)
            self._function_table_ranges.append(
                (table_va, table_va + max(12, count * 12)))
            known.add(table_va)
            self._log(f"guest registered x64 function table at {hex(table_va)} "
                      f"({count} entries, base {hex(int(table.get('base') or 0))})")

    # --------------------------------------------------- protector detection
    _PROTECTOR_SECTION_MARKERS = (
        ".themida", ".winlice", ".vmp0", ".vmp1", ".vmp2", ".enigma",
        ".boot", ".protect", ".packed", ".evil", ".svmp", ".pdatax",
        ".aspack", ".adata", ".mpress1", ".mpress2", ".perplex",
        ".codex", ".vmprotect",
    )

    def _detect_protector(self) -> None:
        """Recognise a VM-protector layout so OEP scoring can stay honest."""
        pe = self.pe
        if pe is None:
            return
        names: List[str] = []
        for sec in pe.sections:
            lname = (sec.name or "").strip().lower()
            if not lname:
                continue
            if any(marker in lname for marker in self._PROTECTOR_SECTION_MARKERS):
                names.append(sec.name.strip())
            elif sec.raw_entropy > 7.6 and sec.is_exec:
                names.append(sec.name.strip())
        self._protector_sections = names
        self._vm_shell = bool(names)

    # ------------------------------------------------------ anti-anti-debug
    def _install_hardening(self) -> None:
        """Neutralise CPUID / RDTSC based anti-VM and anti-hypervisor probes.

        Unicorn executes CPUID and RDTSC natively (host CPU leaves, host TSC),
        so we intercept them:
          * CPUID -> plain Intel desktop CPU, no hypervisor leaf/vendor;
          * RDTSC/RDTSCP -> monotonic virtual counter tied to the instruction
            count (identical measurement when sampled twice);
          * SYSCALL/SYSENTER -> routed to the emulated ntdll surface in api.py;
          * DR0-DR7 -> zero, so hardware-breakpoint probes see nothing.
        """
        if self.uc is None or not _HAVE_UNICORN:
            return
        uc = self.uc

        def _hook_insn(insn_id: int, cb, label: str) -> bool:
            try:
                uc.hook_add(UC_HOOK_INSN, cb, None, 1, 0, insn_id)
                return True
            except Exception as exc:  # pragma: no cover - old unicorn builds
                self._log(f"{label} hook unavailable: "
                          f"{type(exc).__name__}: {exc}")
                return False

        if self.limits.harden:
            _hook_insn(x86.UC_X86_INS_CPUID, self._hook_cpuid, "cpuid")
            hooked_rdtsc = _hook_insn(x86.UC_X86_INS_RDTSC, self._hook_rdtsc,
                                      "rdtsc")
            _hook_insn(x86.UC_X86_INS_RDTSCP, self._hook_rdtscp, "rdtscp")
            self._rdtsc_insn_hooked = hooked_rdtsc
            self._zero_debug_regs()
        if self.limits.syscall_hooks:
            _hook_insn(x86.UC_X86_INS_SYSCALL, self._hook_syscall, "syscall")
            _hook_insn(x86.UC_X86_INS_SYSENTER, self._hook_sysenter,
                       "sysenter")

    def _zero_debug_regs(self) -> None:
        """Report DR0-DR7 as zeroed (no hardware breakpoints installed)."""
        for name in ("DR0", "DR1", "DR2", "DR3", "DR6", "DR7"):
            reg = getattr(x86, f"UC_X86_REG_{name}", None)
            if reg is None:
                continue
            try:
                self.uc.reg_write(reg, 0)
            except Exception:
                pass

    # -------------------------------------------------- syscall instruction
    def _hook_syscall(self, uc, user_data) -> int:
        """x64 `syscall`: dispatch on RAX (SSN), set RAX = NTSTATUS."""
        try:
            ssn = uc.reg_read(x86.UC_X86_REG_RAX) & 0xFFFFFFFF
            status = self._dispatch_syscall(ssn)
            uc.reg_write(x86.UC_X86_REG_RAX, status)
            self._anti_hits["syscall"] = self._anti_hits.get("syscall", 0) + 1
            self._note_syscall(raw=ssn)
        except StopEmulation as exc:
            if not self._halt_reason:
                self._halt_reason = exc.reason or "exit"
            self.api.stop_reason = exc.reason
            self.api.exit_code = exc.exit_code
            uc.emu_stop()
        except Exception as exc:
            self._log(f"syscall hook error: {type(exc).__name__}: {exc}")
        return 1

    def _hook_sysenter(self, uc, user_data) -> int:
        """x86 `sysenter` / `int 0x2e` path: SSN in EAX."""
        try:
            ssn = uc.reg_read(x86.UC_X86_REG_RAX) & 0xFFFFFFFF
            status = self._dispatch_syscall(ssn)
            uc.reg_write(x86.UC_X86_REG_RAX, status)
            self._anti_hits["syscall32"] = self._anti_hits.get("syscall32", 0) + 1
            self._note_syscall(raw=ssn)
        except StopEmulation as exc:
            if not self._halt_reason:
                self._halt_reason = exc.reason or "exit"
            self.api.stop_reason = exc.reason
            uc.emu_stop()
        except Exception as exc:
            self._log(f"sysenter hook error: {type(exc).__name__}: {exc}")
        return 1

    def _dispatch_syscall(self, ssn: int) -> int:
        return self.api.syscall_dispatch(ssn)

    def _note_syscall(self, raw: int) -> None:
        self._last_progress_calls += 1

    # ---- virtualised RDTSC / RDTSCP (monotonic, insn-count driven) ------
    def _virtual_tsc(self) -> int:
        step = max(1, int(self.limits.tsc_per_insn))
        self._tsc = 0x100000000 + self._insn * step
        return self._tsc

    def _hook_rdtsc(self, uc, user_data) -> int:
        try:
            tsc = self._virtual_tsc()
            uc.reg_write(x86.UC_X86_REG_RAX, tsc & 0xFFFFFFFF)
            uc.reg_write(x86.UC_X86_REG_RDX, (tsc >> 32) & 0xFFFFFFFF)
            self._anti_hits["rdtsc"] = self._anti_hits.get("rdtsc", 0) + 1
        except Exception:
            pass
        return 1

    def _hook_rdtscp(self, uc, user_data) -> int:
        try:
            tsc = self._virtual_tsc()
            uc.reg_write(x86.UC_X86_REG_RAX, tsc & 0xFFFFFFFF)
            uc.reg_write(x86.UC_X86_REG_RDX, (tsc >> 32) & 0xFFFFFFFF)
            uc.reg_write(x86.UC_X86_REG_RCX, 0)      # TSC_AUX
            self._anti_hits["rdtsc"] = self._anti_hits.get("rdtsc", 0) + 1
        except Exception:
            pass
        return 1

    def _hook_cpuid(self, uc, user_data) -> int:
        try:
            leaf = uc.reg_read(x86.UC_X86_REG_RAX) & 0xFFFFFFFF
            regs = {x86.UC_X86_REG_EAX: 0, x86.UC_X86_REG_EBX: 0,
                    x86.UC_X86_REG_ECX: 0, x86.UC_X86_REG_EDX: 0}
            if leaf == 0:
                regs.update({x86.UC_X86_REG_EAX: 0x0D,
                             x86.UC_X86_REG_EBX: 0x756E6547,   # "Genu"
                             x86.UC_X86_REG_EDX: 0x49656E69,   # "ineI"
                             x86.UC_X86_REG_ECX: 0x6C65746E})  # "ntel"
            elif leaf == 1:
                # family 6 model 0x9E (Coffee Lake-ish), no hypervisor bit
                regs.update({x86.UC_X86_REG_EAX: 0x000906EA,
                             x86.UC_X86_REG_EBX: 0x00080800,
                             x86.UC_X86_REG_ECX: 0x7FFAFBFF,
                             x86.UC_X86_REG_EDX: 0xBFEBFBFF})
            elif leaf == 7:
                regs.update({x86.UC_X86_REG_EAX: 0,
                             x86.UC_X86_REG_EBX: 0x00100000,
                             x86.UC_X86_REG_ECX: 0,
                             x86.UC_X86_REG_EDX: 0x00000000})
            elif leaf == 0x80000000:
                regs[x86.UC_X86_REG_EAX] = 0x80000008
            elif leaf == 0x80000001:
                regs.update({x86.UC_X86_REG_EAX: 0x00000000,
                             x86.UC_X86_REG_EBX: 0x00000000,
                             x86.UC_X86_REG_ECX: 0x00000121,
                             x86.UC_X86_REG_EDX: 0x2C100800})
            elif leaf == 0x80000002 or leaf == 0x80000003 or leaf == 0x80000004:
                # processor brand string: "Intel(R) Core(TM) i7-8700 CPU @ 3.20GHz"
                brand = (b"Intel(R) Core(TM) i7-8700 CPU @ 3.20GHz\x00")
                off = (leaf - 0x80000002) * 16
                chunk = brand[off:off + 16].ljust(16, b"\x00")
                for reg, pos in ((x86.UC_X86_REG_EAX, 0),
                                 (x86.UC_X86_REG_EBX, 4),
                                 (x86.UC_X86_REG_ECX, 8),
                                 (x86.UC_X86_REG_EDX, 12)):
                    regs[reg] = int.from_bytes(chunk[pos:pos + 4], "little")
            elif leaf == 0x40000000:
                # hypervisor vendor leaf: report "no hypervisor interface"
                regs = {x86.UC_X86_REG_EAX: 0, x86.UC_X86_REG_EBX: 0,
                        x86.UC_X86_REG_ECX: 0, x86.UC_X86_REG_EDX: 0}
            self._anti_hits["cpuid"] = self._anti_hits.get("cpuid", 0) + 1
            for reg, value in regs.items():
                uc.reg_write(reg, value & 0xFFFFFFFFFFFFFFFF)
            return 1
        except Exception:
            return 0

    def _scan_rdtsc_page(self, page: int) -> None:
        raw = self._guest_read(page, PAGE)
        if not raw:
            return
        if b"\x0f\x31" in raw or b"\x0f\x01\xf9" in raw:
            self._rdtsc_pages.add(page)

    def _handle_rdtsc(self, uc, address: int) -> bool:
        """Virtualise RDTSC (0F 31) / RDTSCP (0F 01 F9): monotonic +100/call."""
        try:
            raw = self._guest_read(address, 3)
            if not raw:
                return False
            if raw[0] == 0x0F and raw[1] == 0x31:
                length = 2
            elif raw[:3] == b"\x0f\x01\xf9":
                length = 3
            else:
                return False
            self._tsc += 100
            uc.reg_write(x86.UC_X86_REG_RAX, self._tsc & 0xFFFFFFFF)
            uc.reg_write(x86.UC_X86_REG_RDX, (self._tsc >> 32) & 0xFFFFFFFF)
            if length == 3:      # RDTSCP also writes TSC_AUX into ECX
                uc.reg_write(x86.UC_X86_REG_RCX, 0)
            if self.pe is not None and self.pe.bits == 64:
                uc.reg_write(x86.UC_X86_REG_RIP, address + length)
            else:
                uc.reg_write(x86.UC_X86_REG_EIP, address + length)
            self._anti_hits["rdtsc"] = self._anti_hits.get("rdtsc", 0) + 1
            return True
        except Exception:
            return False

    def _on_api_event(self, kind: str, **data) -> None:
        """React to interesting API calls (VirtualProtect exec, allocations)."""
        if self.limits.stage_snapshots and kind == "virtualprotect":
            protect = int(data.get("protect") or 0)
            exec_bits = {0x10, 0x20, 0x40, 0x80}
            if protect & 0xF0 or protect in exec_bits:
                # always keep the first few exec-protection snapshots, then
                # rate-limit so a protector spamming VirtualProtect cannot
                # stall the emulation with dump I/O
                if (self._insn - self._last_vp_snapshot_insn >= 500
                        or len(self.snapshots) < 2):
                    self._last_vp_snapshot_insn = self._insn
                    self._take_snapshot(
                        f"virtualprotect_{int(data.get('addr') or 0):x}")

    def _set_segment_base(self, msr: int, base: int) -> bool:
        """Set FS/GS base the only way Unicorn 2.x honours: a WRMSR gadget.

        ``uc.reg_write(UC_X86_REG_FS_BASE)`` is a deprecated no-op and
        ``uc.msr_write`` only stores the value, so we execute a tiny
        ``mov ecx,<msr>; mov eax,<base>; xor edx,edx; wrmsr; ret`` stub.
        """
        gadget = GADGET_BASE
        try:
            self.uc.mem_read(gadget, 1)
        except Exception:
            if not self._map(gadget, PAGE, "rwx", "gadget"):
                return False
        code = (b"\xb9" + struct.pack("<I", msr) + b"\xb8"
                + struct.pack("<I", base & 0xFFFFFFFF)
                + b"\x31\xd2" + b"\x0f\x30" + b"\xf4")   # wrmsr; hlt
        self.uc.mem_write(gadget, code)
        old = self.uc.reg_read(x86.UC_X86_REG_RIP if self.pe.bits == 64
                               else x86.UC_X86_REG_EIP)
        try:
            self.uc.emu_start(gadget, gadget + len(code), timeout=1_000_000)
        except UcError:
            return False
        finally:
            self.uc.reg_write(x86.UC_X86_REG_RIP if self.pe.bits == 64
                              else x86.UC_X86_REG_EIP, old)
        return True

    def _setup_teb_peb(self) -> None:
        bits = self.pe.bits
        uc = self.uc
        teb = self._teb
        peb = self._peb
        self._map(teb & ~(PAGE - 1), 0x2000, "rw-", "teb")
        self._map(peb & ~(PAGE - 1), 0x4000, "rw-", "peb")
        # A plausible process heap whose Flags/ForceFlags show "not debugged".
        heap = 0x500000
        try:
            self.api.map_region(heap, PAGE, "rw-")
        except Exception:
            pass
        if bits == 64:
            uc.mem_write(heap + 0x70, struct.pack("<I", 0x2))   # Flags
            uc.mem_write(heap + 0x74, struct.pack("<I", 0x0))   # ForceFlags
        else:
            uc.mem_write(heap + 0x40, struct.pack("<I", 0x2))
            uc.mem_write(heap + 0x44, struct.pack("<I", 0x0))
        if bits == 64:
            self._set_segment_base(0xC0000101, teb)   # IA32_GS_BASE
            uc.mem_write(teb + 0x08, struct.pack("<Q", self._stack_base))
            uc.mem_write(teb + 0x10, struct.pack("<Q", self._stack_limit))
            uc.mem_write(teb + 0x30, struct.pack("<Q", teb))       # Self
            # ClientId (UniqueProcess @0x40, UniqueThread @0x48)
            uc.mem_write(teb + 0x40, struct.pack("<Q", 0x1234))
            uc.mem_write(teb + 0x48, struct.pack("<Q", 0x5678))
            uc.mem_write(teb + 0x58, struct.pack("<Q", teb + 0x2000))  # Tls ptr
            uc.mem_write(teb + 0x60, struct.pack("<Q", peb))
            uc.mem_write(teb + 0x68, struct.pack("<I", 0))         # LastError
            uc.mem_write(peb + 0x02, b"\x00")                        # BeingDebugged
            uc.mem_write(peb + 0x10, struct.pack("<Q", self._image_base))
            uc.mem_write(peb + 0x18, struct.pack("<Q", peb + 0x300))  # Ldr
            uc.mem_write(peb + 0x20, struct.pack("<Q", peb + 0x200))  # ProcessParams
            uc.mem_write(peb + 0x30, struct.pack("<Q", heap))         # ProcessHeap
            uc.mem_write(peb + 0xBC, struct.pack("<I", 0))            # NtGlobalFlag
            # OSMajor/Minor/Build/PlatformId (Win10 19045)
            uc.mem_write(peb + 0x118, struct.pack("<I", 10))
            uc.mem_write(peb + 0x11C, struct.pack("<I", 0))
            uc.mem_write(peb + 0x120, struct.pack("<I", 19045))
            uc.mem_write(peb + 0x124, struct.pack("<I", 2))
        else:
            self._set_segment_base(0xC0000100, teb)   # IA32_FS_BASE
            uc.mem_write(teb + 0x00, struct.pack("<I", 0xFFFFFFFF))  # SEH chain end
            uc.mem_write(teb + 0x04, struct.pack("<I", self._stack_base))
            uc.mem_write(teb + 0x08, struct.pack("<I", self._stack_limit))
            uc.mem_write(teb + 0x18, struct.pack("<I", teb))          # Self
            uc.mem_write(teb + 0x20, struct.pack("<I", 0x1234))       # ClientId.Pid
            uc.mem_write(teb + 0x24, struct.pack("<I", 0x5678))       # ClientId.Tid
            uc.mem_write(teb + 0x2C, struct.pack("<I", teb + 0x2000))
            uc.mem_write(teb + 0x30, struct.pack("<I", peb))
            uc.mem_write(teb + 0x34, struct.pack("<I", 0))            # LastError
            uc.mem_write(peb + 0x02, b"\x00")                          # BeingDebugged
            uc.mem_write(peb + 0x08, struct.pack("<I", self._image_base))
            uc.mem_write(peb + 0x0C, struct.pack("<I", peb + 0x300))
            uc.mem_write(peb + 0x10, struct.pack("<I", peb + 0x200))
            uc.mem_write(peb + 0x18, struct.pack("<I", heap))          # ProcessHeap
            uc.mem_write(peb + 0x68, struct.pack("<I", 0))             # NtGlobalFlag
            uc.mem_write(peb + 0xA4, struct.pack("<I", 10))
            uc.mem_write(peb + 0xA8, struct.pack("<I", 0))
            uc.mem_write(peb + 0xAC, struct.pack("<I", 19045))
            uc.mem_write(peb + 0xB0, struct.pack("<I", 2))
        # PEB_LDR_DATA: Initialized, self-referencing module lists.  Anti-debug
        # code walks Ldr to look for dbghelp/other suspicious modules.
        # NB: the fake PEB_LDR_DATA lives at PEB+0x300, away from the documented
        # PEB fields at +0x118..+0x124 (OS version) and ProcessParameters.
        ldr = peb + 0x300
        ptr = 8 if bits == 64 else 4
        fmt = "<Q" if bits == 64 else "<I"
        uc.mem_write(ldr + 0x00, struct.pack("<II", 0x58, 1))
        for off in (0x10, 0x20, 0x30):
            uc.mem_write(ldr + off, struct.pack(fmt, ldr + off))
            uc.mem_write(ldr + off + ptr, struct.pack(fmt, ldr + off))
        self.api.peb = peb
        self.api.teb = teb
        self._write_peb_teb_extra(peb, teb, bits, heap)
        # ProcessParameters: image path / command line / environment are
        # UNICODE_STRINGs that anti-debug and anti-VM checks read.
        pp = peb + 0x200
        ptr_fmt = "<Q" if bits == 64 else "<I"
        path_txt = "C:\\revdec\\sample.exe"
        cmd_txt = "\"C:\\revdec\\sample.exe\""
        path_buf = self.api.scratch(260)
        cmd_buf = self.api.scratch(260)
        env_buf = self.api.scratch(64)
        self.api.write(path_buf, path_txt.encode("utf-16-le") + b"\x00\x00")
        self.api.write(cmd_buf, cmd_txt.encode("utf-16-le") + b"\x00\x00")
        self.api.write(env_buf, b"\x00\x00\x00\x00")
        if bits == 64:
            # RTL_USER_PROCESS_PARAMETERS (x64)
            uc.mem_write(pp + 0x00, struct.pack("<IIII", 0x400, 0x400, 0x2000, 0))
            uc.mem_write(pp + 0x10, struct.pack("<I", 0))       # ConsoleHandle
            uc.mem_write(pp + 0x20, struct.pack("<QQQ", 0x204, 0x208, 0x20C))
            # CurrentDirectory: UNICODE_STRING @0x38, Handle @0x48
            uc.mem_write(pp + 0x38, struct.pack("<HHI", 0x1C, 0x1E, path_buf))
            uc.mem_write(pp + 0x40, struct.pack("<Q", 0))
            # DllPath @0x48, ImagePathName @0x58, CommandLine @0x68,
            # Environment @0x78
            uc.mem_write(pp + 0x48, struct.pack("<HHI", 0, 0, 0))
            uc.mem_write(pp + 0x58,
                         struct.pack("<HH", (len(path_txt) + 1) * 2,
                                     (len(path_txt) + 2) * 2)
                         + b"\x00" * 4 + struct.pack("<Q", path_buf))
            uc.mem_write(pp + 0x68,
                         struct.pack("<HH", (len(cmd_txt) + 1) * 2,
                                     (len(cmd_txt) + 2) * 2)
                         + b"\x00" * 4 + struct.pack("<Q", cmd_buf))
            uc.mem_write(pp + 0x78, struct.pack("<Q", env_buf))
        else:
            uc.mem_write(pp + 0x00, struct.pack("<IIII", 0x300, 0x300, 0x2000, 0))
            uc.mem_write(pp + 0x10, struct.pack("<I", 0))
            uc.mem_write(pp + 0x14, struct.pack("<III", 0x204, 0x208, 0x20C))
            # CurrentDirectory @0x24, DllPath @0x2C, ImagePathName @0x34,
            # CommandLine @0x3C, Environment @0x44 (x86)
            uc.mem_write(pp + 0x24, struct.pack("<HHI", 0x1C, 0x1E, path_buf))
            uc.mem_write(pp + 0x2C, struct.pack("<HHI", 0, 0, 0))
            uc.mem_write(pp + 0x34,
                         struct.pack("<HH", (len(path_txt) + 1) * 2,
                                     (len(path_txt) + 2) * 2)
                         + struct.pack("<I", path_buf))
            uc.mem_write(pp + 0x3C,
                         struct.pack("<HH", (len(cmd_txt) + 1) * 2,
                                     (len(cmd_txt) + 2) * 2)
                         + struct.pack("<I", cmd_buf))
            uc.mem_write(pp + 0x44, struct.pack("<I", env_buf))
        _ = ptr_fmt

    def _write_peb_teb_extra(self, peb: int, teb: int, bits: int,
                             heap: int) -> None:
        """Fill the less obvious PEB/TEB fields anti-debug code samples."""
        uc = self.uc
        if bits == 64:
            uc.mem_write(teb + 0x50, struct.pack("<Q", 0))     # ActiveRpcHandle
            uc.mem_write(teb + 0x70, struct.pack("<I", 0))     # OwnedCritSections
            uc.mem_write(teb + 0x6C, struct.pack("<I", 0))     # LastStatusValue
            uc.mem_write(teb + 0x78, struct.pack("<Q", 0))     # CsrClientThread
            uc.mem_write(teb + 0x80, struct.pack("<Q", 0))     # Win32ThreadInfo
            uc.mem_write(teb + 0x100, struct.pack("<I", 0x409))  # CurrentLocale
            uc.mem_write(teb + 0x104, struct.pack("<I", 0))    # FpReg
            uc.mem_write(teb + 0x1800, struct.pack("<Q", 0))   # TlsExpansionSlots
            # PEB: Mutant / image flags / heap bookkeeping / process flags
            uc.mem_write(peb + 0x00, b"\x00\x00\x00\x00")
            uc.mem_write(peb + 0x08, struct.pack("<Q", 0))     # Mutant
            uc.mem_write(peb + 0x40, struct.pack("<Q", 0))
            uc.mem_write(peb + 0x50, struct.pack("<I", 0))     # CrossProcessFlags
            uc.mem_write(peb + 0x88, struct.pack("<I", 1))     # NumberOfProcessors
            uc.mem_write(peb + 0x8C, struct.pack("<I", 1))     # NumberOfHeaps
            uc.mem_write(peb + 0x90, struct.pack("<I", 16))    # MaximumNumberOfHeaps
            uc.mem_write(peb + 0x98, struct.pack("<Q", 0))     # GdiSharedHandleTable
            uc.mem_write(peb + 0xA0, struct.pack("<Q", 0))     # ProcessStarterHelper
            uc.mem_write(peb + 0xBC, struct.pack("<I", 0))     # NtGlobalFlag
            uc.mem_write(peb + 0xC0, struct.pack("<I", 0))     # CriticalSectionTimeout
            uc.mem_write(peb + 0xC8, struct.pack("<Q", 0x100000))  # HeapSegmentReserve
            uc.mem_write(peb + 0xD0, struct.pack("<Q", 0x1000))    # HeapSegmentCommit
        else:
            uc.mem_write(teb + 0x38, struct.pack("<I", 0))     # ActiveRpcHandle
            uc.mem_write(teb + 0x3C, struct.pack("<I", 0))
            uc.mem_write(teb + 0x70, struct.pack("<I", 0))     # Win32ThreadInfo
            uc.mem_write(teb + 0x80, struct.pack("<I", 0x409))  # CurrentLocale
            uc.mem_write(peb + 0x04, b"\x00\x00\x00\x00")
            uc.mem_write(peb + 0x14, struct.pack("<I", 0))
            uc.mem_write(peb + 0x28, struct.pack("<I", 0))     # CrossProcessFlags
            uc.mem_write(peb + 0x64, struct.pack("<I", 1))     # NumberOfProcessors
            uc.mem_write(peb + 0x68, struct.pack("<I", 0))     # NtGlobalFlag
            uc.mem_write(peb + 0x6C, struct.pack("<I", 0))     # CriticalSectionTimeout
            uc.mem_write(peb + 0x74, struct.pack("<I", 0x100000))
        uc.mem_write(peb + (0x18 if bits == 32 else 0x30),
                     struct.pack("<I" if bits == 32 else "<Q", heap))

    # -------------------------------------------------- PEB -> Ldr module list
    def _setup_peb_ldr(self) -> None:
        """Build a real PEB_LDR_DATA with LDR_DATA_TABLE_ENTRYs.

        Anti-debug/anti-VM code very often walks ``PEB->Ldr`` to enumerate
        loaded modules (kernel32/ntdll, or to spot dbghelp).  The v0.3 code left
        an empty self-referencing list, so a protector's manual export walk
        found nothing and either looped or faulted.  We now emit one entry per
        synthetic module plus the main image.
        """
        uc = self.uc
        pe = self.pe
        api = self.api
        if uc is None or pe is None or api is None:
            return
        if self.limits.synthetic_modules is False:
            return
        bits = pe.bits
        peb = self._peb
        ldr = peb + 0x300
        entries_base = peb + 0x500
        names_base = peb + 0x1800
        entry_size = 0x90 if bits == 64 else 0x50
        ptr = 8 if bits == 64 else 4
        fmt = "<Q" if bits == 64 else "<I"
        modules: List[Dict[str, Any]] = []
        exe_name = os.path.basename(self.path)
        modules.append({"name": exe_name, "base": self._image_base,
                        "size": max(pe.size_of_image, pe.max_section_end),
                        "kind": "image"})
        for name, mod in api.modules.items():
            if mod.get("kind") == "image":
                continue
            modules.append({"name": mod["name"], "base": int(mod["base"]),
                            "size": int(mod.get("size", PAGE))})
        # cap so the fake Ldr stays inside the mapped PEB pages
        max_entries = max(1, (names_base - entries_base) // entry_size)
        modules = modules[:max_entries]
        name_off = names_base
        entry_addrs: List[int] = []
        for index, mod in enumerate(modules):
            entry = entries_base + index * entry_size
            entry_addrs.append(entry)
            base = int(mod["base"])
            size = int(mod["size"])
            enc = mod["name"].encode("utf-16-le") + b"\x00\x00"
            if name_off + len(enc) + 4 >= peb + 0x3F00:
                enc = enc[:0x40]
            buf = name_off
            uc.mem_write(buf, enc)
            name_off += len(enc) + 2
            if bits == 64:
                uc.mem_write(entry + 0x30, struct.pack("<Q", base))
                uc.mem_write(entry + 0x38, struct.pack("<Q", 0))
                uc.mem_write(entry + 0x40, struct.pack("<Q", size))
                uc.mem_write(entry + 0x48,
                             struct.pack("<HHI", len(enc), len(enc) + 2, buf))
                uc.mem_write(entry + 0x58,
                             struct.pack("<HHI", len(enc), len(enc) + 2, buf))
            else:
                uc.mem_write(entry + 0x18, struct.pack("<I", base))
                uc.mem_write(entry + 0x1C, struct.pack("<I", 0))
                uc.mem_write(entry + 0x20, struct.pack("<I", size))
                uc.mem_write(entry + 0x24,
                             struct.pack("<HHI", len(enc), len(enc) + 2, buf))
                uc.mem_write(entry + 0x2C,
                             struct.pack("<HHI", len(enc), len(enc) + 2, buf))
        # link the three circular doubly-linked lists
        list_offsets = (0x00, 0x10, 0x20) if bits == 64 else (0x00, 0x08, 0x10)
        for list_index, ldr_off in enumerate((0x10, 0x20, 0x30)):
            head = ldr + ldr_off
            first = entry_addrs[0] + list_offsets[list_index]
            last = entry_addrs[-1] + list_offsets[list_index]
            uc.mem_write(head + 0, struct.pack(fmt, first))
            uc.mem_write(head + ptr, struct.pack(fmt, last))
            for index, entry in enumerate(entry_addrs):
                link = entry + list_offsets[list_index]
                prev_link = (head if index == 0
                             else entry_addrs[index - 1] + list_offsets[list_index])
                next_link = (head if index == len(entry_addrs) - 1
                             else entry_addrs[index + 1]
                             + list_offsets[list_index])
                uc.mem_write(link, struct.pack(fmt, next_link))
                uc.mem_write(link + ptr, struct.pack(fmt, prev_link))
        uc.mem_write(ldr + 0x00, struct.pack("<II", 0x58 if bits == 64 else 0x30,
                                             1))
        self._log(f"PEB->Ldr: {len(entry_addrs)} modules exposed "
                  f"({len(api.modules)} synthetic images, "
                  f"{sum(len(m.get('exports', {})) for m in api.modules.values())}"
                  f" exports)")

    # ------------------------------------------------------------- imports
    def _load_imports(self) -> None:
        pe = self.pe
        api = self.api
        bits = pe.bits
        ptr = 8 if bits == 64 else 4
        patched = 0
        missing = 0
        import_map: Dict[str, List[Tuple[str, Optional[int]]]] = {}
        for imp in pe.imports:
            if not imp.iat_rva:
                continue
            import_map.setdefault(imp.module or "", []).append(
                (imp.name or "", imp.ordinal))
            fake = api.fake_addr(imp.module, imp.name or "", imp.ordinal)
            if not fake:
                missing += 1
                continue
            slot_va = pe.image_base + imp.iat_rva
            if api.write_ptr(slot_va, fake):
                patched += 1
        self._log(f"patched {patched} IAT slots to fake API pages"
                  + (f" ({missing} unpatched)" if missing else ""))
        # ---- v1.2: synthetic module images + export tables for PEB/Ldr walks
        if self.limits.synthetic_modules:
            try:
                api.register_image_module(os.path.basename(self.path),
                                          pe.image_base,
                                          max(pe.size_of_image,
                                              pe.max_section_end))
                api.provision_modules(import_map)
                self._log(f"synthetic PEB modules provisioned: "
                          f"{len(api.modules)} image(s), "
                          f"{sum(len(m.get('exports', {})) for m in api.modules.values())}"
                          f" export(s)")
            except Exception as exc:
                self._log(f"synthetic module provisioning failed: "
                          f"{type(exc).__name__}: {exc}")
        # IAT data directory: some stubs read it, force it to a sane range (unchanged)
        _ = ptr

    # ----------------------------------------------------- TLS callbacks
    def _parse_tls_callbacks(self) -> List[Dict[str, int]]:
        """Read the callbacks out of the PE TLS directory (packers hide
        decryption there: they run before the entry point)."""
        pe = self.pe
        if pe is None:
            return []
        try:
            from .vmshell import parse_tls_callbacks
            return parse_tls_callbacks(pe)
        except Exception:
            return []

    def _run_tls_callbacks(self) -> None:
        self._tls_callbacks = self._parse_tls_callbacks()
        res = self.result
        res.tls_callback_count = len(self._tls_callbacks)
        if not self._tls_callbacks:
            return
        if not self.limits.run_tls_callbacks:
            self._log(f"TLS: {len(self._tls_callbacks)} callback(s) found, "
                      "execution disabled by limits")
            return
        self._log(f"TLS: executing {len(self._tls_callbacks)} callback(s) "
                  "before the entry point")
        for item in self._tls_callbacks:
            va = int(item.get("va") or 0)
            if not va:
                continue
            before = self._insn
            reason = self._call_guest_function(
                va, [self._image_base, 1, 0], budget=2_000_000)
            record = {"va": hex(va), "index": int(item.get("index") or 0),
                      "reason": reason, "insns": self._insn - before,
                      "ok": reason in ("returned", "oep")}
            res.tls_callbacks.append(record)
            self._log(f"TLS callback {hex(va)}: {reason} "
                      f"({self._insn - before} insns)")
            if self._oep_hit:
                return
            if self.api.stop_reason:
                # the callback terminated the process (ExitProcess / abort):
                # do not run the entry point afterwards
                self._halt_reason = self.api.stop_reason
                return

    def _call_guest_function(self, va: int, args: List[int],
                             budget: int = 2_000_000) -> str:
        """Call a guest function with the emulator hooks still active.

        Returns a short reason: ``returned`` (reached the sentinel), ``oep``,
        ``fault`` or the emulator stop reason.  The stack area used for the
        call is separate from the entry-point sentinel so the main emulation is
        not disturbed.
        """
        uc = self.uc
        pe = self.pe
        if uc is None or pe is None:
            return "no-emulator"
        # save the register state the main entry will need
        if pe.bits == 64:
            saved = {r: uc.reg_read(r) for r in (
                x86.UC_X86_REG_RIP, x86.UC_X86_REG_RSP,
                x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX,
                x86.UC_X86_REG_R8, x86.UC_X86_REG_R9)}
        else:
            saved = {r: uc.reg_read(r) for r in (
                x86.UC_X86_REG_EIP, x86.UC_X86_REG_ESP)}
        sentinel = SENTINEL
        before_halt = self._halt_reason
        self._halt_reason = ""
        try:
            if pe.bits == 64:
                sp = (self._stack_base - 0x2000) & ~0xF
                sp -= 8
                uc.mem_write(sp, struct.pack("<Q", sentinel))
                uc.reg_write(x86.UC_X86_REG_RSP, sp)
                regs = [x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX,
                        x86.UC_X86_REG_R8, x86.UC_X86_REG_R9]
                for i, reg in enumerate(regs):
                    uc.reg_write(reg, args[i] if i < len(args) else 0)
                uc.reg_write(x86.UC_X86_REG_RIP, va)
            else:
                sp = self._stack_base - 0x2000
                sp -= 4 * len(args) + 4
                uc.mem_write(sp, struct.pack("<I", sentinel))
                for i, value in enumerate(args):
                    uc.mem_write(sp + 4 + i * 4,
                                 struct.pack("<I", value & 0xFFFFFFFF))
                uc.reg_write(x86.UC_X86_REG_ESP, sp)
                uc.reg_write(x86.UC_X86_REG_EAX, 0)
                uc.reg_write(x86.UC_X86_REG_EIP, va)
            remaining_insns = max(1, min(budget,
                                         self.limits.max_insns - self._insn))
            remaining_time = max(1_000_000,
                                 int((self.limits.max_seconds
                                      - (time.time() - self._start)) * 1_000_000))
            try:
                uc.emu_start(va, 0, timeout=remaining_time,
                             count=remaining_insns)
            except UcError as exc:
                if not self._halt_reason:
                    self._halt_reason = f"tls-fault:{exc}"
        finally:
            reason = self._halt_reason
            if self._oep_hit:
                self._halt_reason = before_halt or "oep"
                return "oep"
            if self.api.stop_reason:
                self._halt_reason = before_halt
                return f"exit({self.api.stop_reason})"
            self._halt_reason = before_halt
            for reg, value in saved.items():
                try:
                    uc.reg_write(reg, value)
                except Exception:
                    pass
        if reason in ("stub-returned", "finished", "tls-fault", ""):
            return "returned" if reason in ("stub-returned", "finished", "") \
                else "fault"
        return reason or "returned"

    # ---------------------------------------------------------------- hooks
    def _hook_api(self, uc, address, size, user_data) -> None:
        self._insn += 1
        if self.limits.api_hash_resolve:
            try:
                self._scan_api_args(address)
            except Exception:
                pass
        try:
            self.api.dispatch()
        except StopEmulation as exc:
            if not self._halt_reason:
                self._halt_reason = exc.reason or "exit"
            uc.emu_stop()
        except Exception as exc:
            self._log(f"api dispatch error: {type(exc).__name__}: {exc}")
            uc.emu_stop()
        self._last_progress_calls += 1
        reason = self.api.stop_reason
        if reason in ("ntcontinue", "raise-exception") and self._in_handler:
            # NtContinue / RtlRestoreContext / RtlUnwindEx inside a guest
            # exception handler is a *continuation request*, not a process
            # exit: surface it to _call_exception_handler and keep running.
            self._handler_halt = reason
            self.api.stop_reason = ""
            self.api.stop_detail = ""
            self.api.exit_code = 0
            return
        if reason == "raise-exception":
            self.api.stop_reason = ""
            self.api.stop_detail = ""
            self.api.exit_code = 0
            try:
                self._pending_exc = self._build_raise_exception()
            except Exception as exc:
                self._log(f"RaiseException dispatch failed: "
                          f"{type(exc).__name__}: {exc}")
            uc.emu_stop()
            return
        if reason and not self._halt_reason:
            self._halt_reason = reason

    def _build_raise_exception(self) -> Dict[str, Any]:
        """Turn RaiseException/NtRaiseException arguments into a pending record."""
        info = dict(self.api.pending_raise or {})
        self.api.pending_raise = {}
        pc = 0
        address = 0
        code = 0
        params: List[int] = []
        if info.get("record_va"):
            raw = self.api.read(int(info["record_va"]), 0x98)
            if len(raw) >= 0x98:
                code = struct.unpack_from("<I", raw, 0)[0]
                pc = struct.unpack_from("<Q", raw, 0x10)[0]
                nparams = struct.unpack_from("<I", raw, 0x18)[0]
                params = [struct.unpack_from("<Q", raw, 0x20 + i * 8)[0]
                          for i in range(min(nparams, 15))]
        else:
            code = int(info.get("code") or 0)
            nargs = int(info.get("nargs") or 0)
            args_ptr = int(info.get("args_ptr") or 0)
            if args_ptr and nargs:
                for index in range(min(nargs, 15)):
                    params.append(self.api.read_ptr(args_ptr + index * 8))
        try:
            sp = self.uc.reg_read(x86.UC_X86_REG_RSP
                                  if self.pe.bits == 64
                                  else x86.UC_X86_REG_ESP)
            caller = self.api.read_ptr(sp)
            if caller and not pc:
                pc = caller
        except Exception:
            pass
        return {"kind": "raise-exception", "pc": hex(pc),
                "address": hex(params[0] if params else address),
                "access": "raise", "size": 0, "insn": self._insn,
                "handled": False, "code": code & 0xFFFFFFFF,
                "parameters": params,
                "note": f"raised by {info.get('source') or 'guest'}"}

    def _hook_code(self, uc, address, size, user_data) -> None:
        if self._api_base <= address < self._api_end:
            return
        self._insn += 1
        insn_no = self._insn
        if (insn_no & 0x7) == 0:          # 1/8 sampling keeps diagnostics useful
            ring = self._ring
            ring.append(address)
            if len(ring) > 64:
                del ring[:32]
        if (insn_no & 0xFF) == 0:
            sample = self._sample
            if len(sample) < 8192:
                sample[address] = sample.get(address, 0) + 1
        page = address & ~(PAGE - 1)
        if page != self._page:
            prev = self._page
            if prev >= 0 and self._page_enter_insn:
                self._page_insns[prev] = (self._page_insns.get(prev, 0)
                                          + self._insn - self._page_enter_insn)
            self._page = page
            self._page_enter_insn = self._insn
            self._exec_pages.add(page)
            if (self.limits.harden and not self._rdtsc_insn_hooked
                and page not in self._rdtsc_scanned):
                self._rdtsc_scanned.add(page)
                self._scan_rdtsc_page(page)
            self._trace(f"{self._insn:>8} enter page {hex(address)}"
                        + (f" (from {hex(prev)})" if prev >= 0 else ""))
            if (self.limits.api_hash_resolve
                    and page not in self._scanned_pages):
                try:
                    self._scan_hash_page(page)
                except Exception:
                    pass
            self._on_page_enter(address, prev)
            if self._halt_reason or self._oep_hit:
                uc.emu_stop()
                return
        # RDTSC/RDTSCP fallback when the dedicated INSN hook is unavailable
        if (self.limits.harden and not self._rdtsc_insn_hooked
                and page in self._rdtsc_pages):
            if self._handle_rdtsc(uc, address):
                return
        # periodic memory snapshots (stage dumps); skip when the guest image has
        # not changed since the last one (a decrypted VM shell stop writing
        # once its outer layer is fully decrypted, and 19MB snapshots are not
        # free)
        if (self.limits.stage_snapshots
                and self._insn - self._last_snapshot_insn
                >= self.limits.snapshot_every
                and len(self._written) != self._last_snapshot_pages):
            self._take_snapshot("periodic")
        # periodic caps
        if (self._insn & 0x3FF) == 0:
            self._check_caps(uc)

    def _check_caps(self, uc) -> None:
        if self._insn >= self._stage_limit > 0:
            if not self._halt_reason:
                self._halt_reason = "insn-cap"
            uc.emu_stop()
            return
        now = time.time()
        if now - self._start > self.limits.max_seconds:
            if not self._halt_reason:
                self._halt_reason = "timeout"
            uc.emu_stop()
            return
        if len(self.api.calls) > self.limits.max_api_calls:
            if not self._halt_reason:
                self._halt_reason = "api-cap"
            uc.emu_stop()
            return
        self._note_progress()
        # A decryptor loop that has been hammering the same page for a while is
        # exactly what fast-forwarding is for: stop the instrumented run and let
        # the stage runner continue it without the per-instruction hook.
        if (self.limits.fast_forward and not self._fast_mode
                and self._fast_request is None
                and self._page >= 0 and self._page_enter_insn):
            spent = (self._insn - self._page_enter_insn
                     + self._page_insns.get(self._page, 0))
            if spent >= self._hot_loop_threshold():
                self._fast_request = self._page
                uc.emu_stop()

    def _hot_loop_threshold(self) -> int:
        if self.limits.fast_chunk > 0:
            return max(1_000_000, self.limits.fast_chunk * 8)
        return 1_000_000

    def _note_progress(self) -> None:
        cur = (len(self._written), len(self.api.calls),
               self.api.syscall_total, len(self._exceptions))
        if len(cur) != len(self._progress_tuple):
            self._progress_tuple = (0, 0, 0, 0)
        if cur != self._progress_tuple:
            self._progress_tuple = cur
            self._last_progress_insn = self._insn
            self._last_progress_pages = len(self._written)
            self._last_progress_calls_len = len(self.api.calls)

    def _hook_mem_write(self, uc, access, address, size, value, user_data) -> None:
        page = address & ~(PAGE - 1)
        if self._stack_limit <= page < self._stack_base:
            return
        api = self.api
        if api is not None:
            scratch = getattr(api, "_scratch", 0)
            if scratch and scratch <= address < scratch + getattr(
                    api, "_scratch_size", 0):
                # Our own EXCEPTION_RECORD/CONTEXT/UNWIND scratch writes are
                # emulator bookkeeping, not guest decryption: never count them
                # as "written pages" or they pollute the memory map.
                return
        written = self._written
        written[page] = written.get(page, 0) + size
        # a protector decrypting its .pdata table in place invalidates the
        # lazily parsed RUNTIME_FUNCTION cache
        if self._function_table_ranges:
            for lo, hi in self._function_table_ranges:
                if lo <= address < hi:
                    if self.api is not None:
                        self.api.invalidate_function_tables()
                    break
        # record coalesced ranges lazily (only page granularity matters here)

    def _hook_mem_write_unmapped(self, uc, access, address, size, value,
                                 user_data) -> bool:
        return self._handle_unmapped(uc, address, size, "write")

    def _hook_mem_read_unmapped(self, uc, access, address, size, value,
                                user_data) -> bool:
        return self._handle_unmapped(uc, address, size, "read")

    def _handle_unmapped(self, uc, address: int, size: int, op: str) -> bool:
        page = address & ~(PAGE - 1)
        if self._in_handler:
            self._handler_halt = "handler-fault"
            uc.emu_stop()
            return False
        # map-on-demand for plausible guest housekeeping regions
        if self._heap_base <= page < self._heap_base + HEAP_SIZE:
            if self._map(page, PAGE, "rwx", "heap:ondemand"):
                return True
        if page < 0x10000:
            if self._map(0, 0x10000, "rw-", "nullpage"):
                return True
        if self._teb - 0x4000 <= page <= self._peb + 0x8000:
            if self._map(page, PAGE, "rw-", "teb-page"):
                return True
        if self._api_base <= page < self._api_end:
            self.api._ensure_api_mapped(page)
            return True
        if SYNTH_MODULE_BASE <= page < SYNTH_MODULE_BASE + 0x200000:
            if self._map(page, PAGE, "r--", "synth-module"):
                return True
        if SYSCALL_STUB_BASE <= page < SYSCALL_STUB_BASE + 0x40000:
            if self._map(page, PAGE, "r-x", "syscall-stub"):
                return True
        if self.limits.exception_dispatch:
            # hand it to the guest's VEH/SEH chain instead of stopping dead
            self._raise_guest_exception("access-violation", address, op, size)
            return False
        self._halt_reason = f"unmapped-{op}"
        self._trace(f"unmapped {op} at {hex(address)} (size {size})")
        uc.emu_stop()
        return False

    def _hook_fetch_unmapped(self, uc, access, address, size, value,
                             user_data) -> bool:
        page = address & ~(PAGE - 1)
        if address in (SENTINEL & 0xFFFFFFFF, SENTINEL):
            self._halt_reason = ("handler-returned" if self._in_handler
                                 else "stub-returned")
            self._handler_halt = self._halt_reason
            uc.emu_stop()
            return False
        if self._in_handler:
            self._handler_halt = "handler-fault"
            uc.emu_stop()
            return False
        if self._heap_base <= page < self._heap_base + HEAP_SIZE:
            if self._map(page, PAGE, "rwx", "heap:ondemand"):
                return True
        if page < 0x10000:
            if self._map(0, 0x10000, "rw-", "nullpage"):
                return True
        if self.limits.exception_dispatch:
            self._raise_guest_exception("access-violation", address,
                                        "execute", size)
            return False
        self._halt_reason = "exec-unmapped"
        uc.emu_stop()
        return False

    # ------------------------------------------------------ exception hooks
    def _hook_intr(self, uc, intno: int, user_data) -> bool:
        """`int3`, `int 0x2e`, single-step and hardware interrupts."""
        try:
            if intno == 0x2E:                 # x86 direct system call
                ssn = uc.reg_read(x86.UC_X86_REG_EAX) & 0xFFFFFFFF
                status = self._dispatch_syscall(ssn)
                uc.reg_write(x86.UC_X86_REG_EAX, status)
                self._anti_hits["syscall32"] = self._anti_hits.get(
                    "syscall32", 0) + 1
                self._last_progress_calls += 1
                self._insn += 1
                return True
            if intno == 3:
                self._raise_guest_exception("breakpoint", 0, "int3", 1)
                return True
            if intno == 1:
                self._raise_guest_exception("single-step", 0, "int1", 1)
                return True
            self._raise_guest_exception("hardware-exception", 0,
                                        f"int{intno:#x}", 0)
            return True
        except StopEmulation as exc:
            if exc.reason == "ntcontinue":
                self._handler_halt = "ntcontinue"
            else:
                self._halt_reason = exc.reason or "exit"
            uc.emu_stop()
            return True
        except Exception as exc:
            self._log(f"intr hook error ({intno:#x}): "
                      f"{type(exc).__name__}: {exc}")
            return True

    def _raise_guest_exception(self, kind: str, address: int, op: str,
                               size: int) -> None:
        """Queue a Windows-style exception for out-of-hook dispatch."""
        if self._in_handler:
            return
        if self._pc_now() in self._exception_attempts and \
                self._exception_attempts[self._pc_now()] > 6:
            self._halt_reason = f"exception-loop-{kind}"
            if self.uc is not None:
                self.uc.emu_stop()
            return
        rec = {
            "kind": kind,
            "pc": hex(self._pc_now()),
            "address": hex(address or 0),
            "access": op,
            "size": int(size or 0),
            "insn": self._insn,
            "handled": False,
        }
        self._pending_exc = rec
        self._trace(f"exception {kind} at {rec['pc']} {op} "
                    f"{hex(address or 0)}")
        if self.uc is not None:
            self.uc.emu_stop()

    def _pc_now(self) -> int:
        try:
            return self.uc.reg_read(x86.UC_X86_REG_RIP if self.pe.bits == 64
                                    else x86.UC_X86_REG_EIP)
        except Exception:
            return 0

    # ------------------------------------------------ exception dispatch
    _EXC_CODES = {
        "access-violation": 0xC0000005,
        "breakpoint": 0x80000003,
        "single-step": 0x80000004,
        "illegal-instruction": 0xC000001D,
        "hardware-exception": 0xC000001D,
        "privileged-instruction": 0xC0000096,
        "divide-by-zero": 0xC0000094,
        "stack-overflow": 0xC00000FD,
    }

    def _dispatch_exceptions(self) -> str:
        """Drive pending guest exceptions through VEH / SEH / UEF."""
        while self._pending_exc is not None:
            if len(self._exceptions) >= self.limits.max_exceptions:
                self._halt_reason = "exception-cap"
                self._pending_exc = None
                return "unhandled"
            exc = self._pending_exc
            self._pending_exc = None
            pc = int(exc["pc"], 16) if isinstance(exc["pc"], str) else exc["pc"]
            self._exception_attempts[pc] = \
                self._exception_attempts.get(pc, 0) + 1
            exc.setdefault("handled", False)
            exc.setdefault("handler", None)
            exc.setdefault("recovered", False)
            exc.setdefault("note", exc.get("note") or "")
            exc.setdefault("decoy", False)
            # v1.4: keep the pre-dispatch register state: it is the only
            # trustworthy state when the guest's own handler chain corrupts the
            # CONTEXT (used by the replay/repair recovery strategies).
            self._healthy_regs = self._regs_dict()
            if self._vm_probe is not None and self.limits.vm_state_snapshots:
                try:
                    self._vm_probe.snapshot(
                        label=f"exception-{len(self._exceptions) + 1}",
                        reason=f"{exc.get('kind')} at {exc.get('pc')} "
                               f"({exc.get('access')} {exc.get('address')})",
                        exc=exc)
                except Exception:
                    pass
            outcome = self._run_exception_handlers(exc)
            exc["handled"] = outcome == "continue"
            self._exceptions.append(exc)
            exc.pop("_raw_code", None)
            self._trace(f"exception {exc['kind']} at {exc['pc']}: {outcome}")
            if outcome == "continue":
                return "continue"
            if exc["kind"] in ("breakpoint", "single-step",
                               "illegal-instruction", "hardware-exception"):
                # no handler: swallow the trap like a debugger-less process
                # whose VEH already returned CONTINUE_SEARCH and whose SEH
                # filter simply skips it.
                if self._swallow_exception(exc):
                    continue
            # v1.4: the guest's handler chain could not continue (or was a
            # decoy).  Try the independent recovery strategies before giving up.
            if self._attempt_exception_recovery(exc):
                exc["recovered"] = True
                exc["handled"] = True
                continue
            self._halt_detail = self._describe_unhandled(exc)
            return "unhandled"
        return "continue"

    def _run_exception_handlers(self, exc: Dict[str, Any]) -> str:
        """Dispatch one guest exception: VEH -> x64 table unwind -> UEF."""
        api = self.api
        record, ctx, ep = self._build_exception_objects(exc)
        # 1) directly registered vectored exception handlers (newest first)
        handlers: List[int] = [h for h in reversed(api.vectored_handlers) if h]
        if handlers:
            outcome = self._dispatch_with_handlers(exc, handlers, record, ctx,
                                                   ep, vectored=True)
            if outcome == "continue":
                return outcome
        # 2) frame based SEH
        if self.pe.bits == 64:
            if self.limits.x64_exception_unwind:
                outcome = self._dispatch_x64_seh(exc, record, ctx, ep)
                if outcome == "continue":
                    return outcome
        else:
            frames = self._seh_chain()
            if frames:
                outcome = self._dispatch_with_handlers(
                    exc, frames, record, ctx, ep, vectored=False)
                if outcome == "continue":
                    return outcome
        # 3) top level unhandled exception filter: EXCEPTION_CONTINUE_EXECUTION
        # (-1) is the only outcome that keeps the process alive, 0/1 terminate
        if api.unhandled_filter and self.limits.call_unhandled_filter:
            disp = self._call_exception_handler(api.unhandled_filter, record,
                                                ctx, ep, vectored=True)
            api.note_exception_handler_hit(api.unhandled_filter, disp)
            if disp == -1:
                cont_ok, cont = self._context_continuation_ok(ctx)
                if not cont_ok:
                    cred = {
                        "score": 1.0,
                        "threshold": float(self.limits.decoy_score_threshold),
                        "reasons": [
                            f"SetUnhandledExceptionFilter "
                            f"{api.unhandled_filter:#x} rewrote CONTEXT.Rip to "
                            f"{cont.get('rip')} which is not mapped executable"],
                        "checks": {"handler":
                                   self._handler_classification(
                                       api.unhandled_filter)},
                    }
                    self._record_decoy(exc, cred, {"handler": hex(
                        api.unhandled_filter), "table": "uef"},
                        {"called": True, "disposition": disp,
                         "continuation_valid": False, "continuation": cont})
                    return ""
                if self._handler_halt != "ntcontinue":
                    self._apply_context(ctx)
                exc["handler"] = hex(api.unhandled_filter)
                exc["note"] = (exc.get("note") or "") + \
                    "; handled by SetUnhandledExceptionFilter"
                return "continue"
        return "unhandled"

    def _dispatch_with_handlers(self, exc: Dict[str, Any], handlers: List[int],
                                record: int, ctx: int, ep: int,
                                vectored: bool) -> str:
        api = self.api
        for handler in handlers[:16]:
            if not handler:
                continue
            disp = self._call_exception_handler(handler, record, ctx, ep,
                                                vectored)
            api.note_exception_handler_hit(handler, disp)
            self._handler_dispositions.append(
                {"handler": hex(handler), "disposition": disp,
                 "style": "veh" if vectored else "seh"})
            if len(self._handler_dispositions) > 64:
                del self._handler_dispositions[:32]
            continue_execution = (disp == -1) if vectored else (disp in (0, -1))
            if continue_execution:
                # v1.4: the CONTEXT a handler resumes must be sane.  A VM handler
                # registered/abused as a VEH returns continue-execution with a
                # rewritten Rip pointing into unmapped VM code; that must not
                # be accepted as a successful recovery.
                cont_ok, cont = self._context_continuation_ok(ctx)
                if not cont_ok:
                    cred = {
                        "score": 1.0,
                        "threshold": float(self.limits.decoy_score_threshold),
                        "reasons": [
                            f"{'VEH' if vectored else 'SEH'} handler "
                            f"{handler:#x} rewrote CONTEXT.Rip to "
                            f"{cont.get('rip')} which is not mapped executable"],
                        "checks": {"handler":
                                   self._handler_classification(handler)},
                    }
                    observed = {"called": True, "disposition": disp,
                                "continuation_valid": False,
                                "continuation": cont,
                                "observation": dict(self._last_handler_obs)}
                    self._record_decoy(exc, cred, {"handler": hex(handler),
                                                   "table": "veh" if vectored
                                                   else "seh"}, observed)
                    return ""
                if self._handler_halt != "ntcontinue":
                    self._apply_context(ctx)
                exc["handler"] = hex(handler)
                exc["recovered"] = True
                return "continue"
            # EXCEPTION_CONTINUE_SEARCH / invalid disposition: next handler
        return ""

    # ------------------------------------- v1.4 decoy exception-table guard
    def _classify_addr(self, va: int) -> Dict[str, Any]:
        """Cheap address classification against the live guest mappings."""
        try:
            va = int(va) & 0xFFFFFFFFFFFFFFFF
        except Exception:
            va = 0
        page = va & ~(PAGE - 1)
        reg = self._region_by_page.get(page)
        mapped = reg is not None
        perms = (reg.perms if reg is not None else "") or ""
        origin = (reg.origin if reg is not None else "") or ""
        executable = bool(mapped and "x" in perms.lower())
        base = self._image_base
        end = base + max(self.pe.size_of_image, self.pe.max_section_end) \
            if self.pe is not None else base
        section = ""
        if self.pe is not None and base <= va < end:
            try:
                sec = self.pe.section_at_va(va)
                section = (sec.name or "").strip() if sec else ""
            except Exception:
                section = ""
        return {"va": hex(va), "mapped": mapped, "executable": executable,
                "origin": origin, "perms": perms, "section": section,
                "in_image": bool(base <= va < end)}

    def _prologue_assessment(self, entry: Dict[str, Any],
                             info: Dict[str, Any]) -> Dict[str, Any]:
        """Compare the unwind codes with the actual function prologue bytes.

        A real x64 RUNTIME_FUNCTION describes the exact prologue: its unwind
        codes imply which non-volatile registers were pushed and how much stack
        was allocated, and ``prolog_size`` says how many bytes that prologue
        occupies.  A decoy table entry points at arbitrary protector bytes, so
        the decoded prologue will not match the codes.  This is the cheapest
        and most decisive decoy indicator we have.
        """
        out: Dict[str, Any] = {"ok": None, "mismatch": False,
                               "prolog_size": int(info.get("prolog_size") or 0),
                               "decoded_bytes": 0, "expected_delta": 0,
                               "found_delta": 0, "expected_pushes": [],
                               "found_pushes": [], "reasons": []}
        try:
            base = int(entry.get("base") or 0)
            begin_va = base + int(entry.get("begin") or 0)
            prolog = out["prolog_size"]
            codes = info.get("codes") or []
            expected_pushes: List[str] = []
            expected_delta = 0
            for code in codes:
                op = code.get("op")
                if op == UWOP_PUSH_NONVOL:
                    idx = int(code.get("info") or 0)
                    expected_pushes.append(
                        UNWIND_REG_NAMES[idx] if idx < 16 else f"r{idx}")
                    expected_delta += 8
                elif op == UWOP_ALLOC_SMALL:
                    expected_delta += int(code.get("info") or 0) * 8 + 8
                elif op == UWOP_ALLOC_LARGE:
                    payload = code.get("payload") or b""
                    if int(code.get("info") or 0) == 0 and len(payload) >= 2:
                        expected_delta += struct.unpack_from("<H", payload)[0] * 8
                    elif len(payload) >= 4:
                        expected_delta += struct.unpack_from("<I", payload)[0]
                elif op == UWOP_SAVE_NONVOL:
                    expected_delta += 0
            out["expected_pushes"] = expected_pushes
            out["expected_delta"] = expected_delta
            if prolog <= 0:
                out["ok"] = None
                return out
            raw = self._guest_read(begin_va, min(96, prolog + 32))
            if not raw:
                out["mismatch"] = True
                out["reasons"].append("prologue bytes are unmapped")
                return out
            found_delta = 0
            found_pushes: List[str] = []
            decoded = 0
            if self._md is not None:
                try:
                    for insn in self._md.disasm(raw, begin_va):
                        decoded += insn.size
                        mnemonic = insn.mnemonic
                        op_str = insn.op_str.replace(" ", "")
                        if mnemonic == "push" and op_str:
                            found_pushes.append(op_str)
                            found_delta += 8
                        elif mnemonic in ("sub", "add") and \
                                op_str.startswith("rsp,"):
                            try:
                                value = int(op_str.split(",", 1)[1], 0)
                            except Exception:
                                value = 0
                            if mnemonic == "sub":
                                found_delta += value
                            else:
                                found_delta -= value
                        elif mnemonic == "lea" and op_str.startswith("rsp,"):
                            try:
                                value = int(
                                    op_str.split("[rsp", 1)[1]
                                    .lstrip("+-").rstrip("]"), 0)
                            except Exception:
                                value = 0
                            found_delta += value if "-" not in op_str else -value
                        if decoded >= prolog or len(found_pushes) > 8:
                            break
                except Exception:
                    out["reasons"].append("prologue does not disassemble cleanly")
            out["decoded_bytes"] = decoded
            out["found_delta"] = found_delta
            out["found_pushes"] = found_pushes
            problems: List[str] = []
            if decoded < prolog:
                problems.append(
                    f"only {decoded}/{prolog} prologue bytes decode")
            if expected_delta and found_delta != expected_delta:
                problems.append(
                    f"unwind codes imply rsp delta {expected_delta:#x}, "
                    f"prologue shows {found_delta:#x}")
            if expected_pushes and not found_pushes:
                problems.append(
                    "unwind codes push non-volatile register(s) "
                    f"{expected_pushes} but the prologue has no push")
            if (expected_delta or expected_pushes) and decoded and \
                    found_delta == 0 and not found_pushes and prolog >= 8:
                problems.append("prologue is not a stack-frame prologue at all")
            out["reasons"] = problems
            out["mismatch"] = bool(problems)
            out["ok"] = not problems
        except Exception as exc:  # never break dispatch
            out["ok"] = None
            out["error"] = f"{type(exc).__name__}: {exc}"
        return out

    def _handler_classification(self, handler: int) -> Dict[str, Any]:
        """What kind of handler is ``handler``: registered, VM handler, code?"""
        api = self.api
        out: Dict[str, Any] = {"handler": hex(handler), "kind": "unknown",
                               "registered": False, "trusted": False}
        if not handler or api is None:
            return out
        try:
            if handler in api.vectored_handlers or \
                    handler == api.unhandled_filter:
                out["kind"] = "registered"
                out["registered"] = True
                out["trusted"] = True
                return out
            for rec in api.exception_registrations:
                if int(rec.get("address") or 0) == handler:
                    out["kind"] = "registered"
                    out["registered"] = True
                    out["trusted"] = True
                    return out
            cls = self._classify_addr(handler)
            out["class"] = cls
            in_protector = False
            try:
                sec = self.pe.section_at_va(handler) if self.pe else None
                if sec is not None and self._is_protector_entry(sec, handler):
                    in_protector = True
            except Exception:
                in_protector = False
            out["in_protector"] = in_protector
            if in_protector:
                out["kind"] = "vm-handler"
                out["trusted"] = False
                out["section"] = cls.get("section")
            elif cls.get("in_image") and cls.get("executable"):
                out["kind"] = "image-code"
                out["trusted"] = True
            elif cls.get("mapped"):
                out["kind"] = "mapped-" + str(cls.get("origin") or "?")
                out["trusted"] = False
            else:
                out["kind"] = "unmapped"
                out["trusted"] = False
            # is this handler one of the entries of the decoded VM handler table?
            if self._vm_probe is not None:
                try:
                    tables = self._vm_probe.vm_tables
                    if not tables:
                        self._vm_probe.scan_vm_tables(force=False)
                        tables = self._vm_probe.vm_tables
                    for table in tables:
                        if table.get("kind") != "vm-handler-table":
                            continue
                        for entry in (table.get("sample") or []):
                            try:
                                candidate = int(entry, 16)
                            except Exception:
                                continue
                            if abs(candidate - handler) <= 0x40:
                                out["in_handler_table"] = True
                                out["handler_table"] = table.get("table_va")
                                out["handler_table_index_hint"] = True
                                break
                except Exception:
                    pass
        except Exception as exc:  # pragma: no cover
            out["error"] = f"{type(exc).__name__}: {exc}"
        return out

    def _assess_unwind_credibility(self, entry: Dict[str, Any],
                                   res: Dict[str, Any],
                                   info: Dict[str, Any], pc: int,
                                   handler: int) -> Dict[str, Any]:
        """Score how believable one x64 .pdata unwind expansion is.

        Checks (each adds evidence for/against a decoy table):
          * the function range: a catch-all entry spanning megabytes;
          * the function start: an entry pinned to a decrypted section start;
          * the unwind info location: real unwind info lives in .pdata/.rdata,
            not in a runtime-decrypted protector section;
          * the prologue bytes vs the unwind codes;
          * the return address produced by the unwind;
          * the language handler's identity (registered SEH handler vs VM code).
        """
        checks: Dict[str, Any] = {}
        reasons: List[str] = []
        score = 0.0
        base = int(entry.get("base") or 0)
        begin_va = base + int(entry.get("begin") or 0)
        end_va = base + int(entry.get("end") or 0)
        span = max(0, end_va - begin_va)
        checks["function_ref"] = {"begin": hex(begin_va), "end": hex(end_va),
                                  "span": span}
        if span > 0x100000:
            score += 0.35
            reasons.append(f"catch-all function spans {span / (1 << 20):.2f} MiB "
                           "(decoy tables use one giant entry)")
        elif span > 0x40000:
            score += 0.12
            reasons.append(f"suspiciously large function span {span:#x}")
        # start pinned at a section start (a decrypted protector section):
        try:
            sec_begin = self.pe.section_at_va(begin_va) if self.pe else None
            if sec_begin is not None:
                sec_start = self._image_base + int(sec_begin.va)
                if begin_va == sec_start:
                    score += 0.1
                    reasons.append(
                        f"function begins exactly at section "
                        f"{sec_begin.name.strip()!r} start "
                        f"({hex(begin_va)})")
                begin_prot, begin_prot_name = self._in_protector(begin_va)
                checks["function_section"] = {
                    "name": (sec_begin.name or "").strip(),
                    "protector": begin_prot}
                if begin_prot:
                    score += 0.08
        except Exception:
            pass
        # unwind info location: .pdata/.rdata vs decrypted protector/written mem
        unwind_va = int(info.get("va") or entry.get("unwind_va") or 0)
        unwind_cls = self._classify_addr(unwind_va)
        in_written = (unwind_va & ~(PAGE - 1)) in self._written
        unwind_prot, unwind_prot_name = self._in_protector(unwind_va)
        unwind_sec = (unwind_cls.get("section") or "").strip().lower()
        checks["unwind_info"] = {
            "va": hex(unwind_va), "section": unwind_cls.get("section"),
            "written_page": bool(in_written),
            "protector": bool(unwind_prot)}
        if unwind_prot or (unwind_sec and unwind_sec in
                           ("", ".themida", ".boot", ".vmp0", ".vmp1")):
            if unwind_prot:
                score += 0.25
                reasons.append(
                    f"UNWIND_INFO lives in decryptor-owned section "
                    f"{unwind_cls.get('section')!r} (written={in_written}) "
                    "instead of .pdata/.rdata")
        elif in_written:
            score += 0.12
            reasons.append("UNWIND_INFO lives on a page the guest wrote")
        # prologue vs unwind codes; the summarized info may omit the raw codes,
        # so re-read the full UNWIND_INFO for the opcode list.
        full_info = info
        try:
            if self.api is not None and unwind_va:
                full = self.api.read_unwind_info(unwind_va)
                if full is not None:
                    full_info = full
        except Exception:
            full_info = info
        prologue = self._prologue_assessment(entry, full_info)
        checks["prologue"] = prologue
        if prologue.get("mismatch"):
            score += 0.25
            reasons.extend("prologue mismatch: " + r
                           for r in prologue.get("reasons", [])[:3])
        # return address produced by the unwind
        return_address = int(res.get("return_address") or 0)
        ret_cls = self._classify_addr(return_address) if return_address else {}
        checks["return_address"] = {
            "va": hex(return_address) if return_address else None,
            "class": ret_cls}
        if not return_address or return_address == SENTINEL or \
                not (ret_cls.get("mapped") and ret_cls.get("executable")):
            score += 0.15
            reasons.append(
                f"unwind produced a non-executable return address "
                f"{hex(return_address) if return_address else '0x0'}")
        # establisher frame must be a plausible stack/heap address
        est = int(res.get("establisher_frame") or 0)
        est_cls = self._classify_addr(est) if est else {}
        checks["establisher_frame"] = {"va": hex(est) if est else None,
                                       "class": est_cls}
        if est and not est_cls.get("mapped"):
            score += 0.1
            reasons.append(f"establisher frame {hex(est)} is unmapped")
        # handler identity
        handler_info = self._handler_classification(handler) if handler else {}
        if handler_info:
            checks["handler"] = handler_info
            if handler_info.get("kind") == "vm-handler" and \
                    not handler_info.get("registered"):
                score += 0.3
                reasons.append(
                    "language handler "
                    f"{hex(handler)} is VM-handler code inside protector "
                    f"section {handler_info.get('section')!r} (the shell never "
                    "registered any VEH/UEF/function table)")
            elif handler_info.get("kind") in ("unmapped",):
                score += 0.3
                reasons.append(f"language handler {hex(handler)} is unmapped")
            elif handler_info.get("kind", "").startswith("mapped-"):
                score += 0.15
                reasons.append(f"language handler {hex(handler)} is in "
                               f"{handler_info.get('kind')}")
            if handler_info.get("in_handler_table"):
                score += 0.05
                reasons.append("handler is an entry of the decoded VM handler "
                               f"table {handler_info.get('handler_table')}")
        score = round(min(1.0, score), 3)
        decoy = score >= float(self.limits.decoy_score_threshold)
        return {"score": score, "decoy": bool(decoy),
                "threshold": float(self.limits.decoy_score_threshold),
                "reasons": reasons[:10], "checks": checks}

    def _in_protector(self, va: int) -> Tuple[bool, str]:
        """Is ``va`` inside a (decrypted) VM protector section?"""
        if self.pe is None:
            return False, ""
        try:
            sec = self.pe.section_at_va(va)
        except Exception:
            return False, ""
        if sec is None:
            return False, ""
        if self._is_protector_entry(sec, va):
            return True, (sec.name or "").strip()
        try:
            if getattr(sec, "is_exec", False) and \
                    float(getattr(sec, "raw_entropy", 0.0) or 0.0) > 7.6:
                return True, (sec.name or "").strip()
        except Exception:
            pass
        return False, ""

    def _context_continuation_ok(self, ctx: int) -> Tuple[bool, Dict[str, Any]]:
        """Validate the CONTEXT a handler wants to resume (RIP/RSP sanity)."""
        detail: Dict[str, Any] = {"ctx": hex(ctx) if ctx else None,
                                  "valid": False}
        if not ctx or self.api is None:
            return False, detail
        try:
            if self.pe.bits == 64:
                raw = self.api.read(ctx, 0x100)
                if len(raw) < 0x100:
                    detail["error"] = "context unreadable"
                    return False, detail
                rip = struct.unpack_from("<Q", raw, 0xF8)[0]
                rsp = struct.unpack_from("<Q", raw, 0x98)[0]
            else:
                raw = self.api.read(ctx, 0xC8)
                if len(raw) < 0xC8:
                    detail["error"] = "context unreadable"
                    return False, detail
                rip = struct.unpack_from("<I", raw, 0xB8)[0]
                rsp = struct.unpack_from("<I", raw, 0xC4)[0]
            rip_cls = self._classify_addr(rip)
            rsp_cls = self._classify_addr(rsp)
            rsp_kind = str(rsp_cls.get("origin") or "")
            rsp_ok = bool(rsp_cls.get("mapped")) and (
                rsp_kind in ("stack", "heap") or rsp_kind.startswith("heap"))
            valid = bool(rip_cls.get("mapped") and rip_cls.get("executable")
                         and rsp_ok)
            detail.update({
                "rip": hex(rip), "rip_class": rip_cls,
                "rsp": hex(rsp), "rsp_class": rsp_cls,
                "valid": valid})
            return valid, detail
        except Exception as exc:  # pragma: no cover
            detail["error"] = f"{type(exc).__name__}: {exc}"
            return False, detail

    def _observe_decoy_handler(self, handler: int, record: int, ctx: int,
                               ep: int, res: Dict[str, Any],
                               entry: Dict[str, Any]) -> Dict[str, Any]:
        """Run a decoy handler in an observational sandbox.

        We do *not* apply the CONTEXT it rewrites, but running it once (bounded
        by ``max_dispatch_insns``) yields the smoking gun for the report: which
        CONTEXT slot the "handler" rewrote and where it wanted to send the
        emulation.  The register state is restored afterwards.
        """
        obs: Dict[str, Any] = {"called": False}
        if (not self.limits.probe_decoy_handlers
                or self._decoy_handler_probes >= 4 or self._in_handler):
            return obs
        self._decoy_handler_probes += 1
        try:
            disp_ctx = self.api.build_dispatcher_context(
                self._pc_now(), int(entry.get("base") or 0),
                int(entry.get("entry_va") or 0),
                int(res.get("establisher_frame") or 0), ctx, handler,
                int(res.get("handler_data") or 0))
            disp = self._call_exception_handler(
                handler, record, ctx, ep, False,
                establisher=int(res.get("establisher_frame") or 0),
                dispatcher=disp_ctx, observe_only=True)
            after = self._context_continuation_ok(ctx)
            obs = {"called": True, "disposition": disp,
                   "continuation_valid": bool(after[0]),
                   "continuation": after[1],
                   "observation": dict(self._last_handler_obs)}
            self._log(f"decoy handler {handler:#x} observed: disposition "
                      f"{disp}, wants to continue to "
                      f"{after[1].get('rip')} "
                      f"(valid={after[0]})")
        except Exception as exc:  # pragma: no cover
            obs = {"called": False,
                   "error": f"{type(exc).__name__}: {exc}"}
        return obs

    def _record_decoy(self, exc: Dict[str, Any], cred: Dict[str, Any],
                      summary: Dict[str, Any],
                      observed: Optional[Dict[str, Any]] = None,
                      reasons: Optional[List[str]] = None) -> None:
        """Store one rejected decoy frame in the exception + report evidence."""
        rec = {
            "pc": hex(self._pc_now()),
            "rva": summary.get("rva"),
            "unwind_rva": summary.get("unwind_rva"),
            "table": summary.get("table"),
            "handler": summary.get("handler"),
            "insn": self._insn,
            "credibility": cred.get("score"),
            "threshold": cred.get("threshold"),
            "reasons": list(reasons or cred.get("reasons") or [])[:10],
            "checks": {k: v for k, v in (cred.get("checks") or {}).items()
                       if k in ("function_ref", "unwind_info", "handler",
                                "return_address", "prologue")},
            "observed_handler": observed or {},
        }
        handler_info = (cred.get("checks") or {}).get("handler") or {}
        if handler_info:
            rec["handler_class"] = {
                "kind": handler_info.get("kind"),
                "registered": handler_info.get("registered"),
                "in_protector": handler_info.get("in_protector"),
                "section": handler_info.get("section"),
                "in_handler_table": handler_info.get("in_handler_table")}
        self._decoy_frames.append(rec)
        if len(self._decoy_frames) > 32:
            del self._decoy_frames[:16]
        if self._vm_probe is not None:
            self._vm_probe.note_decoy(rec)
        self._unwind_stats["decoy_frames"] = \
            self._unwind_stats.get("decoy_frames", 0) + 1
        exc["decoy"] = True
        exc["credibility"] = {"score": cred.get("score"),
                              "threshold": cred.get("threshold"),
                              "reasons": list(reasons or cred.get("reasons")
                                              or [])[:10]}
        if handler_info:
            exc["handler_class"] = {
                "kind": handler_info.get("kind"),
                "registered": handler_info.get("registered"),
                "section": handler_info.get("section")}
        exc["decoy_reasons"] = list(reasons or cred.get("reasons") or [])[:10]
        if observed and observed.get("called"):
            exc["decoy_handler_observation"] = observed
            cont = observed.get("continuation") or {}
            if cont.get("rip"):
                exc["continued_to"] = cont.get("rip")
            if not observed.get("continuation_valid") and cont.get("rip"):
                exc["decoy_reasons"].append(
                    f"handler rewrote CONTEXT.Rip to {cont.get('rip')} "
                    "(unmapped / not executable) -- would fly the emulation")
        note = (f"decoy x64 exception entry rejected "
                f"(credibility {cred.get('score')}: "
                + "; ".join(exc["decoy_reasons"][:3]) + ")")
        exc["note"] = (str(exc.get("note") or "").strip("; ")
                       + ("; " if exc.get("note") else "") + note)
        self._log("x64 decoy exception table entry rejected: "
                  + "; ".join(exc["decoy_reasons"][:4]))

    def _regs_dict(self) -> Dict[str, int]:
        """Current guest GPR state in the canonical unwind register names."""
        uc = self.uc
        out: Dict[str, int] = {}
        if uc is None or x86 is None:
            return out
        for name in ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                     "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"):
            reg = getattr(x86, f"UC_X86_REG_{name.upper()}", None)
            if reg is None:
                continue
            try:
                out[name] = int(uc.reg_read(reg))
            except Exception:
                out[name] = 0
        out["rip"] = self._pc_now()
        return out

    def _dispatch_x64_seh(self, exc: Dict[str, Any], record: int, ctx: int,
                          ep: int) -> str:
        """Walk x64 RUNTIME_FUNCTION frames, calling language-specific handlers.

        This is the RtlDispatchException loop: look the faulting PC up in the
        image exception directory (plus any RtlAddFunctionTable table the guest
        registered), virtual-unwind one frame at a time, and run the frame's
        EHANDLER/UHANDLER handler with (ExceptionRecord, EstablisherFrame,
        ContextRecord, DispatcherContext).  ``ExceptionContinueExecution``
        restores the (handler-modified) CONTEXT and resumes there.
        """
        api = self.api
        if api is None:
            return ""
        self._sync_function_table_ranges()
        self._unwind_stats["dispatches"] += 1
        pc = self._pc_now()
        if not pc:
            pc = int(exc["pc"], 16) if isinstance(exc["pc"], str) else int(exc["pc"])
        regs = self._regs_dict()
        if not regs:
            return ""
        frames = 0
        first_unwind: Optional[Dict[str, Any]] = None
        handler_found = 0
        while frames < max(1, int(self.limits.max_unwind_frames)):
            entry = api.lookup_function_entry(pc)
            if entry is None:
                if frames == 0:
                    first_unwind = {"ok": False,
                                    "error": "no-runtime-function",
                                    "pc": hex(pc)}
                break
            res = api.unwind_frame_regs(entry, regs, pc)
            if not res.get("ok"):
                if frames == 0:
                    first_unwind = {"ok": False,
                                    "error": res.get("error")
                                    or "unwind-failed",
                                    "pc": hex(pc),
                                    "function": {
                                        "rva": hex(entry.get("begin") or 0),
                                        "unwind_rva": hex(
                                            entry.get("unwind_rva") or 0),
                                        "source": entry.get("source") or "",
                                    }}
                self._unwind_stats["unwind_failures"] += 1
                break
            info = res.get("unwind_info") or {}
            summary = {
                "ok": True,
                "pc": hex(pc),
                "rva": hex(entry.get("begin") or 0),
                "unwind_rva": hex(entry.get("unwind_rva") or 0),
                "unwind_va": hex(info.get("va") or 0),
                "table": entry.get("source") or "",
                "unwind_info": {k: info.get(k) for k in
                                ("version", "flags", "prolog_size", "count",
                                 "frame_register", "frame_offset",
                                 "chain_depth")},
                "codes": list(res.get("codes") or [])[:24],
                "establisher_frame": hex(res.get("establisher_frame") or 0),
                "return_address": hex(res.get("return_address") or 0),
                "handler": hex(res.get("handler") or 0)
                if res.get("handler") else None,
                "prologue_in_progress": bool(
                    res.get("prologue_in_progress")),
            }
            # ---- v1.4 decoy exception-table credibility gate ------------
            credibility: Optional[Dict[str, Any]] = None
            if self.limits.decoy_exception_guard:
                try:
                    credibility = self._assess_unwind_credibility(
                        entry, res, info, pc, int(res.get("handler") or 0))
                except Exception as exc2:  # credibility must never break flow
                    self._log(f"decoy credibility check failed: "
                              f"{type(exc2).__name__}: {exc2}")
                    credibility = None
                if credibility is not None:
                    summary["credibility"] = {
                        "score": credibility.get("score"),
                        "decoy": bool(credibility.get("decoy")),
                        "reasons": list(credibility.get("reasons") or [])[:6]}
                    hinfo = (credibility.get("checks") or {}).get("handler") or {}
                    if hinfo:
                        summary["handler_class"] = hinfo.get("kind")
            if frames == 0:
                first_unwind = summary
                exc["unwind"] = summary
                self._last_unwind_res = res
            # A decoy entry must not be expanded, and a VM handler must never be
            # invoked as a "language handler": it rewrites CONTEXT.Rip and flies
            # the emulation into unmapped/never-initialised VM code.  Reject the
            # frame, record the evidence and let the recovery strategies run.
            if credibility is not None and credibility.get("decoy"):
                handler = int(res.get("handler") or 0)
                observed: Dict[str, Any] = {}
                if handler:
                    handler_found += 1
                    self._unwind_stats["handlers_found"] += 1
                    observed = self._observe_decoy_handler(
                        handler, record, ctx, ep, res, entry)
                self._record_decoy(exc, credibility, summary, observed)
                return ""
            frames += 1
            self._unwind_stats["frames_unwound"] += 1
            handler = int(res.get("handler") or 0)
            if handler:
                handler_found += 1
                self._unwind_stats["handlers_found"] += 1
                self._log(f"x64 SEH: frame {frames} rva="
                          f"{int(entry.get('begin') or 0):#x} "
                          f"handler={handler:#x} "
                          f"est={int(res.get('establisher_frame') or 0):#x} "
                          f"codes={res.get('codes')}")
                disp_ctx = api.build_dispatcher_context(
                    pc, int(entry.get("base") or 0),
                    int(entry.get("entry_va") or 0),
                    int(res.get("establisher_frame") or 0), ctx, handler,
                    int(res.get("handler_data") or 0))
                disp = self._call_exception_handler(
                    handler, record, ctx, ep, False,
                    establisher=int(res.get("establisher_frame") or 0),
                    dispatcher=disp_ctx)
                self._unwind_stats["handlers_called"] += 1
                api.note_exception_handler_hit(handler, disp)
                self._handler_dispositions.append(
                    {"handler": hex(handler), "disposition": disp,
                     "style": "x64-seh", "rva": hex(entry.get("begin") or 0)})
                if len(self._handler_dispositions) > 64:
                    del self._handler_dispositions[:32]
                if disp in (0, -1):
                    # never trust a handler that wants to resume at an address
                    # which is not mapped executable: that is the "flying"
                    # behaviour of a VM handler masquerading as an SEH handler.
                    cont_ok, cont = self._context_continuation_ok(ctx)
                    if not cont_ok:
                        cred = {
                            "score": 1.0,
                            "threshold": float(self.limits.decoy_score_threshold),
                            "reasons": [
                                f"language handler {handler:#x} rewrote "
                                f"CONTEXT.Rip to {cont.get('rip')} which is "
                                f"{cont.get('rip_class', {}).get('kind') or 'not'} "
                                "mapped executable (continue-execution into "
                                "never-initialised VM code)"],
                            "checks": {"handler":
                                       self._handler_classification(handler)},
                        }
                        observed = {"called": True, "disposition": disp,
                                    "continuation_valid": False,
                                    "continuation": cont,
                                    "observation": dict(self._last_handler_obs)}
                        self._record_decoy(exc, cred, summary, observed)
                        return ""
                    if self._handler_halt != "ntcontinue":
                        self._apply_context(ctx)
                    exc["handler"] = hex(handler)
                    exc["recovered"] = True
                    exc["note"] = (exc.get("note") or "").strip("; ")
                    if exc["note"]:
                        exc["note"] += "; "
                    exc["note"] += (f"x64 SEH handler at rva "
                                    f"{entry.get('begin') or 0:#x} returned "
                                    f"{disp} (continue execution)")
                    if self._halt_detail:
                        self._halt_detail = ""
                    new_pc = self._pc_now()
                    exc["continued_to"] = hex(new_pc)
                    self._unwind_stats["continued"] += 1
                    self._trace(f"x64 SEH: handler {handler:#x} continued to "
                                f"{new_pc:#x}")
                    return "continue"
                self._log(f"x64 SEH: handler {handler:#x} returned {disp} "
                          f"(continue search)")
            pc = int(res.get("return_address") or 0)
            regs = dict(res.get("regs") or {})
            if not pc or pc == SENTINEL:
                break
        if first_unwind is not None:
            exc["unwind"] = first_unwind
            self._last_exc_unwind = first_unwind
            if handler_found:
                exc["note"] = (exc.get("note") or "").strip("; ")
                if exc["note"]:
                    exc["note"] += "; "
                exc["note"] += (f"{frames} x64 frame(s) unwound, "
                                f"{handler_found} handler(s) searched, none "
                                f"continued")
            elif first_unwind.get("ok"):
                exc["note"] = (exc.get("note") or "").strip("; ")
                if exc["note"]:
                    exc["note"] += "; "
                exc["note"] += (f"{frames} x64 frame(s) unwound, no exception "
                                f"handler in any of them")
        return ""

    def _describe_unhandled(self, exc: Dict[str, Any]) -> str:
        """One-line reason for an unhandled exception (for stop_detail)."""
        parts = [f"unhandled {exc.get('kind')} at {exc.get('pc')}"]
        if exc.get("address"):
            parts.append(f"{exc.get('access')} {exc.get('address')}")
        if exc.get("decoy"):
            cred = exc.get("credibility") or {}
            parts.append("decoy exception-table entry rejected "
                         f"(credibility {cred.get('score')})")
            reasons = (exc.get("decoy_reasons") or [])[:3]
            if reasons:
                parts.append("reasons=" + " | ".join(reasons)[:400])
        hcls = exc.get("handler_class") or {}
        if hcls.get("kind"):
            parts.append(f"handler_class={hcls.get('kind')}")
        if exc.get("strategy"):
            parts.append(f"recovered_by={exc.get('strategy')}")
        unwind = exc.get("unwind") or {}
        if unwind:
            if unwind.get("ok"):
                parts.append(
                    "x64 unwind ok: rva=" + str(unwind.get("rva"))
                    + " unwind_rva=" + str(unwind.get("unwind_rva"))
                    + " handler=" + str(unwind.get("handler") or "none")
                    + " codes=" + ",".join(unwind.get("codes") or [])[:200])
            else:
                parts.append("x64 unwind failed: "
                             + str(unwind.get("error")))
        disp = self._handler_dispositions[-4:]
        if disp:
            parts.append("dispositions=" + ",".join(
                f"{d['handler']}:{d['disposition']}" for d in disp))
        return "; ".join(parts)[:900]

    def _seh_chain(self) -> List[int]:
        """Walk the x86 fs:[0] SEH chain, newest handler first."""
        if self.pe is None or self.pe.bits != 32 or self.uc is None:
            return []
        out: List[int] = []
        frame = self.api.read_u32(self._teb)
        seen = set()
        while frame and frame != 0xFFFFFFFF and frame not in seen \
                and len(out) < 16:
            seen.add(frame)
            handler = self.api.read_u32(frame + 4)
            if handler and handler != 0xFFFFFFFF:
                out.append(handler)
            frame = self.api.read_u32(frame)
        return out

    def _exception_frame_base(self, need: int) -> int:
        """Guest-stack address for the Windows exception objects.

        Windows places the EXCEPTION_RECORD / CONTEXT / EXCEPTION_POINTERS in
        the thread's exception stack frame.  We mirror that by carving a frame
        just below the current guest RSP (unused stack, no live data clobbered)
        and fall back to the emulator scratch mapping only if the guest stack
        cannot hold it (RSP near the stack limit, or no guest state yet).
        """
        try:
            sp = self.uc.reg_read(x86.UC_X86_REG_RSP if self.pe.bits == 64
                                  else x86.UC_X86_REG_ESP)
        except Exception:
            sp = 0
        frame = (sp - need - 0x40) & ~0xF if sp else 0
        if frame and frame >= self._stack_limit + 0x800:
            return frame
        return self.api.scratch(need)

    def _build_exception_objects(self, exc: Dict[str, Any]) -> Tuple[int, int, int]:
        """Write EXCEPTION_RECORD / CONTEXT / EXCEPTION_POINTERS on the guest
        stack (Windows' exception stack frame), with a scratch fallback."""
        api = self.api
        bits = self.pe.bits
        frame_base = self._exception_frame_base(0x700 if bits == 64 else 0x400)
        code = int(exc.get("code") or 0) or \
            self._EXC_CODES.get(exc["kind"], 0xC0000005)
        code &= 0xFFFFFFFF
        pc = int(exc["pc"], 16) if isinstance(exc["pc"], str) else int(exc["pc"])
        fault = int(exc["address"], 16) if isinstance(exc["address"], str) \
            else int(exc["address"])
        access = {"read": 0, "write": 1, "execute": 8}.get(exc.get("access"), 0)
        params = exc.get("parameters")
        if params is None:
            params = [access, fault] if exc["kind"] == "access-violation" else []
        params = [int(p) & 0xFFFFFFFFFFFFFFFF for p in params][:15]
        nparams = len(params)
        if bits == 64:
            record = frame_base
            raw = bytearray(b"\x00" * 0x98)
            struct.pack_into("<IIQQII", raw, 0, code, 0, 0, pc, nparams, 0)
            for index, value in enumerate(params):
                struct.pack_into("<Q", raw, 0x20 + index * 8, value)
            api.write(record, bytes(raw))
            ctx = frame_base + 0x100
            self._fill_win_context(ctx, bits, pc)
            ep = frame_base + 0x600
            api.write(ep, struct.pack("<QQ", record, ctx))
        else:
            record = frame_base
            raw = bytearray(b"\x00" * 0x50)
            struct.pack_into("<IIIIII", raw, 0, code, 0, 0,
                             pc & 0xFFFFFFFF, nparams, 0)
            for index, value in enumerate(params):
                struct.pack_into("<I", raw, 0x14 + index * 4,
                                 value & 0xFFFFFFFF)
            api.write(record, bytes(raw))
            ctx = frame_base + 0x100
            self._fill_win_context(ctx, bits, pc)
            ep = frame_base + 0x3D0
            api.write(ep, struct.pack("<II", record, ctx))
        self._last_exc_ctx = (record, ctx, ep)
        return record, ctx, ep

    def _fill_win_context(self, ctx: int, bits: int, pc: int) -> None:
        """Snapshot the current guest registers into a Windows CONTEXT."""
        uc = self.uc
        raw = bytearray(b"\x00" * (0x4D0 if bits == 64 else 0x2CC))
        if bits == 64:
            struct.pack_into("<I", raw, 0x30, 0x10001F)   # ContextFlags
            struct.pack_into("<I", raw, 0x34, 0x1F80)     # MxCsr
            struct.pack_into("<H", raw, 0x38, 0x33)       # SegCs
            struct.pack_into("<H", raw, 0x3A, 0x2B)       # SegDs
            struct.pack_into("<H", raw, 0x3C, 0x2B)       # SegEs
            struct.pack_into("<H", raw, 0x3E, 0x2B)       # SegFs
            struct.pack_into("<H", raw, 0x40, 0x2B)       # SegGs
            struct.pack_into("<H", raw, 0x42, 0x2B)       # SegSs
            struct.pack_into("<I", raw, 0x44, 0x202)      # EFlags
            struct.pack_into("<QQQQQQQQ", raw, 0x78,
                             uc.reg_read(x86.UC_X86_REG_RAX),
                             uc.reg_read(x86.UC_X86_REG_RCX),
                             uc.reg_read(x86.UC_X86_REG_RDX),
                             uc.reg_read(x86.UC_X86_REG_RBX),
                             uc.reg_read(x86.UC_X86_REG_RSP),
                             uc.reg_read(x86.UC_X86_REG_RBP),
                             uc.reg_read(x86.UC_X86_REG_RSI),
                             uc.reg_read(x86.UC_X86_REG_RDI))
            for index, reg in enumerate((x86.UC_X86_REG_R8, x86.UC_X86_REG_R9,
                                         x86.UC_X86_REG_R10, x86.UC_X86_REG_R11,
                                         x86.UC_X86_REG_R12, x86.UC_X86_REG_R13,
                                         x86.UC_X86_REG_R14, x86.UC_X86_REG_R15)):
                struct.pack_into("<Q", raw, 0xB8 + index * 8,
                                 uc.reg_read(reg))
            struct.pack_into("<Q", raw, 0xF8, pc)         # Rip
        else:
            struct.pack_into("<I", raw, 0x00, 0x10007)    # ContextFlags
            struct.pack_into("<I", raw, 0xC0, 0x202)      # EFlags
            struct.pack_into("<IIIIIIII", raw, 0x9C,
                             uc.reg_read(x86.UC_X86_REG_EDI),
                             uc.reg_read(x86.UC_X86_REG_ESI),
                             uc.reg_read(x86.UC_X86_REG_EBX),
                             uc.reg_read(x86.UC_X86_REG_EDX),
                             uc.reg_read(x86.UC_X86_REG_ECX),
                             uc.reg_read(x86.UC_X86_REG_EAX),
                             uc.reg_read(x86.UC_X86_REG_EBP), pc)
            struct.pack_into("<I", raw, 0xC4,
                             uc.reg_read(x86.UC_X86_REG_ESP))
        self.api.write(ctx, bytes(raw))

    def _apply_context(self, ctx: int) -> None:
        """Restore guest registers from a (possibly handler-modified) CONTEXT."""
        uc = self.uc
        bits = self.pe.bits
        raw = self.api.read(ctx, 0x4D0 if bits == 64 else 0x2CC)
        if not raw:
            return
        try:
            if bits == 64:
                names = ("RAX", "RCX", "RDX", "RBX", "RSP", "RBP",
                         "RSI", "RDI")
                for index, name in enumerate(names):
                    uc.reg_write(getattr(x86, f"UC_X86_REG_{name}"),
                                 struct.unpack_from("<Q", raw, 0x78 + index * 8)[0])
                for index, name in enumerate(("R8", "R9", "R10", "R11", "R12",
                                              "R13", "R14", "R15")):
                    uc.reg_write(getattr(x86, f"UC_X86_REG_{name}"),
                                 struct.unpack_from("<Q", raw, 0xB8 + index * 8)[0])
                uc.reg_write(x86.UC_X86_REG_RIP,
                             struct.unpack_from("<Q", raw, 0xF8)[0])
            else:
                names = ("EDI", "ESI", "EBX", "EDX", "ECX", "EAX", "EBP")
                for index, name in enumerate(names):
                    uc.reg_write(getattr(x86, f"UC_X86_REG_{name}"),
                                 struct.unpack_from("<I", raw, 0x9C + index * 4)[0])
                uc.reg_write(x86.UC_X86_REG_EIP,
                             struct.unpack_from("<I", raw, 0xB8)[0])
                uc.reg_write(x86.UC_X86_REG_ESP,
                             struct.unpack_from("<I", raw, 0xC4)[0])
        except Exception as exc:
            self._log(f"context restore failed: {type(exc).__name__}: {exc}")

    def _call_exception_handler(self, handler: int, record: int, ctx: int,
                                ep: int, vectored: bool,
                                establisher: int = 0,
                                dispatcher: int = 0,
                                observe_only: bool = False) -> int:
        """Call one guest exception handler; return its disposition.

        Dispositions: 0 = EXCEPTION_CONTINUE_EXECUTION, 1 = CONTINUE_SEARCH,
        -1 = filter-style continue-execution (some protectors use it for an
        x64 language handler), 2/3 = nested/collided (treated as search).

        ``observe_only`` runs a *decoy* handler for evidence collection: the
        CONTEXT it rewrites is inspected but never applied and the guest
        register state is restored afterwards.
        """
        uc = self.uc
        bits = self.pe.bits
        if not handler:
            return 1
        saved = {}
        try:
            for name in ("RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP",
                         "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15",
                         "RSP", "RIP"):
                reg = getattr(x86, f"UC_X86_REG_{name}", None)
                if reg is not None:
                    try:
                        saved[reg] = uc.reg_read(reg)
                    except Exception:
                        pass
        except Exception:
            pass
        before_halt = self._halt_reason
        before_stop = (self.api.stop_reason, self.api.stop_detail,
                       self.api.exit_code)
        self._halt_reason = ""
        self._handler_halt = ""
        self._in_handler = True
        disp = 1
        continued = False
        ctx_size = 0x4D0 if bits == 64 else 0x2CC
        pre_ctx = b""
        if ctx:
            try:
                pre_ctx = self.api.read(ctx, ctx_size)
            except Exception:
                pre_ctx = b""
        try:
            if bits == 64:
                sp = (self._stack_base - 0x4000) & ~0xF
                sp -= 8
                uc.mem_write(sp, struct.pack("<Q", SENTINEL))
                uc.reg_write(x86.UC_X86_REG_RSP, sp)
                if vectored:
                    uc.reg_write(x86.UC_X86_REG_RCX, ep)
                else:
                    uc.reg_write(x86.UC_X86_REG_RCX, record)
                    uc.reg_write(x86.UC_X86_REG_RDX, establisher)
                    uc.reg_write(x86.UC_X86_REG_R8, ctx)
                    uc.reg_write(x86.UC_X86_REG_R9, dispatcher)
            else:
                sp = (self._stack_base - 0x4000)
                if vectored:
                    sp -= 4
                    uc.mem_write(sp, struct.pack("<I", ep))
                else:
                    sp -= 16
                    uc.mem_write(sp + 0, struct.pack("<I", record))
                    uc.mem_write(sp + 4, struct.pack("<I", establisher))
                    uc.mem_write(sp + 8, struct.pack("<I", ctx))
                    uc.mem_write(sp + 12, struct.pack("<I", dispatcher))
                sp -= 4
                uc.mem_write(sp, struct.pack("<I", SENTINEL))
                uc.reg_write(x86.UC_X86_REG_ESP, sp)
            uc.reg_write(x86.UC_X86_REG_RIP if bits == 64
                         else x86.UC_X86_REG_EIP, handler)
            remaining = max(1, min(self.limits.max_dispatch_insns,
                                   max(self.limits.max_insns,
                                       self._stage_limit) - self._insn))
            timeout = max(200_000, int((self.limits.max_seconds
                                        - (time.time() - self._start))
                                       * 1_000_000))
            try:
                uc.emu_start(handler, 0, timeout=timeout, count=remaining)
            except UcError as exc:
                if not self._handler_halt:
                    self._handler_halt = f"fault:{exc}"
            except StopEmulation as exc:
                if exc.reason == "ntcontinue":
                    self._handler_halt = "ntcontinue"
                else:
                    self._handler_halt = f"stop:{exc.reason}"
            if self._handler_halt == "ntcontinue":
                cctx = self.api.last_continue_context
                if cctx and not observe_only:
                    self._apply_context(cctx)
                    continued = True
                disp = 0
            elif self._handler_halt == "handler-returned":
                try:
                    disp = uc.reg_read(x86.UC_X86_REG_RAX
                                       if bits == 64 else x86.UC_X86_REG_EAX)
                except Exception:
                    disp = 1
                if bits == 64:
                    disp = disp & 0xFFFFFFFF
                    if disp == 0xFFFFFFFF:
                        disp = -1
            else:
                disp = 1
        except Exception as exc:
            self._log(f"exception handler call failed: "
                      f"{type(exc).__name__}: {exc}")
            disp = 1
        finally:
            self._in_handler = False
            (self.api.stop_reason, self.api.stop_detail,
             self.api.exit_code) = before_stop
            if before_halt:
                self._halt_reason = before_halt
            elif not continued and self._halt_reason:
                self._halt_reason = ""
            if not continued or observe_only:
                for reg, value in saved.items():
                    try:
                        uc.reg_write(reg, value)
                    except Exception:
                        pass
            self.api.last_continue_context = 0
        # ---- v1.4: record what the handler did to the CONTEXT ---------------
        self._last_handler_obs = {}
        if self._vm_probe is not None and ctx and pre_ctx:
            try:
                post_ctx = self.api.read(ctx, ctx_size)
                target = 0
                if len(post_ctx) >= ctx_size:
                    if bits == 64:
                        target = struct.unpack_from("<Q", post_ctx, 0xF8)[0]
                    else:
                        target = struct.unpack_from("<I", post_ctx, 0xB8)[0]
                valid, _detail = self._context_continuation_ok(ctx)
                self._last_handler_obs = self._vm_probe.note_handler_observation(
                    handler,
                    "x64-seh" if (bits == 64 and not vectored) else
                    ("veh" if vectored else "seh"),
                    pre_ctx, post_ctx, continuation_target=target,
                    continuation_valid=valid)
                self._last_handler_obs["disposition"] = disp
            except Exception:
                self._last_handler_obs = {}
        return disp

    def _handle_null_jump(self) -> bool:
        """Recover from a call/jump to address 0.

        Protectors very often execute a deliberate NULL call inside a SEH/VEH
        block and decide "a debugger is attached" if no exception is raised.
        Windows raises an execute access violation there.  We record that
        exception, let the guest's handler chain run if it registered one, and
        otherwise emulate the usual handler behaviour of skipping the failing
        call (pop the return address), so exception-driven anti-debug does not
        wedge the emulation.
        """
        self._null_jumps = getattr(self, "_null_jumps", 0) + 1
        exc = {"kind": "access-violation", "pc": "0x0", "address": "0x0",
               "access": "execute", "size": 1, "insn": self._insn,
               "handled": False, "note": "null-call"}
        if self._vm_probe is not None and self.limits.vm_state_snapshots:
            try:
                self._vm_probe.snapshot(
                    label=f"null-call-{self._null_jumps}",
                    reason=f"deliberate NULL call at insn {self._insn}",
                    exc=exc)
            except Exception:
                pass
        try:
            outcome = self._run_exception_handlers(exc)
        except Exception as exc2:
            self._log(f"null-call dispatch failed: "
                      f"{type(exc2).__name__}: {exc2}")
            outcome = "unhandled"
        if outcome == "continue":
            exc["handled"] = True
            self._exceptions.append(exc)
            return True
        plausible_ret = False
        ret = 0
        try:
            sp = self.uc.reg_read(x86.UC_X86_REG_RSP)
            ret = self.api.read_ptr(sp)
            plausible_ret = bool(ret) and (
                self._image_base <= ret < self._image_base
                + max(self.pe.size_of_image, self.pe.max_section_end)
                or self._heap_base <= ret < self._heap_base + HEAP_SIZE
                or API_BASE <= ret < API_BASE + API_SPAN
                or SYNTH_MODULE_BASE <= ret < SYNTH_MODULE_BASE + 0x200000
                or SYSCALL_STUB_BASE <= ret < SYSCALL_STUB_BASE + 0x40000
                or self._teb - 0x8000 <= ret <= self._peb + 0x8000)
        except Exception:
            plausible_ret = False
        if plausible_ret and self._null_jumps <= 64:
            try:
                self.uc.reg_write(x86.UC_X86_REG_RIP if self.pe.bits == 64
                                  else x86.UC_X86_REG_EIP, ret)
                self.uc.reg_write(x86.UC_X86_REG_RSP
                                  if self.pe.bits == 64
                                  else x86.UC_X86_REG_ESP,
                                  sp + self.api.ptr)
                self.api._set_result(0)
                self._anti_hits["null-call-recovered"] = \
                    self._anti_hits.get("null-call-recovered", 0) + 1
                exc["handled"] = True
                exc["recovered"] = True
                self._exceptions.append(exc)
                self._log(f"null-call # {self._null_jumps}: guest executed a "
                          f"NULL call at insn {self._insn}; emulated the "
                          f"exception handler skip to {hex(ret)}")
                return True
            except Exception:
                pass
        self._exceptions.append(exc)
        self._halt_reason = "jump-to-zero"
        self._last_api_zero = [(f"{c.module}!{c.name}", hex(c.ret))
                               for c in self.api.calls[-6:]]
        return False

    def _swallow_exception(self, exc: Dict[str, Any]) -> bool:
        """Skip a trap instruction (int3/ud2/...) when no handler exists."""
        uc = self.uc
        bits = self.pe.bits
        pc = int(exc["pc"], 16) if isinstance(exc["pc"], str) else int(exc["pc"])
        size = 1
        raw = self._guest_read(pc, 16)
        if raw[:1] == b"\xcc":
            size = 1
        elif raw[:2] in (b"\x0f\x0b", b"\x0f\xff"):
            size = 2
        elif raw[:2] == b"\xcd\x2e":
            size = 2
        else:
            size = 2
        try:
            uc.reg_write(x86.UC_X86_REG_RIP if bits == 64
                         else x86.UC_X86_REG_EIP, pc + size)
            self._anti_hits["exception-swallowed"] = \
                self._anti_hits.get("exception-swallowed", 0) + 1
            return True
        except Exception:
            return False

    # ----------------------------------- v1.4 multi-strategy exception recovery
    def _write_regs(self, mapping: Dict[str, int]) -> None:
        """Write canonical register names into the live Unicorn context."""
        uc = self.uc
        if uc is None or x86 is None:
            return
        mask = 0xFFFFFFFFFFFFFFFF if self.pe.bits == 64 else 0xFFFFFFFF
        for name, value in mapping.items():
            if value is None:
                continue
            reg = getattr(x86, f"UC_X86_REG_{str(name).upper()}", None)
            if reg is None:
                continue
            try:
                uc.reg_write(reg, int(value) & mask)
            except Exception:
                pass

    def _restore_regs(self, regs: Dict[str, int]) -> None:
        """Restore a register state captured before a recovery attempt."""
        self._write_regs(regs or {})

    def _recovery_budget_left(self) -> float:
        """Remaining wall clock for recovery probes (bounded by total budget)."""
        spent = self._recovery_spent
        allowed = float(self.limits.recovery_seconds)
        total_left = self.limits.max_seconds - (time.time() - self._start)
        return max(0.0, min(allowed - spent, total_left - 2.0))

    @staticmethod
    def _hex_int(value: Any) -> int:
        """Accept int / '0x..' hex strings (the vm_state evidence uses hex)."""
        if isinstance(value, str):
            try:
                return int(value, 16)
            except Exception:
                return 0
        try:
            return int(value or 0)
        except Exception:
            return 0

    def _fault_mem_operand(self, pc: int) -> Optional[Dict[str, Any]]:
        """Decode the base register + displacement of the faulting memory op."""
        if self._md is None or not pc or capstone is None:
            return None
        cls = self._classify_addr(pc)
        if not (cls.get("mapped") and cls.get("executable")):
            return None
        raw = self._guest_read(pc, 15)
        if not raw:
            return None
        try:
            md = capstone.Cs(
                capstone.CS_ARCH_X86,
                capstone.CS_MODE_64 if self.pe.bits == 64
                else capstone.CS_MODE_32)
            md.detail = True
            for insn in md.disasm(raw, pc):
                text = f"{insn.mnemonic} {insn.op_str}".strip()
                for op in insn.operands:
                    if op.type != capstone.x86_const.X86_OP_MEM:
                        continue
                    if not op.mem.base or op.mem.index:
                        continue
                    base_name = insn.reg_name(op.mem.base)
                    if not base_name or base_name not in (
                            "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp",
                            "rsp", "r8", "r9", "r10", "r11", "r12", "r13",
                            "r14", "r15", "eax", "ebx", "ecx", "edx", "esi",
                            "edi", "ebp", "esp"):
                        continue
                    return {"base": base_name, "disp": int(op.mem.disp),
                            "insn": text, "size": insn.size}
                return None
        except Exception:
            return None
        return None

    def _insn_size_at(self, pc: int) -> int:
        """Length of the instruction at ``pc`` (0 when undecodable/unmapped)."""
        if self._md is None or not pc:
            return 0
        cls = self._classify_addr(pc)
        if not (cls.get("mapped") and cls.get("executable")):
            return 0
        raw = self._guest_read(pc, 16)
        if not raw:
            return 0
        try:
            for insn in self._md.disasm(raw, pc):
                return int(insn.size) if insn.size > 0 else 0
        except Exception:
            return 0
        return 0

    def _recovery_strategy_names(self, exc: Dict[str, Any]) -> List[str]:
        """Ordered recovery strategies (each one is an independent attempt)."""
        return [
            "skip-by-stack",
            "veh-swallow",
            "context-repair",
            "redirect-fault-pointer",
            "unwind-skip",
            "zero-invalid-regs",
            "replay-skip",
            "skip-repeat",
        ]

    def _apply_recovery_strategy(self, name: str, exc: Dict[str, Any],
                                 pre_regs: Dict[str, int]
                                 ) -> Tuple[bool, Dict[str, Any]]:
        """Apply one recovery strategy to the guest registers.

        Returns ``(applied, detail)``; ``applied`` is False when the strategy is
        not applicable to this fault (the attempt is still reported).
        """
        pc = int(exc["pc"], 16) if isinstance(exc["pc"], str) else int(exc["pc"])
        regs = self._regs_dict()
        ptr = self.api.ptr if self.api is not None else 8
        sp = int(regs.get("rsp") or 0)
        fault_addr = int(exc["address"], 16) if isinstance(
            exc.get("address"), str) else int(exc.get("address") or 0)
        if name == "skip-by-stack":
            ret = self.api.read_ptr(sp) if sp else 0
            cls = self._classify_addr(ret) if ret else {}
            if not (ret and cls.get("mapped") and cls.get("executable")):
                return False, {"reason": "return address on the guest stack is "
                               "not mapped executable",
                               "rsp": hex(sp), "return_address": hex(ret)}
            self._write_regs({"rip": ret, "rsp": sp + ptr})
            return True, {"target": hex(ret), "source":
                          "exception record return address at [rsp]",
                          "rsp": hex(sp), "new_rsp": hex(sp + ptr)}
        if name == "veh-swallow":
            api = self.api
            registrations = 0
            try:
                registrations += len(api.vectored_handlers)
                registrations += 1 if api.unhandled_filter else 0
                registrations += len(api.exception_registrations)
            except Exception:
                pass
            if self.pe.bits == 32:
                try:
                    registrations += len(self._seh_chain())
                except Exception:
                    pass
            if registrations:
                return False, {"reason": f"{registrations} exception-handler "
                               "registration(s) exist; the VEH chain is not "
                               "empty, swallow would be wrong"}
            size = self._insn_size_at(pc)
            if not size:
                return False, {"reason": "faulting instruction is not decodable "
                               "(unmapped execute address); nothing to skip",
                               "pc": hex(pc)}
            self._write_regs({"rip": pc + size})
            return True, {"skipped_instruction": hex(pc), "size": size,
                          "target": hex(pc + size),
                          "source": "empty VEH/SEH chain: swallow the access "
                                    "violation and skip the faulting insn"}
        if name == "context-repair":
            record, ctx, ep = self._last_exc_ctx
            if not ctx:
                return False, {"reason": "no CONTEXT was built for this "
                               "exception"}
            orig = 0
            try:
                raw = bytearray(self.api.read(
                    ctx, 0x4D0 if self.pe.bits == 64 else 0x2CC))
                if len(raw) < 0x100:
                    return False, {"reason": "CONTEXT unreadable"}
                if self.pe.bits == 64:
                    orig = struct.unpack_from("<Q", raw, 0xF8)[0]
                    cur_sp = struct.unpack_from("<Q", raw, 0x98)[0]
                else:
                    orig = struct.unpack_from("<I", raw, 0xB8)[0]
                    cur_sp = struct.unpack_from("<I", raw, 0xC4)[0]
            except Exception as exc2:
                return False, {"reason": f"CONTEXT read failed: {exc2}"}
            # repair target candidates, most conservative first
            candidates: List[Tuple[str, int]] = []
            size = self._insn_size_at(pc)
            if size:
                candidates.append(("fault_pc_plus_insn", pc + size))
            if sp:
                candidates.append(("stack_return", self.api.read_ptr(sp)))
            candidates.append(("pre_exception_rip", int(pre_regs.get("rip") or 0)))
            target = 0
            chosen = ""
            for label, candidate in candidates:
                cls = self._classify_addr(candidate) if candidate else {}
                if candidate and cls.get("mapped") and cls.get("executable"):
                    target, chosen = candidate, label
                    break
            if not target:
                return False, {"reason": "no mapped executable repair target "
                               f"(handler wanted {hex(orig)})",
                               "original_rip": hex(orig)}
            repaired_fields: List[str] = []
            try:
                if self.pe.bits == 64:
                    sp_cls = self._classify_addr(cur_sp)
                    if not sp_cls.get("mapped"):
                        struct.pack_into("<Q", raw, 0x98,
                                         int(pre_regs.get("rsp") or sp))
                        repaired_fields.append("rsp")
                    struct.pack_into("<Q", raw, 0xF8, target)
                else:
                    struct.pack_into("<I", raw, 0xB8, target)
                # the VM handler rewrote other CONTEXT registers with tagged,
                # unmapped "VM pointers" (e.g. rbp=0x300905a4d).  Restore the
                # pre-exception value of every handler-changed register that is
                # an unmapped pointer: the handler's own writes are untrusted.
                obs = self._last_handler_obs or {}
                for change in (obs.get("changed") or []):
                    field = str(change.get("field") or "")
                    if field not in pre_regs or field in ("rip", "rsp"):
                        continue
                    after = self._hex_int(change.get("after"))
                    if after <= 0x10000:
                        continue
                    cls = self._classify_addr(after)
                    if cls.get("mapped"):
                        continue
                    off = CONTEXT64_OFFSETS.get(field)
                    if self.pe.bits != 64 or off is None:
                        continue
                    struct.pack_into("<Q", raw, off,
                                     int(pre_regs.get(field) or 0))
                    repaired_fields.append(field)
                self.api.write(ctx, bytes(raw))
                self._apply_context(ctx)
            except Exception as exc2:
                return False, {"reason": f"context repair failed: {exc2}"}
            return True, {"original_rip": hex(orig), "target": hex(target),
                          "source": f"repaired handler CONTEXT.Rip ({chosen})",
                          "repaired_registers": repaired_fields}
        if name == "redirect-fault-pointer":
            operand = self._fault_mem_operand(pc)
            if not operand:
                return False, {"reason": "faulting instruction has no "
                               "decodable base+disp memory operand"}
            api = self.api
            try:
                page = api.scratch(0x1000) & ~(PAGE - 1)
                api.map_region(page, PAGE, "rw-")
            except Exception as exc2:
                return False, {"reason": f"could not map a zero page: {exc2}"}
            base_reg = operand["base"]
            disp = int(operand.get("disp") or 0)
            old_value = int(regs.get(base_reg) or 0)
            new_value = page - disp
            self._write_regs({base_reg: new_value})
            return True, {
                "base_register": base_reg,
                "old_value": hex(old_value),
                "new_value": hex(new_value & 0xFFFFFFFFFFFFFFFF),
                "zero_page": hex(page),
                "target": hex(page),
                "faulting_instruction": operand.get("insn"),
                "source": "redirect the uninitialised VM pointer to a mapped "
                          "zero page and let the VM handler continue"}
        if name == "unwind-skip":
            res = self._last_unwind_res or {}
            ret = int(res.get("return_address") or 0)
            cls = self._classify_addr(ret) if ret else {}
            if not (ret and cls.get("mapped") and cls.get("executable")):
                return False, {"reason": "unwind return address is not mapped "
                               "executable (untrusted/decoy unwind)",
                               "return_address": hex(ret)}
            new_regs = dict(res.get("regs") or {})
            if not new_regs:
                return False, {"reason": "unwind did not produce a register "
                               "state"}
            self._write_regs(new_regs)
            return True, {"target": hex(ret), "source":
                          "x64 unwind caller frame (return address applied "
                          "skipping the frame's language handler)"}
        if name == "zero-invalid-regs":
            if not fault_addr:
                return False, {"reason": "exception has no faulting address"}
            zeroed: Dict[str, int] = {}
            for reg_name, value in regs.items():
                if reg_name in ("rip", "rsp", "rbp") or not value:
                    continue
                if abs(fault_addr - value) <= 0x1000:
                    zeroed[reg_name] = value
            if not zeroed:
                return False, {"reason": "no register explains the faulting "
                               "address", "fault_address": hex(fault_addr)}
            size = self._insn_size_at(pc)
            if not size:
                return False, {"reason": "faulting instruction is not decodable"}
            patch = {name2: 0 for name2 in zeroed}
            patch["rip"] = pc + size
            self._write_regs(patch)
            return True, {"zeroed": {k: hex(v) for k, v in zeroed.items()},
                          "target": hex(pc + size),
                          "source": "reset stale VM pointer register(s) and "
                                    "skip the faulting instruction"}
        if name == "replay-skip":
            size = self._insn_size_at(pc)
            if not size:
                return False, {"reason": "faulting instruction is not decodable"}
            self._restore_regs(pre_regs)
            self._write_regs({"rip": pc + size})
            return True, {"target": hex(pc + size), "source":
                          "replay from the pre-exception register state and "
                          "skip the faulting instruction"}
        return False, {"reason": "unknown strategy"}

    def _probe_after_recovery(self, name: str,
                              exc: Dict[str, Any],
                              restore_regs: Optional[Dict[str, int]] = None,
                              max_insns: Optional[int] = None
                              ) -> Dict[str, Any]:
        """Run the guest for a bounded probe window after applying a strategy."""
        uc = self.uc
        started = time.time()
        before_insn = self._insn
        before_pages = len(self._written)
        before_decrypted = len(self._decrypted)
        before_api = len(self.api.calls)
        before_candidates = len(self.result.candidates)
        halt_before = self._halt_reason
        pending_before = self._pending_exc
        self._pending_exc = None
        self._halt_reason = ""
        self._halt_detail = ""
        self._fast_request = None
        start_rip = self._pc_now()
        remaining = max(1, int(max_insns or self.limits.recovery_probe_insns))
        total_left = self.limits.max_seconds - (time.time() - self._start)
        probe_seconds = max(0.5, min(4.0, self._recovery_budget_left()))
        count = max(1, min(remaining, int(max(0.2, probe_seconds)
                                         * 1_500_000)))
        timeout = max(300_000, int(probe_seconds * 1_000_000))
        error = ""
        try:
            uc.emu_start(start_rip, 0, timeout=timeout, count=count)
        except UcError as exc2:
            if self._pending_exc is None:
                kind = self._classify_uc_error(exc2)
                if kind:
                    self._pending_exc = {
                        "kind": kind, "pc": hex(self._pc_now()),
                        "address": "0x0", "access": "execute", "size": 1,
                        "insn": self._insn, "handled": False,
                        "note": "recovery-probe-fault"}
                else:
                    error = f"uc-error:{exc2}"
        except Exception as exc2:  # pragma: no cover - defensive
            error = f"{type(exc2).__name__}: {exc2}"
        pending = self._pending_exc
        self._pending_exc = None
        self._recovery_spent += round(time.time() - started, 3)
        advanced = self._insn - before_insn
        new_pages = len(self._written) - before_pages
        new_decrypted = len(self._decrypted) - before_decrypted
        new_api = len(self.api.calls) - before_api
        new_candidates = len(self.result.candidates) - before_candidates
        oep_hit = bool(self._oep_hit)
        api_stop = bool(self.api.stop_reason)
        progress = bool(new_pages or new_decrypted or new_api or
                        new_candidates or oep_hit)
        continued = bool(not pending and not error and not api_stop
                         and not self._halt_reason in ("timeout",
                                                       "uc-error"))
        partial = bool((not continued) and advanced >= 100_000 and progress)
        if oep_hit or (continued and not self._halt_reason):
            outcome = "continued"
        elif partial:
            outcome = "partial"
        elif continued:
            # ran to the probe cap/timeout without faulting: still progress
            outcome = "continued" if progress or advanced >= 50_000 else "failed"
        else:
            outcome = "failed"
        record: Dict[str, Any] = {
            "advanced_insns": advanced,
            "new_write_pages": new_pages,
            "new_decrypted_sections": new_decrypted,
            "new_api_calls": new_api,
            "new_entry_candidates": new_candidates,
            "oep_candidate": (hex(self.result.oep_va)
                              if oep_hit and self.result.oep_va else None),
            "stopped_at": hex(self._pc_now()),
            "start_rip": hex(start_rip),
            "fault_after": ({"kind": pending.get("kind"),
                             "pc": pending.get("pc"),
                             "access": pending.get("access"),
                             "address": pending.get("address")}
                            if pending else None),
            "uc_error": error,
            "api_stop": self.api.stop_reason or "",
            "outcome": outcome,
            "elapsed": round(time.time() - started, 3),
        }
        if outcome == "failed":
            # undo partial register damage; the next strategy starts clean
            self._restore_regs(restore_regs
                               if restore_regs is not None
                               else (self._healthy_regs or self._regs_dict()))
            self._halt_reason = halt_before or ""
            self._pending_exc = pending_before
        elif outcome == "partial":
            # keep the progress: re-queue the fault for a fresh dispatch
            self._pending_exc = pending
            self._halt_reason = ""
            self._halt_detail = ""
        else:
            self._pending_exc = None
            self._halt_reason = "oep" if oep_hit else ""
            self._halt_detail = ""
        return record

    def _recover_skip_repeat(self, exc: Dict[str, Any],
                             pre_regs: Dict[str, int]) -> Dict[str, Any]:
        """Escape an exception-driven VM loop by repeated instruction skipping.

        The shell's VM handler loop re-faults on the same instruction with a
        slightly different (encoded) VM pointer each iteration (e.g.
        ``0xffffffffffffe -> 0xffffffffffffc -> 0xffffffffffffa``).  Skipping
        the faulting instruction once only buys a few thousand instructions, so
        the "empty VEH chain" swallow is repeated: each round continues at the
        instruction after the fault and probes forward again.  If the loop is
        really a bounded VM dispatcher loop, this walks it out; otherwise it is
        reported as a failed attempt with the full fault chain as evidence.
        """
        pc0 = int(exc["pc"], 16) if isinstance(exc["pc"], str) else int(exc["pc"])
        started = time.time()
        start_insn = self._insn
        start_pages = len(self._written)
        start_decrypted = len(self._decrypted)
        start_api = len(self.api.calls)
        start_candidates = len(self.result.candidates)
        iterations = 0
        fault_chain: List[Dict[str, Any]] = []
        current_pc = pc0
        outcome = "failed"
        record: Dict[str, Any] = {}
        while (iterations < int(self.limits.max_recovery_skips)
               and self._recovery_budget_left() > 0.8):
            size = self._insn_size_at(current_pc)
            if not size:
                break
            regs_before = self._regs_dict()
            self._write_regs({"rip": current_pc + size})
            probe = self._probe_after_recovery(
                "skip-repeat", exc, restore_regs=regs_before,
                max_insns=min(120_000, self.limits.recovery_probe_insns))
            iterations += 1
            fault = probe.get("fault_after")
            if fault:
                fault_chain.append(fault)
            if probe.get("outcome") == "continued" and not fault:
                outcome = "continued"
                break
            if probe.get("outcome") == "partial":
                outcome = "partial"
                break
            if not fault:
                break
            nxt = fault.get("pc")
            current_pc = int(nxt, 16) if isinstance(nxt, str) else int(nxt or 0)
            if not current_pc:
                break
        advanced = self._insn - start_insn
        pages = len(self._written) - start_pages
        decrypted = len(self._decrypted) - start_decrypted
        api_calls = len(self.api.calls) - start_api
        candidates = len(self.result.candidates) - start_candidates
        # The emitted insns alone are NOT progress: a re-faulting VM loop can
        # be skipped for ever while writing/importing nothing.  Only observable
        # side effects (or a clean probe window / OEP) count as success.
        if self._oep_hit:
            outcome = "continued"
        elif outcome == "continued" and (pages or decrypted or api_calls
                                         or candidates):
            outcome = "continued"
        elif outcome == "partial" and (pages or decrypted or api_calls
                                       or candidates):
            outcome = "partial"
        else:
            outcome = "failed"
        # describe the repeated fault pattern (evidence: decrementing VM
        # pointer, same faulting instruction, ...)
        loop_pattern = ""
        try:
            addrs = []
            pcs = set()
            for fault in fault_chain:
                addrs.append(self._hex_int(fault.get("address")))
                pcs.add(str(fault.get("pc")))
            if len(addrs) >= 2:
                deltas = sorted({addrs[i + 1] - addrs[i]
                                 for i in range(len(addrs) - 1)})
                loop_pattern = (
                    f"{len(pcs)} faulting PC(s), fault address step(s) "
                    f"{[hex(d) for d in deltas][:3]}")
            elif pcs:
                loop_pattern = f"{len(pcs)} faulting PC(s)"
        except Exception:
            loop_pattern = ""
        if outcome in ("continued", "partial"):
            if outcome == "continued":
                self._pending_exc = None
        else:
            self._restore_regs(pre_regs)
            self._halt_reason = ""
            self._halt_detail = ""
            self._pending_exc = None
        record = {
            "advanced_insns": advanced,
            "new_write_pages": pages,
            "new_decrypted_sections": decrypted,
            "new_api_calls": api_calls,
            "new_entry_candidates": candidates,
            "oep_candidate": (hex(self.result.oep_va)
                              if self._oep_hit and self.result.oep_va else None),
            "iterations": iterations,
            "loop_pattern": loop_pattern,
            "fault_chain": fault_chain[-8:],
            "stopped_at": hex(self._pc_now()),
            "start_rip": hex(pc0),
            "outcome": outcome,
            "elapsed": round(time.time() - started, 3),
        }
        return record

    def _attempt_exception_recovery(self, exc: Dict[str, Any]) -> bool:
        """Try independent recovery strategies when VEH/SEH/UEF could not continue.

        Every attempt is recorded (instructions advanced, new write pages, new
        decrypted sections, whether it faulted again, whether a real entry
        candidate appeared) so the report can show exactly what was tried.  The
        whole recovery effort is bounded by ``limits.recovery_seconds`` and by
        the global wall clock.
        """
        if (not self.limits.multi_strategy_recovery or self._in_recovery
                or self._in_handler or self._oep_hit):
            return False
        if len(self._strategy_attempts) >= self.limits.max_recovery_attempts:
            return False
        pc = int(exc["pc"], 16) if isinstance(exc["pc"], str) else int(exc["pc"])
        if self._recovery_exhausted.get(pc, 0) >= self.limits.max_recovery_per_pc:
            return False
        if self._recovery_budget_left() <= 1.0:
            self._log("v1.4 recovery: wall-clock budget exhausted")
            return False
        self._in_recovery = True
        pre_regs = dict(self._healthy_regs or self._regs_dict())
        self._log(f"v1.4 recovery: {exc.get('kind')} at {exc.get('pc')} "
                  f"decoy={bool(exc.get('decoy'))}; trying alternative "
                  f"strategies")
        try:
            for name in self._recovery_strategy_names(exc):
                if len(self._strategy_attempts) >=                         self.limits.max_recovery_attempts:
                    break
                if self._recovery_budget_left() <= 1.0:
                    break
                if name == "skip-repeat":
                    repeat = self._recover_skip_repeat(exc, pre_regs)
                    repeat.update({"name": name, "fault_pc": hex(pc),
                                   "fault_kind": exc.get("kind"),
                                   "decoy_frame": bool(exc.get("decoy")),
                                   "applied": True,
                                   "selected": False,
                                   "detail": {
                                       "source": "repeat the empty-VEH-chain "
                                       "swallow on the VM loop's re-faults"}})
                    self._strategy_attempts.append(repeat)
                    if repeat.get("outcome") in ("continued", "partial"):
                        repeat["selected"] = True
                        self._strategy_succeeded = name
                        exc["recovery"] = repeat
                        exc["strategy"] = name
                        exc["recovered"] = True
                        self._log(
                            f"v1.4 recovery: strategy 'skip-repeat' "
                            f"{repeat.get('outcome')} after "
                            f"{repeat.get('advanced_insns')} insns / "
                            f"{repeat.get('iterations')} loop iteration(s), "
                            f"+{repeat.get('new_write_pages')} pages, "
                            f"oep={repeat.get('oep_candidate') or '-'}")
                        return True
                    self._log(f"v1.4 recovery: strategy 'skip-repeat' failed "
                              f"({repeat.get('iterations')} iteration(s), "
                              f"{repeat.get('advanced_insns')} insns, "
                              f"faults={len(repeat.get('fault_chain') or [])})")
                    continue
                try:
                    applied, detail = self._apply_recovery_strategy(
                        name, exc, pre_regs)
                except Exception as exc2:  # pragma: no cover - defensive
                    applied, detail = False, {
                        "error": f"{type(exc2).__name__}: {exc2}"}
                record: Dict[str, Any] = {
                    "name": name,
                    "fault_pc": hex(pc),
                    "fault_kind": exc.get("kind"),
                    "decoy_frame": bool(exc.get("decoy")),
                    "applied": bool(applied),
                    "detail": detail,
                }
                if not applied:
                    record["outcome"] = "not-applicable"
                    record["advanced_insns"] = 0
                    record["new_write_pages"] = 0
                    record["new_decrypted_sections"] = 0
                    self._strategy_attempts.append(record)
                    continue
                probe = self._probe_after_recovery(name, exc)
                record.update(probe)
                record["selected"] = False
                self._strategy_attempts.append(record)
                if probe.get("outcome") in ("continued", "partial"):
                    record["selected"] = True
                    self._strategy_succeeded = name
                    exc["recovery"] = record
                    exc["strategy"] = name
                    exc["recovered"] = True
                    self._log(
                        "v1.4 recovery: strategy "
                        f"'{name}' {probe.get('outcome')} after "
                        f"{probe.get('advanced_insns')} insns, "
                        f"+{probe.get('new_write_pages')} pages, "
                        f"+{probe.get('new_decrypted_sections')} decrypted, "
                        f"oep={probe.get('oep_candidate') or '-'}, "
                        f"fault_after={probe.get('fault_after') or '-'}")
                    return True
                self._log(f"v1.4 recovery: strategy '{name}' failed "
                          f"({probe.get('advanced_insns')} insns, "
                          f"fault_after={probe.get('fault_after') or '-'})")
                # make sure the next attempt starts from the pre-exception state
                self._restore_regs(pre_regs)
                self._halt_reason = ""
                self._halt_detail = ""
            self._recovery_exhausted[pc] =                 self._recovery_exhausted.get(pc, 0) + 1
            return False
        finally:
            self._in_recovery = False

    # ------------------------------------------------------- hash recovery
    def _scan_hash_page(self, page: int) -> None:
        """Look for API-hash immediates in freshly executed code (once/page)."""
        if self._md is None or len(self._scanned_pages) >= 4000:
            return
        if len(self._scanned_pages) >= 600:
            return
        raw = self._guest_read(page, 0x600)
        if not raw or raw == b"\x00" * len(raw):
            return
        self._scanned_pages.add(page)
        if getattr(self, "_md_detail", None) is None:
            try:
                self._md_detail = capstone.Cs(
                    capstone.CS_ARCH_X86,
                    capstone.CS_MODE_64 if self.pe.bits == 64
                    else capstone.CS_MODE_32)
                self._md_detail.detail = True
            except Exception:
                return
        try:
            for insn in self._md_detail.disasm(raw, page):
                for op in insn.operands:
                    if op.type != capstone.x86_const.X86_OP_IMM:
                        continue
                    value = op.imm & 0xFFFFFFFF
                    if value < 0x10000 or value in self._hash_values:
                        continue
                    self._record_hash(value, f"{insn.address:#x}")
        except Exception:
            return

    def _scan_api_args(self, pc: int) -> None:
        """Hash constants also appear as API arguments (e.g. resolver tables)."""
        values: List[int] = []
        try:
            if self.pe.bits == 64:
                for reg in (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX,
                            x86.UC_X86_REG_R8, x86.UC_X86_REG_R9):
                    values.append(self.uc.reg_read(reg) & 0xFFFFFFFF)
            else:
                values.extend([self.api.read_u32(
                    self.uc.reg_read(x86.UC_X86_REG_ESP) + 4 + i * 4)
                    for i in range(4)])
        except Exception:
            return
        for value in values:
            if value < 0x10000 or value in self._hash_values:
                continue
            self._record_hash(value, f"arg@{pc:#x}")

    def _record_hash(self, value: int, where: str) -> None:
        hits = resolve_api_hash(value)
        if not hits:
            return
        self._hash_values.add(value)
        for algo, api_name in hits:
            if len(self._hash_resolved) >= 200:
                return
            record = {"hash": f"0x{value:08x}", "algo": algo,
                      "api": api_name, "where": where,
                      "insn": self._insn}
            # re-point the resolver's target at a real fake stub as well so a
            # later indirect call into our API page keeps the shell running
            if self.limits.api_hash_resolve:
                try:
                    self.api.fake_addr(self.api.module_bases.get(
                        value, "") or "kernel32.dll", api_name)
                except Exception:
                    pass
            self._hash_resolved.append(record)
            self._anti_hits["api-hash"] = self._anti_hits.get("api-hash", 0) + 1
            self._trace(f"API hash 0x{value:08x} ({algo}) -> {api_name}")
            break

    # --------------------------------------------------------------- OEP logic
    def _is_stack_page(self, page: int) -> bool:
        return self._stack_limit <= page < self._stack_base

    @property
    def _heap_base(self) -> int:
        return HEAP_BASE

    def _current_entropy(self, va: int, size: int = 0x1000) -> float:
        data = self._guest_read(va, min(size, 0x1000))
        return entropy(data) if data else 0.0

    def _plausible_code(self, va: int) -> bool:
        if va in self._plausible_cache:
            return self._plausible_cache[va]
        ok = False
        if self._md is not None:
            data = b""
            for off in (0, 0x1000):
                chunk = self._guest_read(va + off, 0x1000)
                if not chunk:
                    break
                data += chunk
                if len(data) >= 0x400:
                    break
            try:
                good = 0
                bad = 0
                for insn in self._md.disasm(data, va):
                    good += 1
                    if good >= 10:
                        break
                ok = good >= 8 and data[:16].strip(b"\x00") != b""
            except Exception:
                ok = False
        else:  # no capstone: accept non-zero memory
            ok = self._guest_read(va, 16).strip(b"\x00") != b""
        if len(self._plausible_cache) > 8192:
            self._plausible_cache.clear()
        self._plausible_cache[va] = ok
        return ok

    _PROLOGUE_MNEMONICS = {"sub", "push", "mov", "lea", "endbr64", "endbr32",
                           "and", "xor"}

    def _looks_like_function_start(self, va: int) -> bool:
        if self._md is None:
            return False
        raw = self._guest_read(va, 16)
        if not raw:
            return False
        try:
            insns = []
            for insn in self._md.disasm(raw, va):
                insns.append(insn)
                if len(insns) >= 2:
                    break
            if not insns:
                return False
            first = insns[0]
            # stack-frame setup is the classic OEP prologue for MSVC/mingw code
            if first.mnemonic in self._PROLOGUE_MNEMONICS:
                if first.mnemonic == "sub" and "rsp" not in first.op_str \
                        and "esp" not in first.op_str:
                    return False
                return True
            if first.mnemonic == "push" and first.op_str in ("rbp", "ebx"):
                return True
        except Exception:
            return False
        return False

    def _in_exec_protected_region(self, va: int) -> bool:
        for addr, size, prot in self.api.protections:
            if addr <= va < addr + max(size, 1) and prot & 0xF0:
                return True
        return False

    def _alloc_containing(self, va: int) -> Optional[Dict]:
        for alloc in self.api.allocations:
            if alloc["addr"] <= va < alloc["addr"] + alloc["size"]:
                return alloc
        return None

    def _record_candidate(self, cand: OepCandidate) -> None:
        res = self.result
        if len(res.candidates) >= self.limits.max_candidates:
            return
        res.candidates.append(cand)
        self._trace(f"OEP candidate {hex(cand.va)} rule={cand.rule} "
                    f"conf={cand.confidence:.2f} plausible={cand.plausible}")

    def _on_page_enter(self, address: int, prev_page: int) -> None:
        if self._oep_hit or self._insn < 8:
            return
        page = address & ~(PAGE - 1)
        if self._is_stack_page(page):
            return
        in_image = self._image_base <= address < self.pe.image_base + self.pe.size_of_image
        written_bytes = self._written.get(page, 0)
        written = written_bytes >= 16
        if self._eval_pages.get(page, -1) == written_bytes:
            # this page was already scored with the same write state; the
            # expensive entropy/disassembly checks cannot produce a new result
            return
        self._eval_pages[page] = written_bytes
        # (c) a high-entropy protector section that became readable code in
        # memory is a decryption milestone worth a staged dump.
        self._check_decrypted_section(address)
        alloc = self._alloc_containing(address)
        if not written and alloc is None:
            # not entering rewritten/new memory: only consider the entropy rule
            return
        rules: List[str] = []
        conf = 0.0
        detail = f"written={written_bytes}B"
        if written:
            rules.append("written-page")
            conf = 0.80
        if alloc is not None:
            rules.append("heap-alloc-region")
            conf = max(conf, 0.75)
            if self._in_exec_protected_region(address):
                rules.append("virtualprotect-exec")
                conf = max(conf, 0.88)
        sec = self.pe.section_at_va(address)
        if (self._vm_shell and sec is not None
                and len(self._vm_candidates) >= 8
                and self._is_protector_entry(sec, address)):
            # enough partial candidates recorded; do not keep paying for
            # entropy/disassembly scoring of protector VM code
            self._page_entry_counts[address] = \
                self._page_entry_counts.get(address, 0) + 1
            return
        if sec is not None:
            current = self._current_entropy(address, 0x1000)
            if sec.raw_entropy > 7.0 and current < 6.6 and written:
                rules.append("decrypted-section")
                conf = max(conf, 0.9)
                detail += f" entropy {sec.raw_entropy:.2f}->{current:.2f}"
            if sec.is_exec:
                detail += f" sec={sec.name}"
        elif alloc is not None:
            detail += " outside-image"
        else:
            rules.append("outside-image")
            conf = max(conf, 0.5)
        plausible = self._plausible_code(address)
        prologue = plausible and self._looks_like_function_start(address)
        if prologue:
            conf = min(0.95, conf + 0.05)
            rules.append("function-prologue")
            detail += " prologue"
        if not plausible:
            conf = min(conf, 0.2)
        if rules and (not plausible):
            cand = OepCandidate(va=address,
                                rva=(address - self._image_base) if in_image else 0,
                                rule="+".join(rules) + "?unplausible",
                                confidence=conf, insn=self._insn,
                                plausible=plausible, in_image=in_image,
                                section=sec.name if sec else "", detail=detail)
            self._record_candidate(cand)
            return
        if not rules or conf < 0.5:
            return
        cand = OepCandidate(va=address,
                            rva=(address - self._image_base) if in_image else 0,
                            rule="+".join(rules), confidence=conf,
                            insn=self._insn, plausible=plausible,
                            in_image=in_image, section=sec.name if sec else "",
                            detail=detail)
        if self._is_protector_entry(sec, address):
            # honest reporting: entering decrypted protector/VM code is not the
            # original entry point, so cap its confidence and say why
            cand.rule = cand.rule + "+protector-section-deferred"
            cand.confidence = min(cand.confidence, 0.7)
            cand.detail = cand.detail + " (deferred: protector section entry, "
            cand.detail += "not the original OEP)"
            self._record_candidate(cand)
            self._defer_vm_candidate(cand, sec, address)
            return
        self._record_candidate(cand)
        if plausible and conf >= 0.55:
            self._oep_hit = True
            self._halt_reason = "oep"
            self.result.oep_va = address
            self.result.oep_rva = (address - self._image_base) if in_image else 0
            self.result.confidence = conf
            self.result.rule = cand.rule
            self._log(f"OEP detected at {hex(address)} (rva {hex(self.result.oep_rva)}) "
                      f"rule={cand.rule} conf={conf:.2f}")
            self._take_snapshot("oep")
            self.uc.emu_stop()

    def _is_protector_entry(self, sec, address: int) -> bool:
        """Is this page-enter inside a decrypted VM-protector section?"""
        if not self._vm_shell or sec is None:
            return False
        name = (sec.name or "").strip().lower()
        for marker in self._protector_sections:
            if marker.strip().lower() == name:
                return True
        return False

    def _defer_vm_candidate(self, cand: OepCandidate, sec, address: int) -> None:
        """Remember a decrypted-protector entry without declaring the OEP."""
        for known in self._vm_candidates:
            if known["va"] == hex(address):
                return
        record = {
            "va": hex(address),
            "rva": hex(cand.rva),
            "rule": cand.rule + "+protector-section",
            "confidence": round(min(cand.confidence, 0.7), 2),
            "insn": self._insn,
            "section": sec.name if sec is not None else "",
            "detail": cand.detail,
        }
        self._vm_candidates.append(record)
        section = sec.name.strip() if sec is not None else "?"
        if section not in self._decrypted:
            span = max(sec.vsize, sec.raw_size) if sec is not None else 0
            sample = self._guest_read(self._image_base
                                      + (sec.va if sec is not None else 0),
                                      min(span, 0x8000))
            self._decrypted[section] = {
                "section": section,
                "rva": hex(sec.va) if sec is not None else "0x0",
                "raw_entropy": round(sec.raw_entropy, 3) if sec is not None else 0.0,
                "memory_entropy": round(entropy(sample), 3) if sample else 0.0,
                "insn": self._insn,
                "at": hex(address),
                "kind": "protector-code-entry",
            }
        if len(self._vm_candidates) <= 2:
            self._take_snapshot(f"vm_protector_entry_{address:x}")
        self._log(f"decrypted protector code entered at {hex(address)} "
                  f"({section}) -- recording partial candidate, continuing "
                  f"so the shell can resolve imports / hit syscalls")

    # -------------------------------------------------- decrypted sections
    def _check_decrypted_section(self, address: int) -> None:
        """Detect a protector section whose entropy dropped in guest memory."""
        pe = self.pe
        if pe is None:   # pragma: no cover - defensive
            return
        rva = address - self._image_base
        for sec in pe.sections:
            if sec.raw_entropy <= 7.2 or not sec.is_exec:
                continue
            if not (sec.va <= rva < sec.va + max(sec.vsize, sec.raw_size)):
                continue
            if sec.name in self._decrypted:
                return
            span = max(sec.vsize, sec.raw_size)
            sample = self._guest_read(self._image_base + sec.va,
                                      min(span, 0x8000))
            if not sample:
                return
            current = entropy(sample)
            if current >= 6.6:
                return
            event = {
                "section": sec.name,
                "rva": hex(sec.va),
                "raw_entropy": round(sec.raw_entropy, 3),
                "memory_entropy": round(current, 3),
                "insn": self._insn,
                "at": hex(address),
            }
            self._decrypted[sec.name] = event
            self._log(f"section {sec.name} decrypted in memory "
                      f"(entropy {sec.raw_entropy:.2f} -> {current:.2f})")
            self._take_snapshot(f"decrypted_{sec.name}")
            return

    # ---------------------------------------------------------------- guest
    def _run_guest(self) -> None:
        """Run the stub in instrumented stages, fast-forwarding hot loops.

        Stage 1 is a normal instrumented run bounded by ``max_insns``.  If it
        ends at the instruction cap *while still making progress* (new written
        pages / API / syscall activity), the emulation continues in additional
        stages: a protector decryptor is usually a tiny loop that writes one
        page at a time, and dropping the per-instruction hook for that loop
        makes it ~8x faster, which is what lets a large Themida-style stub get
        through its whole outer decryption inside one call's time budget.
        """
        uc = self.uc
        res = self.result
        if self._oep_hit or self.api.stop_reason:
            if not self._halt_reason:
                self._halt_reason = "oep" if self._oep_hit else self.api.stop_reason
            self._finalize_guest()
            return
        stages = max(1, int(self.limits.continuation_stages))
        total_cap = self.limits.max_insns * stages
        self._total_cap = total_cap
        base = max(1, int(self.limits.max_insns))
        self._stage_limit = base
        self._progress_tuple = (len(self._written), len(self.api.calls),
                                self.api.syscall_total, 0)
        self._last_progress_insn = 0
        stage_no = 1
        first = True
        while True:
            self._stage_index = stage_no
            self._stage_start = time.time()
            self._stage_insn_start = self._insn
            self._stage_pages_start = len(self._written)
            self._stage_api_start = len(self.api.calls)
            self._stage_syscall_start = self.api.syscall_total
            self._stage_exception_start = len(self._exceptions)
            self._run_stage(entry=self._entry_va if first else None)
            first = False
            self._record_stage(stage_no, "instrumented")
            if self._should_stop():
                break
            if self._halt_reason != "insn-cap" or not self._made_progress():
                break
            hot = self._hot_page()
            if (self.limits.fast_forward and hot is not None
                    and self._fast_forward_allowed(hot)):
                self._halt_reason = ""
                self._run_fast(stage_no, hot, total_cap)
                self._record_stage(stage_no, f"fast-forward@{hex(hot)}")
                if self._should_stop():
                    break
            if stage_no >= stages:
                break
            # always grant the next instrumented stage a full base budget,
            # even when fast-forwarding burned well past the previous cap
            target = max(self._stage_limit + base, self._insn + base)
            next_limit = min(total_cap, target)
            if next_limit <= self._stage_limit or next_limit <= self._insn:
                break
            self._stage_limit = next_limit
            stage_no += 1
        self._finalize_guest()

    def _run_stage(self, entry: Optional[int]) -> None:
        """One instrumented emu_start + exception dispatch loop."""
        uc = self.uc
        if entry is None:
            start = self._pc_now()
        else:
            start = entry
        while True:
            if self._pending_exc is not None:
                outcome = self._dispatch_exceptions()
                if outcome == "unhandled":
                    if not self._halt_reason:
                        self._halt_reason = "unhandled-exception"
                    return
                start = self._pc_now()
            if self._should_stop():
                return
            remaining = self._stage_limit - self._insn
            if remaining <= 0:
                if not self._halt_reason:
                    self._halt_reason = "insn-cap"
                return
            elapsed = time.time() - self._start
            timeout = int(max(0.2, self.limits.max_seconds - elapsed)
                          * 1_000_000)
            try:
                uc.emu_start(start, 0, timeout=timeout, count=remaining)
                if self._pending_exc is not None:
                    # an INTR hook / RaiseException / unmapped-access handler
                    # queued an exception and stopped the engine: dispatch it
                    # instead of treating the stop as a stage end.
                    continue
                if (self._pc_now() == 0 and self._pending_exc is None
                        and not self._halt_reason and not self._oep_hit):
                    if self._handle_null_jump():
                        start = self._pc_now()
                        continue
                    return
                if self._fast_request is not None:
                    hot = self._fast_request
                    self._fast_request = None
                    if self._insn >= self._stage_limit and not self._halt_reason:
                        self._halt_reason = "insn-cap"
                    sub_start_insn = self._insn
                    sub_start_time = time.time()
                    sub_pages = len(self._written)
                    sub_api = len(self.api.calls)
                    sub_sys = self.api.syscall_total
                    sub_exc = len(self._exceptions)
                    self._run_fast(self._stage_index, hot,
                                   self._total_cap or self._stage_limit)
                    self._record_substage(f"fast-forward@{hex(hot)}",
                                          sub_start_insn, sub_start_time,
                                          sub_pages, sub_api, sub_sys, sub_exc)
                    self._stage_limit = max(
                        self._stage_limit,
                        min(self._total_cap or self._stage_limit,
                            self._insn + max(1, self.limits.max_insns)))
                    if self._should_stop():
                        return
                    start = self._pc_now()
                    continue
                break
            except UcError as exc:
                if self._pending_exc is not None:
                    continue
                kind = self._classify_uc_error(exc)
                if kind and self.limits.exception_dispatch:
                    self._raise_guest_exception(kind, 0, "fetch", 0)
                    if self._pending_exc is not None:
                        continue
                if not self._halt_reason:
                    self._halt_reason = f"uc-error:{exc}"
                    detail = self._describe_fault()
                    if detail:
                        self._halt_reason += detail
                return
        if self._insn >= self._stage_limit > 0 and not self._halt_reason:
            self._halt_reason = "insn-cap"
        if (not self._halt_reason
                and time.time() - self._start > self.limits.max_seconds):
            self._halt_reason = "timeout"

    @staticmethod
    def _classify_uc_error(exc: Exception) -> str:
        text = str(exc).lower()
        if "invalid instruction" in text:
            return "illegal-instruction"
        if "read unmapped" in text or "write unmapped" in text:
            return "access-violation"
        if "fetch" in text and "unmapped" in text:
            return "access-violation"
        if "divide" in text or "division" in text:
            return "divide-by-zero"
        return ""

    # ------------------------------------------------------- fast-forwarding
    def _fast_forward_allowed(self, page: int) -> bool:
        """Only skip instrumentation for a page that soaked up most of a stage."""
        spent = self._page_insns.get(page, 0)
        if self._page == page:
            spent += max(0, self._insn - self._page_enter_insn)
        stage_insns = max(1, self._insn - self._stage_insn_start)
        return spent >= max(200_000, stage_insns // 2)

    def _run_fast(self, stage_no: int, hot_page: int, total_cap: int) -> None:
        """Run the guest without the per-instruction hook while it stays hot.

        All the hooks that matter for correctness stay installed: memory-write
        tracking, API-page dispatch, `syscall`/`int3`/CPUID/RDTSC instruction
        hooks and the unmapped-access handlers.  Only the code hook that does
        OEP page scoring / instruction counting is detached, and it is
        re-attached as soon as execution leaves the hot decryptor page.
        """
        uc = self.uc
        if uc is None:
            return
        self._fast_mode = True
        self._fast_page = hot_page
        chunk = max(10_000, int(self.limits.fast_chunk))
        allowed: set = set(self._fast_pages)
        allowed.add(hot_page)
        self._fast_pages.add(hot_page)
        self._remove_code_hook()
        self._log(f"fast-forward: hot page {hex(hot_page)} "
                  f"({self._page_insns.get(hot_page, 0)} insns), "
                  f"{len(allowed)} known hot page(s), "
                  f"chunk={chunk}, total cap={total_cap}")
        try:
            while True:
                if self._insn >= total_cap:
                    self._halt_reason = "insn-cap"
                    return
                if time.time() - self._start > self.limits.max_seconds:
                    self._halt_reason = "timeout"
                    return
                if len(self.api.calls) > self.limits.max_api_calls:
                    self._halt_reason = "api-cap"
                    return
                pc = self._pc_now()
                page = pc & ~(PAGE - 1)
                if page not in allowed:
                    # score the new page exactly once, then decide whether this
                    # is another hot VM handler page (stay unhooked) or real
                    # new code (hand back to the instrumented path)
                    prev = self._page
                    self._page = page
                    self._page_enter_insn = self._insn
                    self._exec_pages.add(page)
                    self._on_page_enter(pc, prev)
                    self._note_progress()
                    if self._should_stop() or self._oep_hit:
                        break
                    if len(allowed) < 256 and self._fast_page_ok(page):
                        allowed.add(page)
                        self._fast_pages.add(page)
                        self._fast_page = page
                    else:
                        break
                count = min(chunk, total_cap - self._insn)
                elapsed = time.time() - self._start
                timeout = int(max(0.2, self.limits.max_seconds - elapsed)
                              * 1_000_000)
                try:
                    uc.emu_start(pc, 0, count=count, timeout=timeout)
                    self._insn += count
                    self._fast_insns += count
                    self._note_progress()
                    if (self.limits.stage_snapshots
                            and self._insn - self._last_snapshot_insn
                            >= max(self.limits.snapshot_every * 20,
                                   2_000_000)
                            and len(self._written) != self._last_snapshot_pages):
                        self._take_snapshot("fast-decrypt")
                except UcError as exc:
                    self._insn += min(chunk, count)
                    kind = self._classify_uc_error(exc)
                    if self._pending_exc is None and kind \
                            and self.limits.exception_dispatch:
                        self._raise_guest_exception(kind, 0, "fetch", 0)
                    if self._pending_exc is None and not self._halt_reason:
                        self._halt_reason = f"uc-error:{exc}"
                    break
                if self._pc_now() == 0:
                    # let the instrumented path turn this into an AV / skip it
                    break
                if self._pending_exc is not None:
                    break
                if self._halt_reason or self.api.stop_reason or self._oep_hit:
                    break
        finally:
            self._fast_mode = False
            self._restore_code_hook()

    def _fast_page_ok(self, page: int) -> bool:
        """Hot protector/VM pages may stay in the unhooked fast set."""
        if page not in self._written and page not in self._exec_pages:
            return False
        cumulative = self._page_insns.get(page, 0)
        threshold = max(50_000, self.limits.fast_chunk // 4)
        in_protector = False
        if self.pe is not None:
            sec = self.pe.section_at_va(page)
            if sec is not None:
                in_protector = self._is_protector_entry(sec, page)
        if in_protector and self._vm_shell:
            return True
        return cumulative >= threshold

    def _remove_code_hook(self) -> None:
        if not self._hook_code_handle or self.uc is None:
            return
        try:
            self.uc.hook_del(self._hook_code_handle)
        except Exception:
            pass
        self._hook_code_handle = 0

    def _restore_code_hook(self) -> None:
        if self._hook_code_handle or self.uc is None:
            return
        try:
            self._hook_code_handle = self.uc.hook_add(UC_HOOK_CODE,
                                                      self._hook_code)
        except Exception:
            self._hook_code_handle = 0

    def _should_stop(self) -> bool:
        if self._oep_hit or self.api.stop_reason:
            return True
        return bool(self._halt_reason) and self._halt_reason != "insn-cap"

    def _made_progress(self) -> bool:
        stage_insns = max(1, self._insn - self._stage_insn_start)
        pages = len(self._written) - self._stage_pages_start
        api_calls = len(self.api.calls) - self._stage_api_start
        syscalls = self.api.syscall_total - self._stage_syscall_start
        if pages > 0 or api_calls > 0 or syscalls > 0:
            return True
        # a stage that ran without any observable side effect made no progress
        return (self._insn - self._last_progress_insn) < self.limits.progress_window \
            and stage_insns < self.limits.progress_window

    def _hot_page(self) -> Optional[int]:
        best_page = -1
        best = 0
        for page, count in self._page_insns.items():
            if count > best:
                best, best_page = count, page
        if self._page >= 0:
            current = self._page_insns.get(self._page, 0) + max(
                0, self._insn - self._page_enter_insn)
            if current > best:
                best, best_page = current, self._page
        return best_page if best_page >= 0 else None

    def _record_substage(self, mode: str, start_insn: int, start_time: float,
                         start_pages: int, start_api: int, start_syscalls: int,
                         start_exceptions: int) -> None:
        """Record one fast-forward segment without disturbing the stage clock."""
        record = {
            "stage": self._stage_index,
            "mode": mode,
            "insns": self._insn - start_insn,
            "insns_total": self._insn,
            "seconds": round(time.time() - start_time, 3),
            "new_write_pages": len(self._written) - start_pages,
            "written_pages": len(self._written),
            "api_calls": len(self.api.calls) - start_api,
            "api_calls_total": len(self.api.calls),
            "syscalls": self.api.syscall_total - start_syscalls,
            "exceptions": len(self._exceptions) - start_exceptions,
            "stop_reason": self._halt_reason or ("oep" if self._oep_hit else ""),
            "hot_page": None,
        }
        self._stages.append(record)
        self._log(f"stage {self._stage_index} ({mode}): {record['insns']} insns, "
                  f"+{record['new_write_pages']} pages, "
                  f"+{record['api_calls']} API, +{record['syscalls']} syscall, "
                  f"stop={record['stop_reason'] or '-'}")

    def _record_stage(self, stage_no: int, mode: str) -> None:
        record = {
            "stage": stage_no,
            "mode": mode,
            "insns": self._insn - self._stage_insn_start,
            "insns_total": self._insn,
            "seconds": round(time.time() - self._stage_start, 3),
            "new_write_pages": len(self._written) - self._stage_pages_start,
            "written_pages": len(self._written),
            "api_calls": len(self.api.calls) - self._stage_api_start,
            "api_calls_total": len(self.api.calls),
            "syscalls": self.api.syscall_total - self._stage_syscall_start,
            "exceptions": len(self._exceptions) - self._stage_exception_start,
            "stop_reason": self._halt_reason or ("oep" if self._oep_hit else ""),
            "hot_page": (hex(self._hot_page())
                         if self._hot_page() is not None else None),
        }
        self._stages.append(record)
        self._log(f"stage {stage_no} ({mode}): {record['insns']} insns, "
                  f"+{record['new_write_pages']} pages, "
                  f"+{record['api_calls']} API, +{record['syscalls']} syscall, "
                  f"stop={record['stop_reason'] or '-'}")

    def _finalize_guest(self) -> None:
        res = self.result
        if not self._halt_reason:
            if self._oep_hit:
                self._halt_reason = "oep"
            elif self.api.stop_reason:
                self._halt_reason = self.api.stop_reason
            else:
                self._halt_reason = "finished"
        res.stop_reason = self._halt_reason
        res.stop_detail = self.api.stop_detail or self._halt_detail or ""
        res.exit_code = self.api.exit_code
        res.ok = bool(self._oep_hit and res.oep_va)
        if not res.ok and self._vm_candidates:
            # entering decrypted protector code is a *partial* milestone, not
            # the original entry point: keep ok=False but expose the candidate
            cand = self._vm_candidates[0]
            res.stop_detail = (res.stop_detail
                               or f"partial: decrypted protector code reached at "
                                  f"{cand['va']} ({cand['rule']}), no original "
                                  f"OEP recovered")
        if not res.ok and not res.stop_detail:
            res.stop_detail = (f"emulation stopped ({res.stop_reason}) "
                               f"before an OEP was found")
        self._log(f"emulation stopped: {res.stop_reason} after {self._insn} insns, "
                  f"{len(self.api.calls)} API calls, "
                  f"{self.api.syscall_total} syscalls, "
                  f"{len(self._exceptions)} exception(s)")
        if self.limits.stall_diagnosis:
            self._stall_diagnosis = self._diagnose_stall(final=True)
            res.stall_diagnosis = self._stall_diagnosis

    # ----------------------------------- v1.4 precise blocking point / state
    def _fault_context(self) -> Dict[str, Any]:
        """Register/stack snapshot of the last guest exception."""
        exc = self._exceptions[-1] if self._exceptions else None
        regs = {}
        stack: List[str] = []
        try:
            regs = {k: hex(v) for k, v in self._regs_dict().items()}
            sp = self._regs_dict().get("rsp") or 0
            if sp:
                stack = [hex(self.api.read_ptr(sp + i * 8))
                         for i in range(8)]
        except Exception:
            pass
        out: Dict[str, Any] = {"registers": regs, "stack_sample": stack}
        if exc is not None:
            out["exception"] = {
                "kind": exc.get("kind"),
                "pc": exc.get("pc"),
                "address": exc.get("address"),
                "access": exc.get("access"),
                "decoy": bool(exc.get("decoy")),
                "handler_class": exc.get("handler_class"),
                "handler": exc.get("handler"),
                "continued_to": exc.get("continued_to"),
                "strategy": exc.get("strategy"),
            }
        if self._vm_probe is not None:
            try:
                snaps = [snap for snap in self._vm_probe.snapshots
                         if snap.get("exception")]
                if snaps:
                    last = snaps[-1]
                    out["exception_snapshot"] = {
                        "label": last.get("label"),
                        "insn": last.get("insn"),
                        "teb": last.get("teb"),
                        "virtual_pointers": last.get("virtual_pointers"),
                        "stack": last.get("stack"),
                    }
            except Exception:
                pass
        return out

    def _blocking_point(self) -> Dict[str, Any]:
        """Pin-point *where* the emulation is blocked, with concrete evidence.

        Distinguishes (in order): a decoy exception-table entry, a VM handler
        masquerading as a language handler, an unhandled exception, and a plain
        VM-state inconsistency (VM table / virtual pointer not initialised).
        """
        exc = self._exceptions[-1] if self._exceptions else (
            self._pending_exc or {})
        out: Dict[str, Any] = {
            "kind": "unknown",
            "pc": exc.get("pc"),
            "address": exc.get("address"),
            "access": exc.get("access"),
            "source": "",
            "expected": "",
            "value": None,
            "vm_state_inconsistent": [],
            "strategies_tried": [a.get("name") for a in
                                 self._strategy_attempts][:8],
            "strategy_succeeded": self._strategy_succeeded,
        }
        try:
            decoy = None
            if self._decoy_frames:
                decoy = self._decoy_frames[-1]
            if decoy is not None:
                out["kind"] = "decoy-x64-exception-table"
                out["source"] = ("image exception directory (.pdata) entry "
                                 "expanded at runtime inside the protector")
                out["expected"] = ("RUNTIME_FUNCTION describing real image "
                                   "code with unwind info in .pdata/.rdata and "
                                   "a registered language handler")
                out["value"] = {
                    "function_span": (decoy.get("checks", {})
                                      .get("function_ref", {}).get("span")),
                    "unwind_info_section": (decoy.get("checks", {})
                                            .get("unwind_info", {})
                                            .get("section")),
                    "handler": decoy.get("handler"),
                    "handler_class": decoy.get("handler_class"),
                    "handler_continuation": (decoy.get("observed_handler", {})
                                             .get("continuation", {})
                                             .get("rip")),
                }
                out["credibility"] = decoy.get("credibility")
                out["reasons"] = list(decoy.get("reasons") or [])[:8]
                observed = decoy.get("observed_handler") or {}
                cont = observed.get("continuation") or {}
                if cont.get("rip") and not observed.get("continuation_valid"):
                    out["kind"] = "vm-handler-flying-continuation"
                    out["source"] = (f"language handler {decoy.get('handler')} "
                                     "(VM handler) rewrote CONTEXT.Rip")
                    out["expected"] = ("mapped executable image/heap code "
                                       "(a real SEH handler only adjusts the "
                                       "faulting context)")
                    out["value"] = {
                        "continued_to": cont.get("rip"),
                        "class": cont.get("rip_class"),
                        "handler": decoy.get("handler"),
                        "handler_class": decoy.get("handler_class")}
            elif exc.get("unwind") and not (exc.get("unwind") or {}).get("ok"):
                out["kind"] = "unhandled-x64-exception"
                out["source"] = "RtlLookupFunctionEntry: no RUNTIME_FUNCTION"
                out["expected"] = "a registered VEH/SEH/UEF handler or a "
                out["expected"] += "trustworthy .pdata entry"
                out["value"] = {"unwind_error":
                                (exc.get("unwind") or {}).get("error"),
                                "pc": exc.get("pc")}
            elif exc.get("address"):
                addr = int(exc["address"], 16) if isinstance(
                    exc.get("address"), str) else int(exc.get("address") or 0)
                cls = self._classify_addr(addr) if addr else {}
                pc_i = int(exc["pc"], 16) if isinstance(
                    exc.get("pc"), str) else int(exc.get("pc") or 0)
                out["kind"] = "invalid-guest-pointer"
                out["source"] = (f"{exc.get('access')} at {exc.get('pc')} "
                                 "through an uninitialised/stale VM pointer")
                out["expected"] = "mapped guest address"
                out["value"] = {"fault_address": hex(addr), "class": cls}
                if pc_i:
                    out["faulting_instruction"] = {
                        "pc": hex(pc_i),
                        "insn": self._disasm_at(pc_i),
                        "previous": self._disasm_at(pc_i - 6),
                        "section": self._classify_addr(pc_i).get("section"),
                    }
            # always attach the concrete faulting instruction sequence
            try:
                pc_i = int(exc["pc"], 16) if isinstance(
                    exc.get("pc"), str) else int(exc.get("pc") or 0)
                if pc_i and "faulting_instruction" not in out:
                    out["faulting_instruction"] = {
                        "pc": hex(pc_i),
                        "insn": self._disasm_at(pc_i),
                        "previous": self._disasm_at(pc_i - 6),
                        "section": self._classify_addr(pc_i).get("section"),
                    }
            except Exception:
                pass
            if out["kind"] == "unknown" and self._vm_probe is not None:
                consistency = self._vm_probe.report().get("consistency") or {}
                first = consistency.get("first_divergence")
                if first:
                    out["kind"] = "vm-state-inconsistent"
                    out["source"] = str(first.get("source") or "")
                    out["expected"] = str(first.get("expected") or "")
                    out["value"] = first.get("value")
                    out["detail"] = first.get("detail")
            if self._vm_probe is not None:
                try:
                    consistency = (self._vm_probe.report()
                                   .get("consistency") or {})
                    out["vm_state_inconsistent"] = [
                        {"name": item.get("name"), "source": item.get("source"),
                         "value": item.get("value"),
                         "expected": item.get("expected"),
                         "severity": item.get("severity")}
                        for item in (consistency.get("inconsistent") or [])[:6]]
                    out["vm_state_score"] = consistency.get("score")
                except Exception:
                    pass
            tables = []
            if self._vm_probe is not None:
                tables = self._vm_probe.vm_tables[:2]
            if tables:
                out["vm_tables"] = [
                    {"kind": t.get("kind"), "table_va": t.get("table_va"),
                     "entries": t.get("entries"),
                     "ratio_protector": t.get("ratio_protector"),
                     "section": t.get("section")} for t in tables]
            if self._strategy_attempts:
                out["last_strategy"] = {
                    k: self._strategy_attempts[-1].get(k)
                    for k in ("name", "outcome", "advanced_insns",
                              "new_write_pages", "fault_after")}
        except Exception as exc2:  # pragma: no cover
            out["error"] = f"{type(exc2).__name__}: {exc2}"
        return out

    # ----------------------------------------------------- stall diagnosis
    def _diagnose_stall(self, final: bool = False) -> Dict[str, Any]:
        """Explain *why* the emulation is not moving forward.

        Distinguishes a productive-but-slow decryptor (written pages keep
        growing) from a genuine stall: anti-debug timing loops, waiting on an
        event, exception ping-pong, or self-modifying code that never reaches
        new pages.
        """
        diag: Dict[str, Any] = {}
        try:
            last_progress = getattr(self, "_last_progress_insn", 0)
            since = self._insn - last_progress
            pages_since = len(self._written) - getattr(
                self, "_last_progress_pages", len(self._written))
            api_since = len(self.api.calls) - getattr(
                self, "_last_progress_calls_len", len(self.api.calls))
            hot_page = self._hot_page()
            hot_addr = ""
            hot_count = 0
            if self._sample:
                hot_addr, hot_count = max(self._sample.items(),
                                          key=lambda kv: kv[1])
            recent: List[Dict[str, Any]] = []
            for addr in self._ring[-20:]:
                recent.append({"addr": hex(addr),
                               "insn": self._disasm_at(addr)})
            hot_unique = [{"addr": hex(a), "count": c}
                          for a, c in sorted(self._sample.items(),
                                             key=lambda kv: -kv[1])[:8]]
            cause, evidence = self._stall_cause(since, pages_since, hot_page,
                                                hot_addr, hot_count, final)
            diag = {
                "final": final,
                "insns": self._insn,
                "insns_since_progress": since,
                "written_pages": len(self._written),
                "new_pages_since_progress": pages_since,
                "api_calls_since_progress": api_since,
                "syscalls_total": self.api.syscall_total,
                "exceptions": len(self._exceptions),
                "hot_page": hex(hot_page) if hot_page is not None else None,
                "hot_page_insns": (self._page_insns.get(hot_page, 0)
                                   + (max(0, self._insn
                                          - self._page_enter_insn)
                                      if hot_page == self._page else 0)
                                   if hot_page is not None else 0),
                "hot_address": hex(hot_addr) if hot_addr != "" else None,
                "hot_address_count": hot_count,
                "recent_instructions": recent,
                "top_repeated": hot_unique,
                "registers": {k: hex(v) for k, v in self._read_regs().items()},
                "stack_sample": [hex(self.api.read_ptr(
                    self.uc.reg_read(x86.UC_X86_REG_RSP if self.pe.bits == 64
                                     else x86.UC_X86_REG_ESP) + i * 8))
                    for i in range(8)] if self.api else [],
                "suspected_cause": cause,
                "evidence": evidence,
                "recent_api_calls": [
                    {"api": f"{c.module}!{c.name}",
                     "args": [hex(a) for a in c.args[:4]],
                     "ret": hex(c.ret)}
                    for c in (self.api.calls[-8:] if self.api else [])],
                "protector_sections": list(self._protector_sections),
                "vm_candidates": list(self._vm_candidates[:4]),
                "last_progress_insn": last_progress,
                # v1.3 x64 exception environment evidence
                "exception_registrations": (
                    self.api.exception_registrations_summary()
                    if self.api else [])[:16],
                "exception_stats": self._exception_stats(),
                "last_exception": (dict(self._exceptions[-1])
                                   if self._exceptions else None),
                "unwind": self._unwind_summary(),
                "unhandled_exception_detail": self._halt_detail,
                # v1.4: precise blocking point + VM state + recovery strategies
                "blocking_point": self._blocking_point(),
                "decoy_frames": len(self._decoy_frames),
                "vm_state_consistency": (
                    (self._vm_probe.report().get("consistency") or {})
                    if self._vm_probe is not None else {}),
                "strategies": {
                    "attempts": list(self._strategy_attempts)[-8:],
                    "succeeded": self._strategy_succeeded,
                    "decoys": len(self._decoy_frames),
                },
            }
        except Exception as exc:  # diagnosis must never break the report
            diag = {"error": f"{type(exc).__name__}: {exc}"}
        return diag

    def _stall_cause(self, since: int, pages_since: int, hot_page,
                     hot_addr: int, hot_count: int,
                     final: bool) -> Tuple[str, List[str]]:
        evidence: List[str] = []
        names = self.api.syscall_counts if self.api else {}
        null_jumps = getattr(self, "_null_jumps", 0)
        if self._halt_reason == "unhandled-exception" and self._exceptions:
            last = self._exceptions[-1]
            evidence.append(self._halt_detail or
                            f"unhandled {last.get('kind')} at {last.get('pc')}")
            if last.get("decoy"):
                cred = last.get("credibility") or {}
                evidence.append(
                    f"decoy x64 exception-table entry (credibility "
                    f"{cred.get('score')}): "
                    + "; ".join((last.get("decoy_reasons") or [])[:4]))
                obs = last.get("decoy_handler_observation") or {}
                cont = obs.get("continuation") or {}
                if cont.get("rip"):
                    evidence.append(
                        f"VM handler wanted to continue at {cont.get('rip')} "
                        f"(valid={obs.get('continuation_valid')})")
                if self._strategy_attempts:
                    evidence.append("recovery strategies: " + "; ".join(
                        f"{a.get('name')}={a.get('outcome')}"
                        for a in self._strategy_attempts[-6:]))
                return ("decoy-x64-exception-table", evidence)
            if self._strategy_attempts and not self._strategy_succeeded:
                evidence.append("recovery strategies: " + "; ".join(
                    f"{a.get('name')}={a.get('outcome')}"
                    for a in self._strategy_attempts[-6:]))
                bp = self._blocking_point()
                if bp.get("vm_state_inconsistent"):
                    first = bp["vm_state_inconsistent"][0]
                    evidence.append("VM state inconsistent: "
                                    f"{first.get('name')} "
                                    f"({first.get('source')}) value="
                                    f"{first.get('value')} expected="
                                    f"{first.get('expected')}")
                    return ("vm-state-inconsistent", evidence)
            unwind = last.get("unwind") or {}
            if unwind.get("ok"):
                evidence.append(
                    f"x64 .pdata unwind produced rva={unwind.get('rva')} "
                    f"handler={unwind.get('handler')} "
                    f"codes={unwind.get('codes')}")
            elif unwind:
                evidence.append("x64 unwind failed: "
                                + str(unwind.get("error")))
            regs = self.api.exception_registrations_summary() if self.api \
                else []
            evidence.append(
                f"{len(regs)} exception-environment registration(s): "
                + ", ".join(f"{r.get('type')}@{r.get('address')}"
                            for r in regs[:6]))
            return ("unhandled-x64-exception", evidence)
        if null_jumps:
            evidence.append(f"{null_jumps} deliberate NULL call(s) / "
                            f"exception probes encountered")
        if self._halt_reason == "jump-to-zero":
            recent = getattr(self, "_last_api_zero", [])
            return ("null-call-jump",
                    ["guest jumped to address 0 after resolving APIs "
                     f"{recent}; an import resolved to NULL (or a handler "
                     "returned 0) and the stub called it -- no recovery"])
        if self._exceptions and len(self._exceptions) > 8:
            return ("exception-driven-dispatch",
                    [f"{len(self._exceptions)} guest exceptions dispatched; "
                     f"the stub is bouncing through its handler chain"])
        if names.get("NtDelayExecution") or names.get("NtWaitForSingleObject") \
                or names.get("NtWaitForMultipleObjects"):
            return ("waiting-on-kernel-object",
                    [f"syscalls: {dict(sorted(names.items(), key=lambda kv: -kv[1])[:5])}"])
        if pages_since > 0:
            return ("decryptor-progress",
                    [f"{pages_since} new write pages since last progress marker; "
                     f"the outer decryptor is still producing pages"])
        page_insns = 0
        if hot_page is not None:
            page_insns = self._page_insns.get(hot_page, 0)
            if hot_page == self._page:
                page_insns += max(0, self._insn - self._page_enter_insn)
        text = self._disasm_at(hot_addr) if hot_addr else ""
        anti_tokens = ("rdtsc", "cpuid", "int3", "ud2", "in ", "out ",
                       "hlt", "pause", "syscall", "sysenter")
        if any(token in text for token in anti_tokens):
            return ("anti-debug-timing-loop",
                    [f"hot instruction {hex(hot_addr)} repeated {hot_count} "
                     f"samples: {text}"])
        if since > self.limits.progress_window:
            if page_insns > self.limits.progress_window:
                return ("single-page-loop",
                        [f"{page_insns} instructions spent on page "
                         f"{hex(hot_page)} without new write/API/syscall "
                         f"progress (insn {self._insn})"])
            return ("no-observable-progress",
                    [f"{since} instructions since the last write/API/syscall "
                     f"(final={final})"])
        if final and self._halt_reason == "insn-cap":
            return ("instruction-cap",
                    [f"budget exhausted at {self._insn} insns before an OEP; "
                     f"last progress {since} insns ago"])
        return ("running", evidence or ["no stall detected"])

    def _disasm_at(self, addr: int) -> str:
        if not addr or self._md is None:
            return ""
        raw = self._guest_read(addr, 16)
        if not raw:
            return ""
        try:
            for insn in self._md.disasm(raw, addr):
                return f"{insn.mnemonic} {insn.op_str}".strip()
        except Exception:
            return ""
        return ""

    def _describe_fault(self) -> str:
        if self.uc is None:
            return ""
        try:
            pc = self.uc.reg_read(x86.UC_X86_REG_RIP if self.pe.bits == 64
                                  else x86.UC_X86_REG_EIP)
        except Exception:
            return ""
        raw = self._guest_read(pc, 16)
        text = ""
        if self._md is not None and raw:
            try:
                parts = []
                for insn in self._md.disasm(raw, pc):
                    parts.append(f"{insn.mnemonic} {insn.op_str}".strip())
                    if len(parts) >= 3:
                        break
                text = "; ".join(parts)
            except Exception:
                text = ""
        ring = ", ".join(hex(a) for a in self._ring[-8:])
        return f" at {hex(pc)} [{text}] recent={ring}"

    # -------------------------------------------------- staged memory dumps
    def _take_snapshot(self, tag: str) -> Optional[StageSnapshot]:
        """Capture guest memory + registers now (v0.3 staged dumps).

        Keeps at most ``limits.max_snapshots`` snapshots; each snapshot stores
        the image bytes plus every non-image region that matters for a rebuild
        (heap allocations / written on-demand pages).  Scores the snapshot so
        the best one can be rebuilt even when OEP detection failed.
        """
        uc = self.uc
        pe = self.pe
        if uc is None or pe is None:
            return None
        if not self.limits.stage_snapshots:
            return None
        now = round(time.time() - self._start, 3)
        span = align_up(max(pe.size_of_image, pe.max_section_end,
                            pe.size_of_headers), PAGE)
        span = min(span, self.limits.max_snapshot_bytes)
        image = self._guest_read(pe.image_base, span)
        if len(image) < span:
            image += b"\x00" * (span - len(image))
        # non-image memory: allocations and written on-demand pages
        regions: List[Region] = []
        seen_ranges: List[Tuple[int, int]] = []
        candidates: List[Tuple[int, int, str, str]] = []
        seen_alloc: set = set()
        for alloc in self.api.allocations:
            addr = int(alloc.get("addr") or 0)
            size = int(alloc.get("size") or 0)
            if not addr or size <= 0 or addr in seen_alloc:
                continue
            seen_alloc.add(addr)
            candidates.append((addr, min(size, 8 << 20), "rwx",
                               alloc.get("tag") or "alloc"))
        for reg in self._regions:
            if (reg.origin.startswith("image")
                    or reg.origin in ("stack", "teb", "peb", "api", "gadget",
                                      "nullpage")):
                continue
            written = [p for p in self._written
                       if reg.addr <= p < reg.end]
            if not written:
                continue
            lo, hi = min(written), max(written) + PAGE
            candidates.append((lo, min(hi - lo, 8 << 20), reg.perms,
                               reg.origin or "mapped"))
        for addr, size, perms, origin in candidates:
            if any(a <= addr and addr + size <= b for a, b in seen_ranges):
                continue
            data = self._guest_read(addr, size)
            if not data:
                continue
            seen_ranges.append((addr, addr + len(data)))
            regions.append(Region(addr=addr, size=len(data), perms=perms,
                                  origin=origin, written=True, data=data))
        image_ent = entropy(image[: min(len(image), 1 << 16)]) if image else 0.0
        snap = StageSnapshot(
            tag=tag, insn=self._insn, seconds=now,
            image_base=pe.image_base, image=image, regions=regions,
            regs=self._read_regs(), api_calls=len(self.api.calls),
            written_pages=len(self._written),
            sha256=hashlib.sha256(image).hexdigest()[:32],
            image_entropy=image_ent,
            decrypted_sections=list(self._decrypted.keys()),
        )
        snap.score, snap.oep_candidate = self._score_snapshot(snap)
        self.snapshots.append(snap)
        total = sum(s.size for s in self.snapshots)
        while len(self.snapshots) > self.limits.max_snapshots:
            dropped = self.snapshots.pop(0)
            total -= dropped.size
        # keep the in-memory stage dump budget bounded as well
        while total > self.limits.max_snapshot_bytes * 2 and len(self.snapshots) > 1:
            dropped = self.snapshots.pop(0)
            total -= dropped.size
        self._last_snapshot_insn = self._insn
        self._last_snapshot_pages = len(self._written)
        self._log(f"stage snapshot '{tag}' at insn {self._insn}: "
                  f"{human_size(snap.size)}, score {snap.score:.1f}"
                  + (f", decrypted={snap.decrypted_sections}"
                     if snap.decrypted_sections else ""))
        return snap

    def _read_regs(self) -> Dict[str, int]:
        if self.uc is None or self.pe is None:
            return {}
        names = (["rip", "rsp", "rbp", "rax", "rbx", "rcx", "rdx", "rsi",
                  "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
                 if self.pe.bits == 64 else
                 ["eip", "esp", "ebp", "eax", "ebx", "ecx", "edx", "esi",
                  "edi"])
        out: Dict[str, int] = {}
        for name in names:
            reg = getattr(x86, f"UC_X86_REG_{name.upper()}", None)
            if reg is None:
                continue
            try:
                out[name] = self.uc.reg_read(reg)
            except Exception:
                continue
        return out

    def _score_snapshot(self, snap: StageSnapshot) -> Tuple[float, int]:
        """Score a snapshot and guess an OEP candidate inside it."""
        pe = self.pe
        score = 3.0 * len(snap.decrypted_sections)
        # low-entropy executable data in non-image allocations = decrypted code
        for reg in snap.regions:
            if "x" not in reg.perms and reg.origin not in ("VirtualAlloc",
                                                           "heap:ondemand"):
                continue
            sample = reg.data[: 1 << 14]
            if len(sample) < 0x100:
                continue
            ent = entropy(sample)
            if 0.1 <= ent <= 6.8:
                score += 1.0
        oep = 0
        entry_rva = pe.entry_rva if pe is not None else 0
        for page in sorted(self._written):
            nbytes = self._written.get(page, 0)
            if nbytes < 16 or self._is_stack_page(page):
                continue
            rva = page - snap.image_base
            if not (0 <= rva < len(snap.image)):
                continue
            sec = pe.section_at_rva(rva) if pe is not None else None
            if sec is not None and not sec.is_exec:
                continue
            if sec is not None and sec.name == self._entry_section_name:
                # the stub page itself is expected to be code: weak signal
                continue
            chunk = snap.image[rva:rva + min(PAGE, 0x1000)]
            ent = entropy(chunk) if chunk else 0.0
            if ent > 6.6:
                continue
            score += 1.0
            if not oep and chunk[:1] not in (b"", b"\x00", b"\xcc"):
                oep = page
                score += 1.0
        # reflective loaders put the decrypted image in a VirtualAlloc region:
        # a plausible function prologue there is the best OEP candidate we have
        if not oep:
            for reg in snap.regions:
                if len(reg.data) < 0x40:
                    continue
                ent = entropy(reg.data[: 1 << 12])
                if not (0.1 <= ent <= 6.8):
                    continue
                if self._plausible_code(reg.addr):
                    oep = reg.addr
                    score += 1.5
                    break
        # executable protections are a strong "unpacked then jumped" signal
        for addr, size, prot in self.api.protections:
            if prot & 0xF0:
                score += 0.5
        return score, oep

    def best_snapshot(self) -> Optional[StageSnapshot]:
        if not self.snapshots:
            return None
        # highest score, later snapshot wins ties (more of the work done)
        return max(self.snapshots, key=lambda s: (s.score, s.insn))

    def write_stage_dumps(self, outdir: str) -> List[Dict[str, Any]]:
        """Write every retained stage snapshot to disk; returns metadata."""
        os.makedirs(outdir, exist_ok=True)
        out: List[Dict[str, Any]] = []
        for index, snap in enumerate(self.snapshots):
            safe_tag = "".join(c if c.isalnum() or c in "._-" else "_"
                               for c in snap.tag)[:40] or "snapshot"
            path = os.path.join(
                outdir, f"stage_{index:02d}_{snap.insn:08x}_{safe_tag}.bin")
            with open(path, "wb") as fh:
                fh.write(snap.image)
            meta = snap.summary()
            meta["path"] = path
            out.append(meta)
        summary_path = os.path.join(outdir, "stage_dumps.json")
        with open(summary_path, "w", encoding="utf-8") as fh:
            json.dump({"snapshot_every": self.limits.snapshot_every,
                       "count": len(out),
                       "best": self.best_snapshot().summary()
                       if self.best_snapshot() else None,
                       "dumps": out}, fh, indent=2)
        self.result.stage_snapshots = [s.summary() for s in self.snapshots]
        return out

    def attempt_summary(self) -> Dict[str, Any]:
        """Compact, honest summary of the hardened emulation attempt."""
        res = self.result
        best = self.best_snapshot()
        return {
            "attempted": True,
            "kind": "hardened_emulation",
            "oep": hex(res.oep_va) if res.oep_va else None,
            "oep_rva": hex(res.oep_rva) if res.oep_rva else None,
            "reason": res.stop_reason,
            "stop_detail": (res.stop_detail or "")[:300],
            "confidence": round(res.confidence, 2),
            "rule": res.rule,
            "insns": res.insns,
            "seconds": res.seconds,
            "api_calls": len(res.api_calls),
            "error": (res.error or "")[:400],
            "tls_callbacks": list(res.tls_callbacks),
            "tls_callback_count": res.tls_callback_count,
            "decrypted_sections": list(res.decrypted_sections),
            "stage_dumps": len(self.snapshots),
            "best_snapshot": best.summary() if best else None,
            "anti_analysis_hits": dict(self._anti_hits),
            # ---- v1.2 hardening evidence ----
            "syscalls": dict(res.syscalls),
            "exceptions": list(res.exceptions[-20:]),
            "exception_count": res.exception_count,
            "hash_resolved": list(res.hash_resolved[:80]),
            "stall_diagnosis": dict(res.stall_diagnosis),
            "stages": list(res.stages),
            "harden": dict(res.harden),
            "exception_registrations": list(res.exception_registrations),
            "exception_stats": dict(res.exception_stats),
            "unwind": dict(res.unwind),
            # ---- v1.4 decoy exception tables / VM state / recovery ----------
            "vm_state": dict(res.vm_state),
            "consistency": (res.vm_state or {}).get("consistency", {}),
            "strategies": dict(res.strategies),
            "decoy_frames": len(self._decoy_frames),
            "partial": True,
            "note": ("emulation recovered at best the packer's outer layer / "
                     "decrypted VM payload; the original protected code and VM "
                     "handler semantics are NOT recovered"),
        }

    # ------------------------------------------------------------- snapshot
    def _snapshot(self) -> None:
        res = self.result
        if self.uc is None:
            return
        uc = self.uc
        # Mark written pages on every region and pull fresh bytes from the guest.
        for reg in self._regions:
            if reg.origin.startswith("image"):
                try:
                    if reg.size <= (64 << 20):
                        reg.data = bytes(uc.mem_read(reg.addr, reg.size))
                except Exception:
                    reg.data = self._guest_read(reg.addr, reg.size)
                continue
            if reg.origin == "stack":
                # dump the used part of the stack (top 64 KiB) plus metadata only
                top = self._stack_base - 0x10000
                try:
                    reg.data = bytes(uc.mem_read(top, 0x10000))
                except Exception:
                    reg.data = b""
                reg.addr = top
                reg.size = 0x10000
                continue
            # heap / other: only keep pages that were written, plus exec regions
            written_pages = [p for p in self._written
                             if reg.addr <= p < reg.end]
            if not written_pages:
                reg.data = b""
                reg.written = False
                continue
            lo = min(written_pages)
            hi = max(written_pages) + PAGE
            try:
                reg.data = bytes(uc.mem_read(lo, hi - lo))
            except Exception:
                reg.data = self._guest_read(lo, hi - lo)
            reg.addr = lo
            reg.size = hi - lo
            reg.written = True
        # heap allocations are separate regions anyway; drop empty ones
        self._regions[:] = [r for r in self._regions
                            if r.origin.startswith("image") or r.data]
        res.regions = self._regions
        res.writes = self._coalesce_writes()
        res.allocations = list(self.api.allocations)
        res.protections = list(self.api.protections)
        res.api_calls = list(self.api.calls)
        res.unimplemented = dict(self.api.unimplemented)
        res.fake_entries = dict(self.api.entries)
        for reg in res.regions:
            if reg.origin.startswith("image"):
                continue
            for page in range(reg.addr, reg.addr + reg.size, PAGE):
                if page in self._written:
                    reg.written = True
                    break

    def _coalesce_writes(self) -> List[Tuple[int, int]]:
        pages = sorted(self._written)
        out: List[Tuple[int, int]] = []
        for page in pages:
            size = max(self._written[page], PAGE)
            end = page + align_up(size, PAGE)
            if out and page <= out[-1][1]:
                out[-1] = (out[-1][0], max(out[-1][1], end))
            else:
                out.append((page, end))
        return out

    # ---------------------------------------------------------------- artifacts
    def write_artifacts(self, outdir: str) -> Dict[str, str]:
        """Always-on raw artifacts: memory dump, map, API log, stats."""
        os.makedirs(outdir, exist_ok=True)
        paths: Dict[str, str] = {}
        res = self.result
        if self.pe is not None:
            base = self.pe.image_base
            span = max(self.pe.size_of_image, self.pe.max_section_end)
            span = align_up(span, PAGE)
            image = bytearray(b"\x00" * span)
            for reg in res.regions:
                if not reg.origin.startswith("image"):
                    continue
                off = reg.addr - base
                if off < 0 or off >= span:
                    continue
                n = min(len(reg.data), span - off)
                image[off:off + n] = reg.data[:n]
            path = os.path.join(outdir, "memory_dump.bin")
            with open(path, "wb") as fh:
                fh.write(bytes(image))
            paths["memory_dump"] = path
        extra = bytearray()
        extra_map = []
        for reg in res.regions:
            if reg.origin.startswith("image"):
                continue
            if not reg.data:
                continue
            offset = len(extra)
            extra.extend(reg.data)
            extra_map.append({"addr": hex(reg.addr), "size": reg.size,
                              "perms": reg.perms, "origin": reg.origin,
                              "offset": offset})
        path = os.path.join(outdir, "extra_memory.bin")
        with open(path, "wb") as fh:
            fh.write(bytes(extra))
        paths["extra_memory"] = path
        map_path = os.path.join(outdir, "memory_map.json")
        with open(map_path, "w", encoding="utf-8") as fh:
            json.dump({"image_base": hex(self.pe.image_base) if self.pe else None,
                       "regions": [r.to_dict() for r in res.regions],
                       "extra_memory": extra_map}, fh, indent=2)
        paths["memory_map"] = map_path
        api_path = os.path.join(outdir, "api_calls.json")
        with open(api_path, "w", encoding="utf-8") as fh:
            json.dump(res.to_dict()["api_calls"], fh, indent=2)
        paths["api_calls"] = api_path
        stats_path = os.path.join(outdir, "unpack_stats.json")
        with open(stats_path, "w", encoding="utf-8") as fh:
            json.dump(res.to_dict(), fh, indent=2)
        paths["stats"] = stats_path
        # ---- v1.2 hardening evidence (additive files; api_calls.json above
        # stays byte-compatible with the v0.2 format) ----
        for key, filename, payload in (
                ("syscalls", "syscalls.json", res.syscalls),
                ("exceptions", "exceptions.json", res.exceptions),
                ("hash_resolved", "hash_resolved.json", res.hash_resolved),
                ("stall_diagnosis", "stall_diagnosis.json",
                 res.stall_diagnosis),
                ("stages", "emulation_stages.json", res.stages),
                ("harden", "harden.json", res.harden),
                ("exception_registrations", "exception_registrations.json",
                 res.exception_registrations),
                ("unwind", "unwind.json", res.unwind),
                # v1.4 VM state / decoy / recovery evidence
                ("vm_state", "vm_state.json", res.vm_state),
                ("strategies", "strategies.json", res.strategies)):
            try:
                path = os.path.join(outdir, filename)
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(payload, fh, indent=2)
                paths[key] = path
            except Exception:
                pass
        return paths


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m revdec.unpack.emulate",
        description="emulation-based forced unpacker (Unicorn) -- debug CLI")
    ap.add_argument("pe", help="packed PE (x86 / x86_64)")
    ap.add_argument("-o", "--out", default="", help="output directory")
    ap.add_argument("--timeout", type=float, default=75.0, help="wall clock cap (s)")
    ap.add_argument("--max-insns", type=int, default=20_000_000)
    ap.add_argument("--trace", action="store_true", help="log page transitions")
    ap.add_argument("--rebuild", action="store_true",
                    help="also rebuild a PE and write unpacked.exe")
    args = ap.parse_args(argv)
    outdir = args.out or os.path.join("out", "unpack-" + os.path.basename(args.pe))
    limits = Limits(max_insns=args.max_insns, max_seconds=args.timeout)
    fu = ForceUnpacker(args.pe, limits=limits, trace=args.trace,
                       log=lambda m: print(f"[unpack] {m}", flush=True))
    res = fu.run()
    paths = fu.write_artifacts(outdir)
    print(json.dumps({k: v for k, v in res.to_dict().items()
                      if k in ("ok", "stop_reason", "oep_va", "oep_rva",
                               "confidence", "reason", "insns", "seconds",
                               "api_call_count", "write_count", "error")},
                     indent=2, default=str))
    print(f"artifacts: {paths['stats']}")
    if args.rebuild and res.ok:
        from .pe_rebuild import rebuild
        rr = rebuild(res)
        path = os.path.join(outdir, "unpacked.exe")
        with open(path, "wb") as fh:
            fh.write(rr.data)
        print(f"rebuilt: {path} mode={rr.mode} ep={hex(rr.entry_rva)} "
              f"size={len(rr.data)} notes={rr.notes}")
    return 0 if res.ok else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
