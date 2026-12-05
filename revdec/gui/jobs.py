"""GUI job execution engine for revdec.

This module is the backend half of the graphical interface: it owns the
analysis worker processes, turns their console output into a live log stream
plus a coarse stage/progress estimate, and aggregates the final ``report.json``
into a small, JSON-safe summary that the HTTP server can hand to the browser.

The public contract is intentionally tiny and stable::

    mgr = JobManager(root_dir, cli_cmd, max_concurrent=2)
    job_id = mgr.create(target, profile="balanced", force=False, vm_trace=False)
    job = mgr.get(job_id)      # snapshot dict, safe to call repeatedly
    mgr.cancel(job_id)         # bool
    mgr.cleanup()              # optional, called on server shutdown

Job dict structure (JSON serialisable)::

    {
        "id": str,
        "status": "queued" | "running" | "done" | "failed" | "cancelled",
        "stage": str,
        "progress": int,              # 0..100
        "logs": [str, ...],           # last 500 lines
        "started": str,               # ISO-ish local timestamp
        "elapsed": float,             # seconds
        "result": {
            "summary": {...} | None,
            "report_json": str | None,   # absolute path
            "report_html": str | None,   # absolute path
            "artifacts": [str, ...],     # absolute paths, <= 50
        },
        "error": str,
        # convenience extras consumed by the UI
        "target": str,
        "profile": str,
    }

Design notes
------------
* A ``ThreadPoolExecutor`` with ``max_concurrent`` workers runs the jobs; any
  further submissions stay ``queued`` until a slot frees up.
* Each worker launches ``python -m revdec analyze ...`` in a *new session* so
  the whole process group can be terminated on cancel/timeout (no orphans).
* A dedicated reader thread drains ``stdout``/``stderr`` line by line.  The
  supervisor loop only polls the child and enforces cancellation/timeout, so
  a chatty backend can never dead-lock the pipe.
* All mutable job state is guarded by a single ``threading.Lock``; ``get()``
  always returns a deep-enough snapshot (fresh containers), never internal
  references.
"""

from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Sequence

__all__ = ["JobManager", "JOB_STATUSES", "STAGE_RULES"]

JOB_STATUSES = ("queued", "running", "done", "failed", "cancelled")
_TERMINAL = frozenset(("done", "failed", "cancelled"))
MAX_LOGS = 500
MAX_ARTIFACTS = 50
DEFAULT_TIMEOUT = 900.0
KILL_GRACE = 3.0

# Ordered keyword -> (progress, stage).  The highest matching progress wins so
# a line like "backend radare2 (analysis)" cannot move the bar backwards.
# Keywords are deliberately specific: the raw command line and file paths echo
# the target directory (".../report.json") and must not fake a late stage.
STAGE_RULES: Sequence[tuple] = (
    (("triage", "识别", "format=", "magic"), 8, "triage"),
    (("format", "parse", "解析", "backend lief", "backend macho",
      "backend pe", "pe parse"), 18, "format"),
    (("unpack", "脱壳", "emulat", "emulation", "upx"), 30, "unpack"),
    (("container", "容器", "extract", "carve", "archive"), 45, "container"),
    (("analysis", "分析", "analyzing", "backend "), 60, "analysis"),
    (("ghidra", "radare", "r2 ", "pdc", "decompil", "反编译"), 75, "decompile"),
    (("writing report", "report written", "wrote report", "report:",
      "html report", "报告", "render report"), 92, "report"),
)


# ---------------------------------------------------------------------------
# small safe-access helpers (report dicts are untrusted / versioned)
# ---------------------------------------------------------------------------
def _get(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        value = obj.get(key, default)
    else:
        value = default
    return default if value is None else value


def _int(value: Any, default: int = 0) -> int:
    try:
        if isinstance(value, bool):
            return int(value)
        return int(value)
    except (TypeError, ValueError):
        return default


def _text(value: Any, limit: int = 0) -> str:
    if value is None:
        return ""
    try:
        out = str(value)
    except Exception:  # noqa: BLE001 - never let a summary blow up a job
        return ""
    if limit and len(out) > limit:
        out = out[:limit]
    return out


def _num(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _list(value: Any) -> List[Any]:
    return list(value) if isinstance(value, (list, tuple)) else []


def _abs(path: str, base: str = "") -> str:
    if not path:
        return ""
    if base and not os.path.isabs(path):
        path = os.path.join(base, path)
    return os.path.abspath(path)


def _now_iso() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _job_id() -> str:
    return time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:8]


# ---------------------------------------------------------------------------
# job record
# ---------------------------------------------------------------------------
class _Job:
    """Mutable internal job state.  Always touched under ``JobManager._lock``."""

    __slots__ = (
        "id", "target", "profile", "force", "vm_trace", "job_dir",
        "status", "stage", "progress", "logs", "started", "started_ts",
        "finished_ts", "result", "error", "proc", "cancel_requested",
        "timed_out", "worker_error", "future",
    )

    def __init__(self, job_id: str, target: str, profile: str,
                 force: bool, vm_trace: bool, job_dir: str) -> None:
        self.id = job_id
        self.target = target
        self.profile = profile
        self.force = bool(force)
        self.vm_trace = bool(vm_trace)
        self.job_dir = job_dir
        self.status = "queued"
        self.stage = "queued"
        self.progress = 0
        self.logs: List[str] = []
        self.started = ""
        self.started_ts = 0.0
        self.finished_ts = 0.0
        self.result: Dict[str, Any] = _empty_result()
        self.error = ""
        self.proc: Optional[subprocess.Popen] = None
        self.cancel_requested = False
        self.timed_out = False
        self.worker_error = ""
        self.future = None


def _empty_result() -> Dict[str, Any]:
    return {"summary": None, "report_json": None, "report_html": None,
            "artifacts": []}


# ---------------------------------------------------------------------------
# manager
# ---------------------------------------------------------------------------
class JobManager:
    """Queue + run revdec analyses for the GUI, exposing pollable snapshots."""

    def __init__(self, root_dir: str, cli_cmd: Optional[Sequence[str]],
                 max_concurrent: int = 2, timeout: float = DEFAULT_TIMEOUT):
        root = os.path.abspath(root_dir or os.getcwd())
        self.root_dir = root
        self.cli_cmd = [str(part) for part in (cli_cmd or ()) if str(part)]
        if not self.cli_cmd:
            self.cli_cmd = [sys.executable, "-m", "revdec"]
        self.max_concurrent = max(1, _int(max_concurrent, 2))
        self.timeout = max(1.0, _num(timeout, DEFAULT_TIMEOUT))
        self.out_root = os.path.join(root, "out", "gui-jobs")
        try:
            os.makedirs(self.out_root, exist_ok=True)
        except OSError:
            pass
        self._lock = threading.RLock()
        self._jobs: Dict[str, _Job] = {}
        self._closed = False
        self._pool = ThreadPoolExecutor(
            max_workers=self.max_concurrent,
            thread_name_prefix="revdec-job",
        )

    # ------------------------------------------------------------------ API
    def create(self, target: str, profile: str = "balanced",
               force: bool = False, vm_trace: bool = False,
               job_root: str = "") -> str:
        """Queue one analysis job and return its id.

        ``job_root`` 可指定输出根目录（界面里的"自定义输出目录"），任务产物
        落在 ``<job_root>/<job_id>/``。Bad input does not raise: the job is
        created in ``failed`` state with a descriptive ``error``.
        """
        job_id = _job_id()
        root = _abs(str(job_root or ""), self.root_dir) if job_root else self.out_root
        job_dir = os.path.join(root, job_id)
        target_abs = _abs(str(target or ""), self.root_dir)
        profile = _text(profile) or "balanced"
        job = _Job(job_id, target_abs, profile, force, vm_trace, job_dir)
        try:
            os.makedirs(job_dir, exist_ok=True)
        except OSError as exc:
            job.status = "failed"
            job.stage = "failed"
            job.error = f"无法创建任务目录 {job_dir}: {exc}"
            with self._lock:
                self._jobs[job_id] = job
            return job_id

        problem = self._validate_target(target_abs)
        with self._lock:
            self._jobs[job_id] = job
            if problem:
                self._finish_locked(job, "failed", error=problem, stage="failed")
                return job_id
            if self._closed:
                self._finish_locked(job, "failed",
                                    error="job manager is shut down",
                                    stage="failed")
                return job_id
        try:
            future = self._pool.submit(self._run, job_id)
            with self._lock:
                job.future = future
        except RuntimeError as exc:  # pool already shut down
            with self._lock:
                self._finish_locked(job, "failed",
                                    error=f"无法提交任务: {exc}", stage="failed")
        return job_id

    def get(self, job_id: str) -> dict:
        """Return a JSON-safe snapshot.  Unknown ids yield a failed-shaped dict."""
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return {
                    "id": _text(job_id), "status": "failed",
                    "stage": "unknown", "progress": 0, "logs": [],
                    "started": "", "elapsed": 0.0,
                    "result": _empty_result(),
                    "error": f"unknown job id: {job_id}",
                    "target": "", "profile": "",
                }
            elapsed = self._elapsed_locked(job)
            result = _copy_result(job.result)
            return {
                "id": job.id,
                "status": job.status,
                "stage": job.stage,
                "progress": int(job.progress),
                "logs": list(job.logs[-MAX_LOGS:]),
                "started": job.started,
                "elapsed": round(elapsed, 3),
                "result": result,
                "error": job.error,
                "target": job.target,
                "profile": job.profile,
            }

    def cancel(self, job_id: str) -> bool:
        """Cancel a queued/running job.  Idempotent; ``False`` if already final."""
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return False
            if job.status in _TERMINAL:
                return False
            if job.cancel_requested:
                return False
            job.cancel_requested = True
            was_queued = job.status == "queued"
            proc = job.proc
            future = job.future
        cancelled_future = False
        if was_queued and future is not None:
            # Cancel the queued pool task so it never launches a process at all;
            # if it already started, the worker sees ``cancel_requested``.
            try:
                cancelled_future = bool(future.cancel())
            except Exception:  # noqa: BLE001
                cancelled_future = False
        with self._lock:
            if job.status not in _TERMINAL and \
                    (cancelled_future or (was_queued and future is None)):
                self._finish_locked(job, "cancelled", stage="cancelled")
                job.logs.append("[cancelled] 任务在排队阶段被取消")
                del job.logs[:-MAX_LOGS]
        try:
            self._kill_group(proc)
        except Exception:  # noqa: BLE001 - cancellation must never raise
            pass
        return True

    def cleanup(self) -> None:
        """Stop all jobs and release the thread pool (server shutdown)."""
        with self._lock:
            self._closed = True
            running = [job for job in self._jobs.values()
                       if job.status not in _TERMINAL]
        for job in running:
            try:
                self.cancel(job.id)
            except Exception:  # noqa: BLE001
                pass
        # Give killed workers a moment to reap their process group so shutdown
        # does not leave zombies behind.  Bounded; never hangs the server.
        deadline = time.time() + KILL_GRACE + 3.0
        while time.time() < deadline:
            with self._lock:
                pending = [job.id for job in self._jobs.values()
                           if job.status not in _TERMINAL]
            if not pending:
                break
            time.sleep(0.05)
        try:
            self._pool.shutdown(wait=False, cancel_futures=True)
        except TypeError:  # pragma: no cover - Python < 3.9
            self._pool.shutdown(wait=False)
        except Exception:  # noqa: BLE001
            pass

    def list_jobs(self) -> List[dict]:
        """Optional convenience for the server's index endpoint."""
        with self._lock:
            ids = list(self._jobs.keys())
        return [self.get(job_id) for job_id in ids]

    # ------------------------------------------------------------ internals
    def _validate_target(self, target: str) -> str:
        if not target:
            return "未指定分析目标 (empty target)"
        if not os.path.exists(target):
            return f"目标不存在: {target}"
        if os.path.isfile(target) and not os.access(target, os.R_OK):
            return f"目标不可读: {target}"
        if os.path.isdir(target) and not os.access(target, os.R_OK | os.X_OK):
            return f"目标目录不可读: {target}"
        return ""

    def _build_cmd(self, job: _Job) -> List[str]:
        report_json = os.path.join(job.job_dir, "report.json")
        cmd = list(self.cli_cmd) + [
            "analyze", job.target,
            "-o", job.job_dir,
            "--json", report_json,
            "--profile", job.profile,
            "--decompile", "auto",
            "--verbose",
        ]
        if job.force:
            cmd.append("--force")
        if job.vm_trace:
            cmd.append("--vm-trace")
        return cmd

    def _env(self) -> Dict[str, str]:
        env = dict(os.environ)
        # Make ``python -m revdec`` resolve from the checkout even when the
        # caller's CLI argv points at a bare interpreter.
        existing = env.get("PYTHONPATH", "")
        parts = [p for p in existing.split(os.pathsep) if p]
        if self.root_dir not in parts:
            parts.insert(0, self.root_dir)
        env["PYTHONPATH"] = os.pathsep.join(parts)
        env.setdefault("PYTHONUNBUFFERED", "1")
        return env

    def _started_locked(self, job: _Job) -> None:
        if not job.started_ts:
            job.started_ts = time.time()
            job.started = _now_iso()

    def _elapsed_locked(self, job: _Job) -> float:
        if not job.started_ts:
            return 0.0
        end = job.finished_ts or time.time()
        return max(0.0, end - job.started_ts)

    def _finish_locked(self, job: _Job, status: str, error: str = "",
                       stage: Optional[str] = None,
                       progress: Optional[int] = None) -> None:
        if job.status in _TERMINAL and status not in _TERMINAL:
            return
        job.status = status
        job.stage = stage if stage is not None else status
        if progress is not None:
            job.progress = max(0, min(100, int(progress)))
        if error:
            job.error = _text(error)
        job.finished_ts = time.time()
        if job.proc is not None:
            try:
                if job.proc.poll() is None:
                    self._kill_group(job.proc)
            except Exception:  # noqa: BLE001
                pass
        job.proc = None

    def _append_line(self, job: _Job, line: str) -> None:
        with self._lock:
            job.logs.append(line)
            if len(job.logs) > MAX_LOGS:
                del job.logs[: len(job.logs) - MAX_LOGS]
            if not line.startswith("$ "):
                self._update_stage_locked(job, line)

    def _update_stage_locked(self, job: _Job, line: str) -> None:
        if job.status in _TERMINAL:
            return
        low = line.lower()
        best_progress = job.progress
        best_stage = job.stage
        for keywords, progress, stage in STAGE_RULES:
            if progress <= best_progress:
                continue
            for keyword in keywords:
                if keyword in low:
                    best_progress = progress
                    best_stage = stage
                    break
        if best_progress > job.progress:
            job.progress = best_progress
            job.stage = best_stage
        elif job.stage in ("queued", "starting") and job.status == "running":
            job.stage = "running"

    @staticmethod
    def _kill_group(proc: Optional[subprocess.Popen]) -> None:
        if proc is None or proc.poll() is not None:
            return
        try:
            pgid = os.getpgid(proc.pid)
        except (ProcessLookupError, OSError):
            pgid = proc.pid
        for sig in (signal.SIGTERM,):
            try:
                os.killpg(pgid, sig)
            except (ProcessLookupError, OSError):
                try:
                    proc.terminate()
                except OSError:
                    pass
        deadline = time.time() + KILL_GRACE
        while time.time() < deadline:
            if proc.poll() is not None:
                return
            time.sleep(0.05)
        try:
            os.killpg(pgid, signal.SIGKILL)
        except (ProcessLookupError, OSError):
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=5)
        except Exception:  # noqa: BLE001
            pass

    # ------------------------------------------------------------- worker
    def _run(self, job_id: str) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return
            if job.cancel_requested or job.status == "cancelled":
                self._finish_locked(job, "cancelled", stage="cancelled")
                return
            if job.status in _TERMINAL or self._closed:
                if job.status not in _TERMINAL:
                    self._finish_locked(job, "cancelled", stage="cancelled")
                    job.logs.append("[cancelled] 服务已关闭，任务未启动")
                return
            job.status = "running"
            job.stage = "starting"
            job.progress = max(job.progress, 1)
            self._started_locked(job)
            cmd = self._build_cmd(job)
        self._append_line(job, "$ " + " ".join(cmd))
        try:
            with open(os.path.join(job.job_dir, "worker.log"), "a",
                      encoding="utf-8", errors="replace") as fh:
                fh.write("$ " + " ".join(cmd) + "\n")
        except OSError:
            pass

        try:
            proc = subprocess.Popen(
                cmd,
                cwd=self.root_dir,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                start_new_session=True,
                env=self._env(),
            )
        except Exception as exc:  # noqa: BLE001 - never crash the pool
            with self._lock:
                self._finish_locked(
                    job, "failed", stage="failed",
                    error=f"无法启动分析进程: {type(exc).__name__}: {exc}")
            return

        with self._lock:
            job.proc = proc
        reader = threading.Thread(target=self._drain, args=(job, proc),
                                  name=f"revdec-log-{job_id}", daemon=True)
        reader.start()
        try:
            self._supervise(job, proc)
        finally:
            try:
                reader.join(timeout=5.0)
            except Exception:  # noqa: BLE001
                pass
            self._finalize(job, proc)

    def _drain(self, job: _Job, proc: subprocess.Popen) -> None:
        log_path = os.path.join(job.job_dir, "worker.log")
        handle = None
        try:
            handle = open(log_path, "a", encoding="utf-8", errors="replace")
        except OSError:
            handle = None
        try:
            stream = proc.stdout
            if stream is None:
                return
            for raw in stream:
                line = raw.rstrip("\r\n")
                if handle is not None:
                    try:
                        handle.write(line + "\n")
                        handle.flush()
                    except OSError:
                        pass
                self._append_line(job, line)
        except (ValueError, OSError):
            # pipe closed while we were reading because of a kill: expected
            pass
        finally:
            if handle is not None:
                try:
                    handle.close()
                except OSError:
                    pass

    def _supervise(self, job: _Job, proc: subprocess.Popen) -> None:
        start = time.time()
        while proc.poll() is None:
            with self._lock:
                cancelled = job.cancel_requested
            if cancelled:
                self._kill_group(proc)
                return
            if time.time() - start > self.timeout:
                with self._lock:
                    job.timed_out = True
                self._kill_group(proc)
                return
            time.sleep(0.05)

    def _finalize(self, job: _Job, proc: subprocess.Popen) -> None:
        try:
            rc = proc.wait(timeout=10)
        except Exception:  # noqa: BLE001
            rc = None
        with self._lock:
            if job.cancel_requested or job.status == "cancelled":
                self._finish_locked(job, "cancelled", stage="cancelled",
                                    progress=job.progress)
                job.logs.append("[cancelled] 任务已由用户取消")
                del job.logs[:-MAX_LOGS]
                return
            if job.status in _TERMINAL:
                return
            if job.timed_out:
                self._finish_locked(
                    job, "failed", stage="failed",
                    error=f"分析超时 ({self.timeout:.0f}s)，进程组已终止")
                job.logs.append("[timeout] 任务超时终止")
                del job.logs[:-MAX_LOGS]
                return
        if rc != 0:
            with self._lock:
                tail = "\n".join(job.logs[-15:])
                self._finish_locked(
                    job, "failed", stage="failed",
                    error=(f"分析进程退出码 {rc}") + (f"\n{tail}" if tail else ""))
            return
        # success path
        try:
            self._collect_results(job)
        except Exception as exc:  # noqa: BLE001 - result shaping never fails a job
            with self._lock:
                self._finish_locked(
                    job, "done", stage="done", progress=100,
                    error=f"结果汇聚异常: {type(exc).__name__}: {exc}")
            return
        with self._lock:
            if job.cancel_requested:
                self._finish_locked(job, "cancelled", stage="cancelled",
                                    progress=job.progress)
                job.logs.append("[cancelled] 任务已完成但用户取消")
                del job.logs[:-MAX_LOGS]
                return
            self._finish_locked(job, "done", stage="done", progress=100)
            job.logs.append("[done] 分析完成")
            del job.logs[:-MAX_LOGS]

    # -------------------------------------------------------- result shaping
    def _collect_results(self, job: _Job) -> None:
        report_json = os.path.join(job.job_dir, "report.json")
        report: Dict[str, Any] = {}
        errors: List[str] = []
        if os.path.isfile(report_json):
            with open(report_json, "r", encoding="utf-8", errors="replace") as fh:
                loaded = json.load(fh)
            report = loaded if isinstance(loaded, dict) else {}
        else:
            report_json = ""
            errors.append("report.json 未生成或不可读")

        with self._lock:
            elapsed = self._elapsed_locked(job)

        summary = None
        if report:
            try:
                summary = self._build_summary(report, job, elapsed)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"summary: {type(exc).__name__}: {exc}")

        report_html = os.path.join(job.job_dir, "report.html")
        html_ok = False
        if report:
            html_ok = self._write_html(report, report_json, report_html, errors)
        if not html_ok and os.path.isfile(report_html) and \
                os.path.getsize(report_html) > 0:
            html_ok = True
        artifacts = self._collect_artifacts(job.job_dir)

        result = {
            "summary": summary,
            "report_json": os.path.abspath(report_json) if report_json else None,
            "report_html": os.path.abspath(report_html) if html_ok else None,
            "artifacts": artifacts,
        }
        with self._lock:
            job.result = result
            if errors:
                job.worker_error = "; ".join(errors)
                job.error = job.worker_error

    def _write_html(self, report: Dict[str, Any], report_json: str,
                    html_path: str, errors: List[str]) -> bool:
        try:
            try:
                from ..htmlreport import write_html  # type: ignore
            except ImportError:  # pragma: no cover - importlib/odd loaders
                from revdec.htmlreport import write_html  # type: ignore

            write_html(report, html_path)
            if os.path.isfile(html_path) and os.path.getsize(html_path) > 0:
                return True
            errors.append("htmlreport.write_html produced no output")
        except Exception as exc:  # noqa: BLE001 - fall back to CLI renderer
            errors.append(f"write_html: {type(exc).__name__}: {exc}")
        if not report_json:
            return False
        cmd = list(self.cli_cmd) + [
            "report", report_json, "--format", "html", "-o", html_path,
        ]
        try:
            proc = subprocess.run(
                cmd, cwd=self.root_dir, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, timeout=180,
                start_new_session=True, env=self._env(),
            )
            if proc.returncode == 0 and os.path.isfile(html_path) and \
                    os.path.getsize(html_path) > 0:
                return True
            tail = (proc.stdout or "").strip().splitlines()[-3:]
            errors.append("report cli fallback failed: " + " | ".join(tail))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"report cli fallback: {type(exc).__name__}: {exc}")
        return False

    @staticmethod
    def _build_summary(report: Dict[str, Any], job: "_Job",
                       elapsed: float) -> Dict[str, Any]:
        tool_results = report.get("tool_results")
        tr = tool_results if isinstance(tool_results, dict) else {}

        risk_raw = tr.get("risk")
        risk_raw = risk_raw if isinstance(risk_raw, dict) else {}
        loadfix_raw = tr.get("loadfix")
        loadfix_raw = loadfix_raw if isinstance(loadfix_raw, dict) else {}
        unpack_raw = tr.get("unpack_force")
        if not isinstance(unpack_raw, dict):
            unpack_raw = tr.get("unpack")
        unpack_raw = unpack_raw if isinstance(unpack_raw, dict) else {}
        vm_raw = tr.get("vm_shell")
        vm_raw = vm_raw if isinstance(vm_raw, dict) else {}

        packaged = _list(report.get("packed"))
        protections: List[str] = []
        for item in _list(vm_raw.get("protections")):
            if isinstance(item, dict):
                product = _text(item.get("product"))
            else:
                product = _text(item)
            if product and product not in protections:
                protections.append(product)

        unpacked_path = _text(unpack_raw.get("unpacked_path"))
        if not unpacked_path:
            for art in _list(report.get("artifacts")):
                if isinstance(art, dict) and \
                        _text(art.get("kind")) == "unpacked":
                    unpacked_path = _text(art.get("path"))
                    if unpacked_path:
                        break
        unpacked_path = _abs(unpacked_path, job.job_dir)

        oep = _text(unpack_raw.get("oep"))
        unpacked = bool(unpack_raw.get("unpacked_path")) or \
            bool(unpack_raw.get("ok")) or bool(unpacked_path)
        stop_reason = _text(unpack_raw.get("stop_reason"))
        insns = _int(unpack_raw.get("insns"))

        return {
            "path": _text(report.get("path")) or job.target,
            "format": _text(report.get("format")),
            "subformat": _text(report.get("subformat")),
            "arch": _text(report.get("arch")),
            "bits": _int(report.get("bits")),
            "size": _int(report.get("size")),
            "sha256": _text(report.get("sha256")),
            "functions": len(_list(report.get("functions"))),
            "imports": len(_list(report.get("imports"))),
            "exports": len(_list(report.get("exports"))),
            "strings": len(_list(report.get("strings"))),
            "children": len(_list(report.get("children"))),
            "risk": {
                "score": _int(risk_raw.get("score")),
                "band": _text(risk_raw.get("band")),
            },
            "loadfix": {
                "load_score": _int(loadfix_raw.get("load_score")),
                "partial": bool(loadfix_raw.get("partial")),
            },
            "unpack": {
                "packed": bool(packaged) or bool(unpacked),
                "oep": oep,
                "stop_reason": stop_reason,
                "insns": insns,
                "unpacked_path": unpacked_path,
            },
            "vm_shell": {"protections": protections},
            "elapsed": round(_num(report.get("elapsed"), elapsed), 3),
            "errors_count": len(_list(report.get("errors"))),
        }

    @staticmethod
    def _collect_artifacts(job_dir: str) -> List[str]:
        root = os.path.join(job_dir, "artifacts")
        found: List[str] = []
        if not os.path.isdir(root):
            return found
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames.sort()
            for name in sorted(filenames):
                path = os.path.abspath(os.path.join(dirpath, name))
                found.append(path)
                if len(found) >= MAX_ARTIFACTS:
                    return found
        return found


def _copy_result(result: Dict[str, Any]) -> Dict[str, Any]:
    """Deep-enough copy so callers cannot mutate manager state."""
    if not result:
        return _empty_result()
    summary = result.get("summary")
    summary_copy = json.loads(json.dumps(summary)) if summary is not None else None
    return {
        "summary": summary_copy,
        "report_json": result.get("report_json"),
        "report_html": result.get("report_html"),
        "artifacts": list(result.get("artifacts") or []),
    }
