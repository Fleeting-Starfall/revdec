"""Local web server for the revdec GUI.

Standard-library-only HTTP wrapper around the GUI backend:

* serves the single-page frontend from ``revdec/gui/static``
* exposes a JSON API for macOS native file dialogs, file uploads, job
  creation/status/cancel, report downloads and ``open <path>``
* delegates *all* job execution to :class:`revdec.gui.jobs.JobManager`
  (imported lazily so the server starts even if the job engine is missing;
  in that case job endpoints answer ``503`` with a clear message)

Security notes: the socket binds ``127.0.0.1`` only, URL path parameters are
rejected when they contain ``..``, uploaded filenames are sanitised and static
file serving is confined to the static directory.  Every response is JSON
except static assets and downloaded reports.
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import os
import platform
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

from .. import __version__

# --------------------------------------------------------------------------- #
# Paths / limits
# --------------------------------------------------------------------------- #
PACKAGE_DIR = os.path.dirname(os.path.abspath(__file__))
# 桌面打包时包目录位于只读资源区，工作区（任务/上传/报告）用环境变量指向可写目录
WORKSPACE = (os.environ.get("REVDEC_WORKSPACE")
             or os.path.dirname(os.path.dirname(PACKAGE_DIR)))  # <workspace>/revdec/gui -> <workspace>
STATIC_DIR = os.path.join(PACKAGE_DIR, "static")
OUT_DIR = os.path.join(WORKSPACE, "out")
UPLOAD_DIR = os.path.join(OUT_DIR, "gui-uploads")
JOBS_DIR = os.path.join(OUT_DIR, "gui-jobs")

HOST = "127.0.0.1"
DEFAULT_PORT = 8765
MAX_UPLOAD_BYTES = 512 * 1024 * 1024        # 512 MB
MAX_JSON_BYTES = 1024 * 1024               # 1 MB
MAX_FORM_OVERHEAD = 64 * 1024              # multipart framing slack
OSASCRIPT_TIMEOUT = 120.0
OPEN_TIMEOUT = 30.0
MAX_CONCURRENT_JOBS = 2
READ_CHUNK = 1024 * 1024
SPOOL_MEMORY = 8 * 1024 * 1024

EXECUTION_CANCELLED_CODES = ("(-128)",)

# --------------------------------------------------------------------------- #
# Module state (guarded by _STATE_LOCK)
# --------------------------------------------------------------------------- #
_STATE_LOCK = threading.RLock()
_LOG_LOCK = threading.Lock()
_JOB_MANAGER: Any = None
_TOOL_STATUS: Optional[Dict[str, str]] = None


# --------------------------------------------------------------------------- #
# Errors / logging / small helpers
# --------------------------------------------------------------------------- #
class _ApiError(Exception):
    """An error that maps directly onto an HTTP JSON error response."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = int(status)
        self.message = str(message)


def _log(message: str) -> None:
    """Print a one-line log record to stdout (thread safe)."""
    stamp = time.strftime("%H:%M:%S")
    with _LOG_LOCK:
        try:
            print(f"[gui {stamp}] {message}", flush=True)
        except Exception:
            pass


def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on", "y")
    return bool(value)


def _json_dumps(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")


def _venv_python() -> str:
    candidate = os.path.join(WORKSPACE, ".venv", "bin", "python")
    return candidate if os.path.isfile(candidate) else sys.executable


def _ensure_dirs() -> None:
    for path in (OUT_DIR, UPLOAD_DIR, JOBS_DIR):
        try:
            os.makedirs(path, exist_ok=True)
        except OSError as exc:
            _log(f"无法创建目录 {path}: {exc}")


# --------------------------------------------------------------------------- #
# Toolchain availability (for /api/health)
# --------------------------------------------------------------------------- #
def _build_tool_status() -> Dict[str, str]:
    try:
        from ..tools import Toolchain

        tc = Toolchain(WORKSPACE)
        status: Dict[str, str] = {}
        for name, info in tc.status().items():
            status[str(name)] = "yes" if info.get("available") == "yes" else "no"
        return status
    except Exception as exc:  # pragma: no cover - defensive
        _log(f"工具链探测失败: {type(exc).__name__}: {exc}")
        return {}


def _tool_status_nonblocking() -> Dict[str, str]:
    """健康检查不阻塞：有缓存用缓存，否则触发后台预热并返回空。"""
    global _TOOL_STATUS
    with _STATE_LOCK:
        if _TOOL_STATUS is not None:
            return dict(_TOOL_STATUS)
    threading.Thread(target=_tool_status, name="tool-probe", daemon=True).start()
    return {}


def _tool_status() -> Dict[str, str]:
    global _TOOL_STATUS
    with _STATE_LOCK:
        if _TOOL_STATUS is not None:
            return dict(_TOOL_STATUS)
        status = _build_tool_status()
        with _STATE_LOCK:
            if _TOOL_STATUS is None:
                _TOOL_STATUS = status
            return dict(_TOOL_STATUS)


# --------------------------------------------------------------------------- #
# Job engine (lazy import of revdec.gui.jobs)
# --------------------------------------------------------------------------- #
def _cli_cmd() -> List[str]:
    """分析引擎命令：桌面版由 REVDEC_CLI_CMD 指定打包后的可执行文件。"""
    raw = os.environ.get("REVDEC_CLI_CMD", "").strip()
    if raw:
        try:
            parts = json.loads(raw)
            if isinstance(parts, list) and parts:
                return [str(part) for part in parts]
        except ValueError:
            pass
    return [_venv_python(), "-m", "revdec"]


def _get_job_manager() -> Any:
    global _JOB_MANAGER
    with _STATE_LOCK:
        if _JOB_MANAGER is not None:
            return _JOB_MANAGER
        try:
            from .jobs import JobManager  # type: ignore
        except ModuleNotFoundError as exc:
            raise _ApiError(
                503,
                "任务引擎不可用（revdec/gui/jobs.py 尚未就绪）: "
                f"{type(exc).__name__}: {exc}",
            )
        except ImportError as exc:
            raise _ApiError(
                503,
                f"任务引擎加载失败（revdec/gui/jobs.py 导入错误）: "
                f"{type(exc).__name__}: {exc}",
            )
        try:
            manager = JobManager(
                WORKSPACE,
                _cli_cmd(),
                max_concurrent=MAX_CONCURRENT_JOBS,
            )
        except Exception as exc:
            raise _ApiError(
                500, f"任务引擎初始化失败: {type(exc).__name__}: {exc}"
            )
        _JOB_MANAGER = manager
        _log(f"任务引擎已初始化（max_concurrent={MAX_CONCURRENT_JOBS}）")
        return _JOB_MANAGER


# --------------------------------------------------------------------------- #
# macOS native dialogs
# --------------------------------------------------------------------------- #
def _run_native_dialog(script: str) -> Dict[str, Any]:
    """Run an AppleScript dialog and normalise the result to the API shape."""
    try:
        proc = subprocess.run(
            ["osascript", "-e", script],
            capture_output=True,
            text=True,
            timeout=OSASCRIPT_TIMEOUT,
        )
    except FileNotFoundError:
        return {"error": "未找到 osascript：原生文件对话框仅在 macOS 上可用"}
    except subprocess.TimeoutExpired:
        return {"error": f"对话框等待超时（{int(OSASCRIPT_TIMEOUT)} 秒）"}
    except OSError as exc:
        return {"error": f"无法启动 osascript: {exc}"}

    if proc.returncode == 0:
        path = (proc.stdout or "").strip()
        if not path:
            return {"error": "对话框未返回路径"}
        return {"path": path}

    stderr = proc.stderr or ""
    stdout = proc.stdout or ""
    text = f"{stderr}\n{stdout}".strip()
    lowered = text.lower()
    if (
        any(code in text for code in EXECUTION_CANCELLED_CODES)
        or "user canceled" in lowered
        or "user cancelled" in lowered
        or "cancel" in lowered
        or "取消" in text
    ):
        return {"cancelled": True}
    return {"error": text or f"osascript 退出码 {proc.returncode}"}


# --------------------------------------------------------------------------- #
# Upload helpers (hand-written multipart/form-data parser, no 3rd-party libs)
# --------------------------------------------------------------------------- #
def _multipart_boundary(content_type: str) -> bytes:
    match = re.search(r'boundary\s*=\s*"([^"]+)"', content_type, re.I)
    if not match:
        match = re.search(r"boundary\s*=\s*([^;\s]+)", content_type, re.I)
    if not match:
        return b""
    value = match.group(1).strip()
    try:
        return value.encode("latin-1", "replace")
    except Exception:  # pragma: no cover - defensive
        return b""


def _fix_mojibake(text: str) -> str:
    """http.server decodes headers as latin-1; recover UTF-8 filenames."""
    try:
        raw = text.encode("latin-1")
    except UnicodeEncodeError:
        return text
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return text


def _filename_from_disposition(disposition: str) -> str:
    filename = ""
    # RFC 5987: filename*=UTF-8''percent-encoded
    match = re.search(r"filename\*\s*=\s*([^;\r\n]+)", disposition, re.I)
    if match:
        value = match.group(1).strip().strip('"')
        parts = value.split("'", 2)
        if len(parts) == 3:
            charset = parts[0] or "utf-8"
            try:
                filename = urllib.parse.unquote(
                    parts[2], encoding=charset, errors="replace"
                )
            except Exception:
                filename = urllib.parse.unquote(parts[2])
        else:
            filename = value
    if not filename:
        match = re.search(r'filename\s*=\s*"([^"]*)"', disposition, re.I)
        if match:
            filename = _fix_mojibake(match.group(1))
        else:
            match = re.search(r"filename\s*=\s*([^;\r\n]+)", disposition, re.I)
            if match:
                filename = _fix_mojibake(match.group(1).strip().strip('"'))
    return filename


def _sanitize_filename(name: str) -> str:
    """Keep the base name only, drop control/path characters, cap the length."""
    name = (name or "").replace("\\", "/").split("/")[-1]
    name = name.replace("\x00", "")
    name = re.sub(r'[\x00-\x1f\x7f<>:"/\\|?*]', "_", name)
    name = name.strip().strip(".")
    if not name:
        name = "upload.bin"
    if len(name) > 180:
        stem, ext = os.path.splitext(name)
        ext = ext[:20]
        keep = max(1, 180 - len(ext))
        name = stem[:keep] + ext
    return name


def _locate_file_part(
    spool: Any, boundary: bytes
) -> Tuple[str, int, int]:
    """Parse a single-file multipart body stored in *spool*.

    Returns ``(filename, data_start, data_end)`` (absolute offsets into spool).
    """
    delimiter = b"--" + boundary
    header = spool.read(64 * 1024)
    if not header.startswith(delimiter):
        raise _ApiError(400, "multipart 数据格式错误：缺少起始边界")
    sep = header.find(b"\r\n\r\n")
    if sep < 0:
        extra = spool.read(64 * 1024)
        header += extra
        sep = header.find(b"\r\n\r\n")
    if sep < 0:
        raise _ApiError(400, "multipart 头部过长或格式错误")
    header_block = header[:sep].decode("utf-8", "replace")
    lines = header_block.split("\r\n")
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
    disposition = headers.get("content-disposition", "")
    filename = _filename_from_disposition(disposition)
    if not filename:
        raise _ApiError(400, "缺少文件字段（字段名应为 file 且带 filename）")

    data_start = sep + 4
    search = b"\r\n--" + boundary
    keep = max(1, len(search) - 1)
    spool.seek(data_start)
    pos = data_start
    buf = b""
    data_end: Optional[int] = None
    while True:
        chunk = spool.read(READ_CHUNK)
        if not chunk:
            break
        buf += chunk
        idx = buf.find(search)
        if idx >= 0:
            data_end = pos + idx
            break
        if len(buf) > keep:
            pos += len(buf) - keep
            buf = buf[-keep:]
    if data_end is None:
        raise _ApiError(400, "multipart 数据缺少结束边界")
    if data_end < data_start:
        raise _ApiError(400, "multipart 数据为空")
    return filename, data_start, data_end


# --------------------------------------------------------------------------- #
# Content types
# --------------------------------------------------------------------------- #
_CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".htm": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".map": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".ico": "image/x-icon",
    ".woff": "font/woff",
    ".woff2": "font/woff2",
    ".ttf": "font/ttf",
    ".txt": "text/plain; charset=utf-8",
    ".md": "text/markdown; charset=utf-8",
    ".wasm": "application/wasm",
}


def _content_type(path: str, default: str = "application/octet-stream") -> str:
    ext = os.path.splitext(path)[1].lower()
    if ext in _CONTENT_TYPES:
        return _CONTENT_TYPES[ext]
    guessed, _encoding = mimetypes.guess_type(path)
    return guessed or default


# --------------------------------------------------------------------------- #
# HTTP handler
# --------------------------------------------------------------------------- #
class GuiRequestHandler(BaseHTTPRequestHandler):
    """Routes the GUI JSON API and static assets."""

    server_version = "revdec-gui/" + __version__
    protocol_version = "HTTP/1.1"
    timeout = 600  # generous socket timeout for big uploads

    # -- logging: we log ourselves with timing/status ----------------------
    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: D401
        pass

    def log_error(self, fmt: str, *args: Any) -> None:
        pass

    # -- entry points ------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802 (http.server naming)
        self._handle("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._handle("POST")

    def do_HEAD(self) -> None:  # noqa: N802
        self._send_json({"error": "不支持的请求方法: HEAD"}, 405)

    def _handle(self, method: str) -> None:
        started = time.time()
        status = 500
        try:
            status = self._dispatch(method)
        except _ApiError as exc:
            status = exc.status
            try:
                self._send_json({"error": exc.message}, status)
            except Exception:
                pass
        except (BrokenPipeError, ConnectionResetError):
            status = 499
        except Exception as exc:  # pragma: no cover - last-resort guard
            status = 500
            detail = f"{type(exc).__name__}: {exc}"
            try:
                traceback.print_exc()
            except Exception:
                pass
            _log(f"内部错误 {method} {self.path}: {detail}")
            try:
                self._send_json(
                    {"error": "服务器内部错误", "detail": detail}, 500
                )
            except Exception:
                pass
        finally:
            elapsed_ms = (time.time() - started) * 1000.0
            _log(f"{method} {self.path} -> {status} ({elapsed_ms:.0f} ms)")

    # -- routing -----------------------------------------------------------
    def _dispatch(self, method: str) -> int:
        split = urllib.parse.urlsplit(self.path)
        try:
            decoded = urllib.parse.unquote(split.path or "/")
        except Exception:
            raise _ApiError(400, "非法 URL 路径")
        if "\x00" in decoded:
            raise _ApiError(400, "非法 URL 路径")
        segments = [part for part in decoded.split("/") if part]
        for part in segments:
            if part == "..":
                raise _ApiError(400, "非法路径：不允许 '..'")
        if method == "GET":
            return self._route_get(segments)
        return self._route_post(segments)

    # -- GET routes --------------------------------------------------------
    def _route_get(self, segments: List[str]) -> int:
        if not segments:
            index = os.path.join(STATIC_DIR, "index.html")
            if not os.path.isfile(index):
                return self._send_json(
                    {
                        "error": "图形界面尚未安装：缺少静态入口页面",
                        "detail": "revdec/gui/static/index.html 不存在",
                        "expected": index,
                    },
                    503,
                )
            return self._send_file(index, _content_type(index))

        if segments == ["api", "health"]:
            return self._send_json(_health_payload())

        if segments and segments[0] == "static":
            return self._serve_static(segments[1:])

        if segments[0] == "api" and len(segments) >= 2 and segments[1] == "jobs":
            if len(segments) == 3:
                return self._serve_job_status(segments[2])
            if len(segments) == 4 and segments[3] in ("report.html", "report.json"):
                return self._serve_job_report(segments[2], segments[3])
            raise _ApiError(404, "未知的 jobs 接口")

        raise _ApiError(404, f"未知接口: GET {self.path}")

    # -- POST routes -------------------------------------------------------
    def _route_post(self, segments: List[str]) -> int:
        if segments == ["api", "choose-file"]:
            script = 'POSIX path of (choose file with prompt "选择要分析的文件")'
            return self._send_json(_run_native_dialog(script))
        if segments == ["api", "choose-dir"]:
            script = 'POSIX path of (choose folder with prompt "选择目录")'
            return self._send_json(_run_native_dialog(script))
        if segments == ["api", "upload"]:
            return self._serve_upload()
        if segments == ["api", "jobs"]:
            return self._serve_job_create()
        if segments == ["api", "open"]:
            return self._serve_open()
        if (
            len(segments) == 4
            and segments[0] == "api"
            and segments[1] == "jobs"
            and segments[3] == "cancel"
        ):
            return self._serve_job_cancel(segments[2])
        raise _ApiError(404, f"未知接口: POST {self.path}")

    # -- static ------------------------------------------------------------
    def _serve_static(self, rel_segments: List[str]) -> int:
        if not rel_segments:
            raise _ApiError(404, "未指定静态文件")
        root = os.path.abspath(STATIC_DIR)
        target = os.path.abspath(os.path.join(root, *rel_segments))
        if target != root and not target.startswith(root + os.sep):
            raise _ApiError(400, "非法静态资源路径")
        if not os.path.isfile(target):
            raise _ApiError(404, f"静态文件不存在: /static/{'/'.join(rel_segments)}")
        return self._send_file(target, _content_type(target))

    # -- jobs --------------------------------------------------------------
    @staticmethod
    def _check_job_id(job_id: str) -> str:
        if not job_id or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", job_id):
            raise _ApiError(400, f"非法任务 ID: {job_id}")
        return job_id

    def _serve_job_status(self, job_id: str) -> int:
        job_id = self._check_job_id(job_id)
        manager = _get_job_manager()
        try:
            job = manager.get(job_id)
        except KeyError:
            raise _ApiError(404, f"任务不存在: {job_id}")
        except Exception as exc:
            raise _ApiError(
                500, f"获取任务状态失败: {type(exc).__name__}: {exc}"
            )
        if not job:
            raise _ApiError(404, f"任务不存在: {job_id}")
        # JobManager.get() reports unknown ids as a failed-shaped dict.
        if isinstance(job, dict) and str(job.get("error") or "").startswith(
            "unknown job id"
        ):
            raise _ApiError(404, f"任务不存在: {job_id}")
        return self._send_json(job)

    def _serve_job_create(self) -> int:
        payload = self._read_json_body()
        target = payload.get("target")
        if not isinstance(target, str) or not target.strip():
            raise _ApiError(400, "缺少 target（要分析的目标路径）")
        target = target.strip()
        profile = payload.get("profile", "balanced")
        if profile in (None, ""):
            profile = "balanced"
        if not isinstance(profile, str) or profile not in ("fast", "balanced", "deep"):
            raise _ApiError(400, "profile 必须是 fast / balanced / deep 之一")
        force = _as_bool(payload.get("force"), False)
        vm_trace = _as_bool(payload.get("vm_trace"), False)
        output_dir = payload.get("output_dir")
        output_dir = output_dir.strip() if isinstance(output_dir, str) else ""
        if output_dir:
            if len(output_dir) > 4096 or "\x00" in output_dir:
                raise _ApiError(400, "output_dir 不合法")
            output_dir = os.path.expanduser(output_dir)
            if not os.path.isabs(output_dir):
                raise _ApiError(400, "output_dir 必须是绝对路径")
            if ".." in output_dir.split(os.sep):
                raise _ApiError(400, "output_dir 不能包含 ..")
            try:
                os.makedirs(output_dir, exist_ok=True)
            except OSError as exc:
                raise _ApiError(400, f"无法创建输出目录: {exc}")
        manager = _get_job_manager()
        try:
            created = manager.create(
                target, profile=profile, force=force, vm_trace=vm_trace,
                job_root=output_dir or "",
            )
        except _ApiError:
            raise
        except Exception as exc:
            raise _ApiError(
                500, f"创建任务失败: {type(exc).__name__}: {exc}"
            )
        if isinstance(created, dict):
            created = created.get("id")
        if not created:
            raise _ApiError(500, "任务引擎未返回任务 ID")
        return self._send_json({"id": str(created)})

    def _serve_job_cancel(self, job_id: str) -> int:
        job_id = self._check_job_id(job_id)
        manager = _get_job_manager()
        try:
            ok = manager.cancel(job_id)
        except Exception as exc:
            raise _ApiError(
                500, f"取消任务失败: {type(exc).__name__}: {exc}"
            )
        return self._send_json({"ok": bool(ok)})

    def _serve_job_report(self, job_id: str, filename: str) -> int:
        job_id = self._check_job_id(job_id)
        root = os.path.abspath(JOBS_DIR)
        target = os.path.abspath(os.path.join(root, job_id, filename))
        if target != root and not target.startswith(root + os.sep):
            raise _ApiError(400, "非法报告路径")
        if not os.path.isfile(target):
            raise _ApiError(404, f"报告文件不存在: {job_id}/{filename}")
        content_type = (
            "text/html; charset=utf-8"
            if filename.endswith(".html")
            else "application/json; charset=utf-8"
        )
        return self._send_file(
            target,
            content_type,
            extra_headers=[
                ("Content-Disposition", f'inline; filename="{job_id}-{filename}"')
            ],
        )

    # -- native / open -----------------------------------------------------
    def _serve_open(self) -> int:
        payload = self._read_json_body()
        path = payload.get("path")
        if not isinstance(path, str) or not path.strip():
            raise _ApiError(400, "缺少 path")
        path = os.path.expanduser(path.strip())
        if "\x00" in path:
            raise _ApiError(400, "非法路径")
        if not os.path.exists(path):
            return self._send_json(
                {"ok": False, "error": f"路径不存在: {path}"}, 200
            )
        try:
            proc = subprocess.run(
                ["open", path], capture_output=True, text=True, timeout=OPEN_TIMEOUT
            )
        except FileNotFoundError:
            return self._send_json(
                {"ok": False, "error": "当前系统不支持 open 命令（仅 macOS）"}, 200
            )
        except subprocess.TimeoutExpired:
            return self._send_json({"ok": False, "error": "open 命令超时"}, 200)
        except OSError as exc:
            return self._send_json(
                {"ok": False, "error": f"无法执行 open: {exc}"}, 200
            )
        if proc.returncode != 0:
            err = ((proc.stderr or "") + (proc.stdout or "")).strip()
            return self._send_json(
                {"ok": False, "error": err or f"open 退出码 {proc.returncode}"},
                200,
            )
        return self._send_json({"ok": True})

    # -- upload ------------------------------------------------------------
    def _serve_upload(self) -> int:
        content_type = self.headers.get("Content-Type", "")
        if not content_type.lower().startswith("multipart/form-data"):
            raise _ApiError(415, "需要 multipart/form-data 请求")
        boundary = _multipart_boundary(content_type)
        if not boundary:
            raise _ApiError(400, "multipart 请求缺少 boundary")
        length = self._content_length()
        if length is None:
            raise _ApiError(411, "上传请求缺少 Content-Length")
        if length > MAX_UPLOAD_BYTES + MAX_FORM_OVERHEAD:
            raise _ApiError(
                413,
                f"文件过大：上限 {MAX_UPLOAD_BYTES // (1024 * 1024)} MB",
            )
        spool = tempfile.SpooledTemporaryFile(max_size=SPOOL_MEMORY, mode="w+b")
        try:
            remaining = length
            while remaining > 0:
                chunk = self.rfile.read(min(READ_CHUNK, remaining))
                if not chunk:
                    raise _ApiError(400, "上传请求体不完整")
                spool.write(chunk)
                remaining -= len(chunk)
            spool.seek(0)
            filename, data_start, data_end = _locate_file_part(spool, boundary)
            size = data_end - data_start
            if size > MAX_UPLOAD_BYTES:
                raise _ApiError(
                    413,
                    f"文件过大：上限 {MAX_UPLOAD_BYTES // (1024 * 1024)} MB",
                )
            safe_name = _sanitize_filename(filename)
            os.makedirs(UPLOAD_DIR, exist_ok=True)
            for _attempt in range(8):
                saved_name = f"{secrets.token_hex(4)}-{safe_name}"
                dest = os.path.join(UPLOAD_DIR, saved_name)
                if not os.path.exists(dest):
                    break
            else:  # pragma: no cover - astronomically unlikely
                raise _ApiError(500, "无法生成唯一的上传文件名")
            written = 0
            spool.seek(data_start)
            with open(dest, "wb") as fh:
                left = size
                while left > 0:
                    buf = spool.read(min(READ_CHUNK, left))
                    if not buf:
                        raise _ApiError(500, "读取上传数据失败")
                    fh.write(buf)
                    written += len(buf)
                    left -= len(buf)
            _log(f"上传文件已保存: {dest} ({written} bytes)")
            return self._send_json({"path": dest, "size": written, "name": safe_name})
        finally:
            try:
                spool.close()
            except Exception:
                pass

    # -- request body helpers ---------------------------------------------
    def _content_length(self) -> Optional[int]:
        raw = self.headers.get("Content-Length")
        if raw is None:
            return None
        try:
            value = int(raw)
        except (TypeError, ValueError):
            raise _ApiError(400, "非法的 Content-Length")
        if value < 0:
            raise _ApiError(400, "非法的 Content-Length")
        return value

    def _read_exact(self, count: int) -> bytes:
        chunks = []
        remaining = count
        while remaining > 0:
            chunk = self.rfile.read(min(READ_CHUNK, remaining))
            if not chunk:
                raise _ApiError(400, "请求体不完整")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _read_json_body(self) -> Dict[str, Any]:
        length = self._content_length()
        if length is None:
            raise _ApiError(411, "请求缺少 Content-Length")
        if length > MAX_JSON_BYTES:
            raise _ApiError(413, "请求体过大")
        if length == 0:
            return {}
        raw = self._read_exact(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise _ApiError(400, "请求体不是合法的 JSON")
        if not isinstance(data, dict):
            raise _ApiError(400, "请求体必须是 JSON 对象")
        return data

    # -- response helpers --------------------------------------------------
    def _send_bytes(
        self,
        body: bytes,
        status: int,
        content_type: str,
        extra_headers: Optional[List[Tuple[str, str]]] = None,
    ) -> int:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for key, value in extra_headers or []:
            self.send_header(key, value)
        self.send_header("Connection", "close")
        self.end_headers()
        if body:
            self.wfile.write(body)
        self.close_connection = True
        return status

    def _send_json(self, payload: Any, status: int = 200) -> int:
        return self._send_bytes(
            _json_dumps(payload), status, "application/json; charset=utf-8"
        )

    def _send_file(
        self,
        path: str,
        content_type: str,
        extra_headers: Optional[List[Tuple[str, str]]] = None,
    ) -> int:
        try:
            with open(path, "rb") as fh:
                body = fh.read()
        except OSError as exc:
            raise _ApiError(500, f"读取文件失败: {exc}")
        return self._send_bytes(body, 200, content_type, extra_headers)


# --------------------------------------------------------------------------- #
# Health payload
# --------------------------------------------------------------------------- #
def _health_payload() -> Dict[str, Any]:
    manager_ready = _JOB_MANAGER is not None
    return {
        "ok": True,
        "version": __version__,
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "tools": _tool_status_nonblocking(),
        "workspace": WORKSPACE,
        "jobs_ready": manager_ready,
        "limits": {
            "max_upload_bytes": MAX_UPLOAD_BYTES,
            "max_concurrent_jobs": MAX_CONCURRENT_JOBS,
        },
    }


# --------------------------------------------------------------------------- #
# Server lifecycle
# --------------------------------------------------------------------------- #
class _GuiHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _warm_up() -> None:
    """Populate slow caches (tools, job engine) in the background."""

    def _warm() -> None:
        try:
            _tool_status()
            _log("工具链探测完成")
        except Exception as exc:
            _log(f"工具链预热失败: {type(exc).__name__}: {exc}")
        try:
            _get_job_manager()
        except _ApiError as exc:
            _log(f"任务引擎预热: {exc.message}")
        except Exception as exc:
            _log(f"任务引擎预热失败: {type(exc).__name__}: {exc}")

    threading.Thread(target=_warm, name="gui-warmup", daemon=True).start()


def serve(port: int = DEFAULT_PORT, open_browser: bool = True) -> None:
    """Start the blocking local GUI HTTP server.

    The socket binds ``127.0.0.1`` only.  When *open_browser* is true the
    default browser is opened at ``http://127.0.0.1:<port>/`` shortly after
    the server starts listening.  Stop with ``Ctrl-C``.
    """
    _ensure_dirs()
    httpd = _GuiHTTPServer((HOST, int(port)), GuiRequestHandler)
    actual_port = int(httpd.server_address[1])
    url = f"http://{HOST}:{actual_port}/"
    _log("=" * 62)
    _log(f"revdec GUI 已启动: {url}")
    _log(f"workspace: {WORKSPACE}")
    _log(f"static   : {STATIC_DIR}")
    _log(f"产物目录 : {JOBS_DIR}")
    _log("按 Ctrl-C 停止服务")
    _log("=" * 62)

    _warm_up()

    if open_browser:
        def _open() -> None:
            time.sleep(0.4)
            try:
                opened = webbrowser.open(url)
                _log(f"已请求打开浏览器: {url} (ok={opened})")
            except Exception as exc:  # pragma: no cover - browser specific
                _log(f"无法自动打开浏览器: {type(exc).__name__}: {exc}")

        threading.Thread(target=_open, name="gui-open-browser", daemon=True).start()

    try:
        httpd.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        _log("收到中断信号，正在停止 GUI 服务…")
    finally:
        with _STATE_LOCK:
            manager = _JOB_MANAGER
        if manager is not None:
            try:
                manager.cleanup()
                _log("任务引擎已清理")
            except Exception as exc:  # pragma: no cover - defensive
                _log(f"清理任务引擎失败: {type(exc).__name__}: {exc}")
        try:
            httpd.server_close()
        except Exception:
            pass
        _log("revdec GUI 服务已停止")


def run(argv: Optional[List[str]] = None) -> int:
    """``revdec gui`` entry point: parse args, serve, return an exit code."""
    parser = argparse.ArgumentParser(
        prog="revdec gui", description="启动 revdec 本地网页图形界面"
    )
    parser.add_argument(
        "--port", type=int, default=DEFAULT_PORT, help=f"监听端口（默认 {DEFAULT_PORT}）"
    )
    parser.add_argument(
        "--no-browser", action="store_true", help="启动后不要自动打开浏览器"
    )
    args = parser.parse_args(argv)
    port = int(args.port)
    if not 0 <= port <= 65535:
        print(f"端口不合法: {port}", file=sys.stderr, flush=True)
        return 2
    try:
        serve(port=port, open_browser=not args.no_browser)
    except OSError as exc:
        print(f"无法在 {HOST}:{port} 启动 GUI 服务: {exc}", file=sys.stderr, flush=True)
        return 1
    return 0
