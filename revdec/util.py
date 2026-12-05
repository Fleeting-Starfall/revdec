"""Small shared helpers (no third-party deps)."""
from __future__ import annotations

import json
import math
import os
import shutil
import subprocess
import sys
import time
import traceback
from collections import Counter
from typing import Any, Dict, Iterable, List, Optional


def entropy(data: bytes) -> float:
    """Shannon entropy in bits/byte (0..8)."""
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def file_entropy(path: str, offset: int = 0, size: int = 0) -> float:
    try:
        with open(path, "rb") as fh:
            fh.seek(offset)
            return entropy(fh.read(size) if size else fh.read()[: 8 << 20])
    except OSError:
        return 0.0


def sha256_file(path: str) -> str:
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(argv: List[str], timeout: float = 120.0, cwd: Optional[str] = None,
            env: Optional[Dict[str, str]] = None, stdin_data: Optional[bytes] = None,
            check: bool = False) -> subprocess.CompletedProcess:
    """Run a command, never raising on non-zero exit (returncode is in result)."""
    full_env = dict(os.environ)
    if env:
        full_env.update(env)
    try:
        return subprocess.run(
            argv, cwd=cwd, env=full_env, input=stdin_data,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=timeout, check=check,
        )
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout or b""
        err = (exc.stderr or b"") + b"\n[revdec] timeout after %.0fs" % timeout
        return subprocess.CompletedProcess(argv, 124, out, err)
    except FileNotFoundError as exc:
        return subprocess.CompletedProcess(argv, 127, b"", str(exc).encode())


def decode(data: bytes) -> str:
    if not data:
        return ""
    return data.decode("utf-8", "replace")


def which(*names: str) -> Optional[str]:
    for name in names:
        p = shutil.which(name)
        if p:
            return p
    return None


def truncate(text: str, limit: int = 20000) -> str:
    if text is None:
        return ""
    text = str(text)
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n... [truncated {len(text) - limit} chars]"


def safe_name(name: str, maxlen: int = 80) -> str:
    keep = "".join(c if c.isalnum() or c in "._-" else "_" for c in name)
    keep = keep.strip("._") or "unnamed"
    return keep[:maxlen]


def human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024.0
    return f"{n:.1f}TB"


def write_json(path: str, obj: Any) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, ensure_ascii=False, default=str)


def load_json(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def read_jsonl_lines(text: str) -> List[Dict[str, Any]]:
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def try_json(text: str) -> Any:
    """Parse JSON text that may have log noise around the real object."""
    text = (text or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        pass
    # find outermost {...} or [...]
    for start_ch, end_ch in (("{", "}"), ("[", "]")):
        start = text.find(start_ch)
        end = text.rfind(end_ch)
        if start != -1 and end > start:
            try:
                return json.loads(text[start:end + 1])
            except ValueError:
                continue
    return None


def iter_files(root: str) -> Iterable[str]:
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            yield os.path.join(dirpath, name)


def error_text(exc: BaseException, backend: str = "") -> str:
    tb = traceback.format_exc(limit=3)
    return truncate(tb, 3000)


class Timer:
    def __init__(self) -> None:
        self.t0 = time.time()

    def done(self) -> float:
        return time.time() - self.t0

    @property
    def elapsed(self) -> float:
        return time.time() - self.t0
