"""revdec graphical user interface (local web app).

The GUI is a small stdlib-only HTTP server (:mod:`revdec.gui.server`) that
serves a single-page frontend from ``revdec/gui/static`` and wraps the job
engine (:mod:`revdec.gui.jobs`) plus macOS native dialogs.

Public entry points::

    from revdec.gui.server import serve, run

    serve(port=8765, open_browser=True)      # blocking; Ctrl-C to stop
    run(["--port", "8765", "--no-browser"])  # CLI args -> process exit code
"""

from __future__ import annotations

__all__ = ["serve", "run"]


def serve(*args, **kwargs):
    """Run the local GUI server (blocking).  See :func:`revdec.gui.server.serve`."""
    from .server import serve as _serve

    return _serve(*args, **kwargs)


def run(*args, **kwargs):
    """``revdec gui`` entry point returning a process exit code."""
    from .server import run as _run

    return _run(*args, **kwargs)
