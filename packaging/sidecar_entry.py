"""桌面版 sidecar：启动本地 GUI 服务（由 Tauri 壳拉起）。"""
import os
import sys


def main() -> int:
    port = int(os.environ.get("REVDEC_GUI_PORT", "18765"))
    workspace = os.environ.get("REVDEC_WORKSPACE", "")
    if workspace:
        os.makedirs(workspace, exist_ok=True)
        os.chdir(workspace)
    from revdec.gui.server import serve
    serve(port=port, open_browser=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
