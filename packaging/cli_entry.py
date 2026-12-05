"""桌面版分析引擎入口（PyInstaller 打包为独立可执行文件）。"""
import sys


def main() -> int:
    from revdec.cli import main as cli_main
    return cli_main() or 0


if __name__ == "__main__":
    sys.exit(main())
