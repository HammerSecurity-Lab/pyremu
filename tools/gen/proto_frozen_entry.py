# SPDX-LICENSE-IDENTIFIER: MIT
"""冻结协议测试可执行文件的统一入口.

PyInstaller 打包后 ``sys.executable`` 指向本可执行文件, 端点启动器以
``sys.executable -u -m bsp.trig_proto.launch`` 启动子进程, 此处按 ``-m``
参数分派到对应的 Python 入口.
"""

from __future__ import annotations

import multiprocessing
import sys

from bsp.trig_proto import launch as launch_entry
from bsp.trig_proto.report import cli as report_cli
from bsp.trig_proto.run_test import cli as run_cli

_HANDLERS = {
    "bsp.trig_proto.launch": launch_entry.main,
    "bsp.trig_proto.report": report_cli.main,
    "bsp.trig_proto.run_test": run_cli.main,
}


def _split_module(argv: list[str]) -> tuple[str, list[str]]:
    """从 ``python -u -m <module>`` 形式的参数中取出模块名与剩余参数."""
    for index, arg in enumerate(argv):
        if arg == "-m" and index + 1 < len(argv):
            return argv[index + 1], argv[index + 2 :]
        if arg in ("-u", "-P", "-B", "-E", "-s"):
            continue
        break
    return "bsp.trig_proto.run_test", argv


def main() -> int:
    multiprocessing.freeze_support()
    module, args = _split_module(sys.argv[1:])
    handler = _HANDLERS.get(module, run_cli.main)
    if module == "bsp.trig_proto.launch":
        sys.argv = [sys.argv[0], *args]
        return handler()
    return handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
