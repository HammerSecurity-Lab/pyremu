# SPDX-LICENSE-IDENTIFIER: MIT
"""PyInstaller 运行前钩子: 固定协议测试可执行文件的运行环境."""

import os

os.environ.clear()
os.environ.update(
    {
        "PATH": (
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        ),
        "LANG": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHON_GIL": "0",
        "PYTHONHASHSEED": "0",
        "PYTHONUNBUFFERED": "1",
    }
)
