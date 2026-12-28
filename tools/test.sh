#!/usr/bin/env bash
# SPDX-LICENSE-IDENTIFIER: MIT
# 执行测试.
#
# 用法:
#   test.sh [pytest 参数...]  用 pytest 运行测试套件.
#   test.sh --full            构建测试固件并执行 make test.

set -euo pipefail

repo_dir=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo_dir"

if [ "${1:-}" = "--full" ]; then
	[ "$#" -eq 1 ] || {
		echo "用法: $0 [--full] [pytest 参数...]" >&2
		exit 2
	}
	echo "==> make test ..."
	if ! make test; then
		echo "" >&2
		echo "test.sh: make test failed." >&2
		exit 1
	fi
	exit 0
fi

exec env PYTHON_GIL=0 PYTHONUNBUFFERED=1 \
	uv run pytest --tb=short -q "$@"
