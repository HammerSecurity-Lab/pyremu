#!/bin/sh
# 提交前检查与格式化.
#
# 绑定: 在仓库根目录执行下列指令:
# 	ln -sf ../../tools/hooks/git-pre-commit.sh .git/hooks/pre-commit
#
# 暂存文件由 tools/lint/py.sh、tools/lint/rs.sh 与 tools/lint/c.sh 检查并
# 格式化, 检查通过后由 tools/test.sh --full 执行 make test.
# 任一命令失败时以 1 退出, 提交不进行.

cd "$(git rev-parse --show-toplevel)" || exit 1

for lint_script in tools/lint/py.sh tools/lint/rs.sh tools/lint/c.sh; do
	if ! "$lint_script" --staged; then
		exit 1
	fi
done

if ! tools/test.sh --full; then
	exit 1
fi
echo "==> pre-commit OK"
