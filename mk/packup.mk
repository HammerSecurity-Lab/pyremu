# packup.mk — 源码分发包.

# 项目打包
pkg-up: __pyenv-check
	uv run python -m build --sdist --sdist-extract-dir pyremu
phony += pkg-up
