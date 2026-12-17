# check-dep.mk — 构建前的依赖检查与生成物刷新.

ifeq ($(OS),Windows_NT)
	uv_check := $(shell where uv 2>nul)
	py_check  := $(shell dir .venv 2>nul)
	activate  := .venv/Scripts/activate
else
	uv_check := $(shell command -v uv 2>/dev/null)
	py_check  := $(shell ls .venv/pyvenv.cfg 2>/dev/null)
	activate  := . $(or $(shell echo $$VIRTUAL_ENV),.venv/bin/activate)
endif

__uv-check:
ifndef uv_check
	$(error can not find uv, \
	which could be installed by: \
	curl -LsSf https://astral.sh/uv/install.sh | sh)
endif
phony += __uv-check

__pyenv-check: __uv-check
ifndef py_check
	@uv venv --quiet && uv sync --quiet
else
	@uv sync --quiet
endif
phony += __pyenv-check

# 刷新 pyremu/configs_gen.py.
__configs-gen:
	@$(MAKE) -C pyremu
phony += __configs-gen
FORCE:
phony += FORCE

# 依赖固件产物的规则以本目标为首个前提: 源码目录缺失或缺少任一组件时报告原因并终止.
# 各项取值在命令执行时展开, 故 bsp_dir 等变量的定义顺序不影响检查结果.
fw-src-check:
	$(if $(wildcard $(FW_SRC_DIR)),,$(error 固件源码目录 "$(FW_SRC_DIR)" 不存在, 以 FW_SRC_DIR=<目录> 指定))
	$(if $(fw_src_missing),$(error 固件源码目录 "$(FW_SRC_DIR)" 缺少编译组件: $(fw_src_missing_name)))
	@:
phony += fw-src-check

