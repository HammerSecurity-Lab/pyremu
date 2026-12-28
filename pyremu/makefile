CONFIG_GEN = configs_gen.py
ROOT_DIR := $(abspath ..)

$(CONFIG_GEN): $(wildcard ../mk/*.mk) FORCE
	@PYTHONPATH=$(ROOT_DIR) uv run --quiet python ../tools/gen/render_configs.py

FORCE:
.PHONY: FORCE
