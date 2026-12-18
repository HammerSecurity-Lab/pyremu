# test.mk — 测试构建与用例运行.

########## 测试
# 限制: 4 GiB 虚拟内存.
test-build: build-native
	$(MAKE) -C tests all
	@$(MAKE) --no-print-directory sym-export
phony += test-build

test: __pyenv-check test-build
	$(MAKE) -C bsp/sittim test
	ulimit -v 4194304 && PYTHONUNBUFFERED=1 PYTHON_GIL=0 PYTEST_ADDOPTS="-n 2" \
	uv run pytest -v -x
phony += test

cov-test: __pyenv-check test-build
	find pyremu tests ex. -type d -name __pycache__ -prune -exec rm -rf {} +
	ulimit -v 4194304 && PYTHONUNBUFFERED=1 PYTHON_GIL=0 PYTEST_ADDOPTS="-n 2" \
	uv run pytest -v -x --cov=pyremu --cov-report=term --full-trace
phony += cov-test

# test-proto 运行参数; 快照准备与单次运行共用同一组端点与快照配置.
PROTO_RUN_ARGS = \
		--bytes $(PROTO_BYTES) \
		--chunk-size $(PROTO_CHUNK_SIZE) \
		--protocol $(PROTOCOL) \
		--tx-mac "$(PROTO_TX_MAC)" \
		--rx-mac "$(PROTO_RX_MAC)" \
		--tx-ip "$(PROTO_TX_IP)" \
		--rx-ip "$(PROTO_RX_IP)" \
		--netmask "$(PROTO_NETMASK)" \
		--capture $(PROTO_CAPTURE) \
		--timeout $(PROTO_TIMEOUT) \
		--ready-timeout $(PROTO_READY_TIMEOUT) \
		--idle-timeout $(PROTO_IDLE_TIMEOUT) \
		--semantic-timeout $(PROTO_SEMANTIC_TIMEOUT) \
		--output $(PROTO_OUTPUT) \
		$(proto_seed_dir_arg) \
		--corpus-dir "$(PROTO_CORPUS_DIR)" \
		--transport $(PROTO_TRANSPORT) \
		--tx-os $(PROTO_TX_OS) \
		--rx-os $(PROTO_RX_OS) \
		--tx-firmware $(PROTO_TX_FIRMWARE) \
		--rx-firmware $(PROTO_RX_FIRMWARE) \
		--tx-kernel $(PROTO_TX_KERNEL) \
		--rx-kernel $(PROTO_RX_KERNEL) \
		--tx-initrd $(PROTO_TX_INITRD) \
		--rx-initrd $(PROTO_RX_INITRD) \
		--tx-payload $(PROTO_TX_PAYLOAD) \
		--rx-payload $(PROTO_RX_PAYLOAD) \
		--tx-ram-mb $(PROTO_TX_RAM_MB) \
		--rx-ram-mb $(PROTO_RX_RAM_MB) \
		$(proto_snapshot_arg) \
		$(proto_schedule_arg) $(proto_policy_arg)

test-proto: __pyenv-check build-native test-proto-prepare
	@PROTO_JOBS="$(PROTO_JOBS)" tools/run/run_proto_cases.sh test \
		"$(PROTO_RUN_SIZES)" "$(PROTO_CHUNK_SIZES)" \
		"$(PROTO_OUTPUT)" "$(if $(PROTO_SIZES),1,0)"
phony += test-proto

# 构建全部待运行载荷并建立内核启动到装载器入口的启动快照.
test-proto-prepare: __pyenv-check build-fw-jump
	@tools/run/run_proto_cases.sh prepare \
		"$(PROTO_RUN_SIZES)" "$(PROTO_CHUNK_SIZES)" \
		"$(PROTO_OUTPUT)" "$(if $(PROTO_SIZES),1,0)"
phony += test-proto-prepare

# 单个字节数与分块组合的公共入口; PROTO_PHASE 取 payload、snapshot 或 run.
PROTO_PHASE ?= run
test-proto-one: __pyenv-check build-fw-jump $(PROTO_TX_PAYLOAD) $(PROTO_RX_PAYLOAD) $(PROTO_LOADER_INITRD)
ifeq ($(PROTO_PHASE),payload)
	@:
else ifeq ($(PROTO_PHASE),snapshot)
	@PYTHON_GIL=0 uv run python -m bsp.trig_proto.run_test $(PROTO_RUN_ARGS) --prepare-snapshots
else ifeq ($(PROTO_PHASE),run)
	@PYTHON_GIL=0 uv run python -m bsp.trig_proto.run_test $(PROTO_RUN_ARGS)
else
	$(error 未知 PROTO_PHASE=$(PROTO_PHASE), 取 payload、snapshot 或 run)
endif
phony += test-proto-one


# 可选的 riscv-tests 功能评测: 产物编译到 tests/build/riscv-tests, 同时跑
# 纯 Python 与加速执行库两条路径; vendor/riscv-tests 或交叉编译器缺失时跳过.
test-riscv-tests: __pyenv-check build-native
	@PYTHON_GIL=0 uv run python -m tools.run.riscv_tests run --build --mode both
phony += test-riscv-tests
