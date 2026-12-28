# test.mk — 测试构建与用例运行.

########## 测试
# 限制: 4 GiB 虚拟内存.
test-build: build-native
	$(MAKE) -C tests all
	@$(MAKE) --no-print-directory sym-export
phony += test-build

test: __pyenv-check test-build
	$(MAKE) -C bsp/sittim test
	@$(release_make_lock)
	ulimit -v 4194304 && PYTHONUNBUFFERED=1 PYTHON_GIL=0 PYTEST_ADDOPTS="-n 2" \
	uv run pytest -v -x
phony += test

cov-test: __pyenv-check test-build
	find pyremu tests ex. -type d -name __pycache__ -prune -exec rm -rf {} +
	@$(release_make_lock)
	ulimit -v 4194304 && PYTHONUNBUFFERED=1 PYTHON_GIL=0 PYTEST_ADDOPTS="-n 2" \
	uv run pytest -v -x --cov=pyremu --cov-report=term --full-trace
phony += cov-test

# 协议测试始终构建标准 OpenSBI fw_jump; 即使外层 make 带 TEE=1, 也不使用
# custom-opensbi 或改动 TEE 的编译产物.
build-proto-fw:
	@$(MAKE) --no-print-directory TEE=0 build-fw-jump
phony += build-proto-fw

# 在独占构建锁内预生成 Python 字节码缓存.
proto-pyc: __pyenv-check __configs-gen
	@PYTHON_GIL=0 uv run --no-sync python -m compileall -q \
		pyremu bsp/trig_proto tools
phony += proto-pyc

# 将配置固定的 Python 部分打包为可执行文件.
proto-runtime: __pyenv-check proto-pyc build-native
	@tools/gen/build_proto_executable.sh \
		"$(proto_runtime_dir)" "$(CURDIR)/.venv/bin/python"
phony += proto-runtime

test-proto: __pyenv-check proto-runtime test-proto-prepare
	@$(release_make_lock)
	@proto_payload_dir="$(proto_payload_dir)" PROTO_JOBS="$(PROTO_JOBS)" \
		PROTO_DIFF_CHECK="$(PROTO_DIFF_CHECK)" \
		PROTO_DIFF_REFERENCE="$(PROTO_DIFF_REFERENCE)" \
		tools/run/run_proto_cases.sh test \
		"$(proto_run_sizes)" "$(PROTO_CHUNK_SIZES)" \
		"$(PROTO_OUTPUT)" "$(if $(PROTO_SIZES),1,0)" \
		"$(PROTO_TX_OS)" "$(PROTO_RX_OS)"
phony += test-proto

# 构建全部待运行载荷并建立内核启动到装载器入口的启动快照.
test-proto-prepare: __pyenv-check proto-runtime build-proto-fw $(proto_bsd_deps)
	@proto_payload_dir="$(proto_payload_dir)" tools/run/run_proto_cases.sh prepare \
		"$(proto_run_sizes)" "$(PROTO_CHUNK_SIZES)" \
		"$(PROTO_OUTPUT)" "$(if $(PROTO_SIZES),1,0)" \
		"$(PROTO_TX_OS)" "$(PROTO_RX_OS)"
phony += test-proto-prepare

# 单个字节数与分块组合的公共入口; PROTO_PHASE 取 payload、snapshot 或 run.
PROTO_PHASE ?= run
test-proto-one: __pyenv-check build-native build-proto-fw $(proto_bsd_deps) $(proto_tx_payload) $(proto_rx_payload) $(proto_loader_initrd)
ifeq ($(PROTO_PHASE),payload)
	@:
else ifeq ($(PROTO_PHASE),snapshot)
	@PYTHON_GIL=0 $(proto_runtime_bin) $(proto_run_args) --prepare-snapshots
else ifeq ($(PROTO_PHASE),run)
	@status=0; \
	if [ "$${PROTO_DEFER_PAYLOAD_CLEANUP:-0}" = 1 ]; then \
		PYTHON_GIL=0 $(proto_runtime_bin) $(proto_run_args) || status=$$?; \
	else \
		trap 'tools/clean/clean_proto.sh "$(proto_payload_dir)" "$(PROTO_OUTPUT)" "$$?"' EXIT; \
		trap 'exit 130' INT TERM; \
		PYTHON_GIL=0 $(proto_runtime_bin) $(proto_run_args) || status=$$?; \
	fi; \
	exit $$status
else
	$(error 未知 PROTO_PHASE=$(PROTO_PHASE), 取 payload、snapshot 或 run)
endif
phony += test-proto-one

# 直接用已构建的固件、载荷与动态库运行单个组合, 不触发构建或配置生成.
test-proto-run-one:
	@test -x "$(proto_runtime_bin)" || { \
		echo "缺少协议测试可执行文件: $(proto_runtime_bin)" >&2; \
		exit 1; \
	}
	@PYTHON_GIL=0 $(proto_runtime_bin) $(proto_run_args)
phony += test-proto-run-one


# 可选的 riscv-tests 功能评测
# 产物编译到 tests/build/riscv-tests, 同时运行纯 Python 与加速执行库两条路径
# 当 vendor/riscv-tests 或交叉编译器缺失时跳过.
test-riscv-tests: __pyenv-check build-native
	@PYTHON_GIL=0 uv run python -m tools.run.riscv_tests run --build --mode both
phony += test-riscv-tests
