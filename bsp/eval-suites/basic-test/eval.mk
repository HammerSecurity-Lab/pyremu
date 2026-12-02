# /eval/basic-test/Makefile — TEE 飞地生命周期测试套件
#
# 用法:
#   make help             显示本帮助
#   make install          加载 TEE 驱动 (insmod)
#   make stress           飞地生命周期压力测试 (2/20/200/2000/20000)
#   make benign           良性飞地生命周期演示 (query -> create -> enter -> shutdown)
#   make concurrent-enter 同一飞地的并发 ENTER 排队与按到达顺序服务
#   make concurrent       多个进程在不同 hart 上并发创建、进入与终止各自飞地
#   make sequential       ecall 处理回归: 挂起/恢复校验并逐个装载 fn_apps 载荷
#   make multi-payload    一个飞地装载三个载荷 (签名清单 + 逐项交付) 并并发运行
#   make batch-enclaves   一个批次创建三个飞地, 各运行一个载荷
#   make uninstall        卸载 TEE 驱动
#
# 另见: /eval/cache-sidechannel/ 缓存侧信道探测与利用测试套件.

DRV     = /eval/tee_enclave_drv.ko
STRESS  = tee_stress
BENIGN  = tee_test
CONCUR  = tee_concurrent_enter
CONCURRENT = tee_concurrent
SEQUENTIAL = tee_ecall_regress
MULTI_PAYLOAD = tee_multi_payload
BATCH_ENCLAVES = tee_batch_enclaves
MANIFEST = tee_multi_payload.manifest
MANIFEST3 = tee_batch_enclaves_3.manifest
PAYLOAD = stress_payload

TEE_BIN_DIR := /eval/basic-test

.PHONY: help install stress benign concurrent-enter concurrent sequential \
        multi-payload batch-enclaves uninstall

help:
	@echo "=== /eval 飞地生命周期测试套件 ==="
	@echo ""
	@echo "  make stress           飞地生命周期压力测试 (2/20/200/2000/20000)"
	@echo "  make benign           良性飞地生命周期 (query -> create -> enter -> shutdown)"
	@echo "  make concurrent-enter 同一飞地的并发 ENTER (单所有者检查)"
	@echo "  make concurrent       多个 hart 并发创建并运行各自飞地"
	@echo "  make sequential       ecall 处理回归 (挂起/恢复 + fn_apps 载荷)"
	@echo "  make multi-payload    一个飞地装载三个载荷并并发运行"
	@echo "  make batch-enclaves   一个批次创建三个飞地并并发运行"
	@echo ""
	@echo "  make install          加载驱动 (insmod)"
	@echo "  make uninstall        卸载驱动 (rmmod)"

install:
	@if [ -c /dev/tee_enclave ]; then \
		echo "[eval] 驱动已加载 (/dev/tee_enclave 存在)"; \
	else \
		echo "[eval] 加载驱动..."; \
		/sbin/insmod "$(DRV)" && echo "[eval] 驱动加载完成. /dev/tee_enclave 就绪."; \
	fi

stress: install
	@echo "=== 飞地生命周期压力测试 ==="
	@echo "  批次: 2 -> 20 -> 200 -> 2000 -> 20000"
	@echo ""
	"$(TEE_BIN_DIR)/$(STRESS)" "$(TEE_BIN_DIR)/$(PAYLOAD)"

benign: install
	@echo "=== 良性飞地生命周期 ==="
	@echo "  query -> create -> enter -> shutdown"
	@echo ""
	"$(TEE_BIN_DIR)/$(BENIGN)" "$(TEE_BIN_DIR)/hello_payload"

concurrent-enter: install
	@echo "=== 飞地并发 ENTER 测试 ==="
	@echo "  同一飞地不得由两个 hart 同时进入"
	@echo ""
	"$(TEE_BIN_DIR)/$(CONCUR)" "$(TEE_BIN_DIR)/$(PAYLOAD)" 5

concurrent: install
	@echo "=== 多 hart 并发创建飞地 ==="
	"$(TEE_BIN_DIR)/$(CONCURRENT)" "$(TEE_BIN_DIR)/hello_payload" 4

sequential: install
	@echo "=== ecall handler 修复回归 (suspend/resume + 飞地载荷) ==="
	@if [ -d /modules ]; then \
		"$(TEE_BIN_DIR)/$(SEQUENTIAL)" --quiet /eval/fn_apps /modules; \
	else \
		"$(TEE_BIN_DIR)/$(SEQUENTIAL)" --quiet /eval/fn_apps; \
	fi

multi-payload: install
	@echo "=== 多载荷飞地装载 ==="
	@echo "  签名清单: $(MANIFEST)"
	@echo "  项: hello_payload, multi_payload (one), multi_payload (two)"
	@echo ""
	"$(TEE_BIN_DIR)/$(MULTI_PAYLOAD)" "$(TEE_BIN_DIR)/$(MANIFEST)" \
		"$(TEE_BIN_DIR)/hello_payload" \
		"$(TEE_BIN_DIR)/multi_payload@one" \
		"$(TEE_BIN_DIR)/multi_payload@two"

batch-enclaves: install
	@echo "=== 一个批次创建多个飞地 ==="
	@echo "  签名清单: $(MANIFEST3)"
	@echo ""
	"$(TEE_BIN_DIR)/$(BATCH_ENCLAVES)" --repeat 3 --harts 1 \
		"$(TEE_BIN_DIR)/$(MANIFEST3)" "$(TEE_BIN_DIR)/multi_payload"

uninstall:
	@/sbin/rmmod tee_enclave_drv 2>/dev/null && echo "[eval] 驱动已卸载" || true
