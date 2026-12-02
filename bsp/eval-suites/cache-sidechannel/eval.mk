# /eval/cache-sidechannel/Makefile -- TEE 缓存侧信道探测与利用测试套件
#
# 用法:
#   make              默认目标: 跑完全部缓存侧信道测试 (同 make probe)
#   make probe        跑完全部缓存侧信道测试 (跨飞地 Flush+Reload + TLB/integrity)
#   make cross-enclave 跨飞地 Flush+Reload 缓存侧信道测试
#   make malice-avail DoS: 耗尽飞地内存池 (阻塞式, 独占池, 单独运行)
#   make malice-conf  TLB 侧信道探测
#   make malice-integ 完整性边界探测
#   make malice-all   运行全部攻击 (含阻塞式 avail)
#   make help         显示本帮助
#   make install      加载 TEE 驱动 (insmod)
#   make uninstall    卸载 TEE 驱动
#
# 另见: /eval/basic-test/ 飞地生命周期、并发与 ecall 回归。

DRV     = /eval/tee_enclave_drv.ko
MALICE  = tee_malice
XCACHE  = cross_enclave_cache
VICTIM  = victim_cache
ATTACKER = attacker_cache
POC_PP  = prime_probe
POC_FR  = flush_reload

TEE_BIN_DIR := /eval/cache-sidechannel
BASIC_BIN_DIR := /eval/basic-test

.PHONY: probe help install uninstall malice-avail malice-conf malice-integ \
        malice-all cross-enclave poc

probe: install
	@echo "=== 全部缓存侧信道测试 ==="
	@echo ""
	@echo "--- [1/2] 跨飞地 Flush+Reload 缓存侧信道 ---"
	"$(TEE_BIN_DIR)/$(XCACHE)" "$(TEE_BIN_DIR)/$(VICTIM)" "$(TEE_BIN_DIR)/$(ATTACKER)"
	@echo ""
	@echo "--- [2/2] TLB 侧信道 + 完整性探测 ---"
	"$(TEE_BIN_DIR)/$(MALICE)" conf
	"$(TEE_BIN_DIR)/$(MALICE)" integ
	@echo ""
	@echo "=== 全部缓存侧信道测试完成 ==="

cross-enclave: install
	@echo "=== 跨飞地 Flush+Reload 缓存侧信道测试 ==="
	"$(TEE_BIN_DIR)/$(XCACHE)" "$(TEE_BIN_DIR)/$(VICTIM)" "$(TEE_BIN_DIR)/$(ATTACKER)"

malice-avail: install
	@echo "=== 攻击: 内存池耗尽 (DoS) ==="
	"$(TEE_BIN_DIR)/$(MALICE)" avail

malice-conf: install
	@echo "=== 攻击: TLB 侧信道探测 ==="
	"$(TEE_BIN_DIR)/$(MALICE)" conf

malice-integ: install
	@echo "=== 攻击: 完整性边界探测 ==="
	"$(TEE_BIN_DIR)/$(MALICE)" integ

malice-all: install
	@echo "=== 全部攻击 (含阻塞式 avail) ==="
	"$(TEE_BIN_DIR)/$(MALICE)" all

poc: install
	@echo "=== 缓存侧信道载荷 (Prime+Probe / Flush+Reload) ==="
	@echo ""
	@echo "--- 宿主环境 ---"
	"$(TEE_BIN_DIR)/prime_probe_host"
	"$(TEE_BIN_DIR)/flush_reload_host"
	@echo ""
	@echo "--- 飞地环境 ---"
	"$(BASIC_BIN_DIR)/tee_test" "$(TEE_BIN_DIR)/$(POC_PP)"
	"$(BASIC_BIN_DIR)/tee_test" "$(TEE_BIN_DIR)/$(POC_FR)"

help:
	@echo "=== /eval TEE 测试套件 ==="
	@echo ""
	@echo "  make              默认: 跑完全部缓存侧信道测试 (同 make probe)"
	@echo "  make probe        跑完全部缓存侧信道测试 (Flush+Reload + TLB/integrity)"
	@echo "  make cross-enclave 跨飞地 Flush+Reload 缓存侧信道测试"
	@echo "  make malice-avail DoS: 耗尽飞地内存池 (阻塞式, 独占池, 单独运行)"
	@echo "  make malice-conf  TLB 侧信道探测 (跨 mdid 域)"
	@echo "  make malice-integ 完整性探测 (ID 猜测, 内核 VA 注入)"
	@echo "  make malice-all   运行全部攻击 (含阻塞式 avail)"
	@echo "  make poc          Prime+Probe / Flush+Reload 载荷 (宿主与飞地)"
	@echo ""
	@echo "  make install      加载驱动 (insmod)"
	@echo "  make uninstall    卸载驱动 (rmmod)"
	@echo ""

install:
	@if [ -c /dev/tee_enclave ]; then \
		echo "[eval] 驱动已加载 (/dev/tee_enclave 存在)"; \
	else \
		echo "[eval] 加载驱动..."; \
		/sbin/insmod "$(DRV)" && echo "[eval] 驱动加载完成. /dev/tee_enclave 就绪."; \
	fi

uninstall:
	@/sbin/rmmod tee_enclave_drv 2>/dev/null && echo "[eval] 驱动已卸载" || true
