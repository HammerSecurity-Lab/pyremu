# bsp/eval-suites/basic-test/Makefile
# TEE 飞地生命周期批处理测试 — 源目录, 部署为 /eval/basic-test
#
# 目录划分:
#   host/     宿主侧控制程序, 采用 Linux glibc 交叉编译
#   payload/  飞地内载荷, 采用 musl 静态编译
# 公共定义: ../common/enclave_abi.h (设备与 ioctl 定义), ../common/stress_common.h
#           (载荷侧压力操作), ../common/toolchain.mk
#
# 目标:
#   make all              编译全部宿主程序与载荷
#   make clean            清理

include ../common/toolchain.mk
phony =

# 取消 GNU Make 内置的 %: %.c 隐式模式规则
%: %.c

OUT_DIR  = bin
PROGRAMS = tee_stress tee_max_online tee_concurrent_enter tee_multi_payload \
           tee_batch_enclaves tee_ecall_regress tee_concurrent tee_test
PAYLOADS = stress_payload hello_payload multi_payload blocking_payload

BINS     = $(addprefix $(OUT_DIR)/, $(PROGRAMS))
PAY_BINS = $(addprefix $(OUT_DIR)/, $(PAYLOADS))

# 回归测例按编译期的内存池容量判定 stress_ng 3G 的预期结果;
# 读取生成配置, 不依赖运行期对空闲分区的探测.
REPO_ROOT := $(abspath $(EVAL_ROOT)/../..)
CONFIGS_GEN := $(REPO_ROOT)/pyremu/configs_gen.py
ENCLAVE_POOL_SIZE_BYTES := $(shell sed -n \
	's/^[[:space:]]*(0x[0-9A-Fa-f]*, \(0x[0-9A-Fa-f]*\), "pool", "pool"),.*/\1/p' \
	$(CONFIGS_GEN) | head -n 1)
ifeq ($(strip $(ENCLAVE_POOL_SIZE_BYTES)),)
$(error 无法从 $(CONFIGS_GEN) 的 RESERVED_MEM 读取 pool 区间, 请先执行 make __configs-gen)
endif

# 签名工具与私钥. 清单由独立的 manifest 目标生成: 它需要 cargo, 而宿主程序与载荷
# 本身不需要, 故不并入 all. 部署时由 local-build.sh 在 cargo 可用时调用该目标.
CARGO     ?= cargo
SIGN_DIR  = $(EVAL_ROOT)/../tee-tools/signer
SIGN_TOOL = $(SIGN_DIR)/target/x86_64-unknown-linux-gnu/release/signer
SIGN_KEY  = $(EVAL_ROOT)/../attest-keys/attest_priv.pem

MULTI_MANIFEST = $(OUT_DIR)/tee_multi_payload.manifest
# 清单的项与 eval.mk 的 multi-payload 目标交付的项一一对应: 先 hello_payload, 其后同一份
# multi_payload 两次. 同一映像的两项各自校验摘要, 各自装载为独立进程.
MANIFEST_ITEMS = $(OUT_DIR)/hello_payload $(OUT_DIR)/multi_payload \
                 $(OUT_DIR)/multi_payload

# 批次飞地的默认清单: 同一份 multi_payload 重复 3、10、100、256、500 与
# 1000 次. 基础类型成员每项占两个 2 MiB 分区, 500 项在池容量以内; 1000 项超出
# 3.5 GiB 池的空闲分区数, 验证 540 按分区数原子拒绝; 256 项在成员数上限以内.
# 载荷阶段生成随机清单时, 各档会被改写为从 fn_apps 选中项循环取用的清单与项名
# 列表.
BATCH_MANIFESTS = $(foreach n,3 10 100 256 500 1000,$(OUT_DIR)/tee_batch_enclaves_$(n).manifest)

# 阻塞载荷的清单: 批成员无人恢复, 这一项只能以整批失败并终止本成员结束.
BLOCKING_MANIFEST = $(OUT_DIR)/tee_batch_enclaves_blocking.manifest

all: $(BINS) $(PAY_BINS)
phony += all

manifest: $(MULTI_MANIFEST) $(BATCH_MANIFESTS) $(BLOCKING_MANIFEST)
phony += manifest

# 签名工具是宿主程序, 在它自己的目录下构建.
# cargo 按当前目录向上寻找配置, 从本目录调用会读到别处的目标三元组.
$(SIGN_TOOL): FORCE
	cd $(SIGN_DIR) && $(CARGO) build --release --target x86_64-unknown-linux-gnu

FORCE:
phony += FORCE

$(MULTI_MANIFEST): $(MANIFEST_ITEMS) $(SIGN_TOOL)
	$(SIGN_TOOL) manifest $(SIGN_KEY) $@ $(MANIFEST_ITEMS)

$(OUT_DIR)/tee_batch_enclaves_%.manifest: $(OUT_DIR)/multi_payload $(SIGN_TOOL)
	$(SIGN_TOOL) manifest-repeat $(SIGN_KEY) $@ $* $(OUT_DIR)/multi_payload

$(BLOCKING_MANIFEST): $(OUT_DIR)/blocking_payload $(SIGN_TOOL)
	$(SIGN_TOOL) manifest $(SIGN_KEY) $@ $(OUT_DIR)/blocking_payload

# 随机多载荷清单: 从映像内的 /eval/fn_apps 选取, 由 local-build.sh 在载荷阶段
# 安装完 fn_apps 之后调用. 该阶段的载荷集合已经确定, 工具阶段签名的清单看不到它.
RANDOM_COUNT    ?= 5
RANDOM_POOL_DIR ?=
RANDOM_OUT_DIR  ?= $(OUT_DIR)

random-manifest: $(SIGN_TOOL)
	@test -n "$(RANDOM_POOL_DIR)" || { \
		echo "random-manifest: RANDOM_POOL_DIR is empty" >&2; exit 1; }
	sh ./random-manifest.sh $(SIGN_TOOL) $(SIGN_KEY) "$(RANDOM_POOL_DIR)" \
		$(RANDOM_COUNT) "$(RANDOM_OUT_DIR)"
phony += random-manifest

# 宿主程序共用 common/host_util.c 中的辅助函数
HOST_COMMON = $(EVAL_INCLUDE)/host_util.c $(EVAL_INCLUDE)/host_util.h \
              $(EVAL_INCLUDE)/tee_host.c $(EVAL_INCLUDE)/tee_host.h \
              $(EVAL_INCLUDE)/enclave_abi.h

$(OUT_DIR)/%: host/%.c $(HOST_COMMON)
	@mkdir -p $(@D)
	$(CROSS_CC) $(HOST_CFLAGS) -I$(EVAL_INCLUDE) \
		$< $(EVAL_INCLUDE)/host_util.c $(EVAL_INCLUDE)/tee_host.c -o $@

$(OUT_DIR)/tee_ecall_regress: host/tee_ecall_regress.c $(HOST_COMMON) \
                              $(EVAL_INCLUDE)/mod_loader.c \
                              $(EVAL_INCLUDE)/mod_loader.h \
                              $(EVAL_INCLUDE)/ext_mod_table.inc
	@mkdir -p $(@D)
	$(CROSS_CC) $(HOST_CFLAGS) -DENCLAVE_POOL_SIZE_BYTES=$(ENCLAVE_POOL_SIZE_BYTES)ULL \
		-I$(EVAL_INCLUDE) \
		$< $(EVAL_INCLUDE)/host_util.c $(EVAL_INCLUDE)/tee_host.c \
		$(EVAL_INCLUDE)/mod_loader.c -o $@

$(OUT_DIR)/stress_payload: payload/stress_payload.c $(EVAL_INCLUDE)/stress_common.h
	@mkdir -p $(@D)
	$(MUSL_CC) $(MUSL_CFLAGS) -I$(EVAL_INCLUDE) -fuse-ld=lld $(MUSL_LDLIBS) \
		$< -o $@

$(OUT_DIR)/hello_payload: payload/hello_payload.c
	@mkdir -p $(@D)
	$(MUSL_CC) $(MUSL_CFLAGS) -I$(EVAL_INCLUDE) -fuse-ld=lld $(MUSL_LDLIBS) \
		$< -o $@

$(OUT_DIR)/multi_payload: payload/multi_payload.c
	@mkdir -p $(@D)
	$(MUSL_CC) $(MUSL_CFLAGS) -I$(EVAL_INCLUDE) -fuse-ld=lld $(MUSL_LDLIBS) \
		$< -o $@

$(OUT_DIR)/blocking_payload: payload/blocking_payload.c
	@mkdir -p $(@D)
	$(MUSL_CC) $(MUSL_CFLAGS) -I$(EVAL_INCLUDE) -fuse-ld=lld $(MUSL_LDLIBS) \
		$< -o $@

clean:
	rm -rf $(OUT_DIR)
phony += clean

.PHONY: $(phony)
