# fuzz-defs.mk — 链路模糊测试的故障策略、变异与序列参数.

# 变异目标协议与协议层集合.
target_protocols := $(protocols) arp icmp icmpv6 l2cap
PROTO_TARGET_PROTOCOL ?=
ifneq ($(strip $(PROTO_TARGET_PROTOCOL)),)
ifneq ($(filter $(PROTO_TARGET_PROTOCOL),$(target_protocols)),$(PROTO_TARGET_PROTOCOL))
$(error 未知 PROTO_TARGET_PROTOCOL=$(PROTO_TARGET_PROTOCOL), 取 $(target_protocols))
endif
endif

# 链路策略: 丢包、破坏、延迟、乱序、重复与重放的权重.
# 事件选择时按 weight / sum(weights) 归一化; 全部取 0 可关闭策略.
PROTO_PASS_WEIGHT      ?= 64
PROTO_LOSS_WEIGHT      ?= 8
PROTO_CORRUPT_WEIGHT   ?= 4
PROTO_DELAY_WEIGHT     ?= 10
PROTO_REORDER_WEIGHT   ?= 15
PROTO_REORDER_WINDOW   ?= 64
PROTO_DUPLICATE_WEIGHT ?= 12
PROTO_REPLAY_WEIGHT    ?= 15
PROTO_POLICY_SEED      ?= 1

PROTO_DELAY_MS         ?= 29
# 置 1 时一次性关闭上述故障权重, 用于验证无故障时的正常传输.
PROTO_NO_FAULT         ?= 0
ifeq ($(PROTO_NO_FAULT),1)
override PROTO_LOSS_WEIGHT      := 0
override PROTO_CORRUPT_WEIGHT   := 0
override PROTO_DELAY_WEIGHT     := 0
override PROTO_REORDER_WEIGHT   := 0
override PROTO_DUPLICATE_WEIGHT := 0
override PROTO_REPLAY_WEIGHT    := 0
endif

# static: 权重固定; walk: 每 PROTO_POLICY_WINDOW 帧按 PROTO_POLICY_STEP 游走;
# adaptive: 按语义反馈更新策略臂权重; layered: 按协议层权重选择变异层.
proto_policy_modes     := static walk adaptive layered
PROTO_POLICY_MODE      ?= $(if $(filter $(eth_protocols),$(PROTOCOL)),layered,walk)
ifneq ($(filter $(PROTO_POLICY_MODE),$(proto_policy_modes)),$(PROTO_POLICY_MODE))
$(error 未知 PROTO_POLICY_MODE=$(PROTO_POLICY_MODE), 取 $(proto_policy_modes))
endif
PROTO_POLICY_WINDOW    ?= 256
PROTO_POLICY_STEP      ?= 2
PROTO_MUTATION_SKIP_WEIGHT ?= 1
PROTO_ROUNDS           ?= 1
PROTO_RELIABLE_DEPENDENCIES ?= 0
PROTO_SEQUENCE_REPLAY  ?= 0
PROTO_SEQUENCE_BURST   ?= 0
PROTO_SEQUENCE_WINDOW  ?= 8
PROTO_SEED_FROM_CORPUS ?= 0
PROTO_SEED_PROBABILITY ?= 1.0

# 变异字段: 字段路径或 start..end 跨字段区间, 可用 field:strategy 指定单项策略;
# 逗号或空白分隔多个候选. 留空时由 run_test 按目标协议或默认首部字段选择.
# 可选策略: set、random、flip_bit、flip_byte、invert、boundary、length_mismatch、
# heuristic、dependent.
PROTO_MUTATION_FIELD    ?=
PROTO_MUTATION_STRATEGY ?= dependent
# 动作表与覆盖率语料目录.
PROTO_SCHEDULE          ?=
PROTO_CORPUS_DIR        ?= $(proto_payload_dir)/corpus
# 限时模糊测试总时长, 以秒计; 大于 0 时按离线结果在方案与方向间转移.
PROTO_FUZZ_TIME        ?= 7200

proto_trace_arg = $(if $(filter 1,$(PYREMU_EXEC_TRACE)),--coverage,)
proto_schedule_arg = $(if $(PROTO_SCHEDULE),--schedule $(PROTO_SCHEDULE),)
proto_target_arg = \
	$(if $(PROTO_TARGET_PROTOCOL),--target-protocol $(PROTO_TARGET_PROTOCOL),) \
	$(if $(filter 1,$(PROTO_RELIABLE_DEPENDENCIES)),--reliable-dependencies,)
proto_mutation_arg = \
	$(if $(strip $(PROTO_MUTATION_FIELD)),--mutation-field "$(PROTO_MUTATION_FIELD)",) \
	--mutation-strategy $(PROTO_MUTATION_STRATEGY)
proto_sequence_arg = \
	--sequence-replay $(PROTO_SEQUENCE_REPLAY) \
	--sequence-burst $(PROTO_SEQUENCE_BURST) \
	--sequence-window $(PROTO_SEQUENCE_WINDOW)
proto_seed_arg = \
	$(if $(filter 1,$(PROTO_SEED_FROM_CORPUS)),--seed-from-corpus --seed-probability $(PROTO_SEED_PROBABILITY),)
proto_policy_arg = \
	--rounds $(PROTO_ROUNDS) \
	--fuzz-time $(PROTO_FUZZ_TIME) \
	--pass $(PROTO_PASS_WEIGHT) \
	--loss $(PROTO_LOSS_WEIGHT) \
	--corrupt $(PROTO_CORRUPT_WEIGHT) \
	--delay $(PROTO_DELAY_WEIGHT) \
	--delay-ms 0 $(PROTO_DELAY_MS) \
	--reorder $(PROTO_REORDER_WEIGHT) \
	--reorder-window $(PROTO_REORDER_WINDOW) \
	--duplicate $(PROTO_DUPLICATE_WEIGHT) \
	--replay $(PROTO_REPLAY_WEIGHT) \
	--policy-seed $(PROTO_POLICY_SEED) \
	--policy-mode $(PROTO_POLICY_MODE) \
	--policy-window $(PROTO_POLICY_WINDOW) \
	--policy-step $(PROTO_POLICY_STEP) \
	--mutation-skip-weight $(PROTO_MUTATION_SKIP_WEIGHT) \
	$(proto_trace_arg) \
	$(proto_sequence_arg) \
	$(proto_seed_arg) \
	$(proto_mutation_arg) \
	$(proto_target_arg)
