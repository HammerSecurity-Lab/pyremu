# 集中导入 mk/ 下的分散配置与目标.
phony =

# 构建完成后进入长时间运行的目标经此释放构建锁.
release_make_lock = $(if $(PYREMU_MAKE_LOCK_FD),flock -u $(PYREMU_MAKE_LOCK_FD),:)

ifeq ($(PYREMU_MAKE_LOCKED),)
ifeq ($(MAKELEVEL),0)
# 顶层 make 先取得独占构建锁, 后续 make 等待其完成后执行.
lock_file := $(CURDIR)/build/.pyremu-make.lock
goal_args := $(if $(MAKECMDGOALS),$(MAKECMDGOALS),help)
.PHONY: $(goal_args)
$(goal_args):
	@mkdir -p $(dir $(lock_file))
	@exec 9>"$(lock_file)"; \
		flock -x 9 && \
		PYREMU_MAKE_LOCKED=1 PYREMU_MAKE_LOCK_FD=9 \
			$(MAKE) --no-print-directory $(goal_args)
else
include mk/mods.mk
endif # MAKE_LEVEL
else
include mk/mods.mk
endif # PYREMU_MAKE_LOCKED

.PHONY: $(phony)
