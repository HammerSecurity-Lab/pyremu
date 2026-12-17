# 根 makefile — 导入 mk/ 下的配置与目标分片.
phony =

include mk/mods.mk

.PHONY: $(phony)
