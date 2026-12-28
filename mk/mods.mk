# mods.mk — 按顺序导入 mk/ 下的配置与目标

mods_dir := $(dir $(lastword $(MAKEFILE_LIST)))

MODS_CONFIG := args-defs boot-rom-defs cache-defs dir-paths-defs \
	interrupt-defs memory-defs opensbi-defs os-defs peripherals-defs \
	processor-defs proto-test-defs fuzz-defs pyremu-feats-defs pyremu-lib-defs \
	sittim-defs tee-defs toolchain-defs virt-dev-defs zsbl-defs
MODS_TARGETS := help check-dep tee-build opensbi-build build packup test \
	emu-sw clean
include $(addprefix $(mods_dir),$(addsuffix .mk,$(MODS_CONFIG)))
include $(addprefix $(mods_dir),$(addsuffix .mk,$(MODS_TARGETS)))

# 注意: export 会导出全部变量; 含 $(shell) 的递归变量会在每次 shell 调用时
# 重新展开, 定义这类变量时使用 := 或内容戳.
export
unexport reserved_mem_item reserved_mem_base reserved_mem_size

# 设备树与 initramfs 的区间范围都须落在所属窗口之内, 即各自的偏移小于窗口大小.
# initramfs 的默认放置上界须低于设备树起始地址, 即 RAM_INITRD_TOP_OFFSET >
# RAM_DTB_OFFSET. 实际字节数在装载时才确定, 此处只检查与长度无关的关系.
rom_base_dec        := $(shell printf '%d' $(ROM_BASE))
rom_size_dec        := $(shell printf '%d' $(ROM_SIZE))
ram_size_dec        := $(shell printf '%d' $(RAM_SIZE))
rom_dtb_ofs_dec     := $(shell printf '%d' $(ROM_DTB_OFFSET))
ram_dtb_ofs_dec     := $(shell printf '%d' $(RAM_DTB_OFFSET))
ram_initrd_top_ofs_dec := $(shell printf '%d' $(RAM_INITRD_TOP_OFFSET))

### 必要的编译检查
ifneq ($(rom_base_dec),0)
ifeq ($(shell expr $(rom_dtb_ofs_dec) \< $(rom_size_dec)),0)
$(error ROM_DTB_OFFSET=$(ROM_DTB_OFFSET) must be less than ROM_SIZE=$(ROM_SIZE))
endif
endif

ifeq ($(shell expr $(ram_dtb_ofs_dec) \< $(ram_size_dec)),0)
$(error RAM_DTB_OFFSET=$(RAM_DTB_OFFSET) must be less than RAM_SIZE=$(RAM_SIZE))
endif

ifeq ($(shell expr $(ram_initrd_top_ofs_dec) \< $(ram_size_dec)),0)
$(error RAM_INITRD_TOP_OFFSET=$(RAM_INITRD_TOP_OFFSET) must be less than RAM_SIZE=$(RAM_SIZE))
endif

ifeq ($(shell expr $(ram_initrd_top_ofs_dec) \> $(ram_dtb_ofs_dec)),0)
$(error RAM_INITRD_TOP_OFFSET=$(RAM_INITRD_TOP_OFFSET) must be greater than \
	RAM_DTB_OFFSET=$(RAM_DTB_OFFSET))
endif
