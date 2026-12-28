# dir-paths.mk — 公共基础路径

# 生成到 pyremu/configs_gen.py, 作为路径字段默认值.
# 供其余片段复用, 避免重复前缀.

bsp_dir     = bsp
bins_dir    = build
elf_dir     = $(bins_dir)/elf
firm_dir    = $(bins_dir)/firm-bin
sym_dir     = $(bins_dir)/sym
os_dir      = $(bsp_dir)/os
linux_dir   = $(os_dir)/linux
freebsd_dir = $(os_dir)/freebsd

proto_payload_dir   = $(abspath $(bins_dir)/proto_diff)
proto_output_dir    = $(PROTO_OUTPUT)
proto_snapshot_dir  = $(proto_payload_dir)/snapshots
proto_corpus_dir    = $(proto_payload_dir)/corpus
proto_loader_initrd = $(proto_payload_dir)/initramfs-loader.cpio.gz
proto_firmware      = $(fw_jump)
proto_kernel        = $(linux_img)
