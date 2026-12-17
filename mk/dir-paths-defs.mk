# dir-paths.mk — 公共基础路径

# 供其余片段复用, 避免重复前缀.

bsp_dir     = bsp
bins_dir    = build
elf_dir     = $(bins_dir)/elf
firm_dir    = $(bins_dir)/firm-bin
sym_dir     = $(bins_dir)/sym
os_dir      = $(bsp_dir)/os
linux_dir   = $(os_dir)/linux
freebsd_dir = $(os_dir)/freebsd
