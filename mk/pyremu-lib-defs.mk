# emu-speedup.mk — 加速执行库
#
# Rust 侧编译为 cdylib, 生成 libdecode.so 与 libtermio.so, 由 Python 经 ctypes 加载.

native_dir     = pyremu/lib
native_so      = $(native_dir)/libdecode.so
termio_so      = $(native_dir)/libtermio.so
cargo_flags    ?=
native_src := $(shell find $(native_dir)/cpu $(native_dir)/termio -type f -name '*.rs') \
             $(native_dir)/Cargo.toml $(native_dir)/cpu/Cargo.toml \
			 $(native_dir)/termio/Cargo.toml
