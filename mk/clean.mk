# clean.mk — 构建产物清理目标.

clean-native:
	rm -f $(native_so) $(termio_so)
	rm -rf $(native_dir)/target
phony += clean-native

# 清理 sittim、pyremu/lib 与 opensbi 的编译产物.
# custom-opensbi 缺失时跳过 sittim 与 custom-opensbi 的产物.
clean: clean-native clean-proto clean-python
ifeq ($(tee_is_custom),1)
	$(MAKE) -C $(sittim_dir) clean
endif
ifneq ($(wildcard $(fw_src_dir)),)
	$(MAKE) -C $(fw_src_dir) distclean
endif
phony += clean

# 无条件清理端点载荷产物; 测试失败时由 test-proto 保留产物以便定位.
clean-proto:
	@tools/clean/clean_proto.sh --force $(proto_payload_dir)
phony += clean-proto

# 清理 Python 缓存、测试工具缓存与代码生成物.
clean-python:
	@tools/clean/clean_python.sh
phony += clean-python
