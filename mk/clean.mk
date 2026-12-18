# clean.mk — 构建产物清理目标.

clean-native:
	rm -f $(NATIVE_SO) $(TERMIO_SO)
	rm -rf $(NATIVE_DIR)/target
phony += clean-native

# 清理 sittim、pyremu/lib 与 opensbi 的编译产物.
# custom-opensbi 缺失时跳过 sittim 与 custom-opensbi 的产物.
clean: clean-native clean-proto
ifeq ($(FW_IS_CUSTOM),1)
	$(MAKE) -C $(SITTIM_DIR) clean
endif
ifneq ($(wildcard $(FW_SRC_DIR)),)
	$(MAKE) -C $(FW_SRC_DIR) distclean
endif
phony += clean

# 无条件清理端点载荷产物; 测试失败时由 test-proto 保留产物以便定位.
clean-proto:
	@tools/clean/clean_proto.sh --force $(PROTO_PAYLOAD_DIR)
phony += clean-proto
