# opensbi-build.mk — OpenSBI 固件构建步骤.
#
# 供不同固件构建目标复用的可执行目标; 参数来自 opensbi-defs.mk 与 tee-build.mk.

fw-distclean:
	$(MAKE) -C $(fw_src_dir) distclean

fw-payload-distclean:
	$(MAKE) -C $(fw_src_dir) distclean $(fw_payload_distclean_flags)

fw-build-payload:
	$(MAKE) -C $(fw_src_dir) $(fw_payload_flags) $(fw_sittim_flags) -j4

fw-build-jump:
	$(MAKE) -C $(fw_src_dir) $(fw_jump_flags) $(fw_sittim_flags) -j4

fw-build-linux:
	$(MAKE) -C $(fw_src_dir) $(fw_payload_flags) $(fw_sittim_flags) \
		FW_PAYLOAD_PATH=$(realpath $(linux_img)) -j4

fw-copy-payload:
	@mkdir -p $(dir $(fw_payload_active))
	cp $(fw_build_dir)/fw_payload.elf $(fw_payload_active)
	cp $(fw_build_dir)/fw_jump.elf $(fw_jump_active)
	cp $(fw_build_dir)/fw_dynamic.elf $(fw_dynamic_active)
	@echo "copied firmware: $(fw_payload_active)"

fw-copy-linux:
	@mkdir -p $(dir $(fw_payload_linux_active))
	cp $(fw_build_dir)/fw_payload.elf $(fw_payload_linux_active)
	cp $(fw_build_dir)/fw_payload.bin $(fw_payload_linux_active:.elf=.bin)
	@echo "copy $(fw_payload_linux_active) as bootstrap payload"

fw-copy-jump:
	@mkdir -p $(dir $(fw_jump_active))
	cp $(fw_build_dir)/fw_jump.elf $(fw_jump_active)
	@echo "copied firmware: $(fw_jump_active)"

phony += fw-distclean fw-payload-distclean fw-build-payload \
	fw-build-jump fw-build-linux fw-copy-payload fw-copy-linux fw-copy-jump
