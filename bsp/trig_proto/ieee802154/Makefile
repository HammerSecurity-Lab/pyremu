# IEEE 802.15.4 端点 — 静态 init 与 cpio.gz.
#
# 用法:
#   make tx BYTES=4096
#   make rx BYTES=4096
#   make all BYTES=4096
#   make clean

CROSS_COMPILE ?= riscv64-linux-gnu-
CC := $(CROSS_COMPILE)gcc
BYTES ?= 4096
CHUNK_SIZE ?= 64
OUT ?= ../../../build/proto_diff

COMMON_FLAGS := -static -O2 -Wall -Wextra -D_DEFAULT_SOURCE \
	-DTOTAL_BYTES=$(BYTES)ULL -DCHUNK_SIZE=$(CHUNK_SIZE)

TX_INIT := $(OUT)/init-tx-$(BYTES)-$(CHUNK_SIZE)-ieee802154
RX_INIT := $(OUT)/init-rx-$(BYTES)-$(CHUNK_SIZE)-ieee802154
TX_ARCHIVE := $(OUT)/initramfs-tx-$(BYTES)-$(CHUNK_SIZE)-ieee802154.cpio.gz
RX_ARCHIVE := $(OUT)/initramfs-rx-$(BYTES)-$(CHUNK_SIZE)-ieee802154.cpio.gz

.PHONY: all tx rx tx-payload rx-payload clean

all: tx rx

tx: $(TX_ARCHIVE)

rx: $(RX_ARCHIVE)

tx-payload: $(TX_INIT)
	@:

rx-payload: $(RX_INIT)
	@:

$(TX_INIT): init.c ../endpoint_common.c ../endpoint_common.h
	@mkdir -p $(OUT)
	@$(CC) $(COMMON_FLAGS) -DROLE_TX=1 init.c ../endpoint_common.c -o $@

$(RX_INIT): init.c ../endpoint_common.c ../endpoint_common.h
	@mkdir -p $(OUT)
	@$(CC) $(COMMON_FLAGS) -DROLE_RX=1 init.c ../endpoint_common.c -o $@

$(TX_ARCHIVE): $(TX_INIT)
	@mkdir -p $(OUT)/stage-wpan-tx
	@cp $(TX_INIT) $(OUT)/stage-wpan-tx/init
	@cd $(OUT)/stage-wpan-tx && find . -print0 | \
		cpio --quiet --null -o -H newc | gzip -9 > ../$(notdir $@)

$(RX_ARCHIVE): $(RX_INIT)
	@mkdir -p $(OUT)/stage-wpan-rx
	@cp $(RX_INIT) $(OUT)/stage-wpan-rx/init
	@cd $(OUT)/stage-wpan-rx && find . -print0 | \
		cpio --quiet --null -o -H newc | gzip -9 > ../$(notdir $@)

clean:
	rm -rf $(OUT)/stage-wpan-tx $(OUT)/stage-wpan-rx \
		$(TX_INIT) $(RX_INIT) $(TX_ARCHIVE) $(RX_ARCHIVE)
