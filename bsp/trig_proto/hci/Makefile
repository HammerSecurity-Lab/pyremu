# HCI over H4 串口端点 — 静态 init 与 cpio.gz.
#
# 用法:
#   make tx BYTES=4096
#   make rx BYTES=4096
#   make all BYTES=4096
#   make clean

CROSS_COMPILE ?= riscv64-linux-gnu-
CC := $(CROSS_COMPILE)gcc
BYTES ?= 4096
CHUNK_SIZE ?= 512
OUT ?= ../../../build/proto_diff
TX_MAC ?= 02:00:00:00:00:01
RX_MAC ?= 02:00:00:00:00:02

COMMON_FLAGS := -static -O2 -Wall -Wextra -D_DEFAULT_SOURCE \
	-DTOTAL_BYTES=$(BYTES)ULL -DCHUNK_SIZE=$(CHUNK_SIZE)
BLUEZ_DIR := bluez
BLUEZ_INCLUDES := -I$(BLUEZ_DIR) -I$(BLUEZ_DIR)/lib \
	-I$(BLUEZ_DIR)/src -I$(BLUEZ_DIR)/monitor
BLUEZ_FLAGS := $(COMMON_FLAGS) $(BLUEZ_INCLUDES)
TX_FLAGS := $(COMMON_FLAGS) -DPEER_MAC='"$(RX_MAC)"'
RX_FLAGS := $(COMMON_FLAGS) -DPEER_MAC='"$(TX_MAC)"'
BLUEZ_SOURCES := $(BLUEZ_DIR)/l2test.c $(BLUEZ_DIR)/lib/bluetooth.c \
	$(BLUEZ_DIR)/lib/hci.c

TX_INIT := $(OUT)/init-tx-$(BYTES)-$(CHUNK_SIZE)-hci
RX_INIT := $(OUT)/init-rx-$(BYTES)-$(CHUNK_SIZE)-hci
TX_ARCHIVE := $(OUT)/initramfs-tx-$(BYTES)-$(CHUNK_SIZE)-hci.cpio.gz
RX_ARCHIVE := $(OUT)/initramfs-rx-$(BYTES)-$(CHUNK_SIZE)-hci.cpio.gz

.PHONY: all tx rx tx-payload rx-payload clean

all: tx rx

tx: $(TX_ARCHIVE)

rx: $(RX_ARCHIVE)

tx-payload: $(TX_INIT)
	@:

rx-payload: $(RX_INIT)
	@:

$(TX_INIT): init.c ../endpoint_common.c ../endpoint_common.h $(BLUEZ_SOURCES)
	@mkdir -p $(OUT)
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	$(CC) $(TX_FLAGS) -DROLE_TX=1 -DPROTO_ENDPOINT -c init.c -o $$tmp/init.o && \
	$(CC) $(TX_FLAGS) -c ../endpoint_common.c -o $$tmp/common.o && \
	$(CC) $(BLUEZ_FLAGS) -DPROTO_ENDPOINT -Dmain=l2test_main -c \
		$(BLUEZ_DIR)/l2test.c -o $$tmp/l2test.o && \
	$(CC) $(BLUEZ_FLAGS) -c $(BLUEZ_DIR)/lib/bluetooth.c -o $$tmp/bluetooth.o && \
	$(CC) $(BLUEZ_FLAGS) -c $(BLUEZ_DIR)/lib/hci.c -o $$tmp/hci.o && \
	$(CC) -static -o $@ $$tmp/*.o

$(RX_INIT): init.c ../endpoint_common.c ../endpoint_common.h $(BLUEZ_SOURCES)
	@mkdir -p $(OUT)
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	$(CC) $(RX_FLAGS) -DROLE_RX=1 -DPROTO_ENDPOINT -c init.c -o $$tmp/init.o && \
	$(CC) $(RX_FLAGS) -c ../endpoint_common.c -o $$tmp/common.o && \
	$(CC) $(BLUEZ_FLAGS) -DPROTO_ENDPOINT -Dmain=l2test_main -c \
		$(BLUEZ_DIR)/l2test.c -o $$tmp/l2test.o && \
	$(CC) $(BLUEZ_FLAGS) -c $(BLUEZ_DIR)/lib/bluetooth.c -o $$tmp/bluetooth.o && \
	$(CC) $(BLUEZ_FLAGS) -c $(BLUEZ_DIR)/lib/hci.c -o $$tmp/hci.o && \
	$(CC) -static -o $@ $$tmp/*.o

$(TX_ARCHIVE): $(TX_INIT)
	@mkdir -p $(OUT)/stage-hci-tx
	@cp $(TX_INIT) $(OUT)/stage-hci-tx/init
	@cd $(OUT)/stage-hci-tx && find . -print0 | \
		cpio --quiet --null -o -H newc | gzip -9 > ../$(notdir $@)

$(RX_ARCHIVE): $(RX_INIT)
	@mkdir -p $(OUT)/stage-hci-rx
	@cp $(RX_INIT) $(OUT)/stage-hci-rx/init
	@cd $(OUT)/stage-hci-rx && find . -print0 | \
		cpio --quiet --null -o -H newc | gzip -9 > ../$(notdir $@)

clean:
	rm -rf $(OUT)/stage-hci-tx $(OUT)/stage-hci-rx \
		$(TX_INIT) $(RX_INIT) $(TX_ARCHIVE) $(RX_ARCHIVE)
