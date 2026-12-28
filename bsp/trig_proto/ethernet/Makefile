# 端点 initramfs 构建 — 静态 init 加 cpio.gz, 不依赖宿主 rootfs.
#
# 用法:
#   make tx BYTES=1048576
#   make rx BYTES=1048576
#   make all BYTES=1073741824 LAYER=ipv4
#   make clean
#
# 端点地址、端口、协议层与数据规模可通过变量覆盖; MAC 与网卡基址见 config.py.

CROSS_COMPILE ?= riscv64-linux-gnu-
OS ?= linux
ifeq ($(OS),bsd)
FREEBSD_CROSS_BINDIR ?= /opt/custom-llvm/bin
ifndef FREEBSD_SYSROOT
$(error OS=bsd 需要设置 FREEBSD_SYSROOT 指向 FreeBSD 交叉构建的 sysroot)
endif
CC := $(FREEBSD_CROSS_BINDIR)/clang --target=riscv64-unknown-freebsd \
	--sysroot=$(FREEBSD_SYSROOT) -fuse-ld=lld
OS_CFLAGS := -DRESULT_DEVICE='"/dev/vtbd1"'
OS_SUFFIX := -bsd
else ifeq ($(OS),linux)
CC := $(CROSS_COMPILE)gcc
OS_CFLAGS :=
OS_SUFFIX :=
else
$(error 未知 OS=$(OS), 取 linux 或 bsd)
endif
LAYER ?= tcp
BYTES ?= 1048576
PORT ?= 12345
TX_IP ?= 10.0.0.1
RX_IP ?= 10.0.0.2
TX_MAC ?= 02:00:00:00:00:01
RX_MAC ?= 02:00:00:00:00:02
NETMASK ?= 255.255.255.0
OUT ?= ../../../build/proto_diff

ifeq ($(LAYER),eth)
LAYER_FLAGS := -DLAYER_ETH=1
else ifeq ($(LAYER),ipv4)
LAYER_FLAGS := -DLAYER_IPV4=1
else ifeq ($(LAYER),ipv6)
LAYER_FLAGS := -DLAYER_IPV6=1
else ifeq ($(LAYER),tcp)
LAYER_FLAGS := -DLAYER_TCP=1
else ifeq ($(LAYER),udp)
LAYER_FLAGS := -DLAYER_UDP=1
else
$(error 未知 LAYER=$(LAYER), 取 eth、ipv4、ipv6、tcp 或 udp)
endif

CHUNK_SIZE ?= $(if $(filter tcp,$(LAYER)),65536,1400)
SOURCES := init.c common.c ../endpoint_common.c $(LAYER).c
HEADERS := common.h ../endpoint_common.h

COMMON_FLAGS := -static -O2 -Wall -Wextra -D_DEFAULT_SOURCE \
	-DPORT=$(PORT) -DTOTAL_BYTES=$(BYTES)ULL -DCHUNK_SIZE=$(CHUNK_SIZE) \
	-DLAYER_NAME='"$(LAYER)"' -DNETMASK='"$(NETMASK)"' $(LAYER_FLAGS) \
	$(OS_CFLAGS)

TX_INIT := $(OUT)/init-tx-$(BYTES)-$(CHUNK_SIZE)-$(LAYER)$(OS_SUFFIX)
RX_INIT := $(OUT)/init-rx-$(BYTES)-$(CHUNK_SIZE)-$(LAYER)$(OS_SUFFIX)
TX_ARCHIVE := $(OUT)/initramfs-tx-$(BYTES)-$(CHUNK_SIZE)-$(LAYER)$(OS_SUFFIX).cpio.gz
RX_ARCHIVE := $(OUT)/initramfs-rx-$(BYTES)-$(CHUNK_SIZE)-$(LAYER)$(OS_SUFFIX).cpio.gz
TX_STAMP := $(OUT)/init-tx-$(BYTES)-$(CHUNK_SIZE)-$(LAYER)$(OS_SUFFIX).stamp
RX_STAMP := $(OUT)/init-rx-$(BYTES)-$(CHUNK_SIZE)-$(LAYER)$(OS_SUFFIX).stamp

.PHONY: all tx rx tx-payload rx-payload clean FORCE

all: tx rx

tx: $(TX_ARCHIVE)

rx: $(RX_ARCHIVE)

tx-payload: $(TX_INIT)
	@:

rx-payload: $(RX_INIT)
	@:

$(TX_STAMP): FORCE
	@mkdir -p $(OUT)
	@printf '%s\n' '$(TX_IP)' '$(RX_IP)' '$(RX_MAC)' '$(NETMASK)' \
		'$(CHUNK_SIZE)' '$(LAYER)' '$(BYTES)' > $@.tmp
	@cmp -s $@.tmp $@ 2>/dev/null && rm -f $@.tmp || mv -f $@.tmp $@

$(RX_STAMP): FORCE
	@mkdir -p $(OUT)
	@printf '%s\n' '$(RX_IP)' '$(TX_IP)' '$(TX_MAC)' '$(NETMASK)' \
		'$(CHUNK_SIZE)' '$(LAYER)' '$(BYTES)' > $@.tmp
	@cmp -s $@.tmp $@ 2>/dev/null && rm -f $@.tmp || mv -f $@.tmp $@

$(TX_INIT): $(SOURCES) $(HEADERS) $(TX_STAMP)
	@mkdir -p $(OUT)
	@$(CC) $(COMMON_FLAGS) -DROLE_TX=1 \
		-DIP_ADDR='"$(TX_IP)"' -DPEER_ADDR='"$(RX_IP)"' \
		-DPEER_MAC='"$(RX_MAC)"' \
		$(SOURCES) -o $@

$(RX_INIT): $(SOURCES) $(HEADERS) $(RX_STAMP)
	@mkdir -p $(OUT)
	@$(CC) $(COMMON_FLAGS) -DROLE_RX=1 \
		-DIP_ADDR='"$(RX_IP)"' -DPEER_ADDR='"$(TX_IP)"' \
		-DPEER_MAC='"$(TX_MAC)"' \
		$(SOURCES) -o $@

$(TX_ARCHIVE): $(TX_INIT)
	@mkdir -p $(OUT)/stage-tx
	@cp $(TX_INIT) $(OUT)/stage-tx/init
	@cd $(OUT)/stage-tx && find . -print0 | \
		cpio --quiet --null -o -H newc | gzip -9 > ../$(notdir $@)

$(RX_ARCHIVE): $(RX_INIT)
	@mkdir -p $(OUT)/stage-rx
	@cp $(RX_INIT) $(OUT)/stage-rx/init
	@cd $(OUT)/stage-rx && find . -print0 | \
		cpio --quiet --null -o -H newc | gzip -9 > ../$(notdir $@)

FORCE:

clean:
	rm -rf $(OUT)
