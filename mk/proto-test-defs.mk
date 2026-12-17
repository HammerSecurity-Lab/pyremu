# proto-test-defs.mk — 协议栈端到端传输测试配置
#
# 构建两个 Linux 端点的 initramfs 与固件, 启动发送端、接收端和帧级 Broker,
# 传输完成后把 Broker 事件日志、端点输出与摘要写入 PROTO_OUTPUT.
#
# 用法:
#   make test-proto
#   make test-proto PROTO_BYTES=1048576 PROTO_CAPTURE=full
#   make test-proto PROTO_TX_OS=linux PROTO_RX_OS=linux
#   make test-proto PROTOCOL=udp
#   make test-proto PROTOCOL=hci

ETH_PROTOCOLS    := eth ipv4 ipv6 tcp udp
PROTOCOLS        := $(ETH_PROTOCOLS) hci ieee802154
PROTOCOL         ?= tcp
ifneq ($(filter $(PROTOCOL),$(PROTOCOLS)),$(PROTOCOL))
$(error 未知 PROTOCOL=$(PROTOCOL), 取 $(PROTOCOLS))
endif
# 各协议实际报文尺寸对应的载荷字节数梯度; 每个边界前后各取一个取值, 覆盖
# 小于、等于与大于边界的报文. 所有组合均保留 0 与 1, 供正常测试覆盖空载荷
# 与单字节载荷.
# eth: 以太网头 14 字节、数据长度字段 2 字节; 最小帧 60 字节对应载荷 44,
#      MTU 1500 对应帧 1514 字节, 载荷上限 1498.
# ipv4: IPv4 头 20 字节与 ICMP 头 8 字节; MTU 1500 对应载荷 1472,
#       总长上限 65535 对应载荷 65507.
# ipv6: IPv6 头 40 字节与 UDP 头 8 字节; 最小 MTU 1280 对应载荷 1232,
#       以太网 MTU 1500 对应载荷 1452, 载荷长度上限对应载荷 65527.
# udp: IPv4 头 20 字节与 UDP 头 8 字节; MTU 1500 对应载荷 1472,
#      总长上限 65535 对应载荷 65507.
# tcp: IPv4 头 20 字节与 TCP 头 20 字节; MTU 1500 对应载荷 1460,
#      单片总长上限对应载荷 65495.
# hci: L2CAP 默认 MTU 672, 单个 ACL 报文数据上限 65535 减去 L2CAP 头 4.
# ieee802154: MAC 头 9 字节, 最大 PSDU 127 字节对应载荷 118.
PROTO_SIZES_MAL_SIZE  ?= 65536 655360 6553600 65536000
PROTO_SIZES_eth       ?= 0 1 43 44 45 1497 1498 1499 $(PROTO_SIZES_MAL_SIZE)
PROTO_SIZES_ipv4      ?= 0 1 1471 1472 1473 65506 65507 65508 $(PROTO_SIZES_MAL_SIZE)
PROTO_SIZES_ipv6      ?= 0 1 1231 1232 1233 1451 1452 1453 65526 65527 65528 $(PROTO_SIZES_MAL_SIZE)
PROTO_SIZES_udp       ?= 0 1 1471 1472 1473 65506 65507 65508 $(PROTO_SIZES_MAL_SIZE)
PROTO_SIZES_tcp       ?= 0 1 1459 1460 1461 65494 65495 65496 $(PROTO_SIZES_MAL_SIZE)
PROTO_SIZES_hci       ?= 0 1 671 672 673 65530 65531 65532 $(PROTO_SIZES_MAL_SIZE)
PROTO_SIZES_ieee802154 ?= 0 1 117 118 119 $(PROTO_SIZES_MAL_SIZE)

# 各协议分块大小默认取对应报文载荷上限, 使总字节数等于边界值时恰好构造
# 达到该协议实际尺寸上限的单个报文.
PROTO_CHUNK_SIZE_eth       ?= 1498
PROTO_CHUNK_SIZE_ipv4      ?= 65507
PROTO_CHUNK_SIZE_ipv6      ?= 65527
PROTO_CHUNK_SIZE_udp       ?= 65507
PROTO_CHUNK_SIZE_tcp       ?= 65495
PROTO_CHUNK_SIZE_hci       ?= 672
PROTO_CHUNK_SIZE_ieee802154 ?= 118

# 字节数梯度: 非空时依次以每个取值运行一次完整的端点测试, 每次的输出写入
# PROTO_OUTPUT/size-<字节数>-chunk-<分块大小>. 未显式给出 PROTO_SIZES 时
# 按当前 PROTOCOL 取对应的协议边界梯度.
# 显式给出 PROTO_BYTES 时只运行单个字节数; 显式给出 PROTO_SIZES 时按梯度运行.
ifeq ($(origin PROTO_BYTES),undefined)
PROTO_SIZES      ?= $(PROTO_SIZES_$(PROTOCOL))
else
PROTO_SIZES      ?=
endif
PROTO_BYTES      ?= $(if $(filter $(ETH_PROTOCOLS),$(PROTOCOL)),1048576,4096)
PROTO_CHUNK_SIZE ?= $(PROTO_CHUNK_SIZE_$(PROTOCOL))
# 分块大小梯度: 默认只取 PROTO_CHUNK_SIZE, 与 PROTO_SIZES 组成组合.
#   make test-proto PROTOCOL=udp PROTO_SIZES="1 13 1401" PROTO_CHUNK_SIZES="1 13 1400"
PROTO_CHUNK_SIZES ?= $(PROTO_CHUNK_SIZE)
# 待构建与运行的字节数集合: 显式给出 PROTO_SIZES 时取全部梯度, 否则取 PROTO_BYTES.
PROTO_RUN_SIZES := $(if $(PROTO_SIZES),$(PROTO_SIZES),$(PROTO_BYTES))
PROTO_CAPTURE    ?= meta
PROTO_TIMEOUT    ?= 1200
PROTO_READY_TIMEOUT ?= 120
PROTO_IDLE_TIMEOUT ?= 10
PROTO_SEMANTIC_TIMEOUT ?= 5
PROTO_OUTPUT     ?= output/test-proto
# 梯度测试同时运行的组合数; auto 按可用 CPU 与可用内存自动决定且至多 2, 1 为串行.
# 每个组合使用独立的输出目录与结果盘.
PROTO_JOBS       ?= auto
PROTO_SEED_DIR   ?= assets/seeds
PROTO_TRANSPORT  ?= shared
# 置 1 时启用端点启动快照缓存; 同一端点映像与平台配置再次运行时恢复快照.
PROTO_SNAPSHOT   ?= 1
PROTO_SNAPSHOT_DIR ?= $(PROTO_PAYLOAD_DIR)/snapshots
PROTO_TX_OS      ?= linux
PROTO_RX_OS      ?= linux
PROTO_TX_FIRMWARE ?= $(fw_jump)
PROTO_RX_FIRMWARE ?= $(fw_jump)
PROTO_TX_KERNEL  ?= $(LINUX_IMG)
PROTO_RX_KERNEL  ?= $(LINUX_IMG)
PROTO_PAYLOAD_DIR ?= $(abspath $(bins_dir)/proto_diff)
PROTO_TX_MAC     ?= 3c:ab:cd:ef:97:01
PROTO_RX_MAC     ?= c6:67:67:32:66:02
PROTO_TX_IP      ?= 104.23.79.12
PROTO_RX_IP      ?= 104.1.3.23
PROTO_NETMASK    ?= 255.0.0.0
# 端点主存容量, 单位 MiB.
PROTO_TX_RAM_MB  ?= 128
PROTO_RX_RAM_MB  ?= 128
ifeq ($(strip $(PROTO_TX_MAC)),)
override PROTO_TX_MAC := 02:00:00:00:00:01
endif
ifeq ($(strip $(PROTO_RX_MAC)),)
override PROTO_RX_MAC := 02:00:00:00:00:02
endif
ifeq ($(strip $(PROTO_TX_IP)),)
override PROTO_TX_IP := 10.0.0.1
endif
ifeq ($(strip $(PROTO_RX_IP)),)
override PROTO_RX_IP := 10.0.0.2
endif
ifeq ($(strip $(PROTO_NETMASK)),)
override PROTO_NETMASK := 255.0.0.0
endif
PROTO_CROSS_COMPILE ?= riscv64-linux-gnu-
PROTO_LOADER_INIT := $(PROTO_PAYLOAD_DIR)/init-loader
PROTO_LOADER_INITRD := $(PROTO_PAYLOAD_DIR)/initramfs-loader.cpio.gz
PROTO_TX_PAYLOAD ?= $(PROTO_PAYLOAD_DIR)/init-tx-$(PROTO_BYTES)-$(PROTO_CHUNK_SIZE)-$(PROTOCOL)
PROTO_RX_PAYLOAD ?= $(PROTO_PAYLOAD_DIR)/init-rx-$(PROTO_BYTES)-$(PROTO_CHUNK_SIZE)-$(PROTOCOL)
PROTO_TX_INITRD  ?= $(PROTO_LOADER_INITRD)
PROTO_RX_INITRD  ?= $(PROTO_LOADER_INITRD)

proto_snapshot_arg = \
	$(if $(filter 1,$(PROTO_SNAPSHOT)),--snapshot-dir "$(PROTO_SNAPSHOT_DIR)",)
proto_seed_dir_arg = \
	$(if $(strip $(PROTO_SEED_DIR)),--seed-dir "$(PROTO_SEED_DIR)",)
