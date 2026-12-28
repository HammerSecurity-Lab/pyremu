# proto-test-defs.mk — 协议栈端到端传输测试配置
#
# 构建两个端点的 initramfs 与固件, 启动发送端、接收端和帧级 Broker,
# 传输完成后把 Broker 事件日志、端点输出与摘要写入 PROTO_OUTPUT.
# PROTO_TX_OS 与 PROTO_RX_OS 取 linux 或 bsd; 给出空格分隔的多个取值时,
# 依次运行全部发送端与接收端操作系统组合.
#
# 用法:
#   make test-proto
#   make test-proto PROTO_BYTES=1048576 PROTO_CAPTURE=full
#   make test-proto PROTO_TX_OS=linux PROTO_RX_OS=linux
#   make test-proto PROTO_TX_OS=bsd PROTO_RX_OS=bsd
#   make test-proto PROTO_TX_OS="linux bsd" PROTO_RX_OS="linux bsd"
#   make test-proto PROTOCOL=udp
#   make test-proto PROTOCOL=hci
eth_protocols    := eth ipv4 ipv6 tcp udp
protocols        := $(eth_protocols) hci ieee802154
PROTOCOL         ?= tcp
ifneq ($(filter $(PROTOCOL),$(protocols)),$(PROTOCOL))
$(error 未知 PROTOCOL=$(PROTOCOL), 取 $(protocols))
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
proto_sizes_mal_size  ?= 65536 655360 6553600 65536000
proto_sizes_eth       ?= 0 1 43 44 45 1497 1498 1499 $(proto_sizes_mal_size)
proto_sizes_ipv4      ?= 0 1 1471 1472 1473 65506 65507 65508 $(proto_sizes_mal_size)
proto_sizes_ipv6      ?= 0 1 1231 1232 1233 1451 1452 1453 65526 65527 65528 $(proto_sizes_mal_size)
proto_sizes_udp       ?= 0 1 1471 1472 1473 65506 65507 65508 $(proto_sizes_mal_size)
proto_sizes_tcp       ?= 0 1 1459 1460 1461 65494 65495 65496 $(proto_sizes_mal_size)
proto_sizes_hci       ?= 0 1 671 672 673 65530 65531 65532 $(proto_sizes_mal_size)
proto_sizes_ieee802154 ?= 0 1 117 118 119 $(proto_sizes_mal_size)

# 各协议分块大小默认取对应报文载荷上限, 使总字节数等于边界值时恰好构造
# 达到该协议实际尺寸上限的单个报文.
proto_chunk_size_eth       ?= 1498
proto_chunk_size_ipv4      ?= 65507
proto_chunk_size_ipv6      ?= 65527
proto_chunk_size_udp       ?= 65507
proto_chunk_size_tcp       ?= 65495
proto_chunk_size_hci       ?= 672
proto_chunk_size_ieee802154 ?= 118

# 字节数梯度: 非空时依次以每个取值运行一次完整的端点测试, 每次的输出写入
# PROTO_OUTPUT/size-<字节数>-chunk-<分块大小>. 未显式给出 PROTO_SIZES 时
# 按当前 PROTOCOL 取对应的协议边界梯度.
# 显式给出 PROTO_BYTES 时只运行单个字节数; 显式给出 PROTO_SIZES 时按梯度运行.
ifeq ($(origin PROTO_BYTES),undefined)
PROTO_SIZES      ?= $(proto_sizes_$(PROTOCOL))
else
PROTO_SIZES      ?=
endif
PROTO_BYTES      ?= $(if $(filter $(eth_protocols),$(PROTOCOL)),1048576,4096)
PROTO_CHUNK_SIZE ?= $(proto_chunk_size_$(PROTOCOL))
# 分块大小梯度: 默认只取 PROTO_CHUNK_SIZE, 与 PROTO_SIZES 组成组合.
#   make test-proto PROTOCOL=udp PROTO_SIZES="1 13 1401" PROTO_CHUNK_SIZES="1 13 1400"
PROTO_CHUNK_SIZES ?= $(PROTO_CHUNK_SIZE)
# 待构建与运行的字节数集合: 显式给出 PROTO_SIZES 时取全部梯度, 否则取 PROTO_BYTES.
proto_run_sizes := $(if $(PROTO_SIZES),$(PROTO_SIZES),$(PROTO_BYTES))
PROTO_CAPTURE    ?= meta
PROTO_TIMEOUT    ?= 1200
PROTO_READY_TIMEOUT ?= 120
PROTO_IDLE_TIMEOUT ?= 10
PROTO_SEMANTIC_TIMEOUT ?= 5
PROTO_OUTPUT     ?= output/test-proto
# 可选: 给出参考事件日志路径时, 每次运行把响应流程与结果差分写入 differential.json.
PROTO_REFERENCE_LOG ?=
# 置 1 时在多操作系统组合运行完成后, 以 PROTO_DIFF_REFERENCE 的日志为参考比较
# 其余组合的响应流程与结果; 存在不匹配时返回非零.
PROTO_DIFF_CHECK ?= 0
PROTO_DIFF_REFERENCE ?= linux-linux
# 同时运行的组合数; auto 按可用 CPU 与可用内存扣除各端点主存占用后决定且至多 2,
# 1 为串行; 需要更多并发时显式给出正整数. 每个组合使用独立的输出目录与结果盘.
PROTO_JOBS       ?= auto
PROTO_TRANSPORT  ?= shared
# 置 1 时启用端点启动快照缓存; 同一端点映像与平台配置再次运行时恢复快照.
PROTO_SNAPSHOT   ?= 1
PROTO_SNAPSHOT_DIR ?= $(proto_payload_dir)/snapshots
# 端点操作系统; 可给出空格分隔的多个取值组合运行.
PROTO_TX_OS      ?= linux
PROTO_RX_OS      ?= linux
PROTO_TX_FIRMWARE ?= $(if $(filter bsd,$(PROTO_TX_OS)),$(uboot_fw_jump),$(fw_jump))
PROTO_RX_FIRMWARE ?= $(if $(filter bsd,$(PROTO_RX_OS)),$(uboot_fw_jump),$(fw_jump))
PROTO_TX_KERNEL  ?= $(if $(filter bsd,$(PROTO_TX_OS)),$(uboot_bin),$(linux_img))
PROTO_RX_KERNEL  ?= $(if $(filter bsd,$(PROTO_RX_OS)),$(uboot_bin),$(linux_img))
proto_payload_dir ?= $(abspath $(bins_dir)/proto_diff)
proto_runtime_dir = $(proto_payload_dir)/runtime
proto_runtime_bin = $(proto_runtime_dir)/pyremu-proto/pyremu-proto
FREEBSD_PROTO_LOADER ?= $(proto_payload_dir)/freebsd-init-loader
FREEBSD_PROTO_DISK ?= $(bins_dir)/freebsd-proto.img
PROTO_TX_DISK    ?= $(if $(filter bsd,$(PROTO_TX_OS)),$(FREEBSD_PROTO_DISK),)
PROTO_RX_DISK    ?= $(if $(filter bsd,$(PROTO_RX_OS)),$(FREEBSD_PROTO_DISK),)
PROTO_TX_LOADER  ?= $(if $(filter bsd,$(PROTO_TX_OS)),$(FREEBSD_PROTO_LOADER),)
PROTO_RX_LOADER  ?= $(if $(filter bsd,$(PROTO_RX_OS)),$(FREEBSD_PROTO_LOADER),)
proto_bsd_deps   = $(if $(filter bsd,$(PROTO_TX_OS) $(PROTO_RX_OS)),$(uboot_bin) $(uboot_fw_jump) $(FREEBSD_PROTO_DISK) $(FREEBSD_PROTO_LOADER),)
PROTO_TX_MAC     ?= 3c:ab:cd:ef:97:01
PROTO_RX_MAC     ?= c6:67:67:32:66:02
PROTO_TX_IP      ?= 104.23.79.12
PROTO_RX_IP      ?= 104.1.3.23
PROTO_NETMASK    ?= 255.0.0.0
# 端点主存容量, 单位 MiB.
PROTO_TX_RAM_MB  ?= $(if $(filter bsd,$(PROTO_TX_OS)),1024,128)
PROTO_RX_RAM_MB  ?= $(if $(filter bsd,$(PROTO_RX_OS)),1024,128)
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
proto_loader_init := $(proto_payload_dir)/init-loader
proto_loader_initrd := $(proto_payload_dir)/initramfs-loader.cpio.gz
proto_tx_payload ?= $(proto_payload_dir)/init-tx-$(PROTO_BYTES)-$(PROTO_CHUNK_SIZE)-$(PROTOCOL)$(if $(filter bsd,$(PROTO_TX_OS)),-bsd,)
proto_rx_payload ?= $(proto_payload_dir)/init-rx-$(PROTO_BYTES)-$(PROTO_CHUNK_SIZE)-$(PROTOCOL)$(if $(filter bsd,$(PROTO_RX_OS)),-bsd,)
proto_tx_initrd  ?= $(proto_loader_initrd)
proto_rx_initrd  ?= $(proto_loader_initrd)

proto_snapshot_arg = \
	$(if $(filter 1,$(PROTO_SNAPSHOT)),--snapshot-dir "$(PROTO_SNAPSHOT_DIR)",)
proto_reference_arg = \
	$(if $(strip $(PROTO_REFERENCE_LOG)),--reference-log "$(PROTO_REFERENCE_LOG)",)

# test-proto 运行参数; 快照准备与单次运行共用同一组端点与快照配置.
proto_run_args = \
		--bytes $(PROTO_BYTES) \
		--chunk-size $(PROTO_CHUNK_SIZE) \
		--protocol $(PROTOCOL) \
		--tx-mac "$(PROTO_TX_MAC)" \
		--rx-mac "$(PROTO_RX_MAC)" \
		--tx-ip "$(PROTO_TX_IP)" \
		--rx-ip "$(PROTO_RX_IP)" \
		--netmask "$(PROTO_NETMASK)" \
		--capture $(PROTO_CAPTURE) \
		--timeout $(PROTO_TIMEOUT) \
		--ready-timeout $(PROTO_READY_TIMEOUT) \
		--idle-timeout $(PROTO_IDLE_TIMEOUT) \
		--semantic-timeout $(PROTO_SEMANTIC_TIMEOUT) \
		--output $(PROTO_OUTPUT) \
		--corpus-dir "$(PROTO_CORPUS_DIR)" \
		--transport $(PROTO_TRANSPORT) \
		--tx-os $(PROTO_TX_OS) \
		--rx-os $(PROTO_RX_OS) \
		--tx-firmware $(PROTO_TX_FIRMWARE) \
		--rx-firmware $(PROTO_RX_FIRMWARE) \
		--tx-kernel $(PROTO_TX_KERNEL) \
		--rx-kernel $(PROTO_RX_KERNEL) \
		--tx-initrd $(proto_tx_initrd) \
		--rx-initrd $(proto_rx_initrd) \
		$(if $(PROTO_TX_DISK),--tx-disk "$(PROTO_TX_DISK)",) \
		$(if $(PROTO_RX_DISK),--rx-disk "$(PROTO_RX_DISK)",) \
		$(if $(PROTO_TX_LOADER),--tx-loader "$(PROTO_TX_LOADER)",) \
		$(if $(PROTO_RX_LOADER),--rx-loader "$(PROTO_RX_LOADER)",) \
		--tx-payload $(proto_tx_payload) \
		--rx-payload $(proto_rx_payload) \
		--tx-ram-mb $(PROTO_TX_RAM_MB) \
		--rx-ram-mb $(PROTO_RX_RAM_MB) \
		$(proto_snapshot_arg) \
		$(proto_reference_arg) \
		$(proto_schedule_arg) $(proto_policy_arg)
