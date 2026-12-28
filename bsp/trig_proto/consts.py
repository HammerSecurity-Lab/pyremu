# SPDX-LICENSE-IDENTIFIER: MIT
"""协议测试端点、传输与构建路径常量."""

from __future__ import annotations

from pathlib import Path

# 端点平台与外设地址.
VIRTIO_NET0_BASE = 0x1000_7000
VIRTIO_NET0_IRQ = 2
POWER_BASE = 0x1000_8000
SERIAL_BASE = 0x1000_1000
SPI_BASE = 0x1000_2000
EXTRA_VIRTIO_BLK_BASE = 0x1000_6000
EXTRA_VIRTIO_BLK_IRQ = 3

# 协议与操作系统组合.
ETH_PROTOCOLS = ("eth", "ipv4", "ipv6", "tcp", "udp")
PROTOCOLS = (*ETH_PROTOCOLS, "hci", "ieee802154")
SUPPORTED_OS = ("linux", "bsd")
ROLES = ("tx", "rx")
PROTOCOL_FRAME_PROFILE = {
    "eth": "eth",
    "ipv4": "eth",
    "ipv6": "eth",
    "tcp": "eth",
    "udp": "eth",
    "hci": "ble-tun",
    "ieee802154": "ieee802154",
}

# 默认传输、超时与端点配置.
DEFAULT_PORT = 12345
DEFAULT_BYTES = 1 << 20
DEFAULT_READY_TIMEOUT_S = 120.0
DEFAULT_IDLE_TIMEOUT_S = 10.0
DEFAULT_SEMANTIC_TIMEOUT_S = 5.0
COMPLETION_IDLE_GRACE_S = 2.0
DEFAULT_REORDER_WINDOW = 64
CONNECT_TIMEOUT_S = 30.0
STOP_TIMEOUT_S = 5.0
DEFAULT_ETH_CHUNK_SIZE = 1400
DEFAULT_CHUNK_SIZES = {
    "tcp": 65536,
    "hci": 512,
    "ieee802154": 64,
}
DEFAULT_TX_MAC = bytes.fromhex("020000000001")
DEFAULT_RX_MAC = bytes.fromhex("020000000002")
DEFAULT_TX_IP = "10.0.0.1"
DEFAULT_RX_IP = "10.0.0.2"
DEFAULT_NETMASK = "255.255.255.0"
DEFAULT_RAM_MB = 128
DEFAULT_BSD_RAM_MB = 1024
DEFAULT_HARTS = 1
DEFAULT_BSD_HARTS = 2
DEFAULT_BOOTARGS = (
    "earlycon=sbi console=ttySIF0 irqaffinity=0 rdinit=/init panic_on_warn=1"
)

# 启动映像地址与保留区间.
UBOOT_LOAD_ADDR = 0x8020_0000
# FreeBSD 启动只保留 OpenSBI 占用的区间 [0x80000000, UBOOT_LOAD_ADDR);
# U-Boot 装载在 UBOOT_LOAD_ADDR, 由 U-Boot 自行维护其所有权.
# 端点平台默认值; 与 mk/ 下的默认平台配置一致.
DEFAULT_RAM_BASE = 0x8000_0000
DEFAULT_ROM_BASE = 0x4000_0000
DEFAULT_ROM_SIZE = 0x20000
DEFAULT_TIMER_FREQ = 100_000
DEFAULT_PMP_ENTRIES = 64
DEFAULT_ISA = "rv64imacfd_sstc_zba_zbb_zbs_zicsr_zifencei"
DEFAULT_KERNEL_LOAD_ADDR = 0x8040_0000
FREEBSD_RESERVED_MEM_SIZE = UBOOT_LOAD_ADDR - DEFAULT_RAM_BASE

# 仓库与默认产物路径.
REPO_ROOT = Path(__file__).resolve().parents[2]
OUTPUT_DIR = REPO_ROOT / "build/proto_diff"
RUN_OUTPUT_DIR = REPO_ROOT / "output/test-proto"
DEFAULT_SNAPSHOT_DIR = OUTPUT_DIR / "snapshots"
DEFAULT_CORPUS_DIR = OUTPUT_DIR / "corpus"
DEFAULT_FIRMWARE = REPO_ROOT / "build/elf/opensbi_fw_jump.elf"
DEFAULT_KERNEL = REPO_ROOT / "bsp/os/linux/arch/riscv/boot/Image"
DEFAULT_FREEBSD_FIRMWARE = REPO_ROOT / "build/elf/opensbi_fw_jump_uboot.elf"
DEFAULT_FREEBSD_KERNEL = REPO_ROOT / "bsp/firm/u-boot/u-boot.bin"
DEFAULT_FREEBSD_DISK = REPO_ROOT / "build/freebsd-proto.img"
DEFAULT_FREEBSD_LOADER = OUTPUT_DIR / "freebsd-init-loader"
DEFAULT_KERNEL_SYMBOLS = REPO_ROOT / "bsp/os/linux/vmlinux"
DEFAULT_FREEBSD_KERNEL_SYMBOLS = REPO_ROOT / "build/sym/bsd-kernel"
PROTO_RANGE_SCRIPT = REPO_ROOT / "tools/gen/extract_proto_ranges.sh"

# 装载器与启动快照格式.
LOADER_INITRD = OUTPUT_DIR / "initramfs-loader.cpio.gz"
LOADER_VERSION = 1
LOADER_HEADER_SIZE = 512
LOADER_CONFIG_OFFSET = 256 * 1024 * 1024
LOADER_PAYLOAD_OFFSET = LOADER_CONFIG_OFFSET + LOADER_HEADER_SIZE
LOADER_MAX_PAYLOAD = 4 * 1024 * 1024
DISK_IMAGE_SIZE = LOADER_PAYLOAD_OFFSET + LOADER_MAX_PAYLOAD
SNAPSHOT_STATE_VERSION = 2
CPIO_HEADER_SIZE = 110
CPIO_MAGIC = (b"070701", b"070702")
CPIO_HEX_WIDTH = 8
CPIO_FILESIZE_OFFSET = 6 + 6 * CPIO_HEX_WIDTH
CPIO_NAMESIZE_OFFSET = 6 + 11 * CPIO_HEX_WIDTH

# 输出目录与文件名.
READY_MARKER = {"tx": "TX interface ready", "rx": "RX interface ready"}
RESULT_DIR = "results"
TRACE_DIR = "traces"
DIFFERENTIAL_FILE = "differential.json"
SCRATCH_ROUND = ".current-round"
CRASH_OUTPUT_DIR = "crashes"
WORK_DIR_PREFIX = "pyremu-proto-"
NET_SYM_OFFSET_FILE = "network-symbol-offsets.txt"
DIFF_CHUNK_BYTES = 1 << 16
MAX_DIFF_RANGES = 256
DIFF_PRINT_LIMIT = 20

# 终端颜色.
ANSI_WARN = "\033[1;33m"
ANSI_RESET = "\033[0m"

# 崩溃识别标记; 匹配前统一转为小写.
CRASH_MARKERS = (
    "bug:",
    "kernel bug at",
    "corruption",
    "ubsan:",
    "kfence:",
    "oops",
    "kernel panic",
    "panic:",
    "unable to handle kernel",
    "sbi_trap_error",
    "general protection fault",
    "fatal exception",
    "fatal trap",
    "kernel trap",
    "kdb: stack backtrace",
    "kdb: enter",
)
