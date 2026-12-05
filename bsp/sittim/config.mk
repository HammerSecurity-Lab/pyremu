
# 时钟源频率 (Hz). 模拟器按该频率推进 mtime,
# DTB 的 timebase-frequency 取同一值.
TIMER_FREQ ?= 100000
# 调度定时器的中断频率 (Hz), 即调度所依赖的最小触发频率.
# 运行时每 TIMER_FREQ / SCHED_FREQ 个时钟源计数请求一次中断.
SCHED_FREQ ?= 1000


# 可信应用时间片, 以调度定时器的中断次数计.
# 非零: 消耗到达该次数后经 SUSPEND 让出.
# 0: 不限制.
TIME_QUOTA ?= 1000

## 浮点支持
# 置 false 时不保存与恢复 32 个浮点寄存器
# 现场代码, 载荷不得使用浮点指令. 平台未实现 F 与 D 扩展时须置 false.
FPU_ENABLE ?= true

## UART 配置
UART_BASE   ?= 0x10000000
UART_TXDATA ?= 0x00          # 发送数据寄存器偏移
UART_RXDATA ?= 0x04          # 接收数据寄存器偏移
UART_TXCTRL ?= 0x08          # 发送控制寄存器偏移
UART_TXEN   ?= 0x1           # 发送使能位

## 飞地侧网卡
# 网卡 MMIO 窗口, NET_BASE 为起始物理地址, NET_SIZE 为窗口字节数.
# 该窗口由 PMP 直接授予飞地, S 模式驱动在窗口内收发帧.
# M 模式的中断通路按同一地址读写中断状态与中断确认寄存器, 两侧必须指向同一设备.
# NET_BASE 须按 NET_SIZE 对齐, NET_SIZE 须为 2 的幂.
# 取 0 表示平台不提供该设备.
NET_BASE ?= 0 # 0x10008000
NET_SIZE ?= 0 # 0x200

## 栈内存最大容量
SMODE_STACK_SIZE ?= 0x10000  # S 模式栈字节数, 默认 64 KiB

# PIE: 链接基址为 0, 运行时重定位修正
LINK_BASE ?= 0x0

## 虚拟地址布局
# 管理器虚拟地址空间的基址.
ENCLAVE_MAN_VA_START        ?= 0xFFFF_FFE0_0000_0000

# 扩展模块虚拟地址空间的基址.
# 必须高于管理器基址, 否则 ecall_aux::va_to_pa 会把模块地址按管理器的偏移换算.
ENCLAVE_MODULE_LOAD_VA_INIT ?= 0xFFFF_FFF0_0000_0000

# 扩展模块共用的地址空间大小, 每个模块占一个 2 MiB 窗口.
# 越过该上界即失败, 故该值决定可同时驻留的模块数.
EXT_MODS_VAS_SIZE           ?= 0x400_0000
# 线性映射的物理区间 [LINEAR_MAP_START, LINEAR_MAP_START + LINEAR_MAP_SIZE).
# 映射到 [LINEAR_MAP_OFFSET, LINEAR_MAP_OFFSET + LINEAR_MAP_SIZE).
# 不得与管理器及扩展模块的地址空间重叠.
LINEAR_MAP_START  ?= 0x1_4000_0000
LINEAR_MAP_SIZE   ?= 0x3_4000_0000
LINEAR_MAP_OFFSET ?= 0xFFFF_FFC0_0000_0000

# U 模式区自 1 GiB 起.
# 堆自 UMODE_HEAP_START_ALIGNED 向上增长.
# 栈自 UMODE_STACK_TOP_VA 向下增长.
# mmap 自 UMODE_MMAP_BASE 向上增长.
UMODE_HEAP_START_ALIGNED ?= 0x1_0000_0000
UMODE_STACK_TOP_VA ?= 0x1_4000_0000
UMODE_MMAP_BASE ?= 0x2_0000_0000


## 远程证明相关
# 是否校验扩展模块映像的签名
# 	false = 跳过
# 	true = 取入模块映像时须先验签通过
ATTEST_ENABLE ?= true

# secp256r1 压缩公钥
# 模块映像的签名须用此密钥对的私钥签发
# 需改写成你自己的公钥
ATTEST_PUB_KEY ?= 0x02,0xf9,0x1e,0x35,0xe8,0x6e,0xae,0x2b,0x8b,0x07,0x29,0x83,0x27,0x8c,0x3e,0x82,0x08,0x7c,0xde,0x39,0x07,0x78,0x09,0x66,0x48,0x77,0x48,0xe9,0x8f,0x16,0xc0,0xa0,0xa6
# 上述公钥对应的私钥的路径, 相对 bsp/sittim. 供签名扩展模块映像的 signer
ATTEST_PRIV_KEY_PATH ?= ../attest-keys/attest_priv.pem

## 诊断输出
# 编译时非 0则启用诊断输出
# 作用到编译选项 cargo --features diagnostic.
DIAGNOSTIC ?= 0
