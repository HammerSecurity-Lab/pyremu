# 计划三 依芯片设备树配置模拟器、总线补充与客机输出串行化

**状态**: 实现中 (步骤 1 至 4 已实现, 待 chip.dts 手工复核)

## Context

`output/chip.dts` 描述的目标平台与模拟器的默认配置不同: 串口在 `0x64000000`, RAM 为 512 MiB,
另有启动地址寄存器 `boot-address-reg@1000` 与引导只读存储器 `rom@10000`; 默认配置的串口在
`0x10000000`, RAM 为 128 MiB, 后两个设备未建模. 需要让模拟器按这份描述装配平台与总线, 并在
代码层面拒绝互相冲突的入参.

同时, 多个 hart 共享同一串口时, 每字节一次 `os.write` 使两个 hart 的输出在字节处交错
(`>> regre` 与内核日志相互插入), 控制台无法直接阅读; 宿主 stdout 写满时该写入还会阻塞执行
线程, 使固件与 Linux 驱动同时停住.

## 步骤

### 1. 客机输出的非阻塞提交 (QEMU 式)

- 按 QEMU 的 chardev 与 serial 设备做法实现, 不做按 hart 的行缓冲: 标准输出
  只有一个写者, 即 UART 的待发送字节队列. TXDATA 写入入队后立即作一次非阻塞
  提交; 对端不可写时保留剩余字节, 由终端归档线程、回退轮询线程或执行循环在
  可写后继续提交, 不阻塞执行线程.
- 连续 `TX_RETRY_LIMIT` 次提交没有进展时丢弃剩余字节并计数, 与 QEMU 的
  `MAX_XMIT_RETRY` 在重试耗尽后放弃该字节的做法一致; 丢弃计数在退出时报告.
- 加速执行引擎不直接写标准输出: `no_stdout` 取 1, 引擎只把 (hart, 字节) 写入
  发送环形缓冲区, 由 Python 统一消费并提交.
- 行原子性由受调试程序内的控制台锁保证, 与真实串口及 QEMU 的行为一致; 模拟器
  不改变字节到达标准输出的顺序.
- hart 日志按 hart 分流, 逐字节写入的顺序不变; 多串口时的日志命名见 completed.md 的多串口支持实施结果.

### 2. 总线与设备补充

- 新增启动地址寄存器外设: 每 hart 一个 64 位寄存器, 偏移 `8 * hartid`, 可读可写; 区间内其余
  偏移读回 0, 写入丢弃.
- `PeripheralConfig` 增加启动地址寄存器的基址与大小, 取 0 表示不注册, 默认 0, 既有配置不受影响.
- 引导只读存储器的基址与大小可由设备树给出, 仍经 `Bus.add_boot_rom` 注册.
- 装载固件后把入口地址写入各 hart 的启动地址寄存器, 供引导只读存储器中的代码读取.

### 3. 设备树解析与 `--chip-dts`

- 新增读取 DTB 的模块: 取 `/memory` 的 reg, `/cpus` 的子节点数与 `timebase-frequency`,
  serial、clint、plic、crng、virtio、boot-address-reg、rom 的 reg, 产出 `PlatformConfig` 与
  `PeripheralConfig` 的覆盖值.
- `.dts` 先经 `dtc -I dts -O dtb` 转换; 解析在构造 `PlatformConfig` 与 `Emulator` 之前完成,
  因为外设在 `Emulator.__init__` 中注册, RAM 区间还影响固件装载与 ROM 启动判定.
- 命令行显式给出的 `--ram-size`、`--ram-base`、`--harts`、`--rom-base`、`--rom-size` 优先, 默认值
  改为 None 哨兵; 未给出时取文件中的值.
- 交给客机的设备树即该文件的 blob, 不再经 `dtb.py` 生成.
- 树中未建模的节点忽略: `debug-controller@0`、`error-device@3000`、`clock-gater@100000`、
  `cache-controller@2010000`、各 `fixed-clock`、`memory@8000000`.

### 4. 冲突断言

- 参数: `--chip-dts`、`--fdt-file`、`--no-fdt` 入同一互斥组; `--fdt-addr` 只决定设备树的装载地址,
  留在组外.
- 地址窗口: `PlatformConfig.__post_init__` 断言 RAM、引导只读存储器、启动地址寄存器与全部
  外设窗口两两不重叠; 基址取 0 的设备不参与.
- 设备树给出的取值与命令行取值合并之后作同一组断言, 不区分来源.

### 5. 固件侧对齐 (登记, 不在本次改动内)

- `CONFIG_RAND_DEV_BASE`、`CONFIG_ENCLAVE_NET_BASE`、`CONFIG_POOL_BASE` 与
  `CONFIG_POOL_SIZE` 需与 `--chip-dts` 同源; 当前前者为 0, 后三者取 mk/ 下的默认值.

## 落点

| 文件 | 改动 |
|------|------|
| pyremu/peripheral/uart/device.py | 待发送队列、非阻塞提交、重试与丢弃计数 |
| pyremu/termio/bridge.py | 归档线程消费环形缓冲区并交由 UART 提交 |
| pyremu/emu/native.py | `no_stdout=1`, 每轮消费并提交待发送字节 |
| pyremu/lib/cpu/src/peripheral/uart.rs | 引擎直写路径默认关闭, 保留兼容分支 |
| pyremu/peripheral/boot_addr.py | 新增启动地址寄存器 |
| pyremu/platform/ | 新增字段与窗口不重叠断言 |
| pyremu/emu/setup.py | 注册启动地址寄存器 |
| pyremu/utils/dev_tree/ | 新增 DTB 读取 |
| pyremu/debug/cli/ | `--chip-dts`、互斥组、取值优先级 |

## 验证

- 新增用例: 宿主管道写满时保留待发送字节且不阻塞, 重试上限到达后丢弃并计数;
  两个 hart 交替写同一串口时字节按写入顺序到达; 启动地址寄存器的读写与越界;
  设备树取值覆盖与命令行优先; 参数冲突与地址窗口冲突各一条.
- 既有相关用例: `tests/test_peripheral/test_uart.py`、`tests/test_dbg/cli/test_cli.py`、
  `tests/test_emu/`、`tests/test_dev_tree/test_dtb.py`.
- 静态检查: `uv run ruff check .` 与 `uv run ruff format --check .`.
- 手工: 以 chip.dts 启动, 控制台按整行输出, hart 日志与原顺序一致.

---
