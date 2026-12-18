# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project overview

Pyremu 是一个用 Python (CPython 3.15.0) 编写的 RISC-V 模拟器, 模拟多 hart 顺序执行的 CPU 核心, 目标为 RV64 IMAFDC 与 Zicsr/Zifencei/Zbb/Sstc, U/S/M 三级特权级, Sv39 MMU 与 TLB, L2 缓存 (MESI), CLINT 定时器与核间中断, PLIC 与 AIA, 内存映射外设, 引导 ROM, FDT 生成器, 磁盘映像格式解析与交互式调试器 rvdbg. 项目处于开发中期.

**已实现**: RV64 I/M/A/F/D/C; Zicsr, Zifencei, Zbb, Sstc; FENCE/FENCE.I, ECALL/EBREAK/MRET/SRET, WFI, SFENCE.VMA; Sv39 三级页表 (4 KiB 页, 2 MiB 与 1 GiB 超级页; 平台声明 Svadu 时由硬件更新 A/D, 未声明时按缺页处理); 陷态委派 (medeleg/mideleg); PMP (NAPOT/NA4/TOR, 锁定条目, MPRV); 可配置 PMA; PLIC 与 AIA (IMSIC M/S 文件, APLIC S/M 域); virtio-mmio 块设备与网卡; 终端输入输出桥接; 看门狗、随机数发生器、关机与复位请求设备、启动地址寄存器; 引导 ROM; FDT/DTB 生成; RV64 反汇编器; 交互式调试器; 平台配置 (dataclass 预设与 JSON/TOML/YAML 反序列化); 磁盘映像格式的只读解析.

**未实现**: RVV 1.0 向量扩展 (opcode 0x57); H 扩展的两阶段地址翻译与 IMSIC 的虚拟化支持. H 模式 CSR 已定义, 由 `mk/pyremu-feats-defs.mk` 的 `PYREMU_H_EXT` 控制, 默认关闭. 设计见 [docs/plans/04-hypervisor-extension.md](docs/plans/04-hypervisor-extension.md).

## Commands

```bash
# 全部测试 (先构建测试固件, 再运行 pyremu 与 bsp/sittim 的用例)
make test

# 启动 Linux; custom-opensbi 缺失时使用 bsp/firm/opensbi 标准固件, 不构建 sittim
make emu-linux-sh

# UEFI 启动 FreeBSD; 镜像缺省由 bsp/build-freebsd.sh 交叉构建
make emu-freebsd FREEBSD_DISK=/path/to/freebsd.img

# 单个测试文件 / 单个用例
uv run pytest tests/test_trap/test_delivery.py
uv run pytest tests/test_mem_access/test_mmu.py::TestPTEPPN::test_ppn0_field

# 代码检查与格式化
uv run ruff check .
uv run ruff format .

# 覆盖率
uv run pytest --cov=pyremu --cov-report=term

# 启动交互式调试器
python -m pyremu.debugger build/elf/kernel.elf
```

## Architecture

### Package structure

```
pyremu/
  emulator.py               # Emulator(LoadOps, NativeOps, RunOps, SetupOps, WfiOps)
  makefile                  # 生成 configs_gen.py、configs_gen.rs 与 FFI 定义
  debugger.py               # rvdbg 入口, 转出 pyremu/debug/ 的公开符号
  configs_aux.py            # 配置辅助 — 环境变量优先, 回退到 configs_gen
  configs_gen.py            # 由 mk/ 下的配置分片生成 (生成物, 不手工编辑)
  check_configs.py          # mk/ 常量的合法性检查、设备区间分配与保留区间校验

  basic_types/              # 地址区间、有限状态自动机、计数器、共享队列、Trie 与异常
  cli/                      # 命令行公共参数与日志初始化
    common.py               # build_parser, add_log_level, setup_logger
  defaults/                 # 启动与路径默认值

  platform/
    types.py                # InterruptMode、PlatformParams、PeripheralConfig 与 UnsupportedDevice
    specs.py                # DeviceSpec、DEVICE_SPECS 与各外设窗口
    chip_config.py          # 从芯片设备树派生外设配置与补充设备
    config.py               # PlatformConfig — 校验、预设与 JSON/TOML/YAML 反序列化
    devices.py              # DeviceSet、设备能力视图、build_peripherals 与 stop_request

  emu/                      # Emulator 的实现拆分
    setup.py                # SetupOps — hart、总线与外设的装配
    load.py                 # LoadOps — 固件、设备树与 initrd 的装载
    run.py                  # RunOps — 单步与连续执行、停止原因
    wfi.py                  # WfiOps — 全部 hart 等待时的宿主侧空闲等待
    native.py               # NativeOps — 加速执行引擎的状态编组与调用
    state.py                # ExecutionState 与 NativeState — 执行与引擎状态
    hart.py                 # Hart(HartWithRegs), exec_instr() 与 32 位指令的处理函数分发

  nexus/                    # 后端无关的 Ops — 调用方唯一入口
    config.py               # DeviceRunConfig 与 DevAddrRange
    engine.py               # RunConfig、HartRunConfig 与 run_parallel
    hook.py                 # HookContextBuilder 通用执行钩子构建器
    ext_isa.py              # 指令扩展判定
    hart_ffi.py             # HartState 编组与写回
    parts.py                # 设备编组条目
    instr/                  # alu, compressed, decode, fpu
    mem/                    # access, mmu, pmp
    interrupt/              # clint, plic
    peripheral/             # build, serial, spi, types, uart, virtio, watchdog

  core/
    priv_defs.py            # RiscvMode 枚举与 mstatus 位常量
    hart.py                 # HartWithRegs(MemoryAccessOps, TrapOps), CSR 快捷属性
    trap_handler.py         # TrapOps: 陷态投递与返回、WFI、中断检查
    mem_check_aux.py        # MemoryAccessOps: 数据访存与 PMP/PMA 检查
    mmu_ops.py              # MMUOps: 地址翻译与取指校验
    csr_ops.py              # CsrOps: CSR 校验、读取与写入
    registers.py            # Reg/FPR/CSR 模型、工厂函数与 CSR 表
    trap_def.py             # TrapType、cause code 映射、中断优先级与 semihosting 常数

  decoder/                  # 纯 Python 解码定义与执行辅助 — 不导入 nexus
    alu.py, compressed_imm.py, sys_instr.py, mem_instr.py

  memory/
    assembly.py, consts.py  # 内存装配辅助与常量
    bus.py                  # Device ABC、BootRom、DirectRam、MainMem、Bus 与 PMA 检查
    mmu.py                  # PTE、Sv39 页表遍历、translate_va()
    tlb.py, cache_base.py, l2cache.py, pmp.py

  proto_diff/               # 网络协议栈测试
    actions.py, consts.py, endpoint.py, packet.py, trace.py, compare.py,
    shm_link.py
    broker/                 # config, metrics, server
    cli/                    # args, dispatch
    event_log/              # consts, reader, records, validation, writer
    frame_link/             # events, executor, patches, semantics
    fuzz/                   # automaton, corpus, fields, policy/, seed_sequence
    protocols/              # arp, ble, eth, icmp, ieee802154, lorawan, rfid,
                            # schema, tcp, udp, registry
    reasm_pack/             # frag, retrans, seq

  interrupt/
    consts.py, controller.py, fabric.py, clint.py, plic.py, imsic.py, aplic.py,
    irq_sink.py

  peripheral/
    assembly.py, link.py, i2c.py, gpio.py, watchdog.py, crng.py, power_ctrl.py,
    boot_addr.py
    consts/                 # 各外设的寄存器、中断与常量定义
    model/                  # extract, loader, primitives, runtime, semantic
    spi/                    # master, simple, at86rf230/
    uart/                   # device, hci, serial_port
    virtio/                 # mmio, blk, net

  disk/                     # 磁盘映像格式的只读解析
                            # (exfat, fat, ntfs, hfsplus, apfs, btrfs, xfs, ext4)
  crypto/                   # 跨子系统的密码学原语 — hash.py, rand.py, token.py
  sock/                     # 套接字之上的字节流与安全
    errors.py, net_link.py, sec.py, tcp.py
    frame/                  # layout.py, codec.py
    rdp/                    # adapter, msg, private/
  termio/                   # bridge.py (TerminalIO), rings.py, fallback.py, keys.py,
                            # notify.py, tty_ops.py, rx_ops.py, tx_ops.py
  snapshot/                 # 快照文件头、平台指纹、状态与稀疏页归档
    archive.py, errors.py, header.py, platform.py, state.py
  trace/                    # 基本块物理内存执行轨迹与离线覆盖率分析
  preload/                  # Preloader (preloader.py)、放置 (placement.py) 与映像登记 (binaries.py)
  disasm/                   # RV64 反汇编器, 按指令类别分模块 (alu, atom, branch, ...)
  utils/                    # cast, checksum, compare, export, file_ops, isa, mask,
                            # tick, txt_fmt, wrapper
    compression/            # 稀疏页压缩编码、解码与恢复 (lzma, zlib)
    parse_bin/              # ELF、PE、Mach-O 与纯二进制固件解析 (LIEF 延迟导入)
    dev_tree/               # dts/、dtb/、passes/ 与设备树处理
    math/                   # 算术、权重与 FNV 散列工具
    rand/                   # 随机数工具
    type_aux/               # 字节序列与字符串工具

  debug/                    # 调试器实现, 由操作类组合 (见 debug/__init__.py)
    backend.py              # TargetBackend 接口与调试数据类型
    addr, attrs, base, bins, breakpoint, device_map, disasm_view, disk,
    dispatch, exec, mem, mmu_view, reg, snapshot, status, stk_frame,
    tlb_cache, types, utils
    cli/                    # 命令行入口、参数解析与装配
    local/                  # LocalBackend: 本地模式直接访问 Emulator
    remote/                 # client, server, service, types
    sym/                    # lookup, cmd, cmd_files, cmd_modules, model,
                            # elf_idx, loader, registry

  lib/                      # Rust 加速执行引擎与终端守护线程
    cpu/src/                # concurrent/, csr/, ffi/, instr/, interrupt/,
                            # mem/, peripheral/, trace/, tests/, utils/,
                            # state.rs, trap.rs, shared.rs, hart_sched.rs,
                            # hook.rs, consts.rs, configs_gen.rs (生成物)
    termio/                 # 终端输入输出线程: ffi, handle, io, rx, term,
                            # threads, tx, tests/
    defs_aux.py             # 从 LLVM IR 的 DI 元数据生成 FFI 定义
    ffi_spec.json           # 生成物 — 结构体与导出函数声明 (不入版本库)
    defs_gen.py             # 生成物 — ctypes 结构体与函数签名 (不入版本库)
```

### Data flow

1. `utils/parse_bin/` 的 `parse_firmware()` 用 LIEF 解析 ELF、PE、Mach-O 与纯二进制, 得到 `FirmwareImage` (entry_point + segments + symbols).
2. `Emulator.__init__` 按 `PlatformConfig` 装配 Bus、引导 ROM、中断控制器、外设与 hart: 中断控制器经 `InterruptFabric` 创建与接线, 外设经 `build_peripherals` 注册为 `DeviceSet`; 随后初始化终端桥接与加速执行引擎的上下文.
3. `load_firmware(image, load_offset=0)` 将各段写入 RAM, 把各 hart 的 PC 设为入口地址, 并经 `set_boot_addrs()` 写入启动地址寄存器; 装载完成后刷新各 hart 的 itlb 与 dtlb.
4. 可选: `build_default_dtb()` 生成设备树, `load_default_dtb()` / `load_dtb_file()` / `load_dtb_blob()` 写入 RAM 并把地址放入 `a1` (x11); `load_initrd()` 装载初始内存盘. 各装载入口把装入的映像登记到 `pyremu.preload.binaries`, `bins-info` 与 `restart` 经该登记取用映像.
5. 执行循环由 `emu/run.py` 的 `step()` 与 `run()` 承担: 每个未 halted 的 hart 取指并调用 `Hart.exec_instr(instr)`, 在指令边界检查中断并推进 CLINT 时钟. WFI 等待中的 hart 被跳过, 仅轮询中断.
6. `debugger.Debugger` 包装 Emulator, 提供单步、快照与回滚、REPL 命令分发.

### WFI 低功耗等待

- 已有待处理且使能的中断 (`mip & mie != 0`): WFI 立即返回, 中断在指令边界投递.
- 否则 hart 进入 `_waiting`, PC 指向 WFI 的下一条指令; `step()` 跳过该 hart, 不取指也不执行.
- 中断变为挂起且使能时, `deliver_trap` 唤醒 hart.
- `mstatus.TW=1` 且非 M 模式执行 WFI 引起 `IllInstr` 陷态.

### Class hierarchy

```
Reg (core/registers.py)
├── CSR  — access(CsrAccess), xlen, strip_w/strip_mmode/add_dmode
└── FPR  — 浮点寄存器

CacheLineBase (memory/cache_base.py)
├── TLBLine
└── L2CacheLine
CacheBase (memory/cache_base.py)
├── TLB     — 全相联, FIFO/LRU 替换
└── L2Cache — 共享, MESI 一致性

Device (memory/bus.py) — ABC, read(offset, size) / write(offset, data)
├── BootRom
├── CLINT / PLIC / IMSIC / APLIC
├── UART / SPI / I2C / GPIO
├── HartWatchdog / CRNG / PowerCtrl / BootAddrReg
└── VirtIOBlock / VirtIONet

DirectRam / MainMem — 主存读写路径
Bus               — 设备与 RAM 窗口、PMA 检查
PMP               — 条目管理、NAPOT 编解码、地址匹配

PlatformConfig (platform/config.py) — 平台配置, periph: PeripheralConfig (platform/types.py)
└── 工厂方法: sifive_u54(), basic_machine(), minimal(), basic_aia_machine(),
    from_chip(), from_dict/from_json/from_toml/from_yaml()

TrapOps (core/trap_handler.py)          — 陷态、WFI 与中断检查
└── MemoryAccessOps (core/mem_check_aux.py) — 数据访存与 PMP/PMA 检查
    ├── MMUOps (core/mmu_ops.py) — 地址翻译与取指校验
    └── CsrOps (core/csr_ops.py) — CSR 校验、读取与写入
    └── HartWithRegs (core/hart.py)
        └── Hart (emu/hart.py) — 组合 CompressedInstrOps, SysInstrOps, HartFfiOps

DeviceIrqSink (interrupt/irq_sink.py) — 设备中断投递目标, 不实现 Device 接口
```

`HartWithRegs` 持有 `gprs[32]`, `fprs[32]`, `csrs`, `itlb/dtlb`, `pc`, `mode`, `_bus`, `_interrupt_ctrl`, `mem_read_phy`/`mem_write_phy`, LR/SC 保留状态, `_halted` 与 `_waiting`, 以及 `mstatus`/`mtvec`/`mepc`/`mcause` 等快捷 property.

操作类的划分沿用 `pyremu/debug/` 的做法: 方法定义留在原模块, 由 hart 类组合进来, 调用方以 hart 自身为接收者. `HartWithRegs` 的模块依赖顺序为 `priv_defs -> trap_def -> trap_handler -> csr_ops/mmu_ops -> mem_check_aux -> hart`.

**包依赖方向**: `pyremu.nexus` 只导入实现后端 (`pyremu.lib` 与 `pyremu.decoder` 的纯 Python 定义)、`pyremu.core.priv_defs` 的枚举与 `pyremu.utils`; 消费方 (`pyremu.emu`、调试器、内存子系统、终端桥接、用例) 导入 `pyremu.nexus`; 实现后端与 `pyremu.core` 不导入 `pyremu.nexus`. `pyremu.sock` 只导入 `pyremu.crypto` 与 `pyremu.utils`, 不导入调试命令层、执行引擎与协议实现. [tests/test_ops/test_cyclic_deps.py](tests/test_ops/test_cyclic_deps.py) 静态检查这些方向.

### Instruction execution flow

`Hart.exec_instr(instr: int) -> int`:

1. `decode_fields(instr)` 一次性取出全部字段.
2. `check_ext_isa(f, self.ratified_hart_attrs.isa_ext_switches)` 判定指令所属扩展是否在平台声明之内; 未声明时投递 `IllInstr` 并返回 0. 压缩指令与 32 位指令共用这一处判定. 加速执行引擎在 [check_ext_isa.rs](pyremu/lib/cpu/src/instr/check_ext_isa.rs) 作同一判定, 两侧的编码到扩展的对应关系必须逐一对应.
3. `is_compressed` 为真时调用 `self.exec_compressed(instr & 0xFFFF)`, 按象限 (C0/C1/C2) 分发.
4. 否则按 `opcode` 查 `_DISPATCH` 分发到对应的处理函数.
5. 任何 `ValueError` / `NotImplementedError` 统一转为 `self.deliver_trap(TrapType.IllInstr, ...)`.
6. 返回 0 表示 PC 已修改 (跳转或陷态); 返回 2/4 表示调用方负责 `pc += advance`.

**字段解码**: 执行侧由 [nexus/instr/decode.py](pyremu/nexus/instr/decode.py) 的 `decode_fields` 给出 `DecodedFields`; 反汇编侧使用 [disasm/common.py](pyremu/disasm/common.py) 的 `parse_opcode`, `parse_rd`, `parse_func3`, `parse_rs1`, `parse_rs2`, `parse_func7`, `parse_imm12_se`, `parse_imm_s`, `parse_imm_b`, `parse_imm_j`, `parse_imm20_raw`, `parse_compressed`. `sext()` 与各 `mask*` 位于 [utils/mask.py](pyremu/utils/mask.py).

**枚举**: `Opc`, `BrFn3`, `LdFn3`, `StFn3`, `SysFn12`, `AmoFunct5`, `AmoWidth` 定义于 [disasm/common.py](pyremu/disasm/common.py), 并附同名 `*_MAP` 反查表.

### Memory translation & PMA

```
hart.mem_read(va, size) / hart.mem_write(va, data)
  -> hart.translate_addr(va)
      -> satp.MODE == Bare -> VA 即 PA
      -> hart.dtlb.lookup(vpn) 命中 -> 返回 PA
      -> 未命中: translate_va() -> sv39_walk(root_ppn, va)
              L1 (VPN[2]) -> L2 (VPN[1]) -> L3 (VPN[0])
              支持 4 KiB 叶子页, 2 MiB 与 1 GiB 超级页
              -> 结果插入 TLB
      -> 翻译失败 -> deliver_trap(InstrPageFault / LdPageFault / StPageFault, ...)
  -> PMP 检查 -> PMA 检查
  -> hart.mem_read_phy(pa, size) / hart.mem_write_phy(pa, data)
  -> Bus.read/write -> 设备 MMIO (直通) -> L2 缓存 -> RAM
```

**PMA (Physical Memory Attributes)** — Bus 提供 `is_ram_addr()`, `is_device_addr()`, `is_valid_addr()`; `ram_base` 可配置 (默认 `0x8000_0000`); 设备 MMIO 绕过 L2 缓存直通设备; 违例由 `AccessFaultError` 表示.

**安全读写** — Bus 提供供调试器等外部调用方使用的入口: `try_read(addr, size) -> bytes` 对未落入任何设备与 RAM 窗口的地址返回零字节, 自身不捕获异常; `try_write(addr, data) -> bool` 把设备与 L2 缓存的异常转换为返回值.

### Trap handling & delegation

全部陷态处理方法定义在 [core/trap_handler.py](pyremu/core/trap_handler.py) 的 `TrapOps`:

`hart.deliver_trap(cause, tval, is_interrupt)` — 委派感知的陷态入口:

1. `mode != M` 且 `medeleg[exc_code]` (异常) 或 `mideleg[exc_code]` (中断) 置位时, 委派到 S 模式.
2. S 模式投递: 保存到 `sepc`/`scause`/`stval`, 更新 `SPIE`/`SIE`/`SPP`, 切换到 S 模式, 跳转 `stvec`.
3. M 模式投递: 保存到 `mepc`/`mcause`/`mtval`, 更新 `MPIE`/`MIE`/`MPP`, 切换到 M 模式, 跳转 `mtvec`.
4. M 模式下发生的 trap 永不委派.

`hart.check_pending_interrupts()`: 优先级 MEI > MSI > MTI > SEI > SSI > STI; 已委派中断需 S 模式全局使能 (`SIE`); 非委派 M 级中断可抢占 S 模式.

`hart.trap_ecall()` 按当前特权级分发 `EcallFromUmode` / `Smode` / `Mmode`; `hart.trap_mret()` 把 `mode` 恢复为 `MPP`, `MIE` 恢复为 `MPIE`, `pc` 恢复为 `mepc`; `hart.trap_sret()` 把 `mode` 恢复为 `SPP`, `SIE` 恢复为 `SPIE`, `pc` 恢复为 `sepc`; `hart.handle_wfi(instr)` 见上节.

连续执行 (run/continue) 不设指令配额, 也不在连续陷入时自动暂停 hart: 死循环与非法指令引起的陷入循环会持续执行. 停止条件为断点命中、semihosting 停机、全部 hart 停机、时钟源超时、关机与复位请求设备收到请求, 或外部设备暂停事件 (Ctrl+Q).

**trap_def.py** 提供 `TrapType` 枚举 (14 异常 + 10 中断), `trap_cause_code()`, `trap_is_interrupt()`, `trap_cause_name()`, 以及中断优先级 `INT_PRIORITY`、硬件中断源占用的 mip 位 `HW_MIP_MASK` 与 semihosting 序列常数.

## Debugger (rvdbg)

入口为 [debugger.py](pyremu/debugger.py), 实现在 [pyremu/debug/](pyremu/debug/) 中由多个操作类组合而成. 依赖 `prompt_toolkit` (REPL: 方向键历史, Tab 补全, FileHistory 持久化) 与 `rich` (Console, Table, Panel). 命令历史写入 `PYREMU_HISTORY_FILE`, 该路径在 [mk/pyremu-feats-defs.mk](mk/pyremu-feats-defs.mk) 中配置; 未配置时为 `~/.pyremu_history`.

**设计原则**: Emulator 是纯执行引擎, 不承担 I/O; Debugger 负责全部用户界面与状态呈现.

**符号与段注释**: 反汇编输出与栈回溯自动附加符号名 (来自 ELF `.symtab`/`.dynsym`) 和段名 (来自 ELF section headers). 符号以黄色高亮, 段名以灰色显示于行末 `; <sym>  .text` 注释中. `_find_segment(addr)` 按地址查找所属段, `_resolve_symbol(syms, addr)` 查找符号名.

**Tab 补全**: 动态从 `register_gpr()` / `register_fpr()` / `register_csr()` 提取名称, 与命令名一起构建 `WordCompleter`.

**主要命令**:
- 执行: `s`/`step [n]`, `c`/`continue`, `r`/`run [n]`, `watch`, `undo`/`rollback`, `restart`
- 寄存器: `regs`, `reg <name>`, `csr <name>`, `csr list`, `pc [addr]`, `mode`, `mstatus`, `satp`, `status`/`info`, `set`, `csrw`
- 视图: `tlb [vpn]`, `cache [set] [way]`, `tlbflush`, `pt`, `show`, `pmp`/`pmps`
- 内存: `mem <addr> [size]`, `vmem`, `disasm <addr> [len]`, `vdisasm`
- 栈回溯: `stack`/`bt`/`frame`/`f` — GDB 风格, 从 #01 起始编号, `frame N` 切换当前帧并显示其栈内存
- 符号: `sym` (chdir/ls/load/detail/rm/info/count/list/help), `symbols`
- 设备与映像: `devices`/`dev`; `bins-info`; `disk-info`
- 断点: `b`/`bp`
- 配置: `hart <id>`, `help`/`?`, `q`/`quit`

**GDB 风格特性**: 空输入重复上一条命令.

## Examples

[ex./](ex./) 目录包含编程式使用示例 (非交互式):

| 文件 | 说明 |
|------|------|
| [demo_emulator.py](ex./demo_emulator.py) | 纯 Python API: 加载固件, 运行 N 周期, 检查 hart 状态, 输出内存与寄存器内容 |
| [demo_debugger.py](ex./demo_debugger.py) | Debugger 编程接口: 反汇编入口, 单步观测 M 模式到 S 模式的切换 |
| [demo_m_to_s.py](ex./demo_m_to_s.py) | M 模式到 S 模式的移交: 模拟 OpenSBI 到操作系统启动, 观测 UART 输出与 WFI 状态 |
| [demo_s_to_u.py](ex./demo_s_to_u.py) | M 模式到 S 模式再到 U 模式的移交: UART 输入, Sv39 栈保护页, fib 栈帧验证, 病态进程的 S 模式终止 |
| [demo_multi.py](ex./demo_multi.py) | 多 hart 执行 |
| [demo_dts_devices.py](ex./demo_dts_devices.py) | 以芯片设备树为输入装配平台, 复用调试器的 `devices` 命令列出设备地址区间 |

运行: `uv run python ex./demo_emulator.py` (各文件均可独立运行).

### 测试汇编与算法

- [tests/src-env/](tests/src-env/) — 汇编测试源码. [tests/makefile](tests/makefile) 是统一入口, 由根 makefile 的 `test-build` 调用, 委派给 `src-env/multi-proc/` 与 `src-env/s2u/`, 并直接汇编 `lottery_boot.s`, 使用标准 `llvm-mc` / `ld.lld`.
  - `build-multi` 产出 `build/elf/kernel.elf` (kernel.s 与 prog_fib/prog_nqueen/prog_a/prog_b) 与 `build/elf/kernel_ab.elf`
  - `build-s2u` 产出 `build/elf/u_mode_run_fib.elf` (Sv39 + UART 输入 + fib)
  - `build-lottery` 产出 `build/elf/lottery_boot.elf`
  - `m2s/` 与 `zsbl/` 只存放源码, 未接入 makefile
- [tests/src-alg/](tests/src-alg/) — C++ 算法源码 (n-queen, subset, 滑动窗口最大值, 求和方式计数), 供性能测试参考. 该目录的 makefile 尚未随目录布局更新: `all` 目标编译的 `nonsense.c` 不在目录内, 产物目录 `tests/bins/elf` 也不存在, 当前没有可用的构建目标.
- [tests/src-rv8/](tests/src-rv8/) — 部署到根文件系统 `/eval/toy-progs` 的测试程序.

## Testing

共 4305 个用例, 分布于 10 个顶层测试文件 (258 个用例) 与 13 个测试子目录, 计数取自 `pytest --collect-only`. 测试子目录仅在该子系统的测试源达到 1000 行及以上时建立; 未达到时合并为单个顶层文件, 文件名不带方向后缀.

| 目录 | 用例数 | 覆盖内容 |
|------|-------|---------|
| test_dbg/ | 1174 | 断点, TLB 与 L2 缓存视图, 寄存器读写, 状态与 CSR 位域显示, 执行与快照回滚, 页表视图, 栈回溯, 数据类型, 设备总线区间, 符号与映像 |
| test_calc/ | 450 | 压缩指令及其与非压缩等效指令的差分, Zbb/Zba/Zbs, LR/SC 与 AMO, 整数与 F/D 浮点运算 |
| test_ops/ | 369 | 纯 Python 路径的算术与回退分支, 非法编码与扩展开关, 访存与跨页访问, 压缩指令差分, 与加速执行引擎的随机差分, FFI 结构布局, nexus 与 sock 的导入边界 |
| test_peripheral/ | 418 | virtio 块设备与网卡, 描述符链成环保护, 链路帧后端与可替换网卡后端, 网卡 MAC 配置, UART, SPI 与射频, 总线与 PMA, 关机与复位请求, CRNG, 看门狗, 网卡设备树节点 |
| test_trap/ | 329 | cause code 编解码, 投递与委派, mtvec/stvec, ECALL/EBREAK/MRET/SRET, CSR 特权级检查, 访存故障与缺页, 定时器与 MSIP, WFI, 栈溢出 |
| test_proto_diff/ | 313 | 报文头提取, 事件日志, 链路动作, 协议解析与轨迹归一化、差分比较, Broker、共享内存链路、最小端点、语义模型、模糊策略、启动快照与部署矩阵 |
| test_interrupt/ | 255 | IMSIC, PLIC, APLIC, CLINT, IPI 投递链与 MSIP 清除, AIA 配置与 CSR 门控, 加速执行引擎的 PLIC 状态同步 |
| test_mem_access/ | 199 | PTE 与 Sv39 遍历, 超级页, Bare 模式, 逐 hart 的 satp, PMP 编解码与多 hart 隔离, counteren 门控与跨页访问 |
| test_utils/ | 175 | ISA 解析, 异常装饰器与上下文管理器, 位宽掩码, 格式化, 文件路径, 文本格式, 共享队列, 压缩与恢复, 时钟, 计数器 |
| test_cache/ | 146 | MDID CSR 与域隔离, L2 MESI 状态与回写, TLB 查找/替换/刷新, 跨核 TLB shootdown |
| test_emu/ | 106 | 初始化与对象回收, 执行循环与状态导出, 固件装载, 超时与时钟源, WFI 空闲等待与跨 hart 唤醒, 加速执行缓冲区, 终端按键转换 |
| test_dev_tree/ | 74 | 芯片设备树回写为 DTB, `/memory` 与 `/reserved-memory` 的 reg 编码, initramfs 接入 |
| test_tools/ | 39 | 调试统计输出、DTB 转储、协议报告与运行脚本的解析 |

网络组件测试的部署工具与客户机载荷位于 [bsp/trig_proto/](bsp/trig_proto/). Linux 与 FreeBSD 源码树位于 [bsp/os/linux/](bsp/os/linux/) 与 [bsp/os/freebsd/](bsp/os/freebsd/). 固件源码位于 [bsp/firm/](bsp/firm/), 其中 `u-boot/` 是子模块. 内核与镜像的构建脚本为 `bsp/build-*.sh`, 工具链检查共用 [bsp/toolchain.sh](bsp/toolchain.sh).

顶层文件: `test_disasm.py` 95, `test_sock.py` 46, `test_config.py` 43, `test_preload.py` 22, `test_snapshot.py` 15, `test_crypto.py` 14, `test_lottery_boot.py` 11, `test_preempt.py` 8, `test_remote_debug.py` 2, `test_sock_shm.py` 2.

## Peripheral devices

外设模型位于 [pyremu/peripheral/](pyremu/peripheral/), 全部实现 `Device` 接口.

### 设备与寄存器

- **UART** (SiFive NS16550 风格): TXDATA (0x00), RXDATA (0x04), TXCTRL (0x08), RXCTRL (0x0C), IE (0x10), IP (0x14), DIV (0x18). TXCTRL 与 RXCTRL 的 bit0 分别使能发送与接收. 发送方向按 QEMU 的 chardev 模型: 加速执行引擎只写发送环形缓冲区, Python 的 UART 待发送队列非阻塞提交到标准输出; 对端不可写时保留字节, 可写后重试, 连续 `TX_RETRY_LIMIT` 次无进展时丢弃并计数; 模拟器不做行缓冲, 行原子性由受调试程序的控制台锁保证.
- **SPI 主控**: CTRL, STATUS, TXDATA, RXDATA, DIV; 写 TXDATA 时同时捕获到 RXDATA; STATUS 给出空闲与忙标志.
- **I2C 主控**: CTRL, STATUS, DATA, ADDR, PRESCALE; 支持 START/STOP/ACK, 采用即时完成模型.
- **GPIO**: INPUT_VAL, INPUT_EN, OUTPUT_EN, OUTPUT_VAL; 每个引脚可独立配置方向, 外部引脚值经 `set_pin()` 注入.
- **virtio-mmio 传输层** ([virtio/mmio.py](pyremu/peripheral/virtio/mmio.py)): 0x000 至 0x0FF 为设备寄存器, 0x100 起为配置空间; 负责描述符链、可用环推进与已用环回写. 描述符链遍历中某一索引第二次出现即判定为环, 链长同时以队列长度为上界, 两种情况都返回失败. 块设备与网卡共用该层, 各自只保留设备语义.
- **virtio 块设备**: [virtio/blk.py](pyremu/peripheral/virtio/blk.py), 中断号 `VIRTIO_BLK_IRQ = 1`.
- **virtio 网卡**: [virtio/net.py](pyremu/peripheral/virtio/net.py), 队列 0 接收、队列 1 发送; 后端当前只实现回环. 各实例是同一设备模型, 经平台 MMIO 槽位挂接. `net0` 使用标准 S 模式中断路径; `net1` 的中断进入 M 域, 由 APLIC M 与 IMSIC M 文件接受, 供飞地运行时使用. 设备模型不感知执行特权级; `net1` 需要独立中断源、APLIC M 绑定与 PMP 授权, 且不进入 Linux 设备树.
- **看门狗**: WDOG_CTRL, WDOG_TIMEOUT, WDOG_COUNT, WDOG_KICK; 每个 hart 一段, 步长 0x10. 计数单位是 `TIMER_FREQ` 个 tick, 依据宿主单调时钟, 由设备自带的守护线程等待至最早的到期时刻. 任一 hart 到期时拉高中断线, 中断源编号 `WATCHDOG_IRQ = 4`, 由 PLIC 或 APLIC 投递, 设备不写 CLINT 的 msip.
- **随机数发生器**: DATA (0x00, 只读), STATUS (0x04, bit0 恒为 1), ID (0x0C, 取值 0x43524E47); DATA 按访问宽度返回 1、2、4 或 8 字节.
- **关机与复位请求设备** ([power_ctrl.py](pyremu/peripheral/power_ctrl.py)): 向 CTRL (0x00) 写入 0x5555 请求关机, 写入 0x7777 请求复位; 请求一经置位即保持, 由 `PowerCtrl.request` 读出; 请求置位时置位引擎的停止标志与唤醒事件, 连续执行以 `RunStopReason.SHUTDOWN` 或 `REBOOT` 停止. 设备树中声明为 `compatible = "syscon"`, 其下 `poweroff` 与 `reboot` 子节点供 OpenSBI 或 Linux 的 regmap 驱动写入.
- **引导 ROM** ([memory/bus.py](pyremu/memory/bus.py) 的 `BootRom`): 存放零阶段引导程序, 设备树位于基址加 `ROM_DTB_OFFSET`. ROM 的写访问由 `BootRom.write` 拒绝; 加速执行引擎遇到该访问时退出到 Python 侧处理.
- **启动地址寄存器** ([boot_addr.py](pyremu/peripheral/boot_addr.py)): 每个 hart 一个 64 位寄存器, 偏移 `8 * hartid`; 引导 ROM 内的代码读取该寄存器取得下一级程序入口. 设备树中按节点名 `boot-address-reg` 识别.
- **终端 I/O 桥接** ([pyremu/termio/](pyremu/termio/)): 在宿主 stdin/stdout 与 UART 之间转发字节; 不属于内存映射外设, 由 Emulator 创建并注入 UART. `TerminalIO` 独占 stdin 的读取与终端属性的设置/恢复, 管理后台线程与 eventfd; 环形缓冲区在 `rings.py`, libtermio.so 不可用时由 `fallback.py` 轮询 stdin; Emulator 的运行循环经 `drain_rx_feed_uart` 把输入写入 UART, 调试器只负责启动与停止终端会话.

### 默认 MMIO 地址

默认值取自 `mk/` 下的配置分片, 由 `make __configs-gen` 写入 `pyremu/configs_gen.py`; 基址取 0 表示该设备不注册, 设备树中也不生成节点.

| 设备 | 默认基址 | 大小 |
|------|---------|------|
| 引导 ROM | 0x4000_0000 | 128 KiB |
| 启动地址寄存器 | 0, 即禁用 | 4 KiB |
| 关机与复位请求设备 | 0, 即禁用 | 4 KiB |
| CLINT | 0x0200_0000 | 64 KiB |
| PLIC | 0x0C00_0000 | 按 hart 数计算 |
| UART0 | 0x1000_0000 | 4 KiB |
| virtio-blk | 0x1000_5000 | 512 B |
| SPI0 / I2C0 / GPIO0 | 0, 即禁用 | 4 KiB |
| WDOG0 | 0, 即禁用 | 按 hart 数计算 |
| CRNG0 | 0, 即禁用 | 4 KiB |
| virtio-net net0 / net1 | 0, 即禁用 | 512 B |
| IMSIC / APLIC | 0, 即禁用 | 按 hart 数计算 |

中断控制器的基址同为本配置的字段: `plic_base`, `imsic_m_base`, `imsic_s_base`, `aplic_s_base`, `aplic_m_base`. `PYREMU_AIA=1` 时 `PlatformConfig.__post_init__` 把中断模式切换为 AIA 并采用 `configs_gen` 给出的 IMSIC 与 APLIC 基址.

## Flat Device Tree (FDT/DTB)

[pyremu/utils/dev_tree/](pyremu/utils/dev_tree/) — 设备树的解析、读取、回写与生成.

- `build.py` 使用 `libfdt.FdtSw` 顺序 API 按平台配置构建设备树.
- `chip.py` 从芯片 DTS 文本读出平台参数; `rewrite.py` 以该树为底写入模拟器装配出的 RAM 窗口、保留区间与 `/chosen`.
- `parser/` 是由 Zephyr Project 的 `dtlib.py` 拆分而来的 DTS 解析器, 许可证为 BSD-3-Clause.
- `build_default_dtb()` 在写出 `/reserved-memory` 之前校验每个保留区间落在 `[ram_base, ram_base + ram_size)` 之内, 越界时以 `SystemExit` 报出区间与主存范围.
- DTB 地址写入 `a1` (x11) 寄存器供固件使用.

## Important design notes

### FFI struct 布局锁定: Python ctypes 与 Rust `#[repr(C)]` 同步

`HartState`, `TlbEntry`, `InstrToBeExec` 等结构体通过 ctypes 跨越 FFI 边界传递, 两侧布局必须逐字节一致, 否则 Rust 在错误偏移处读取字段并触发 SIGBUS.

Python 侧的 ctypes 定义不是手写的: [defs_aux.py](pyremu/lib/defs_aux.py) 对两个 crate 执行 `cargo rustc --emit=llvm-ir -C debuginfo=2`, 从 LLVM IR 的 DI 元数据读出每个 `#[repr(C)]` 结构体的字段名、字段顺序、字段类型与字节数, 以及未改名的导出函数的源码级类型, 先写 `ffi_spec.json`, 再生成 `defs_gen.py`. 两个生成物不入版本库.

- 重新生成: `make ffi-defs`; `make build-native` 在安装动态库之后自动执行该目标.
- 改动结构体后的检查: [tests/test_ops/test_ffi_layout.py](tests/test_ops/test_ffi_layout.py) 的 `TestFfiSpecDrift` 核对导出函数名集合与 Rust 源码一致, 并断言每个结构体的 `ctypes.sizeof` 等于 DI 元数据给出的字节数.
- **结构体数组, 非数组结构体**: `[TlbEntry; TLB_ENTRIES]` 在两侧必须是连续条目数组, 不能拆成分离字段; 生成器按 DI 的字段类型逐个生成.
- 结构体字段的原子包装类型 (`Atomic<u64>` 等) 按其中的标量类型参与 ctypes 布局.

### GPR 值的 64 位规范化与 Python 位运算

Python 的任意精度整数在位运算 (`|`, `&`, `^`) 中表现不同于有限位宽硬件: 负 Python int 携带无限个前导 `1`, 而 64 位掩码后的正 int 只保留低 64 位, 两者 `==` 不相等, 即使代表同一硬件位模式.

**当前策略**: [utils/mask.py](pyremu/utils/mask.py) 的 `sext(val, bits)` 对 `bits <= 64` 归一化返回 `[0, 2^64)` 范围内的无符号 Python int. 所有 RISC-V 立即数与 32 位操作结果写入 GPR 前均经过此规范化; 需要按有符号数比较时使用 `sint64()` 包装.

### CSR 写入与 property setter 副作用

部分 CSR (如 `satp`) 在写入时需要触发副作用 (更新缓存的 MMU 模式). `HartWithRegs` 通过 property setter 封装了这些副作用. CSR 指令 (`csrrw` / `csrw` 等) 经 `write_csr()` 直接设置 `csrs[name].val` 会绕过 property setter.

**当前实现**: [hart.py:460-476](pyremu/core/hart.py#L460) — `write_csr()` 对 `satp` 显式路由到 `self.satp_val = val`. 若后续新增有副作用的 CSR, 需同步更新此白名单.

```python
# ❌ 直接写 CSR 对象 — 绕过 satp_val setter, _mmu_mode 不更新
self.csrs["satp"].val = val

# ✅ 经 property setter — 同步更新 _mmu_mode
self.satp_val = val
```

### SFENCE.VMA 编码

SFENCE.VMA 的 funct12 编码为 **0x120** (funct7=0b0001001 在 bits[31:25], rs2=0 时; rs2 非 0 时 funct12 = 0x120 | rs2), 不是 0x104. SFENCE.VMA 刷新全部 hart 的 itlb 与 dtlb; 在 `csrw satp` 之后必须执行 `sfence.vma zero, zero` 使地址翻译模式切换生效.

### S 模式陷态处理函数的 sscratch 交换

U 模式触发 trap 时 sp 指向 U 模式栈, 可能已在保护页内; 陷态处理函数直接使用 sp 会二次触发页错误. 入口执行 `csrrw sp, sscratch, sp` 完成 S 模式栈与故障时 sp 的交换, 退出前再用一次 `csrrw sp, sscratch, sp` 恢复.

### Sv39 页表 identity 映射

手工构建 Sv39 页表时, PPN 必须与物理地址匹配. PTE 的编码为:

```
val = flags
    | ((ppn & 0x3FF) << 10)
    | (((ppn >> 10) & 0x1FF) << 20)
    | (((ppn >> 19) & 0x1FFFFFFF) << 29)
```

`li` 伪指令加载大于 32 位的常量时可能展开为多条指令, 调试时用 objdump 确认实际编码, 或用移位与按位或显式构造.

### UART 输入的三层结构

```
UART RXDATA --poll--> 环形缓冲区 --getc--> 行缓冲 --parse--> 结果
  (IP.rxwm)          (64 B)      (阻塞)   (退格编辑)
```

- `uart_poll`: 检查 UART 的 `IP.rxwm`, 把字节移入环形缓冲区, 单次移入的字节数设有上限.
- `uart_getc`: 从环形缓冲区取字节, 为空时先调用 poll 再重试.
- `readline`: 逐字节读取, 遇 `\n` 或 `\r` 终止, 支持 BS (0x08) 与 DEL (0x7F) 退格编辑并回显 `\b \b`.
- `parse_int_simple`: 从以 null 结尾的字符串收集连续数字字符并转换为整数, 无数字时报错.

### medeleg 委派: 页错误需显式委派

仅委派 `ECALL from U-mode` (bit 8) 不足以保证 S 模式捕获 U 模式页错误, 还必须委派 InstrPageFault (bit 12)、LdPageFault (bit 13) 与 StPageFault (bit 15). 未委派的页错误路由到 M 模式; M 模式的处理函数若仅做 `mepc+4; mret`, 错误会被静默跳过, 保护页形同虚设.

### 每个 bug 修复必须附带回归测试

每一个 bug 在修复后必须同步补充至少一个根因等价的测试用例:

- 针对该缺陷的触发条件构造, 使缺陷存在时该用例失败.
- 如涉及位掩码或偏移量, 选择能使修前与修后产生不同结果的具体值.
- 不得去除有效修复, 重新复现失败以证明修复的有效性.

反例: 已有的 `test_megapage_ppn_mask_regression` 使用 `PPN=0xABCD0` (bit 9=0), 而缺陷恰在 bit 9=1 时触发, 故未能拦住 Sv39 2 MiB 掩码回归. 正例: [test_mem_access/test_mmu.py](tests/test_mem_access/test_mmu.py) 的 `test_megapage_ppn_bit9_preserved` 使用真实触发值 `PPN=0x80200`, 并显式断言 `pa != old_buggy_pa`.

## 注释与用语规范

- 注释用中文书写; 标识符、接口名与代码引用保留英文原文, 不在同一句中中英混排.
- 中文句子里只允许出现公认的专业缩略语 (协议如 TCP/DNS, 算法如 SM4/ZUC)、编程语言名与内置数据结构名; 其余英文一律换成公认译名: 写"环形缓冲区"不写 ring, 写"接收缓冲区"不写 recv, 写"尽力而为"不写 best-effort.
- 缩略语必须能独立指代清楚对象: 使用"L2 缓存"或"二级缓存", 不单独写"L2". 同一现象的表述必须唯一、清晰、连贯一致, 不中途变换说法或重复叙述.
- 不得使用比喻、拟人与口语化表述; 动作一律用标准动词 (创建/进入/恢复/终止/读取/写入/删除/移除). 一律不准使用以下说法, 应改用列出的表述:
  - `回归背景` 与 `— 回归 <名词短语>` 写作直接说明该用例覆盖的行为, 如"FIFO 被填满后引起输入停顿的回归测试";
  - `尾字节` 写作剩余的字节;
  - `水位` 写作 FIFO 占用量与比较阈值 rxcnt 的大小关系;
  - `读走`、`搬走`、`腾出` 写作读出、写入、空出;
  - `送达` 写作进入;
  - `滞留` 写作留在;
  - `兜底` 写作该分支的实际行为, 如"poll 超时后仍排空";
  - `解除半边缺失` 写作 `can_rx()` 在 FIFO 满时暂停投递, 恢复投递的另一半缺失;
  - `回显卡死` 写作回显停滞;
  - `落点` 写作投递目标;
  - `写入路径锁存` 写作 IP 在读取时按 FIFO 当前占用与比较阈值算出, 不在写入时置位.
- 中断的响应状态写作"打开/使能/屏蔽/关闭", 中断没有"放开"这一动作.
- 不使用使 IDE 意外高亮的字符; 不把 `->` 当作"变为"使用, 写作"变为"或直接引用原文.
- 同一概念在全项目只用同一个词, 不做同义替换; 术语表登记的词在全项目一律照写.
- 括号只用于枚举返回值、参数这类独立信息; 不准用括号接着阐述已经讲完的内容, 也不准在括号里补充说明.
- 不准新造概念: 一处表述若需要自造名词才能成立, 说明该处没写清事实, 改为直接描述代码的行为, 或先取得同意再引入该名词.
- 数学公式另起一行, 并在该行原有缩进之上再缩进一级.
- 改动一处注释, 必须同时检查该处整段注释是否违反本规范, 一次性改到位, 并核对该处描述的行为与当前代码是否仍然一致.
- 当多个场景需要借用同一术语时, 必须说明各自所指代的对象, 如 2 MB 内存映射槽位、提供给 hart 的可用内存槽位.
- 涉及偏序关系、区间比较、取模以及周期性的概念, 从数学描述的角度叙述, 例如"以 256 作为取模对象, 得到 0 到 255 的可用区间"; 不使用回转、回绕等描述.
- 不使用没有客观标准的修饰语或不科学的同义改写: 一句话要么给出可核查的事实或理由, 要么删掉.
- 新增概念时在本表登记, 表中已有的概念一律按规范用词书写.
- 中文没有权威译名的外来术语, 在每份文件首次出现处写作「中文译名(英文原文)」, 其后只写中文译名.
- 内核侧输出的日志 (驱动 `pr_err`/`pr_info`/`dev_*`, M 模式 `sbi_printf` 等, 最终进入 dmesg) 或缺乏 UTF-8 编解码器支持的场景, 一律只准用 ASCII 字符.
- 布尔变量与布尔参数一律以 `is_` 或 `has_` 前缀声明, 不拿名词、模式名或缩写直接充当布尔名 (不写 `mmode`, 写 `is_mmode`).
- 注释只写该处代码当前的行为与约束. 不写本次改动的理由与命名取舍, 也不在注释里替自己的措辞辩护.
- 成对的概念 (M 域与 S 域、源与目标、读与写) 在配置字段、参数与常量上必须同时命名到位: 新增其中一个时, 既有的那个一并改为对称命名, 同一提交内改完.

术语表:

| 示例概念 | 规范用词 | 禁用 |
|------|---------|------|
| 飞地被执行完毕并回收 | 终止 | 拆除、拆掉、拆解、销毁、关停、停用 |
| 载荷执行到退出 | 自行退出 | 自毁 |
| 飞地时间片耗尽而让出 | 挂起 | — |
| 进程或 hart 之间的同步点 | 同步屏障 | 栅栏 |
| 被试探或被攻击的飞地 | 目标飞地 | 受害者 |
| 事件的最终状态 | 结果、最终状态 | 收场、告终 |
| 2 MiB 内存 | 分区; 块; 页 | 块页、槽 |
| 数组下标 | 索引、槽位 | id |
| 限定进程或线程只在指定的 hart 上运行 | 绑定 | 钉、钉住、固定 |
| 任务在某 hart 上执行 | 运行在 | 落在 |
| 被模拟执行的程序与操作系统 | 受调试程序 | 客机、guest |
| 真实流逝的时间 | 时钟源、时间源 | 墙钟 |
| C 或 Rust 侧一次多指令连续执行 | 加速执行场景、加速执行引擎 | native |
| 中断响应状态的改变 | 打开、使能、屏蔽、关闭 | 放开、关停 |
| 乘加指令并到同一指令前缀 | 合并、整合 | 融合 |
| 以中点与半径表示一个数及其误差界的算术 | 球算术 | 球体算术 |
| 算得值与真值之差; 数值比较所用的判定阈值 | 误差、误差界; 判定阈值 | 容差、公差、容限、偏差 |
| 用于判定真或者假的变量 | 判定 | 门控 |
| 代数上的变形、某种数值需要按单位来表示成对应的形式 | 换算 | 折算 |

## Changelog

关键 bug 修复记录在 [docs/CHANGELOG.md](docs/CHANGELOG.md) 与 [docs/changelogs/](docs/changelogs/) 中.

**归档格式**: `docs/CHANGELOG.md` 仅作索引, 条目按月存放于 [docs/changelogs/](docs/changelogs/) (`YYYY-MM.md`, 最新在前). 新增修复记录写入当月文件顶部; 当月文件不存在时新建并在索引表登记.

## Code style

- **函数签名**: 左括号 `(` 与返回类型 `) -> Type:` 各自独占一行, 参数逐行缩进.
- **注释**: 架构与设计原理用中文; 行内注释可使用任一语言.
- **行宽**: 80 字符 (ruff line-length = 80).
- **Imports**: isort 排序, `combine-as-imports = true`; 所有导入位于文件开头, 禁止在函数内部 import.
- **ruff 规则**: F, E, N, I, W, PL, PERF (忽略 E731 单行 lambda, PLR2004 魔数比较).
- **禁止导入私有符号**: 不 `from module import _PrivateName`, 也不以 `module._private` 的形式跨模块取私有属性; 面内私有映射直接在调用点内联.
- **私有符号的导出范围**: 需要被其它模块引用的私有变量一律去掉前导下划线; 没有被本模块之外引用的全局变量保持私有命名.
- **禁止用 `as` 起别名**: 不写 `import package as alias`, 也不写 `from module import name as alias`. 引用时使用包名加成员全名, 或 `from module import member` 后直接用其本名. 本模块已定义同名符号时, 首选取模块全名引用.
- **新增函数的位置**: 与调用方无关的函数放入公共模块, 由各调用方导入; 与某个操作类共享状态时才作为该类的成员函数.
- **测试命名**: `test_<what>_<outcome>` 或 `test_<outcome>`.
- **文件行数上限**: 功能代码 (非测试) 单文件不超过 1500 行; 超过则拆分为 mixin 或模块.
- **函数行数上限**: 承载业务逻辑的函数 (非测试、命令分发、配置) 不超过 80 行; 超出则提取辅助函数.
- **重构文件的安全流程**: 1) 复制旧文件为 `.txt` 后缀 (避免 Python 模块发现冲突) 2) 在新文件上修改 3) 用 pytest 验证全部通过 4) 删除 `.txt` 旧文件.
- **删除文件原则**: 功能已被替代的空壳文件应删除, 并清理所有引用与文档.

对于汇编文件, 不能将多条语句压在一行作为某种功能的定义.

错误用法:

```asm
    li t0, 10; divu t1, s0, t0; remu t2, s0, t0
    addi t2, t2, '0'; sb t2, 0(s1); addi s1, s1, -1; mv s0, t1
    bnez s0, putdec_loop
```

正确用法:

```asm
    li t0, 10
    # 计算除法结果与余数
    divu t1, s0, t0
    remu t2, s0, t0
    addi t2, t2, '0'
    # 偏移字符串索引位置
    sb t2, 0(s1)
    addi s1, s1, -1
    mv s0, t1
    # 检查是否仍需要继续
    bnez s0, putdec_loop
```

### 异常处理: 在源头封装

当多个调用方围绕同一 API 重复 try/except 时, 应在 API 层提供安全包装 (如 `Bus.try_read`), 而不是在各调用方分散处理.

## Error handling

[utils/wrapper.py](pyremu/utils/wrapper.py) 提供以下装饰器与上下文管理器:

| 名称 | 作用 | 适用场景 |
|--------|------|---------|
| `@seize_err_if_any(logger_enable=True)` | 捕获所有异常, 记录 traceback, 返回 `None` | 通用处理 |
| `@die_if_err` | 捕获异常, 打印 traceback, `sys.exit(1)` | 致命错误 |
| `@seize_val_err(msg)` | 捕获 `ValueError`, 经 `self._err` (Rich) 或 `print` 报告 | 用户输入非法整数 |
| `@silent_on_err` | 静默忽略异常, 返回 `None` | 可安全忽略的操作 |
| `@print_exc_on_err` | 捕获异常并通过 Rich Console 打印 traceback | I/O 操作失败时展示详情 |
| `with raise_as(exc_types, replacement):` | 捕获指定异常并改抛 replacement, 原异常保留为 `__cause__` | 把底层异常转换为本层异常 |

**装饰器设计约定**:
- 命名遵循 `seize_*` 前缀.
- 用于实例方法时, 优先通过 `self._err` / `self._console` (Rich) 输出; 没有这些属性时降级为 `print`.
- 优先在 API 源头提供安全方法, 而非在各调用方使用 `@silent_on_err`.

## Dependencies

- **lief** — ELF/PE 解析
- **libfdt** (pylibfdt) / **pyfdt** — 设备树的生成与节点树操作
- **rich** / **prompt-toolkit** — 调试器终端界面与 REPL
- **loguru** — 日志 (仅 CLI 入口使用)
- **pyyaml** — 平台配置文件反序列化
- **libfsapfs-python**, **libfshfs-python**, **libfsntfs-python** — APFS/HFS+/NTFS 磁盘映像解析
- **pytest** / **pytest-cov** / **pytest-timeout** — 测试框架 (每个用例超时取 `pyproject.toml` 的 `timeout = 10` 秒)
- **ruff** — 代码检查与格式化

## Packaging

`uv build` 产出平台轮子 (`py3-none-<平台>`), 内含 `libdecode.so`、`libtermio.so` 与生成物 `configs_gen.py`、`ffi_spec.json`、`defs_gen.py`; 安装后 `native_available()` 为真. 安装后按 `pyproject.toml` 的 `[project.scripts]` 注册控制台命令, 入口为 `pyremu.debugger:debugger`.

构建前无须手工生成: [setup.py](setup.py) 的 `build_py` 按需执行 `make __configs-gen`、生成 `pyremu/lib/cpu/src/configs_gen.rs`、`cargo build --release` 与 `defs_aux.py`; 产物已存在且新于源码时跳过. 构建要求 make、Rust 工具链与网络, `Cargo.lock` 中的 `softfloat-pure` 为 git 依赖; `PYREMU_CARGO_OFFLINE=1` 给 `cargo build` 加 `--offline`.

`PYREMU_PURE_WHEEL=1 uv build --wheel` 产出 `py3-none-any` 的纯 Python 轮子: 不含两个动态库, 保留生成物; 安装后 `native_available()` 为假, 计算走纯 Python 实现.

sdist 含 Rust 源码、`Cargo.lock`、`mk/`、根 `makefile` 与 `bsp/sittim/config.mk`, 可在目标平台直接构建出同样的轮子.

## Custom LLVM toolchain

自定义指令集 (`ztee` / `zknh`) 组件使用 `/opt/custom-llvm/bin/` 的工具链: `bsp/sittim` 与 `tests/src-alg`. 其余组件 (内核、驱动、tests 汇编、fn_apps) 使用标准 `clang` / `llvm-mc` / `ld.lld`.

**关键注意事项**:

1. `llvm-objdump` 默认不启用 M 扩展反汇编, mul/div/rem 类指令显示为 `<unknown>`; 查看这些指令必须加 `--mattr=+m`. 指令编码本身正确, 模拟器可正常执行.
2. 汇编器的 `--mattr=+m,+a` 启用 M 与 A 扩展; 使用除法的 C 代码需要 `-march=rv64imac` (含 `m`).
3. `li` 伪指令加载大于 32 位的常量时展开为多条指令, 调试时用 `llvm-objdump -d --mattr=+m` 确认实际编码.
4. 编写调试文件以核对调试器与受调试程序时, 必须设置超时时间与最大内存限制. 基本超时为 3 分钟, 不足以复现或诊断时允许增至 5 分钟或 10 分钟, 最长 1 小时; 最大内存不超过 4 GB.

TEE 飞地扩展细节见 [[tee-enclave-extension]] (本地介绍文件).
