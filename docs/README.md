# Pyremu — RISC-V 64 位模拟器

|缩略 |含义      |
|:--:|:---------:|
|P{y} | Protocol/python    |
|r   | riscv/rust|
|emu | emulator  |

Pyremu 是一个用 CPython3.15.0 编写的 **RISC-V 指令集模拟器与交互式调试器**，面向固件调试、TEE 开发、操作系统调试等场景。

可模拟多 hart 执行，支持 RV64 **IMAFDC** 指令扩展与 Zicsr/Zifencei/Zbb/Sstc，U/S/M 三级特权级，Sv39 虚拟内存，L2 缓存 MESI 一致性协议，以及 CLINT、PLIC、AIA(IMSIC 与 APLIC) 等中断控制器。

![加载符号](../assets/img/load-syms.png)
![获取调用栈](../assets/img/dump-kern-stk.png)
![运行linux](../assets/img/run-linux.png)

## 快速上手

```bash
uv sync && source .venv/bin/activate

# 加载零阶段加载器作为上电初始化代码，
# 设置内存基址为0x8000_0000
# 同时以交互式调试器加载固件
python -m pyremu.debugger \
--ram-base=0x80000000     \
--preload build/tee/firm-bin/kei.sav:0x40000000 \
build/tee/elf/custom_opensbi_fw_payload.elf # 这个需要自己建opensbi或者别的兼容sbi调用规范的elf文件。

# 纯 Python API 示例
python ex./demo_emulator.py

# 项目根目录下
make test                         # 构建固件与加速库后运行 sittim 与全部 pytest 用例
make cov-test                     # 带覆盖率的测试

uv run pytest tests/              # 全部测试
uv run pytest tests/test_trap/    # 单个套件
uv run ruff check .               # 代码风格
uv run ruff format .              # 自动格式化
uv run python tools/gen/dump_dtb.py   # 导出当前平台的 DTB
uv run python tools/parse/jmp_instr_counter.py  # 统计基本块终结指令的静态条数

```

## 提交前检查 (pre-commit)

仓库自带的 [tools/hooks/git-pre-commit.sh](../tools/hooks/git-pre-commit.sh) 在每次
`git commit` 前运行检查与格式化: `tools/lint/py.sh`、`tools/lint/rs.sh` 与 `tools/lint/c.sh`
依次检查暂存文件, 需要格式化的文件由脚本格式化并加入索引, 静态检查不通过时中止提交. 检查全部
通过后由 `tools/test.sh --full` 执行 `make test`, 用例失败同样中止提交. `make test` 需要
`llvm-mc`、`ld.lld`、`cargo` 与 `uv`.
Git 默认只从 `.git/hooks/` 读取钩子, 需在仓库根目录执行一次以下命令, 建立指向该脚本的符号链接:

```bash
ln -sf ../../tools/hooks/git-pre-commit.sh .git/hooks/pre-commit
```

该符号链接位于当前克隆的 `.git/hooks/` 下, 不影响其他克隆; 重新克隆或更换机器后需再次执行。
取消绑定用 `rm .git/hooks/pre-commit`。先前用 `git config core.hooksPath` 指定过钩子目录的克隆
需先执行 `git config --unset core.hooksPath`。


## 已实现的 RISC-V 特性

| 模块 | 内容 |
|------|------|
| **指令集** | RV64 IMAFDC：基础整数、乘除（M）、原子操作与 LR/SC（A）、单精度与双精度浮点（F/D）、压缩指令（C） |
| **扩展** | Zicsr：CSR 读写；Zifencei：FENCE.I；Zbb：位操作；Sstc：`stimecmp` 与 `stimecmph` |
| **特权级** | U/S/M 三级；ECALL、EBREAK、MRET、SRET；陷态经 `medeleg` 与 `mideleg` 委派到 S 模式；WFI 使 hart 停止取指与执行，中断到达后唤醒，`mstatus.TW` 置位时非 M 模式执行 WFI 引起非法指令陷态 |
| **虚拟内存** | Sv39 三级页表遍历，4 KiB 页与 2 MiB、1 GiB 超级页；每 hart 独立的指令 TLB 与数据 TLB，全相联，FIFO 或 LRU 替换；SFENCE.VMA 刷新全部 hart 的 TLB |
| **内存保护** | PMP 默认由 `PlatformConfig.pmp_entries` 配置；NAPOT、NA4、TOR 匹配；`mstatus.MPRV` 置位且 `MPP` 为 S 或 U 时按该特权级检查；PMA 按 RAM 窗口与设备 MMIO 路由，未落入任何窗口的访问报告访问故障 |
| **缓存** | 共享 L2 缓存，MESI 一致性协议 |
| **中断** | CLINT：`mtime`/`mtimecmp` 定时器与 MSIP 核间中断；PLIC：电平语义，每 hart 一对 M/S context；AIA：每 hart 一个 IMSIC M 文件与一个 S 文件，APLIC 的 S 域与 M 域把有线中断转为 MSI；投递优先级 MEI > MSI > MTI > SEI > SSI > STI |
| **外设** | UART、SPI、I2C、GPIO、看门狗、随机数发生器、关机与复位请求设备；virtio-mmio 块设备与网卡，网卡分宿主侧与飞地侧两个实例；终端输入输出桥接 |
| **平台** | FDT 设备树生成；PlatformConfig 预设 `basic_machine`、`minimal`、`sifive_u54` 与 `basic_aia_machine`，支持从芯片设备树、JSON、TOML、YAML 反序列化 |

未实现：
- RVV 1.0 向量扩展（opcode 0x57）
- 以及 H 扩展的两阶段地址翻译与 IMSIC guest 中断文件。


## 项目结构

```
pyremu/                       模拟器包
  emulator.py                 Emulator 的构造流程与公开接口
  debugger.py                 rvdbg 交互式调试器入口
  platform/                   平台配置与设备定义
    types.py                  中断模式、装配参数、外设配置与未支持的设备
    specs.py                  设备窗口定义
    chip_config.py            从芯片设备树派生或补充配置
    config.py                 PlatformConfig 与校验、预设、反序列化
    devices.py                设备集合、能力视图与 build_peripherals
  configs_aux.py              配置读取, 环境变量优先, 回退到 configs_gen
  configs_gen.py              由 mk/ 下配置自动生成的定义
  basic_types/                地址区间、有限状态自动机、计数器、共享队列、Trie 与异常
  cli/                        命令行公共参数与日志初始化
  defaults/                   启动与路径默认值
  emu/                        执行循环、状态同步与装配的拆分实现
    setup.py                  总线、中断控制器、外设与 hart 的装配
    load.py                   固件、设备树与初始内存盘的装载
    run.py                    执行循环、时钟推进与 WFI 休眠
    wfi.py                    全部 hart 等待时的宿主侧空闲等待
    native.py                 加速执行引擎的状态同步与退出处理
    state.py                  ExecutionState 与 NativeState
    hart.py                   32 位指令执行与分发
  debug/                      调试器实现, 由多个操作类组合而成
    backend.py                TargetBackend 接口与调试数据类型
    local/                    LocalBackend: 本地模式直接访问 Emulator
    base.py                   共享状态、hart 访问与输出
    cli/                      命令行入口、参数解析与装配
    dispatch.py               REPL 命令分发与帮助
    exec.py                   指令执行、快照回滚与写监控
    breakpoint.py             断点的设置、命中检查与条件求值
    reg.py                    通用寄存器与 CSR 的读写命令
    mem.py                    虚拟与物理内存读写、地址解析、反汇编
    stk_frame.py              栈回溯与跨特权级边界帧
    status.py                 hart 状态与 CSR 位域显示
    tlb_cache.py              TLB 与 L2 缓存的视图
    mmu_view.py               PMP、SATP 与页表遍历的视图
    device_map.py             主存、存储区间与虚拟设备的总线区间列表
    bins.py                   已装入映像的物理地址范围
    disk.py                   磁盘映像的格式摘要与块布局
    snapshot.py               快照保存与恢复命令
    local/                    LocalBackend: 本地模式直接访问 Emulator
    remote/                   远程调试的客户端、服务端与协议适配
    sym/                      多来源符号的解析、加载与登记
  core/                       处理器核心
    priv_defs.py              特权级枚举与 mstatus 位常量
    hart.py                   寄存器文件与 mstatus 快捷属性
    trap_handler.py           TrapOps: 陷态投递、中断检查与陷态返回
    mem_check_aux.py          MemoryAccessOps: 数据访存与 PMP/PMA 检查
    mmu_ops.py                MMUOps: 地址翻译与取指校验
    csr_ops.py                CsrOps: CSR 校验、读取与写入
    registers.py              寄存器与 CSR 模型
    trap_def.py               陷态类型与 cause 编码的互查
  decoder/                    纯 Python 解码定义
    alu.py, compressed_imm.py, sys_instr.py, mem_instr.py
  nexus/                      后端无关的操作入口与 FFI 状态编组
    instr/, mem/, interrupt/, peripheral/, config.py, engine.py, parts.py,
    hart_ffi.py, ext_isa.py
  memory/                     内存子系统
    assembly.py, consts.py, mmu.py, tlb.py, cache_base.py, l2cache.py,
    bus.py, pmp.py
  interrupt/                  中断子系统
    consts.py, controller.py, fabric.py, clint.py, plic.py, imsic.py,
    aplic.py, irq_sink.py
  peripheral/                 内存映射外设
    assembly.py, consts/, model/, spi/, uart/, virtio/, link.py
    watchdog.py, crng.py, i2c.py, gpio.py, power_ctrl.py, boot_addr.py
  disasm/                     RV64 反汇编器 (按指令类别分模块)
  termio/                     终端输入输出: TerminalIO、环形缓冲区与 Python 回退
  disk/                       磁盘映像格式的只读解析, 每种文件系统格式一个模块
  snapshot/                   模拟器状态快照: 文件头、平台指纹、设备状态与恢复
  trace/                      基本块物理内存执行轨迹、导出与离线覆盖率分析
  proto_diff/                 协议报文解析、事件日志、帧链路、Broker 与模糊测试
  sock/                       套接字字节流、帧编解码、安全与远程协议
  crypto/                     跨子系统密码学原语 (散列、密码学随机源、令牌)
  utils/                      工具
    parse_bin/                ELF、PE、Mach-O 与纯二进制的固件解析 (LIEF 延迟导入)
    dev_tree/                 设备树: 文本格式解析、读取、改写与生成
    compression/              稀疏页压缩与恢复
    type_aux/, math/, rand/, cast.py, checksum.py, compare.py, export.py,
    file_ops.py, isa.py, mask.py, tick.py, txt_fmt.py, wrapper.py
  preload/                    运行时注入与已加载映像登记
    preloader.py              把预置代码片段写入 RAM
    binaries.py               登记各装载入口装入的映像
  lib/                        Rust 加速执行引擎与终端守护线程, 产出 libdecode.so 与 libtermio.so

bsp/                          板级支持包
  sittim/                     可嵌入 OpenSBI 的 S 模式运行时
  firm/                       固件源码 (opensbi、u-boot 与 bsp/firm/kei-boot 零阶段加载器)
  trig_proto/                 网络协议测试端点、部署工具与客户机载荷
  tee-tools/                  Linux 飞地驱动与模块工具
    linux-driver/             Linux 飞地交互内核驱动, 提供 /dev/tee_enclave
    signer/                   为扩展模块文件追加 ECDSA 签名
  eval-suites/                TEE 评测工具, 部署到根文件系统的 /eval
  configs/                    固件与内核的构建配置
  setup-rootfs/               用 debootstrap 构建根文件系统, 并打包测试程序与驱动

tests/                        pytest 套件与部分测试项的源码
  test_*.py                   顶层单元与集成测试
  test_*/                     按子系统拆分的测试目录
  src-env/                    汇编测试源码, 经 llvm-mc 与 ld.lld 构建
  src-alg/                    C++ 算法源码
  src-rv8/                    部署到根文件系统 /eval/toy-progs 的测试程序
  instr_encode.py             RV64 指令编码辅助
  loader.py                   把多个 U 模式程序注入内核进程表

mk/                           按子系统拆分的 makefile, 生成 configs_gen.py等文件
ex./                          编程接口使用示例
docs/                         设计文档与 CHANGELOG
tools/                        辅助性脚本工具
vendor/                       第三方子模块, 如 musl
build/                        构建产物
```

各装载入口把装入的固件、预加载载荷、内核、initramfs 与设备树文件登记到
`pyremu/preload/binaries.py`; 调试器的 `bins-info` 按物理起始地址列出全部登记项。


## 交互式调试器 (rvdbg)

![界面](../assets/img/booting-ui.png)

依赖 `prompt_toolkit` 提供 Tab 补全与历史记录，历史记录写入 `PYREMU_HISTORY_FILE` 给出的路径，该路径在 `mk/pyremu-feats-defs.mk` 中配置；未配置时写入 `~/.pyremu_history`。`rich` 提供彩色格式化的命令行输出。历史文件超过 10000 行时只保留最近 5000 行。


## Rust 加速执行引擎

`pyremu/lib/` 包含一个 Rust 编写的 **thread-per-hart 并发执行引擎** (`libdecode.so` +
`libtermio.so`)，将 fetch-decode-execute 循环从 Python 移入 Rust，以 OS 线程并发
执行直至 MMIO 设备访问或外部中断退出。

CLINT 定时器/MSIP、UART TX、virtio-blk MMIO、压缩指令、AMO 原子操作等热路径全部在
Rust 内联处理，无需退出到 Python。仅 PLIC claim/complete 等需要 Python 侧设备状态的
操作才触发 FFI 边界。

### 工作原理

Python 侧通过 `marshal_hart()` 将全部 hart 的寄存器文件序列化为 `#[repr(C)]` FFI 结构体,
与 RAM buffer / PMP / CLINT / UART 等执行上下文一并传入 Rust 引擎 (`run_parallel`) 以 thread-per-hart 模型并发执行 fetch-decode-execute 循环。
期间通过共享原子变量同步CLINT 中断与TLB为代表的微架构结构。

### 构建

```bash
make build-native # Release 构建 + 复制到 pyremu/lib/libdecode.so
```
也可手动构建:

```bash
cargo build --release --manifest-path pyremu/lib/Cargo.toml
cp pyremu/lib/target/release/libdecode.so pyremu/lib/libdecode.so

cargo test --manifest-path pyremu/lib/Cargo.toml   # Rust 侧单元测试
```

构建依赖: Rust 工具链 (edition 2021), 通过 CPython 内置 `ctypes` 加载。
当 `.so` 缺失或不兼容时，模拟器将回退到纯 Python 执行路径。
但执行用时较长，且目前缺乏维护。


### 状态结构体布局

`HartState` 等 FFI 结构体通过 `#[repr(C)]` 锁定内存布局，Rust 和 Python ctypes
两侧必须逐字节一致。修改字段时需同步更新:

| 文件 | 作用 |
|------|------|
| [state.rs](../pyremu/lib/cpu/src/state.rs) | Rust `#[repr(C)]` 结构体定义 |
| [defs_gen.py](../pyremu/lib/defs_gen.py) | 由 `defs_aux.py` 生成的 Python ctypes 结构体与函数签名 |
| [hart_ffi.py](../pyremu/nexus/hart_ffi.py) | hart 状态与 `HartState` 的编组和写回 |

验证命令:
```bash
make ffi-defs
uv run pytest tests/test_ops/test_ffi_layout.py   # Python 侧布局与 FFI 用例
```

## 运行模拟器期间可用的快捷键

| 按键 | 功能 |
|------|------|
| **Ctrl+Q** | 运行中暂停，回到调试器 |

#### 代码质量规范

本仓库对所编写代码要求：
1. 单个函数内，**缩进在原则上不应超过 $4$ 层**，且行数不应超过 $100$ 行，每列字符不应超过 $85$ 个。
   1. 如果不可避免超过 $4$ 层而小于等于 $5$ 层，则该层内连同注释的行数，不应连续超过 $10$ 行。
   2. 拒绝评阅与通过达到或超过 $6$ 层嵌套的实现逻辑。
2. 对于函数签名/函数定义，传入与传出参数的总和不应超过 $6$ 个。且当定义过长时，应使用下列参考格式而完成你的实现。
3. 在满足前三条约束的情形下，请在发起分支拉取请求前，用本地的lint或代码格式检查器自动格式化你的实现代码。
5. 除自动化生成的代码实现以及单元测试代码，每个文件的代码实现建议不超过 $1500$ 行。
6. 如有必要，可修改或补充文档说明。
