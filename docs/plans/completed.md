# 已完成的计划

已完成的计划不再占用编号, 只按完成时间记一条结果; 细节见当年变更记录与提交。
条目数量继续增长时, 可按 changelogs 与 known_issues 的方式按时间归档为多个文件。

- 精确设备地址空间定义与 SR-IOV — 已完成 2026-12-18: `DevAddrSpace`、
  `AddrSpaceKind` 与 `DevAddrAttrs` 统一主存、引导 ROM、平台 MMIO、PCIe ECAM、
  PCIe BAR、MSI-X 表/挂起位数组与 IOMMU 寄存器的地址空间与属性;
  `PlatformConfig.addr_spaces()` 由 `validate_addr_spaces()` 校验重叠、对齐、
  PMP NAPOT 与 PCIe BAR/MSI-X 布局. PCIe 侧完成类型 0/扩展配置空间、BAR 尺寸
  探测、MSI-X 表项与向量投递、virtio-net PCIe 功能、SR-IOV VF Enable/Disable、
  VF FLR、VF 资源原子分配与 BDF 绑定的 IOMMU 设备上下文; Rust `BusCtx` 就地处理
  ECAM 读取与头部写入, 能力与扩展配置写入回到 Python 处理副作用. 用例见
  [test_pci.py](../../tests/test_peripheral/test_pci.py),
  [test_pci_runtime.py](../../tests/test_peripheral/test_pci_runtime.py) 与
  [test_config.py](../../tests/test_config.py).

- 网络协议测试端点的启动快照 — 已完成 2026-12-17: `pyremu/snapshot/` 提供快照归档、平台指纹、设备状态与稀疏页恢复, 端点首次运行在装载器 `/init` 入口保存快照, 后续复用跳过固件与内核启动; 使用通用装载器时载荷 ELF 与运行期参数由结果盘决定, 不进入快照缓存键; 限时模糊测试的常驻 worker 每轮恢复快照并重建链路. 用例见
  [tests/test_snapshot.py](../../tests/test_snapshot.py) 与
  [tests/test_proto_diff/session/test_boot_snapshot.py](../../tests/test_proto_diff/session/test_boot_snapshot.py).
- Svadu 与 A/D 位缺页语义 — 已完成 2026-12-03: 平台未声明 `svadu` 时 A=0 或
  写且 D=0 按对应缺页处理且不写页表, 声明 `svadu` 时保留硬件更新; TLB 条目
  按保存的 A/D 复核; 跨页写先翻译第二页, 只读第二页不产生部分写入; 默认
  平台因此与真实硬件的缺页行为一致. 用户于 2026-12-03 提出; 细节见
  [2026-12 变更记录](../changelogs/2026-12.md).
- 扩展能力改为按 64 位分组的容量与载荷 — 已完成 2026-12-03: `IsaExts` 的
  21 个布尔字段由 `IsaExtBits` 取代, 载荷为 4 组 `u64`, 组数另行给出; Rust
  与 Python 各维护一份 (扩展名, 组号, 位号) 登记表, 由布局、编组与差分用例
  锁定; 新增扩展不改 FFI 布局. 用户于 2026-12-03 提出; 细节见
  [2026-12 变更记录](../changelogs/2026-12.md).

- AIA 中断线路的按字摘要 — 已完成 2026-11-28: `imsic_topei_peek` 与逐指令的
  线路电平判定改读 `pending_words`, eie 屏蔽期间不再扫描 64 个字; `imsic_eip_set`
  按 `eip & eie` 决定是否置位 mip, 屏蔽期间注入的 MSI 在 eie 使能后送达; 编号 0
  不进入摘要. APLIC 的 EOI 内联与发送输出线程不单独实施: 前者在 AIA 与 legacy
  已等速的测量下没有收益, 后者已由既有实现覆盖. AIA 与 legacy 启动到 shell 的
  吞吐为 9.26M 与 9.15M 条/秒, 原有脚本与用例全部通过; 细节见
  [2026-11 变更记录](../changelogs/2026-11.md). 用户于 2026-11-24 提出.
- 平台装配对外设与中断控制器的导入屏蔽 — 已完成 2026-11-27: 中断控制器由
  `InterruptFabric` 创建并接线, 外设按 `DeviceSet` 的能力视图访问,
  `emulator.py` 不再导入具体设备; 执行与加速状态合并为 `ExecutionState` 与
  `NativeState`; 3700 个用例通过, 用户于 2026-11-27 提出。
- 中断路径与 WFI 等待的职责梳理 — 已完成 2026-11-27: 设备语义收敛到
  `MmioDevice` 与 `BusCtx`, 外部线路归属与 `mip.SEIP`/`mip.MEIP` 的写入集中到
  `interrupt::ext_line`, WFI 不再接收 UART 与 PLIC 指针; legacy 与 AIA 的空闲
  占用分别为 1.4% 与 1.1%, 用户于 2026-11-27 提出。
- 运行期宿主侧 CPU 占用率的成因调查 — 已完成 2026-11-27, 启动、空闲与单/多
  hart 已有线程级数据; 客机空闲忙态定位为传统 PLIC 模式下的 WFI 幻影唤醒并
  已修复, 用户于 2026-11-26 提出。
- 加速执行引擎的常驻工作线程与批次开销 — 已完成 2026-11-26, 线程与 eventfd
  跨批复用, 按 hart 缓存 PLIC 仲裁结果并串行化 claim 与寄存器写入; `clone3`
  与 `eventfd2` 不再随批次数增长, 启动到 shell 由 41.5 秒降到 27.7 秒, 用户于
  2026-11-26 提出。
- `debug/cli.py` 按职责拆为 `pyremu/debug/cli/` 包 (`args`/`platform`/`images`/`boot`/`context`) — 已完成 2026-11-26, 入口只保留装配流程, 用户于 2026-11-26 提出。
- 加速执行入口的参数分组重构 — 已完成 2026-11-26, `RunConfig` 拆为 hart、内存、设备与中断四组, 编组产物的生命周期由分组持有, 用户于 2026-11-26 提出。
- rvdb 多来源调试符号: 目录列举、选择加载、部署地址与内存校验 — 已完成 (b91ad46), 用户于 2026-10-22 提出。
- `pyremu/emulator.py` 按职责拆分 — 已完成 (b91ad46), 用户于 2026-10-24 提出。
- 评测入口 `regress.sh` 从 `local-build.sh` 抽出 — 已完成, 用户于 2026-10-28 提出。
- `pyremu/core/decoder.py` 拆为 `pyremu/core/decoder/` 包 — 已完成, 用户于 2026-10-29 提出。
- 调试命令列出本次运行注册的全部虚拟设备及其总线区间 — 已完成, 由 `devices` 与 `dev` 命令实现, 用户于 2026-11-12 提出。
- rvdb restart 一致性缺陷与客机文件读取损坏 — 已完成, restart 按冷启动语义重建, 客机读取损坏由压缩访存跨页修复, 用户于 2026-10-31 报告。
- `tests/test_native.py` 拆分为按内容命名的测试目录 — 已完成 2026-11-17, 用户于 2026-11-17 提出。
- 打包为可安装的第三方库 — 已完成 2026-11-20, 平台轮子与 sdist 可独立构建,
  纯 Python 轮子经 `PYREMU_PURE_WHEEL=1` 产出, 用户于 2026-11-20 提出。
- 看门狗改为时钟计数并经 PLIC 或 APLIC 投递中断 — 已完成 (d2c9320), 基址取 0 时
  不注册设备, 设备树中也不生成节点。
- 设备树配置块设备而未给出 `--disk` 时取默认镜像, 默认镜像缺失时报错并终止 —
  已完成 (51f6a72); 同一文件中登记的 restart 后 PMP 缓冲区未重绑问题已修复
  (f26304b)。
- 以 hart 为首个参数的独立函数改为 hart 的方法, 由 `TrapOps` 与
  `MemoryAccessOps` 跨文件组合 — 已完成 (51f6a72), 用户于 2026-10-31 提出。
- 以 `--chip-dts` 启动时飞地无法运行 — 已完成 (51f6a72), 固件侧由
  custom-opensbi 的 c8a39de 与 05d1055 修正定时器事件判定与 Sstc 特性判定;
  遗留的设备取值同源问题登记在计划三第 5 步, 用户于 2026-10-31 报告。

## `tests/test_native.py` 拆分的实施结果 (2026-11-17)

拆为 `tests/test_native/`, 按内容分 6 个文件, 用例总数与拆分前一致, 为 357:

| 文件 | 用例数 |
|------|-------|
| test_alu.py | 147 |
| test_ffi_layout.py | 69 |
| test_trap_isa.py | 65 |
| test_mem.py | 44 |
| test_compressed.py | 20 |
| test_engine_diff.py | 12 |

共享常量与 `assert_ill_instr` 移入 `tests/test_native/common.py`, 夹具移入
`tests/test_native/conftest.py`。同批删除了 `handlers.rs` 中无调用点的
`handle_load` / `handle_store` / `handle_fp_load` / `handle_fp_store`, 原有的
`handlers.rs` 同时拆为 `instr/handlers/` 包。

## `devices` 命令的实施结果

- [pyremu/memory/bus.py](../../pyremu/memory/bus.py) 的 `device_entries()` 按基址升序返回
  已注册设备的副本, 未注册任何设备时返回空元组; 调用方不接触内部设备表。
- [pyremu/debug/device_map.py](../../pyremu/debug/device_map.py) 的 `cmd_devices` 把存储区间
  与设备区间合成一张按基址升序的表, 列出名称、类别、基址、字节数与上界; 基址取 0 而未
  注册的设备不出现在表中; 设备持有公开的 `irq` 属性时在中断源一列给出编号, 未持有者写
  `-`; 引导只读存储器同时属于存储区间与设备表, 只按存储区间列出一次。
- 用例见 [tests/test_dbg/test_device_map.py](../../tests/test_dbg/test_device_map.py),
  10 条: 主存与已注册设备、未注册设备省略、区间上下界、引导只读存储器只列一次、
  无设备时的提示、中断源编号、按基址排序、命令分发与帮助.

## restart 与客机读取损坏的实施结果

restart 一致性:

- `cmd_restart` 清空 CLINT 计数与 msip、撤销关机与复位请求, 调用
  [pyremu/emu/setup.py](../../pyremu/emu/setup.py) 的 `reset_internal_state`
  (清空 L2 缓存、递增 TLB 刷新计数、重置 virtio 队列与中断控制器、复位引擎镜像的
  CLINT 边沿与指令计数), 再调用 `rebuild_harts` 按构造时的接线重建 hart,
  恢复 IMSIC 引用、UART 写包装与 PMP 缓冲区绑定。
- restart 随后按原地址重写设备树与内核镜像, 清除断点地址, 并把终端恢复到 REPL 模式。
- 用例见 [tests/test_dbg/test_exec.py](../../tests/test_dbg/test_exec.py) 的 10 条
  `test_restart_*`: 重写设备树、撤销关机请求、PMP 缓冲区重绑、UART 写包装、IMSIC 引用、
  L2 失效、PLIC 与 IMSIC 挂起位、virtio 队列重置。

客机文件读取损坏:

- 根因是加速执行引擎的压缩访存未按两页拆分, 已修复并补 `TestCompressedCrossPage`,
  详见 [2026-11 变更记录](../changelogs/2026-11.md)。实机复测: 逐行比对用例无差异,
  `/sbin/adduser` 输出与 QEMU 一致。

## 打包为可安装的第三方库的实施结果 (2026-11-20)

- [setup.py](../../setup.py) 的 `build_py` 在构建前按需生成 `configs_gen.py`、
  `cpu/src/configs_gen.rs`、`defs_gen.py`, 编译 `libdecode.so` 与 `libtermio.so`
  并复制进包目录; 产物新于源码时跳过, editable 安装不重复编译。
- 缺少 make 或 cargo 时以 `SystemExit` 终止, 提示缺少的工具与所需步骤;
  外部命令失败时给出命令与返回码。
- `PYREMU_PURE_WHEEL=1` 跳过加速库编译, 从构建产物中移除两个动态库,
  轮子标签为 `py3-none-any`; 生成物仍随轮子分发, 安装后 `native_available()`
  为假, 计算走纯 Python 实现。
- `PYREMU_CARGO_OFFLINE=1` 给 `cargo build` 追加 `--offline`。默认允许构建期
  访问网络, `Cargo.lock` 固定 `softfloat-pure` 的 git 修订。
- 生成 `configs_gen.rs` 仍经根 `makefile` 的目标, 不改由构建钩子直接展开 mk
  变量: 变量的取值依赖 include 闭包, sdist 已收录该闭包。
- 验证: `uv build` 产出 `pyremu-0.10.0-py3-none-linux_x86_64.whl` 与 sdist,
  轮子含两个动态库、`configs_gen.py`、`ffi_spec.json`、`defs_gen.py` 及全部子包,
  `Requires-Dist` 只列运行期依赖; 解包到独立目录后 `native_available()` 为真,
  `decode_fields()` 与 `Emulator(PlatformConfig.basic_machine())` 均正常。
  纯 Python 轮子解包后 `native_available()` 为假, 同一组调用正常。
- 未采纳: 为各平台交叉构建的 CI, 以及随 sdist 分发 vendor 目录。

## 加速执行常驻线程池的实施结果 (2026-11-26)

- [smp/pool.rs](../../pyremu/lib/cpu/src/smp/pool.rs)：hart
  线程、看门狗线程、时钟线程与 eventfd 在首次 `run_parallel` 时创建并跨批复用；
  每批只发布批次快照并用条件变量唤醒，批首清除遗留的唤醒计数。线程与 eventfd
  按需扩容，不再随 hart 数变化重建：上限为 256 个 hart 工作线程，池内另有
  看门狗与时钟两个线程，termio 守护线程不计入该上限。线程句柄与 eventfd 的
  缓冲区按上限预留容量，唤醒目标表只登记一次。
- [interrupt/plic.rs](../../pyremu/lib/cpu/src/interrupt/plic.rs)：每个
  hart 线程缓存 `plic_pending_mip` 的结果，缓存记录 PLIC 状态变更序号、PLIC
  地址与 hart 编号，三者任一不符才重新仲裁；claim、complete 与寄存器写入由
  `PLIC_OP_LOCK` 串行化。
- 同一 legacy 启动条件 (3 hart, 3 GiB)：5 秒窗口的 `clone3` 由 31,529 次降到
  9 次，`eventfd2` 由 18,919 次降到 7 次；启动到 shell 由 41.5 秒降到 27.7
  秒；shell 后 5 秒的 CPU 增量为 0.02 核，启动期间约 2 核。
- 扩容后的等待语义：新线程可能在两批之间开始等待，此时批次槽为空而序号仍是
  上一批的取值，必须继续等待而不是视为关闭。该路径由
  `tests::smp::pool_expands_and_idles_extra_workers` 覆盖。
- 回归：512 个 Rust 用例与 1509 个相关 Python 用例通过，组合套件连续三轮通过。
- 未完成：启动 CPU 与未启用线程池构建的对照。`perf` 对短命线程的估计与
  常驻线程不可比，需要重建未启用线程池的构建并用 `rusage` 测量；本轮未做。

## 运行期宿主侧 CPU 占用率的调查结果 (2026-11-27)

- 启动负载: legacy 与 AIA 各 30 秒采样, 采样窗口内进程 CPU 约 27.8 秒与
  26.7 秒; 线程池修复后启动到 shell 由 41.5 秒降到 27.7 秒。
- 线程级: 启动阶段三个 hart 线程各占约 30% 至 40% 的样本, 主线程约三分之一;
  修复前进入 shell 约 12 秒后, 三个 hart 线程各约 100%, 合计约 302% 的 hart
  占用; Ctrl+Q 暂停后为 0%。
- 函数级: Rust 侧自身占用最高为 `hart_worker` 约 30%、`pmp_check` 约 21%、
  `translate_va` 约 4%; Python 侧编组、写回与退出处理合计约占主线程样本的
  85%。
- 客机空闲忙态: 传统 PLIC 模式下 `ext_irq.pending` 被当作 WFI 唤醒条件,
  PLIC 无挂起源时 WFI 立即返回; 修复后空闲占用由 302% 降到 1%, 详见
  [known_issues/2026-11.md](../known_issues/2026-11.md) 的 2026-11-27 条目。
- 未完成: 未启用线程池构建的启动 CPU 对照; 输入输出负载因上述空闲忙态无法稳定
  执行。

## 多串口支持的实施结果 (2026-12-19)

- [platform/types.py](../../pyremu/platform/types.py)：`PeripheralConfig` 增加
  `extra_uarts: tuple[UartConfig, ...]`, 保留 `uart_base`/`uart_irq` 作为首个串口,
  并提供 `uart_entries()` 按配置次序给串口编号; JSON/TOML/YAML 反序列化与
  `to_dict()` 均保留附加串口列表。
- [walk_dts/parse.py](../../pyremu/utils/dev_tree/passes/walk_dts/parse.py) 与
  [chip_config.py](../../pyremu/platform/chip_config.py)：芯片设备树中全部
  compatible UART 节点写入主串口与附加串口列表, 其余串口区间不再列为未提供模型。
- [peripheral/assembly.py](../../pyremu/peripheral/assembly.py)：为全部串口创建
  `UART` 并注册到总线, 首个串口保留设备名 `uart`, 其余为 `uart1` 等; 仅控制台
  串口写宿主标准输出, 其余串口只写调试缓冲与 hart 日志; 非控制台串口的 MMIO
  访问经 Python 设备表处理。
- [platform/config.py](../../pyremu/platform/config.py)：附加串口区间纳入
  `addr_spaces()` 校验与冲突重分配。
- [emu/load.py](../../pyremu/emu/load.py) 与设备树生成：为每路串口生成
  `serial@` 节点与 `serialN` 别名, `/chosen/stdout-path` 指向控制台串口。
- hart 日志按 (hart, 串口) 分流: 单串口平台仍为 `hart<N>.log`; 多串口平台为
  `hart<N>-uart<M>.log`, M 为该串口在平台配置中的序号。
- 回归：`tests/test_peripheral/test_multi_uart.py` 覆盖芯片树解析、配置往返、
  多串口注册、首串口缺失、分路日志、DTB 节点与别名、纯 Python 与加速执行下的
  第二个串口写入; 相关 870 个 Python 用例通过。
