# 计划四 H 扩展、两阶段地址翻译与 RISC-V IOMMU

**状态**: H 扩展主体与 PCIe 侧 IOMMU 设备上下文已实现; RISC-V IOMMU 寄存器、
目录表与队列尚未实现

## Context

模拟器已实现 U、S、H、M 特权级与 Sv39 两阶段地址翻译. H 扩展由
`mk/pyremu-feats-defs.mk` 的 `PYREMU_H_EXT` 控制, 默认关闭; 平台的 ISA 声明
包含 H 时, 也必须开启该配置才能进入 H 扩展路径. 虚拟化状态由 `is_virtual`
标志与当前 `RiscvMode` 组合表示: `is_virtual=0` 为 HS 模式, `is_virtual=1`
时为 VS 或 VU 模式.

[pyremu/interrupt/](../../pyremu/interrupt/) 已具备 CLINT 的
`mtime`/`mtimecmp`/`msip`、PLIC (legacy 模式) 与 AIA 模式的 IMSIC 与 APLIC;
IMSIC 已提供客户中断文件, APLIC 的目标字段可携带客户编号.
[pyremu/lib/cpu/src/](../../pyremu/lib/cpu/src/) 的加速执行引擎已编组 H 扩展
状态, 并在 Rust 侧实现两阶段翻译.

RISC-V IOMMU 与 H 扩展在地址翻译上使用同一套页表格式与两级结构: IOMMU 的第一级
由 `iosatp` 给出, 对应 CPU 的 VS-stage; 第二级由 `iohgatp` 给出, 对应 CPU 的
G-stage. 两者的区别在翻译请求的来源与隔离对象: CPU 侧约束 hart 的访存, IOMMU
侧约束设备的 DMA. PMP 只约束 hart 的物理访问, 不约束设备的 DMA, 故 IOMMU 不能由
PMP 或 CPU 侧的两阶段翻译替代.

## 当前进度

- 特权级与 CSR:`RiscvMode` 已包含 H; `hstatus`、`hedeleg`、`hideleg`、`hvip`、
  `hie`、`hip`、`hgeip`、`hgeie`、`hcounteren`、`htimedelta`、`hgatp` 与
  `vsstatus`、`vsatp`、`vsip`、`vsie`、`vstvec`、`vsscratch`、`vsepc`、
  `vscause`、`vstval`、`vstimecmp` 等虚拟化 CSR 已定义; `csr_ops.py` 提供
  HS/VS 特权检查、`vs*` 视图与写作掩码, `PYREMU_H_EXT=0` 时 H 模式 CSR 不可访问.
- 陷态与指令:`trap_handler.py` 已实现 M、HS 与 VS 三级陷态路由, 按
  `medeleg`/`hedeleg` 与 `mideleg`/`hideleg` 分流; `mret`/`sret`、`hstatus`
  `SPV`/`SPVP`/`VTSR`/`VTW`/`VTVM`、`HLV.*`、`HSV.*`、`HFENCE.VVMA` 与
  `HFENCE.GVMA` 已在 Python 指令路径实现, 加速执行引擎遇到这些指令时由 Python
  侧处理.
- 两阶段翻译:`pyremu/memory/mmu/two_stage.py` 与
  `pyremu/lib/cpu/src/mem/translate/two_stage.rs` 均实现 VS-stage 后接
  G-stage 的 Sv39 遍历、权限交集与 guest-page fault 元数据. Python 侧已接入
  `mmu_ops.py` 的取指与访存路径; TLB 条目保存 ASID、VMID、`is_virtual` 与
  MDID, 刷新接口支持按 VPN、ASID、VMID 与虚拟状态过滤. Rust 侧
  `translate_va` 的虚拟路径直接执行两阶段遍历, 尚未写入或查询 TLB.
- 客户中断: IMSIC 已实现 guest interrupt file 的 MMIO 布局、
  `seteipnum`/`clreipnum`、`eidelivery`/`eie` 与 CSR 访问; APLIC 已按目标字段
  的客户编号注入 guest file; `interrupt_ops.py` 已实现 `hgeip`、`hgeie`、
  `hstatus.VGEIN` 选择、`hvip`/`vsip`/`vsie` 映射与 `vstimecmp` 虚拟定时器.
- IOMMU:`pyremu/memory/iommu.py` 已提供按设备号索引的 `Iommu` 与
  `IommuDeviceContext`, 复用 `sv39_two_stage_translate` 执行设备 DMA 的两级
  翻译; `pyremu/peripheral/pci/ecam.py` 支持绑定 `Iommu` 并在 SR-IOV 创建与
  移除功能时登记或注销设备上下文, `dma_read`/`dma_write` 经设备上下文翻译并
  检查页权限. 尚未提供 IOMMU 的 MMIO 寄存器、内存中的 DDT/PDT、命令队列、
  故障队列、页请求队列、MSI 向量与翻译缓存.
- PCIe 基础:`pyremu/peripheral/pci/` 已提供设备定义、注册表、ECAM 配置空间、
  BAR 尺寸探测、MSI-X、SR-IOV 与主机桥, 并可作为平台 MMIO 槽位
  `pci_host_bridge` 接入总线.

## 目标

### H 扩展

- 两阶段翻译的加速路径接入 TLB: Rust 的 `TlbEntry` 增加 VMID 与虚拟状态标记,
  `translate_virtual` 查询并写回 TLB; `HFENCE.VVMA` 与 `HFENCE.GVMA` 按
  ASID、VMID、VPN 与虚拟状态刷新对应条目, 不再只执行全量刷新.
- 虚拟化 CSR 与陷态: 补齐规范要求的 WARL 字段、计数器与定时器边界语义, 并保持
  Python 与 Rust 两条路径的陷态路由、`mret`/`sret` 与中断优先级一致.
- 客户中断: 完成 IMSIC 客户中断文件与 APLIC 客户域在平台配置、设备树与快照中
  的接线, 保证客户外部中断与虚拟定时器中断按规范投递.
- 设备: virtio-mmio 与 UART 由 HS 侧代表客户处理, 客户访问经 VS-stage 翻译后的
  物理地址进入设备窗口.

### RISC-V IOMMU

- IOMMU 设备模型: 寄存器窗口、设备目录表 (DDT) 与设备上下文 (DC), 以 PCIe
  总线号、设备号与功能号 (BDF) 组成的设备号或平台设备号索引.
- 进程目录表 (PDT) 与进程上下文 (PC): 以 PASID 索引, 供支持 PASID 的设备使用.
- 两阶段翻译: 第一级由 `iosatp` 给出, 第二级由 `iohgatp` 给出; 页表格式与
  Sv39/Sv48/Sv57 相同, 叶子页、超级页与 A/D 位规则沿用 CPU 侧实现.
- 命令队列与失效: `IOTINVAL.VMA`、`IOTINVAL.GVMA` 与 `IOFENCE`; 维护 DDT/PDT
  缓存与地址翻译缓存, 失效范围按设备号、PASID 与虚拟地址给出.
- 故障队列、页请求队列与 MSI 向量: IOMMU 的中断经 IMSIC 或 APLIC 以 MSI 形式
  投递, 与 PLIC、CLIC 无关.
- 设备槽位: [MmioSlot](../../pyremu/platform/types.py) 给出平台 MMIO 设备的
  地址窗口、中断域与设备树曝光方式; IOMMU 在此基础上增加设备号与上下文绑定,
  并进入平台配置与设备树.

## 步骤

1. 加速路径 TLB: 在 `pyremu/lib/cpu/src/mem/translate/tlb.rs` 与 `mod.rs` 中为
   `TlbEntry` 增加 VMID 与虚拟状态字段, 在 `translate_virtual` 中查询与写入
   TLB; 同步更新 `pyremu/lib/cpu/src/state.rs`、FFI 结构体定义与布局用例.
2. HFENCE 失效粒度: 根据 `HFENCE.VVMA` 与 `HFENCE.GVMA` 的 rs1/rs2 操作数,
   按 ASID、VMID 与 VPN 选择刷新范围; Python 与 Rust 路径行为保持一致, 并更新
   `sys_instr.py`、`decoder` 与加速路径的退出处理.
3. 客户中断接线: 在平台配置、设备树与快照中接入 IMSIC 客户中断文件与 APLIC
   客户域, 校验 `hgeip`/`hgeie`/`hstatus.VGEIN` 与虚拟定时器的端到端投递.
4. IOMMU 设备模型: 在 `pyremu/memory/iommu.py` 上增加寄存器窗口、DDT/PDT 读取、
   设备上下文与进程上下文解析, 将 `iosatp`/`iohgatp` 转换为两级根页表; 在
   `pyremu/platform/types.py`、平台装配与设备树中登记 MMIO 槽位与中断源.
5. IOMMU 队列与失效: 实现命令队列、故障队列与页请求队列的 MMIO 寄存器、队列
   满时的行为与 MSI 向量; `IOTINVAL.VMA`、`IOTINVAL.GVMA` 与 `IOFENCE` 清除
   对应范围的翻译缓存.
6. 用例: 补充 Rust 与 Python 的虚拟地址 TLB 命中、按 ASID/VMID/VPN 的
   `HFENCE` 刷新、HS 与 VS 之间的 trap 往返、客户中断投递; IOMMU 的 DDT/PDT
   遍历、两级缺页、`IOTINVAL` 失效、队列满与 MSI 投递; 两侧路径各一份.

## 落点

| 文件 | 改动 |
|------|------|
| pyremu/core/registers.py | H 模式 CSR 定义与 `PYREMU_H_EXT` 门控 |
| pyremu/nexus/hart_ffi.py | H 扩展状态的编组与写回 |
| pyremu/core/csr_ops.py | 虚拟化 CSR 视图、WARL 掩码与 HS/VS 特权检查 |
| pyremu/core/trap_handler.py | M、HS 与 VS 陷态路由及 `mret`/`sret` |
| pyremu/core/interrupt_ops.py | 客户中断挂起、`hgeip`/`hgeie` 与 `VGEIN` 选择 |
| pyremu/core/mmu_ops.py | Python 侧两阶段翻译、guest-page fault 与 TLB 接入 |
| pyremu/decoder/sys_instr.py | `HLV.*`、`HSV.*` 与 `HFENCE.*` |
| pyremu/memory/tlb.py | VMID、ASID 与虚拟状态的 TLB 标记及过滤刷新 |
| pyremu/memory/mmu/two_stage.py | Sv39 两阶段翻译与 guest-page fault 元数据 |
| pyremu/memory/iommu.py | 设备上下文、DDT/PDT、两级遍历、队列与失效 |
| pyremu/interrupt/imsic.py | 客户中断文件 |
| pyremu/interrupt/aplic.py | 客户域目标注入 |
| pyremu/lib/cpu/src/state.rs | H 扩展状态与 `HartState` 字段 |
| pyremu/lib/cpu/src/mem/translate/ | G-stage 遍历、TLB 条目与 HFENCE 刷新 |
| pyremu/lib/cpu/src/instr/csr/mod.rs | 虚拟化 CSR 与读写掩码 |
| pyremu/lib/cpu/src/interrupt/hypervisor.rs | 客户中断检查与投递 |
| pyremu/peripheral/pci/ecam.py | IOMMU 设备上下文绑定与 DMA 翻译 |
| pyremu/platform/types.py | IOMMU 的 MMIO 槽位、设备号与中断域 |

## 依赖与前置

- H 扩展默认由 `PYREMU_H_EXT=0` 关闭, 平台 ISA 声明 H 时须显式开启; 开启后
  Python 与 Rust 两侧的 H 状态必须同时编组, 否则布局不一致会使加速执行引擎在
  错误偏移处读写.
- FFI 结构体字段的新增必须先改 Python 与 Rust 两侧并同步布局用例, 否则加速执行
  引擎会在错误偏移处读写.
- IOMMU 的设备号依赖 PCIe 的 BDF, 设备上下文与 BAR 资源分配依赖设备地址空间
  定义; 已完成的精确设备地址空间与 SR-IOV 计划提供 `DevAddrSpace`、
  `pyremu/peripheral/pci/` 的设备定义、注册表、ECAM、BAR 探测、MSI-X、SR-IOV
  与 `pyremu/memory/iommu.py` 的设备上下文绑定, 平台 MMIO 槽位支持
  `pci_host_bridge`. 剩余 H 扩展两阶段翻译的 TLB 接入与完整 RISC-V IOMMU
  命令/故障队列按本计划继续推进.
