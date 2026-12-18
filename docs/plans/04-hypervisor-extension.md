# 计划四 H 扩展、两阶段地址翻译与 RISC-V IOMMU

**状态**: 部分实现; H 扩展与 IOMMU 暂缓, 先完成 PCIe 与设备表示规范化

## Context

模拟器目前实现 U、S、M 三级特权级与 Sv39 单阶段地址翻译, 并在 Python 侧提供
独立的 Sv39 两阶段翻译函数; H 扩展的 HS/VS 上下文、虚拟化 CSR、客户中断文件
与集成到 hart/TLB 的两阶段翻译仍缺失。
[pyremu/interrupt/](../../pyremu/interrupt/) 已具备 CLINT 的 `mtime`/`mtimecmp`/`msip`、
PLIC (legacy 模式) 与 AIA 模式的 IMSIC 与 APLIC；
[pyremu/lib/cpu/src/peripheral/](../../pyremu/lib/cpu/src/peripheral/) 提供加速执行引擎
内的同等多路处理。

H 扩展要求新增 HS 模式与 VS/VU 客户上下文、`hgatp` 两阶段地址翻译、
虚拟化 CSR 与客户中断文件。这些能力目前都缺失, 内核无法以 hypervisor 身份运行客户。

RISC-V IOMMU 与 H 扩展在地址翻译上使用同一套页表格式与两级结构: IOMMU 的第一级
由 `iosatp` 给出, 对应 CPU 的 VS-stage; 第二级由 `iohgatp` 给出, 对应 CPU 的
G-stage. 两者的区别在翻译请求的来源与隔离对象: CPU 侧约束 hart 的访存, IOMMU
侧约束设备的 DMA. PMP 只约束 hart 的物理访问, 不约束设备的 DMA, 故 IOMMU 不能由
PMP 或 CPU 侧的两阶段翻译替代.

## 当前进度

- Python 侧:`pyremu/memory/mmu/` 已按页表项、地址拆分、页表遍历与两阶段翻译
  拆分为包, `two_stage.py` 提供 `sv39_two_stage_translate`, 支持 VS-stage 后
  接 G-stage、权限交集与较弱页大小; 尚未接入 hart 的地址翻译路径、TLB 与
  VMID 字段, 也未在 Rust 加速路径实现.
- PCIe 基础:`pyremu/peripheral/pci/` 已提供设备定义、注册表、ECAM 配置空间、
  BAR 尺寸探测、MSI-X、SR-IOV 与主机桥, 并可作为平台 MMIO 槽位
  `pci_host_bridge` 接入总线; 设备地址空间与 IOMMU 设备上下文已可按 BDF 绑定.
- H 扩展与 RISC-V IOMMU 尚未实现, 相关步骤保留在下文.

## 目标

### H 扩展

- 两个阶段翻译: VS-stage (`vsatp`) 之后再经 G-stage (`hgatp`), 任一级缺页按
  `medeleg`/`hedeleg` 分流; TLB 条目带 VMID, 刷新区分 `HFENCE.VVMA` 与
  `HFENCE.GVMA`。
- 虚拟化 CSR 与陷态: `hstatus`、`hedeleg`、`hideleg`、`hvip`、`hie`、`hcounteren`、
  `hgatp` 与 `vsstatus`/`vsatp`/`vstvec`/`vsscratch`/`vsepc`/`vscause`/`vstval`/
  `vstimecmp` 等; HS 与 VS 之间的 trap 进出与 `SRET`/`MRET` 语义。
- 客户中断: IMSIC 客户中断文件与 APLIC 的 S 域、M 域之外的客户域投递。
- 指令: `HFENCE.VVMA`、`HFENCE.GVMA`; 若客户侧驱动需要, 再补 `HLV.*`/`HSV.*`。
- 设备: virtio-mmio 与 UART 由 HS 侧代表客户处理, 客户访问经 VS-stage 翻译后的
  物理地址进入设备窗口。

### RISC-V IOMMU

- 设备目录表 (DDT) 与设备上下文 (DC): 以设备号索引, 设备号取自 PCIe 的
  总线号、设备号与功能号 (BDF), 或平台为 MMIO 设备分配的设备号. DC 给出
  `iosatp`、`iohgatp`、翻译模式与权限位。
- 进程目录表 (PDT) 与进程上下文 (PC): 以 PASID 索引, 供支持 PASID 的设备使用.
- 两阶段翻译: 第一级由 `iosatp` 给出, 第二级由 `iohgatp` 给出; 页表格式与
  Sv39/Sv48/Sv57 相同, 叶子页、超级页与 A/D 位规则沿用 CPU 侧实现.
- 命令队列与失效: `IOTINVAL.VMA`、`IOTINVAL.GVMA` 与 `IOFENCE`; 维护 DDT/PDT
  缓存与地址翻译缓存, 失效范围按设备号、PASID 与虚拟地址给出.
- 故障队列、页请求队列与 MSI 向量: IOMMU 的中断经 IMSIC 或 APLIC 以 MSI 形式
  投递, 与 PLIC、CLIC 无关.
- 设备槽位: [MmioSlot](../../pyremu/platform/types.py) 给出平台 MMIO 设备的
  地址窗口、中断域与设备树曝光方式; IOMMU 在此基础上增加设备号与上下文绑定.
  PCIe 功能与地址空间已由已完成的精确地址空间与 SR-IOV 计划补齐.

## 步骤

1. 数据模型: `HartState` 增加 `mode` 的 VS/VU 取值、`hgatp`/`vmid`/`vsatp` 与客户
   CSR. 同步更新 Python ctypes `_fields_`、`marshal_to`/`unmarshal_from` 与
   `#[repr(C)]` 两侧布局, 并按现有用例锁定结构体大小与对齐.
2. G-stage 遍历: [mem/translate/](../../pyremu/lib/cpu/src/mem/translate/) 与
   [mmu/](../../pyremu/memory/mmu/) 各接入一层遍历; Python 侧两阶段翻译函数已在
   [two_stage.py](../../pyremu/memory/mmu/two_stage.py) 实现基础算法, 尚需接入
   hart 地址翻译路径与 TLB; TLB 条目增加 VMID 字段.
3. 陷态与 CSR: 扩展 `deliver_trap`、`trap_sret`/`trap_mret` 与
   [csr/mod.rs](../../pyremu/lib/cpu/src/csr/mod.rs) 的读写掩码; 加入 `hedeleg`/`hideleg`
   分流.
4. 中断: IMSIC 客户中断文件的 `seteipnum`/`clreipnum` 与 `hstatus` 相关位;
   APLIC 客户域配置.
5. IOMMU 表遍历: 新增 DDT/PDT 读取与两级遍历, 与 CPU 的 G-stage 遍历共用页表
   遍历函数; 设备号与 PASID 作为翻译缓存的键.
6. IOMMU 命令与故障: 命令队列、故障队列与页请求队列的 MMIO 寄存器、MSI 向量与
   队列满时的行为; 失效命令清除对应范围的翻译缓存.
7. 用例: 已有的 [test_mmu.py](../../tests/test_mem_access/test_mmu.py) 两阶段翻译
   基础用例覆盖 VS/G 权限交集与 G-stage 失败; 继续补充超级页、接入 hart/TLB 后的
   页级路径、`HFENCE` 刷新、VS 缺页经 `hedeleg` 注入、HS 与 VS 之间的 trap 往返、
   客户中断投递; IOMMU 的 DDT/PDT 遍历、两级缺页、`IOTINVAL` 失效与 MSI 投递;
   加速执行引擎与纯 Python 路径各一份.

## 落点

| 文件 | 改动 |
|------|------|
| pyremu/core/hart.py | `HartState` 字段与客户端 CSR 快捷属性 |
| pyremu/lib/cpu/src/state.rs | 同名字段的 `#[repr(C)]` 定义 |
| pyremu/lib/cpu/src/mem/translate/ | G-stage 遍历与 TLB 条目 |
| pyremu/memory/mmu/ | 纯 Python 路径的同层遍历; `two_stage.py` 已提供基础两阶段翻译 |
| pyremu/lib/cpu/src/csr/mod.rs | 虚拟化 CSR 与读写掩码 |
| pyremu/core/trap_handler.py | `hedeleg` 分流与 VS 陷态 |
| pyremu/interrupt/imsic.py | 客户中断文件 |
| pyremu/memory/iommu.py | DDT/PDT、两级遍历、命令与故障队列 |
| pyremu/platform/types.py | 设备号的槽位绑定 |

## 依赖与前置

- 与 AIA/IMSIC 虚拟化方案中的 TOML 配置方案无先后依赖: 该方案尚未实施,
  本计划按现有 `mk/` 生成的配置进行.
- FFI 结构体字段的新增必须先改 Python 与 Rust 两侧并同步布局用例, 否则加速执行
  引擎会在错误偏移处读写.
- IOMMU 的设备号依赖 PCIe 的 BDF, 设备上下文与 BAR 资源分配依赖设备地址空间
  定义; 已完成的计划十六提供 `DevAddrSpace`、`pyremu/peripheral/pci/` 的设备
  定义、注册表、ECAM、BAR 探测、MSI-X、SR-IOV 与 `pyremu/memory/iommu.py` 的
  设备上下文绑定, 平台 MMIO 槽位支持 `pci_host_bridge`. 剩余 H 扩展与完整
  RISC-V IOMMU 命令/故障队列按本计划继续推进.
