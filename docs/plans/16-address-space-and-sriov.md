# 计划十六 精确地址空间定义与 SR-IOV

**状态**: 待确认

## Context

[pyremu/platform/types.py](../../pyremu/platform/types.py) 的 `MmioSlot` 已把设备
实例的地址空间、中断源编号、中断域与设备树曝光方式从设备模型中分离; 当前槽位只
给出 `base`、`size` 与 `align`, 地址区间的分配由
[pyremu/check_configs.py](../../pyremu/check_configs.py) 的 `DevRange` 完成.

该表示足以描述 virtio-mmio 这类平台设备, 但不足以描述 PCIe: 一个功能有自己的
配置空间、若干可重新定位的 BAR、MSI-X 表与挂起位数组, 且 BAR 的尺寸与对齐须在
枚举时按写全 1 再读回的方式确定. SR-IOV 又把一个物理功能拆成物理功能 (PF) 与
若干虚拟功能 (VF), 每个 VF 有独立的 BAR、MSI-X 与 IOMMU 设备上下文.

## 目标

### 精确地址空间定义

- 新增 `DevAddrSpace`: 一个连续的设备地址空间, 给出名字、种类、基址、字节数、
  对齐字节数、属主与属性. 一个设备可以拥有多个地址空间, PCIe 功能的每个 BAR、
  MSI-X 表与挂起位数组各是一个地址空间.
  种类至少覆盖主存、引导只读存储器、平台 MMIO、PCIe ECAM、PCIe BAR、MSI-X 表、
  MSI-X 挂起位数组与 IOMMU 寄存器.
- 属性给出可预取、可缓存、仅固件可见与设备号; 设备号供 IOMMU 的设备目录表使用.
- 校验规则:
  - 任意两个地址空间不得重叠;
  - 基址按 `align` 对齐, `size` 为正;
  - PMP 可覆盖的地址空间须为 2 的幂并按同尺寸对齐, 以便写成单条 NAPOT 条目;
  - PCIe BAR 的尺寸须为 2 的幂, 且不小于设备实际使用的寄存器区间;
  - MSI-X 表与挂起位数组按规范要求对齐.
- `PlatformConfig.validate` 以 `DevAddrSpace` 为唯一输入, `DevRange` 退化为
  重新分配时的临时视图; 重新分配后的基址写回对应的 `MmioSlot` 或 PCIe 功能.
- 调试视图按地址空间列出基址、字节数、属主与属性, 不再按设备类硬编码区间.
- 设备能力以规范为准: BAR 尺寸探测、MSI-X 表与挂起位数组、SR-IOV 能力与
  VF Enable/Disable 的行为须与真实设备一致, 不采用只够某个驱动通过的简化模型.

### PCIe

- 主机桥与 ECAM 窗口: 总线号范围、设备号与功能号, 配置空间读写.
- 配置空间: 厂商号与设备号、类别码、BAR、能力链表、MSI/MSI-X 能力、PCIe 能力.
- BAR 枚举: 写全 1 读回尺寸, 按对齐与地址空间约束分配基址; 64 位 BAR 与可预取 BAR
  分开处理.
- 桥窗口: 上游与下游的总线号范围、I/O 与内存窗口, 枚举时校验子总线落在窗口内.
- MSI-X: 表与挂起位数组的 BAR 内偏移、向量掩码、每向量地址与数据; 中断经
  IMSIC 或 APLIC 投递.

### SR-IOV

- PF 的 SR-IOV 扩展能力: 总 VF 数、已启用 VF 数、VF 偏移、VF BAR 与 VF 设备号.
- PF 与 VF 的 PCIe 功能表示: 同一设备种类可挂接多个功能; PF 的槽位持有 VF 槽位,
  VF 在启用之前不占用 BAR 与中断源.
- VF Enable 与 Disable: 启用时分配 VF BAR、设备号与 MSI-X; 关闭时回收并清除
  IOMMU 设备上下文.
- VF FLR: 复位单个 VF 的寄存器、队列与 MSI-X 状态, 不影响 PF 与其它 VF.
- 每个 VF 一个 IOMMU 设备上下文, 设备号取 VF 的 BDF; 设备模型仍是同一
  `VirtIONet` 等设备类, 不因 PF/VF 分叉.
- 资源上界: VF 数量、BAR 地址空间与中断源耗尽时拒绝启用, 不部分成功.

## 步骤

1. 引入 `DevAddrSpace` 与地址空间集合的校验函数, 把现有 `MmioSlot`、主存、引导只读
   存储器与中断控制器的区间迁入; 保留 `DevRange` 作为重新分配时的内部视图.
2. 扩展 `MmioSlot`: 增加属性与可选的设备号; 设备树生成按地址空间属性过滤.
3. 新增 PCIe 主机桥与 ECAM 的配置空间模型, 先支持枚举与 BAR 尺寸探测, 不接设备.
4. 接入 virtio-net 的 PCIe 功能: BAR、MSI-X 与配置空间; 与现有 virtio-mmio
   实例共用设备语义.
5. 实现 SR-IOV 扩展能力、VF Enable/Disable、VF FLR 与 VF BAR 分配.
6. 把 IOMMU 的设备上下文绑到 PCIe 功能的设备号; 与计划四的两级翻译用例衔接.
7. 用例: 地址空间重叠与对齐校验、BAR 尺寸探测、枚举出的总线与地址空间、SR-IOV 的启用
   与关闭、VF FLR、每 VF 的 MSI-X 与 IOMMU 上下文.

## 落点

| 文件 | 改动 |
|------|------|
| pyremu/check_configs.py | `DevAddrSpace` 与地址空间校验 |
| pyremu/platform/types.py | 槽位属性、设备号与地址空间引用 |
| pyremu/platform/config.py | 按地址空间集合校验与重新分配 |
| pyremu/utils/dev_tree/build.py | 按地址空间属性生成节点 |
| pyremu/pci/ | ECAM、配置空间、BAR 与 MSI-X |
| pyremu/peripheral/virtio_net.py | PCIe 功能挂接 |
| pyremu/memory/iommu.py | 设备上下文与设备号绑定 |

## 风险与边界

- SR-IOV 的 VF BAR 尺寸取 PF 的 VF BAR 寄存器写全 1 的结果, 与普通 BAR 的探测
  方式不同; 两者须分别实现并各自有用例.
- Linux 与 FreeBSD 的枚举顺序、ARI 与总线号分配不同; 先按单一总线范围实现, 再用
  两套受调试程序验证.
- PCIe 的 MSI-X 与 IOMMU 的设备号必须同时就绪才能把中断与 DMA 隔离落到正确的
  功能上; 任一侧缺失时功能不可用, 不降级为共享中断源.
- 本计划不改变现有 virtio-mmio 的默认地址; PCIe 功能使用独立地址空间, 由平台显式启用.
