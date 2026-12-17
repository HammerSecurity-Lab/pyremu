# virt-dev.mk — 虚拟设备的 MMIO 基址
#
# 虚拟块设备与虚拟网卡不对应芯片上的实际硬件, 基址由本分片单独给出, 槽位排在
# 有线外设之后. 经 mk/mods.mk 导入, 最终生成到 pyremu/configs_gen.py, 作为
# PeripheralConfig 的字段默认值. 基址取 0 表示该实例不注册.
#
# 网卡实例的地址、中断源编号、M 域身份、中断域与设备树曝光方式都由平台的 MMIO
# 槽位给出, 设备模型本身不感知这些属性.

VIRTIO_BLK_BASE  ?= 0x10005000
VIRTIO_NET0_BASE ?= 0
VIRTIO_NET0_IRQ  ?= 2
VIRTIO_NET1_BASE ?= 0
VIRTIO_NET1_IRQ  ?= 3
# net1 的中断在 M 模式中断文件中的 identity, 与 pyremu 的 IID_EXT_MIN 一致.
VIRTIO_NET1_EIID ?= 6
