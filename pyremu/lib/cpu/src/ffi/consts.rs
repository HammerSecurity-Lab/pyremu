//! 引擎侧的设备类别.

/// 引擎侧的设备类别.
///
/// 类别与上下文指针的含义由引擎与登记方共同约定; 新增设备只增加一个类别与
/// 引擎侧的构造分支, 设备登记表与 `FfiDevicesCtx` 的结构不随之改变.
pub const FFI_DEV_KIND_UART: u64 = 1;
pub const FFI_DEV_KIND_VIRTIO: u64 = 2;
pub const FFI_DEV_KIND_PLIC: u64 = 3;
pub const FFI_DEV_KIND_WATCHDOG: u64 = 4;
pub const FFI_DEV_KIND_SERIAL: u64 = 5;
pub const FFI_DEV_KIND_SPI: u64 = 6;
pub const FFI_DEV_KIND_PCI_ECAM: u64 = 7;
