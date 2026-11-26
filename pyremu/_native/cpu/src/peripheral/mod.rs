//! 设备 MMIO 辅助函数与对应处理函数.

pub mod aplic;
pub mod plic;
pub mod uart;
pub mod virtio;

use crate::ffi::{DevAddrInfo, FfiPlicCtx, FfiVirtIoCtx};

/// 设备 MMIO 地址区间。 ``bases[i]`` 与 ``ends[i]`` 记录第 i 个设备的起始与结束地址.
pub struct DevCtx {
	/// virtio-blk 的 MMIO 基址; 为 0 时不注册 virtio 设备.
	pub virtio_base: u64,
	/// 指向 FFI virtio-blk 状态的可变指针.
	/// 用于更新虚拟块设备状态.
	pub virtio_raw: *mut FfiVirtIoCtx,
	/// FFI PLIC 状态的可变指针, 用于更新 claim、complete、
	/// 优先级、使能与阈值. 空指针表示无 PLIC 设备
	pub plic: *mut FfiPlicCtx,
	/// APLIC 的 MMIO 基址; 为 0 时不注册 APLIC.
	pub aplic_base: u64,
	/// 按源号索引的 EOI 重投目标表; 空指针表示无 APLIC.
	pub aplic_eoi: *const u64,
	pub aplic_num: u32,
	/// 设备地址窗口表与条目数.
	pub addrs: *const DevAddrInfo,
	pub num: u64,
}

impl DevCtx {
	/// 查找 pa 所属的设备窗口.
	pub fn find(&self, pa: u64) -> Option<&DevAddrInfo> {
		if self.addrs.is_null() {
			return None;
		}
		for i in 0..self.num as usize {
			let d = unsafe { &*self.addrs.add(i) };
			if pa >= d.base && pa < d.end {
				return Some(d);
			}
		}
		None
	}

	/// 从窗口的后备字节读取 size 字节; 窗口不可读、无后备或越界时返回 None.
	pub fn read_backing(&self, pa: u64, size: u8) -> Option<u64> {
		let d = self.find(pa)?;
		if (d.attr & 1) == 0 || d.data.is_null() {
			return None;
		}
		let ofs = pa.checked_sub(d.base)?;
		if ofs.checked_add(size as u64)? > d.data_len {
			return None;
		}
		let mut val = 0u64;
		for i in 0..size as usize {
			val |= (unsafe { *d.data.add(ofs as usize + i) } as u64) << (8 * i);
		}
		Some(val)
	}

	/// 判定是否有设备把工作延迟到 Python 侧处理: QueueNotify 只置位
	/// ``notify_pending``, 虚拟队列的处理在 MMIO 退出后进行.
	pub fn has_pending_python_work(&self) -> bool {
		if self.virtio_raw.is_null() {
			return false;
		}
		let notify = unsafe { (*self.virtio_raw).notify_pending };
		if notify != 0 {
			return true;
		}
		return false;
	}
}

pub fn is_device_addr(pa: u64, dev: &DevCtx) -> bool {
	dev.find(pa).is_some()
}
