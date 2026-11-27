//! 设备地址区间与统一设备入口.

pub mod bus;
pub mod uart;
pub mod virtio;

use crate::ffi::DevAddrInfo;

/// 设备地址区间表.
///
/// 条目记录设备的物理地址区间、访问属性与后备字节. 各设备的寄存器语义由
/// ``bus::MmioDevice`` 的实现给出, 本结构不保存任何设备的私有状态.
#[derive(Clone, Copy)]
pub struct DevCtx {
	/// 按序号排列的设备区间, 由 Python 侧给出.
	pub addrs: *const DevAddrInfo,
	pub num: u64,
}

impl DevCtx {
	/// 查找 pa 所属的设备区间.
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

	/// 从区间的后备字节读取 size 字节; 区间不可读、无后备或越界时返回 None.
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
}

pub fn is_device_addr(pa: u64, dev: &DevCtx) -> bool {
	dev.find(pa).is_some()
}
