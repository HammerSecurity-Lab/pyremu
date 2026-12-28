//! M 模式交付给启动代码的参数.
//!
//! 布局与固件的 `struct sittim_boot_args` 一致. CREATE 把实例写在飞地数据类的
//! 起点, 即映像基址加一个 2 MiB 分区, 只经 a0 交出该地址. 数据分区末尾的
//! 1 MiB + 4 KiB 留给 U 模式栈与 argv 页.

use crate::consts::CHUNK_2M_SIZE;

#[repr(C)]
pub struct BootArgs {
	pub enclave_id: u64,
	/// 启动期完整映像 (代码段与数据段连续) 的物理基址.
	pub image_base_pa: u64,
	/// 完整映像的字节数.
	pub image_size: u64,
	pub partition_num: u64,
	pub features: u64,
	/// 共享代码段的物理基址.
	pub code_pa: u64,
	pub code_len: u64,
	/// 首个载荷的物理基址; 0 表示载荷经 514 与 515 暂存.
	pub payload_pa: u64,
	/// 首个载荷的字节数.
	pub payload_size: u64,
	/// argv 页的物理基址. 该页之后紧邻 U 模式栈, 两者到达数据分区末尾.
	pub argv_pa: u64,
	pub argc: u64,
	/// 启动行为标志, 见固件 enclave_types.h 的 SITTIM_BOOT_FLAG_*.
	pub flags: u64,
	/// 批成员专用: 共享清单的物理基址与字节数, 以及本项索引.
	/// `manifest_pa` 为 0 表示不是批成员.
	pub manifest_pa: u64,
	pub manifest_len: u64,
	pub item_index: u64,
}

impl BootArgs {
	/// 本飞地接收到的全部分区上界, 不含上界.
	#[inline]
	pub fn granted_end_pa(&self) -> u64 {
		self.image_base_pa + self.partition_num * CHUNK_2M_SIZE
	}
}
