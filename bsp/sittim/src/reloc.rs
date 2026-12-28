//! PIE 相对重定位在 MMU 使能后的地址修正.
//!
//! 启动副本的 PIE 相对重定位由 entry.S 在 MMU 使能前完成, 绝对指针保存的是
//! 完整映像物理副本中的地址. MMU 使能后运行时从共享代码段取指、数据来自本
//! 飞地的数据分区, 且启动代码分区随后由 513 号调用释放并复用为载荷代码装载区,
//! 故须把这些指针改为管理程序虚拟地址.

/// 把 `.rela.dyn` 中 R_RISCV_RELATIVE 条目的目标槽改为管理程序虚拟地址.
///
/// 条目表位于 `[table_start, table_end)`, 每条 24 字节. `image_base_pa` 为启动
/// 映像基址, 目标槽地址为 `image_base_pa + r_offset`; `va_delta` 为管理程序
/// 虚拟地址与映像基址之差. 调用时仍处于 MMU 关闭的物理地址模式.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn patch_relocations_for_va(
	table_start: u64,
	table_end: u64,
	image_base_pa: u64,
	va_delta: u64,
) {
	const RELA_SIZE: u64 = 24;
	const R_RISCV_RELATIVE: u64 = 3;

	let mut cursor = table_start;
	while cursor + RELA_SIZE <= table_end {
		let offset = unsafe { (cursor as *const u64).read() };
		let info = unsafe { ((cursor + 8) as *const u64).read() };
		let addend = unsafe { ((cursor + 16) as *const u64).read() };
		if (info & 0xffff_ffff) == R_RISCV_RELATIVE {
			let slot = image_base_pa.wrapping_add(offset) as *mut u64;
			let value = image_base_pa.wrapping_add(addend).wrapping_add(va_delta);
			unsafe {
				slot.write(value);
			}
		}
		cursor += RELA_SIZE;
	}
}
