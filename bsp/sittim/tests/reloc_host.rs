//! PIE 相对重定位二次修正的主机侧用例.
#![allow(dead_code)]

#[path = "../src/reloc.rs"]
mod reloc;

const R_RISCV_RELATIVE: u64 = 3;
const R_RISCV_NONE: u64 = 0;
const RELA_SIZE: usize = 24;

#[test]
fn test_patch_relocations_for_va_converts_relative_slots() {
	let mut first = 0u64;
	let first_addr = core::ptr::addr_of_mut!(first) as u64;
	let base = first_addr.wrapping_sub(0x201000);
	first = base.wrapping_add(0x204000);
	let mut second = base.wrapping_add(0x20cba0);
	let mut untouched = 0x3333u64;
	let first_offset = 0x201000u64;
	let second_offset = (core::ptr::addr_of_mut!(second) as u64).wrapping_sub(base);
	let untouched_offset =
		(core::ptr::addr_of_mut!(untouched) as u64).wrapping_sub(base);
	let table: [[u64; 3]; 3] = [
		[first_offset, R_RISCV_RELATIVE, 0x204000],
		[second_offset, R_RISCV_RELATIVE, 0x20cba0],
		[untouched_offset, R_RISCV_NONE, 0x1234],
	];
	let start = table.as_ptr() as u64;
	let end = start + (table.len() * RELA_SIZE) as u64;
	let va_start = 0xFFFF_FFE0_0000_0000u64;

	unsafe {
		reloc::patch_relocations_for_va(
			start,
			end,
			base,
			va_start.wrapping_sub(base),
		);
	}

	assert_eq!(first, va_start.wrapping_add(0x204000));
	assert_eq!(second, va_start.wrapping_add(0x20cba0));
	assert_eq!(untouched, 0x3333);
}

#[test]
fn test_patch_relocations_for_va_ignores_trailing_bytes() {
	let mut target = 0u64;
	let base = (core::ptr::addr_of_mut!(target) as u64).wrapping_sub(0x1000);
	let mut table = [0u64; 5];
	table[0] = 0x1000;
	table[1] = R_RISCV_RELATIVE;
	table[2] = 0x2000;
	let start = table.as_ptr() as u64;
	// 第二个条目只保留前 12 字节, 不得被当作完整条目处理.
	let end = start + RELA_SIZE as u64 + 12;
	let va_start = 0xFFFF_FFE0_0000_0000u64;

	unsafe {
		reloc::patch_relocations_for_va(
			start,
			end,
			base,
			va_start.wrapping_sub(base),
		);
	}

	assert_eq!(target, va_start.wrapping_add(0x2000));
}
