//! 跨 Python FFI 边界的 `#[repr(C)]` 状态结构体.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::consts::TLB_ENTRIES;
use crate::instr::isa_ext::IsaExtBits;
use crate::interrupt::imsic::ImsicFile;
use crate::mem::translate::TlbEntry;

//  每个 hart 的状态

#[repr(C)]
pub struct HartState {
	// ---- 通用寄存器 ----
	pub gprs: [u64; 32],

	// ---- 关键 CSR ----
	pub mstatus: u64,
	pub mtvec: u64,
	pub stvec: u64,
	pub mepc: u64,
	pub sepc: u64,
	pub mcause: u64,
	pub scause: u64,
	pub mtval: u64,
	pub stval: u64,
	pub satp: u64,
	pub mie: u64,
	pub mip: AtomicU64,
	pub medeleg: u64,
	pub mideleg: u64,

	// ---- 程序计数器 ----
	pub pc: u64,

	// ---- 预留 LR/SC ----
	pub reservation_addr: u64,
	/// LR 读入的值, 作为 SC 判定是否写入的期望值.
	/// 若 SC 在比较时重新读取, 读到的总是当前值, 另一个 hart 的并发写入
	/// 不会使 SC 失败, 两个 hart 可同时进入同一临界区.
	pub reservation_value: u64,

	// ---- 单字节字段 ----
	pub reservation_valid: u8,
	pub mode: u8,
	pub mmu_mode: u8,
	pub waiting: u8,
	pub wfi_woken: u8,
	pub halted: u8,
	pub mdid: u64,
	pub pmpsplit: u8,
	pub _pad: [u8; 7],

	// TLB 条目
	pub itlb: [TlbEntry; TLB_ENTRIES],
	pub dtlb: [TlbEntry; TLB_ENTRIES],

	// 其余 CSR
	pub mscratch: u64,
	pub sscratch: u64,
	pub mhartid: u64,
	pub mcounteren: u64,
	pub scounteren: u64,

	// ---- Sstc 的 stimecmp ----
	pub stimecmp: u64,

	// 中断缓存
	pub _mmu_mode_pad: u64,

	// 每 hart 指令计数
	/// 该 hart 已执行完成的指令总数, 每轮加速执行结束后累加, 从不清零.
	/// 用于提供该 hart 的 ``minstret`` 与调试器显示.
	pub total_instrs: u64,

	// F/D 浮点 ----
	/// 32 个浮点寄存器, 保存原始位模式而非 f64, 以保留 sNaN 与 qNaN
	/// 的载荷以及单精度数的 NaN 语义.
	pub fprs: [u64; 32],
	/// 浮点控制状态寄存器: 位 [7:5] 为 frm, 位 [4:0] 为 fflags.
	pub fcsr: u32,
	pub _fpad: [u8; 4],

	// AIA IMSIC 寄存器文件, 每 hart 一个 M 文件与一个 S 文件
	pub imsic_m: ImsicFile,
	pub imsic_s: ImsicFile,

	pub stip_deadline: u64,
	pub mtip_deadline: u64,

	pub itlb_hits: u64,
	pub itlb_misses: u64,
	pub dtlb_hits: u64,
	pub dtlb_misses: u64,

	// 逐轮编组不重复写入, 引擎也不回写.
	pub isa_exts: IsaExtBits,

	// 位 9 的读出值是本字段与外部中断线的或. ``mip`` 的位 9 保存外部中断线的
	// 取值, 由 IMSIC、PLIC 与 ext_irq 的同步路径更新; 写入 mip 不改变该线.
	// 追加在末尾, 不移动上面各字段的偏移.
	pub software_seip: u8,
}

impl HartState {
	/// mip 的读出值: 硬件驱动的位与软件位 SEIP 的或.
	#[inline]
	pub fn mip_value(&self) -> u64 {
		self.mip.load(Ordering::Acquire) | (((self.software_seip as u64) & 1) << 9)
	}
}

#[inline]
pub(crate) fn read_gpr(state: &HartState, rs: u8) -> u64 {
	if rs == 0 {
		0
	} else {
		state.gprs[rs as usize]
	}
}

#[inline]
pub(crate) fn write_gpr(state: &mut HartState, rd: u8, val: u64) {
	if rd != 0 {
		state.gprs[rd as usize] = val;
	}
}

//  测试

#[cfg(test)]
mod tests {
	use super::*;
	use crate::consts::riscv_mode;
	use crate::ffi::InstrToBeExec;
	use std::mem::{align_of, size_of};

	#[test]
	fn hart_state_alignment() {
		assert_eq!(align_of::<HartState>(), 8);
	}

	#[test]
	fn hart_state_size_reasonable() {
		let sz = size_of::<HartState>();
		// 每个 TLB 有 TLB_ENTRIES 个条目, 每个条目 40 字节,
		// itlb 与 dtlb 合计 TLB_ENTRIES * 80 字节.
		assert!(sz < 65536, "HartState size {} should be < 65536", sz);
	}

	#[test]
	fn instr_group_alignment() {
		assert_eq!(align_of::<InstrToBeExec>(), 8);
	}

	#[test]
	fn hart_state_defaults() {
		let mut hs = HartState {
			gprs: [0u64; 32],
			mstatus: 0,
			mtvec: 0,
			stvec: 0,
			mepc: 0,
			sepc: 0,
			mcause: 0,
			scause: 0,
			mtval: 0,
			stval: 0,
			satp: 0,
			mie: 0,
			mip: AtomicU64::new(0),
			medeleg: 0,
			mideleg: 0,
			pc: 0,
			reservation_addr: 0,
			reservation_value: 0,
			reservation_valid: 0,
			mode: riscv_mode::M,
			mmu_mode: 0,
			waiting: 0,
			wfi_woken: 0,
			halted: 0,
			mdid: 0,
			pmpsplit: 0,
			_pad: [0; 7],
			itlb: [TlbEntry::empty(); TLB_ENTRIES],
			dtlb: [TlbEntry::empty(); TLB_ENTRIES],
			mscratch: 0,
			sscratch: 0,
			mhartid: 0,
			mcounteren: 0,
			scounteren: 0,
			stimecmp: 0,
			_mmu_mode_pad: 0,
			total_instrs: 0,
			fprs: [0u64; 32],
			fcsr: 0,
			_fpad: [0; 4],
			imsic_m: ImsicFile::empty(),
			imsic_s: ImsicFile::empty(),
			stip_deadline: 0,
			mtip_deadline: 0,
			itlb_hits: 0,
			itlb_misses: 0,
			dtlb_hits: 0,
			dtlb_misses: 0,
			isa_exts: IsaExtBits::none(),
			software_seip: 0,
		};
		if crate::CFG_AIA {
			// AIA 使能时标记 IMSIC 状态可用,
			// 使 sync_imsic() 与 imsic_topei_peek()
			// 能读到 eip 与 eie 状态.
			hs.imsic_m.present = 1;
			hs.imsic_s.present = 1;
		}
		assert_eq!(hs.gprs[0], 0);
		assert_eq!(hs.mode, riscv_mode::M);
	}
}
