pub(crate) mod clint;
pub(crate) mod clock;
pub(crate) mod ext_line;
pub(crate) mod imsic;
pub(crate) mod plic;
pub(crate) mod wfi;

pub(crate) mod aia;
pub(crate) mod context;
mod hypervisor;

pub(crate) use self::context::{HartTable, IrqCtx, TimerCtx, MSIP_PENDING_STRIDE};
pub(crate) use hypervisor::{
	effective_mideleg, pending_bits, select_hs_vs_interrupt, virtual_timer_target,
	wake_mask_bits,
};

use self::clint::{sync_msip, sync_mtip};
use crate::consts::riscv_mode;
use crate::consts::HOST_MDID;
use crate::ffi::FfiExtIrqCtx;
use crate::peripheral::bus::BusCtx;

use crate::state::HartState;
use std::sync::atomic::Ordering;

use crate::trap::{deliver_trap, deliver_trap_mmode, mcause_val};
//  mip 与 mie 的位掩码, 供 check_pending_interrupts 使用

const MIE_MEIE: u64 = 1 << 11; // M 模式外部中断
const MIE_SEIE: u64 = 1 << 9; // S 模式外部中断
const MIE_MTIE: u64 = 1 << 7; // M 模式定时器中断
const MIE_STIE: u64 = 1 << 5; // S 模式定时器中断
const MIE_MSIE: u64 = 1 << 3; // M 模式软件中断
const MIE_SSIE: u64 = 1 << 1; // S 模式软件中断

pub(crate) fn check_pending_interrupts_at(
	state: &HartState,
	mtime: u64,
) -> Option<(u64, bool)> {
	let pending = pending_bits(state, mtime);
	if pending == 0 {
		return None;
	}
	if state.exec.mode == riscv_mode::M && state.mstatus & (1 << 3) == 0 {
		return None;
	}
	let s_mode_global = state.exec.mode < riscv_mode::S
		|| (state.exec.mode == riscv_mode::S && state.mstatus & (1 << 1) != 0);
	let mideleg = effective_mideleg(state);
	let checks: [(u64, u64); 6] = [
		(MIE_MEIE, 11),
		(MIE_MSIE, 3),
		(MIE_MTIE, 7),
		(MIE_SEIE, 9),
		(MIE_SSIE, 1),
		(MIE_STIE, 5),
	];
	let masked = pending & state.mie;
	for (mask, cause) in checks {
		if masked & mask == 0 {
			continue;
		}
		let delegated = mideleg & mask != 0;
		if delegated && !s_mode_global {
			continue;
		}
		return Some((cause, !delegated));
	}
	select_hs_vs_interrupt(state, pending)
}

pub(crate) fn check_and_deliver_interrupt_concurrent(
	state: &mut HartState,
	irq: &IrqCtx,
) -> bool {
	let mtime = unsafe { &*irq.timer.mtime }.load(Ordering::Relaxed);
	if let Some((cause, is_m_mode)) = check_pending_interrupts_at(state, mtime) {
		let code = mcause_val(cause, true);
		if is_m_mode && !state.is_h_active() {
			deliver_trap_mmode(state, code, 0);
		} else {
			deliver_trap(state, code, 0);
		}
		// CLINT 的 msip 与 mip 的挂起位由软件清除: 陷态处理函数向 CLINT 的 msip
		// 写入 0, 或经 IMSIC 的 MTOPEI 与 STOPEI 回应中断. 进入陷态不改变这两者.
		true
	} else {
		false
	}
}

/// 宿主侧设备事件到达时刷新 ``mip.SEIP`` 与 ``mip.MEIP``, 返回事件标志是否置位.
///
/// 归属判定与写入实现在 ``ext_line`` 中, 本函数只保留逐指令调用点使用的入口.
#[inline]
pub(crate) fn sync_ext_irq_mip(
	state: &mut HartState,
	ext_irq: *mut FfiExtIrqCtx,
) -> bool {
	ext_line::apply_device_pending(state, ext_irq)
}

/// 同步硬件中断线路, 并投递优先级最高的挂起中断.
/// 投递了陷阱时返回 true, 调用方应继续主循环.
pub(crate) fn step_interrupts(state: &mut HartState, bus: &BusCtx) -> bool {
	let irq = bus.irq();
	sync_mtip(state, irq);
	sync_msip(state, irq);

	// IMSIC 文件中已无来源的挂起位在此清除; 归属判定见 interrupt::ext_line.
	ext_line::clear_stale_files(state);

	// 仅当 IMSIC 拥有外部中断线路时才强制使能 MEIE: AIA 模式下 OpenSBI 可能不显式
	// 置位 mie.MEIE, IID=1 与 IID=3 的 IPI 经 MEIP 与 SEIP 投递, 分发依赖 IMSIC
	// 中断控制器路径. 例如, 传统 PLIC 模式下强制使能会使 M 级外部陷阱进入 OpenSBI
	// 无法处理的 irqchip, 经 sbi_trap_error 与 sbi_hart_hang 使整个 SMP 启动停滞.
	let mip = state.mip.load(Ordering::Acquire);
	if state.imsic.m.present != 0
		&& (mip & (1 << 11)) != 0
		&& (state.mie & (1 << 11)) == 0
	{
		state.mie |= 1 << 11;
	}
	if state.imsic.s.present != 0
		&& state.exec.mdid == HOST_MDID
		&& (mip & (1 << 9)) != 0
		&& (state.mie & (1 << 9)) == 0
	{
		state.mie |= 1 << 9;
	}
	// 传统 PLIC 模式下, 按 PLIC 的 pending、enable 与优先级重算 MEIP 与 SEIP,
	// 覆盖设备拉高早于受调试程序使能所产生的置位, 以及读取 claim 寄存器清除
	// pending 之后仍置位的两位. IMSIC 存在、PLIC 基址为 0 或两位均为 0 时跳过.
	bus.sync_legacy_ext_mip(state, mip);
	check_and_deliver_interrupt_concurrent(state, irq)
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::consts::riscv_mode;
	use crate::ffi::FfiExtIrqCtx;
	use crate::state::HartState;
	use std::cell::Cell;
	use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};

	fn irq_with_msip(level: u8) -> (IrqCtx, *const AtomicU8) {
		let msip = Box::new(AtomicU8::new(level));
		let msip_ptr: *const AtomicU8 = &*msip;
		let mtime = Box::new(AtomicU64::new(0));
		let mtimecmp = Box::new(AtomicU64::new(0));
		let irq = IrqCtx {
			timer: crate::interrupt::TimerCtx {
				base: 0x2000000,
				mtime: &*mtime as *const AtomicU64,
				mtime_frac: std::ptr::null(),
				mtimecmp: &*mtimecmp as *const AtomicU64,
				timebase_hz: 0,
			},
			harts: crate::interrupt::HartTable {
				msip: msip_ptr,
				harts_num: 1,
				msip_pending: Cell::new(std::ptr::null()),
				hart_threads: Cell::new(std::ptr::null()),
				hart_states: Cell::new(std::ptr::null()),
			},
		};
		// Box 在此作用域结束时释放存储, 而 ``IrqCtx`` 只保存原始指针.
		// ``std::mem::forget`` 放弃所有权, 存储不再被释放, 指针在测试期间保持有效.
		std::mem::forget(msip);
		std::mem::forget(mtime);
		std::mem::forget(mtimecmp);
		(irq, msip_ptr)
	}

	/// MSIP 投递不改变 CLINT 电平位与 ``mip.MSIP``.
	/// 该电平由陷态处理函数向 CLINT 的 msip 写入 0 撤销, 与真实硬件一致.
	#[test]
	fn msip_delivery_keeps_clint_level_bit() {
		let mut state: HartState = unsafe { std::mem::zeroed() };
		state.mhartid = 0;
		state.exec.mode = riscv_mode::M;
		state.mstatus = 1 << 3; // MIE 置位
		state.mie = 1 << 3; // MSIE 置位
		state.mtvec = 0x80000000;
		state.pc = 0x1000;
		state.mip.store(1 << 3, Ordering::Release); // MSIP 挂起

		let (irq, msip_ptr) = irq_with_msip(1);
		assert_eq!(
			unsafe { &*msip_ptr }.load(Ordering::Acquire) & 1,
			1,
			"前置: CLINT 电平位应为 1"
		);

		let delivered = check_and_deliver_interrupt_concurrent(&mut state, &irq);

		assert!(delivered, "MSIP 应被投递");
		assert_eq!(
			unsafe { &*msip_ptr }.load(Ordering::Acquire) & 1,
			1,
			"MSIP 投递不得改变 CLINT 电平位"
		);
		assert_eq!(
			state.mip.load(Ordering::Acquire) & (1 << 3),
			1 << 3,
			"MSIP 投递不得清除 mip.MSIP"
		);
		assert_eq!(state.exec.mode, riscv_mode::M, "应保持 M 模式");
		assert_eq!(state.pc, 0x80000000, "应跳转 mtvec");
	}

	/// 投递 MSIP 不改变 msip 字节的 level 与 bits 7:1 的边沿计数.
	/// 该字节由 Python 侧的 ``_native_marshall_clint`` 编码为 ``level | (edge << 1)``,
	/// 边沿计数用于在加速执行边界之间检测 MSIP 变化.
	#[test]
	fn msip_delivery_leaves_msip_byte_unchanged() {
		let mut state: HartState = unsafe { std::mem::zeroed() };
		state.mhartid = 0;
		state.exec.mode = riscv_mode::M;
		state.mstatus = 1 << 3; // MIE 置位
		state.mie = 1 << 3; // MSIE 置位
		state.mtvec = 0x80000000;
		state.pc = 0x1000;
		state.mip.store(1 << 3, Ordering::Release); // MSIP 挂起

		// 字节编码为 ``level | (edge << 1)``, 取 level 为 1、edge 为 3 时得到 0b111.
		let (irq, msip_ptr) = irq_with_msip(0b111);
		assert_eq!(
			unsafe { &*msip_ptr }.load(Ordering::Acquire),
			0b111,
			"前置: 字节应含 level=1 + edge=3"
		);

		let delivered = check_and_deliver_interrupt_concurrent(&mut state, &irq);

		assert!(delivered, "MSIP 应被投递");
		let raw = unsafe { &*msip_ptr }.load(Ordering::Acquire);
		assert_eq!(raw, 0b111, "投递不得改变 msip 字节");
	}

	/// mideleg 的 bit 7 置位时, MTI 在 S 模式投递, 不投递到 M 模式: hart 处于 S 模式
	/// 时, 陷态使用 ``stvec`` 与 ``scause``, 现场保存到 ``sepc``, 原因码为 7.
	/// 若改投 M 模式, 本应在 S 模式完成的中断处理被跳过, mret 返回后 MTIP 仍然挂起,
	/// 同一中断立即再次投递.
	#[test]
	fn mti_delegated_to_s_when_mideleg_set() {
		let mut state: HartState = unsafe { std::mem::zeroed() };
		state.mhartid = 0;
		state.exec.mode = riscv_mode::S;
		state.mstatus = 1 << 1; // SIE 置位
		state.mie = 1 << 7; // MTIE 置位
		state.mideleg = 1 << 7; // 委派 MTI, 在 S 模式投递
		state.mtvec = 0x80000000;
		state.stvec = 0x80004000;
		state.pc = 0x1000;
		state.mip.store(1 << 7, Ordering::Release); // MTIP 挂起

		let (irq, _) = irq_with_msip(0);

		let delivered = check_and_deliver_interrupt_concurrent(&mut state, &irq);

		assert!(delivered, "MTI 应被投递");
		assert_eq!(
			state.exec.mode,
			riscv_mode::S,
			"委派中断应投递到 S 模式而非 M 模式 (修复前硬编码投递 M -> 死循环)"
		);
		assert_eq!(state.pc, 0x80004000, "应跳转 stvec (S 模式 handler)");
		assert_eq!(state.scause, mcause_val(7, true), "scause 应为 STI");
		assert_eq!(state.sepc, 0x1000, "sepc 应保存中断前 PC");
	}

	/// mideleg 的 bit 7 置位的 MTI 在 M 模式保持挂起, 不投递到 M 模式;
	/// hart 进入 S 或 U 模式且 S 级全局中断使能后才投递.
	#[test]
	fn delegated_mti_stays_pending_in_mmode() {
		let mut state: HartState = unsafe { std::mem::zeroed() };
		state.mhartid = 0;
		state.exec.mode = riscv_mode::M;
		state.mstatus = 1 << 3; // MIE 置位
		state.mie = 1 << 7; // MTIE 置位
		state.mideleg = 1 << 7; // 委派 MTI, 在 S 模式投递
		state.mtvec = 0x80000000;
		state.pc = 0x1000;
		state.mip.store(1 << 7, Ordering::Release); // MTIP 挂起

		let (irq, _) = irq_with_msip(0);

		let delivered = check_and_deliver_interrupt_concurrent(&mut state, &irq);

		assert!(!delivered, "委派中断在 M 模式应保持挂起, 等 hart 降到 S/U");
		assert_eq!(state.pc, 0x1000, "不应跳转 (未投递)");
		assert_eq!(state.exec.mode, riscv_mode::M, "应保持 M 模式");
	}

	/// ``ext_irq`` 的处理只为不由 IMSIC 文件负责的线路就地置位 MEIP 与 SEIP.
	/// ``present`` 为 0 或 ``eidelivery`` 为 0 时线路不由 IMSIC 负责, 必须置位;
	/// ``eidelivery`` 不为 0 时不得置位, 清除由 ``step_interrupts`` 执行.
	#[test]
	fn ext_irq_drain_respects_imsic_ownership() {
		let mut ext = FfiExtIrqCtx {
			pending: 1,
			sources: 0,
			max_priority: 0,
			host_work: 0,
			device_work: 0,
		};
		let ext_ptr: *mut FfiExtIrqCtx = &mut ext;

		// 线路不由 IMSIC 负责: 在此就地置位 MEIP 与 SEIP.
		let mut legacy: HartState = unsafe { std::mem::zeroed() };
		legacy.imsic.m.present = 0;
		legacy.imsic.s.present = 0;
		legacy.mip.store(0, Ordering::Release);
		assert!(
			sync_ext_irq_mip(&mut legacy, ext_ptr),
			"legacy 模式 ext_irq 应被消费"
		);
		assert_ne!(
			legacy.mip.load(Ordering::Acquire) & (1 << 11),
			0,
			"legacy 模式 ext_irq 必须内联置位 MEIP"
		);
		assert_ne!(
			legacy.mip.load(Ordering::Acquire) & (1 << 9),
			0,
			"legacy 模式 ext_irq 必须内联置位 SEIP"
		);

		// AIA 模式且 eidelivery 为 1 时, MEIP 与 SEIP 由 IMSIC 文件的 eip 派生,
		// 此处不得置位.
		let mut aia: HartState = unsafe { std::mem::zeroed() };
		aia.imsic.m.present = 1;
		aia.imsic.m.eidelivery = 1;
		aia.imsic.s.present = 1;
		aia.imsic.s.eidelivery = 1;
		aia.mip.store(0, Ordering::Release);
		assert!(
			sync_ext_irq_mip(&mut aia, ext_ptr),
			"AIA 模式 ext_irq 应被消费"
		);
		assert_eq!(
			aia.mip.load(Ordering::Acquire) & ((1 << 11) | (1 << 9)),
			0,
			"eidelivery=1 时 ext_irq 不得内联置位 MEIP/SEIP (IMSIC 独占该线路)"
		);

		// IMSIC 存在但 eidelivery 为 0 时, 线路不由 IMSIC 负责, 在此就地置位 SEIP.
		let mut aia_off: HartState = unsafe { std::mem::zeroed() };
		aia_off.imsic.m.present = 1;
		aia_off.imsic.m.eidelivery = 0;
		aia_off.imsic.s.present = 1;
		aia_off.imsic.s.eidelivery = 0;
		aia_off.mip.store(0, Ordering::Release);
		assert!(
			sync_ext_irq_mip(&mut aia_off, ext_ptr),
			"eidelivery=0 时 ext_irq 应被消费"
		);
		assert_ne!(
			aia_off.mip.load(Ordering::Acquire) & (1 << 9),
			0,
			"eidelivery=0 时 ext_irq 应内联置位 SEIP (回退 legacy 线路)"
		);
	}

	/// ``eidelivery`` 不为 0 时, 外部中断线路由 IMSIC 文件负责. 设备线程在单轮加速
	/// 执行中注入的 eip 必须在本轮内就地置位 SEIP; 否则引擎读到的 eip 只是本轮开始
	/// 时 Python 侧传入的快照, 此后注入的 eip 不会反映到 mip, hart 从 WFI 醒来后
	/// 读不到中断并回到空闲循环, 直到本轮结束、全部 hart 重新进入等待并在轮边界执行
	/// ``_native_sync_plic_mip`` 之后才投递.
	#[test]
	fn ext_irq_drain_delivers_live_imsic_eip_inline() {
		const EXT_IID: u32 = 10;
		let mut ext = FfiExtIrqCtx {
			pending: 1,
			sources: 0,
			max_priority: 0,
			host_work: 0,
			device_work: 0,
		};
		let ext_ptr: *mut FfiExtIrqCtx = &mut ext;

		let mut state: HartState = unsafe { std::mem::zeroed() };
		state.imsic.s.present = 1;
		state.imsic.s.eidelivery = 1;
		state.mip.store(0, Ordering::Release);

		// 设备线程刚注入一条外部 MSI: eip 与 eie 的对应位同时置位, eie 此前由受调试程序使能.
		state.imsic.s.eip[0].store(1 << EXT_IID, Ordering::Release);
		state.imsic.s.eie[0].store(1 << EXT_IID, Ordering::Release);
		imsic::imsic_update_eip_ext_any(&mut state.imsic.s);

		assert!(
			sync_ext_irq_mip(&mut state, ext_ptr),
			"AIA 模式 ext_irq 应被消费"
		);
		assert_ne!(
			state.mip.load(Ordering::Acquire) & (1 << 9),
			0,
			"线路由 IMSIC S 文件负责且 eip 非空时必须置位 SEIP, \
			 否则外部中断要到本轮加速执行结束才投递"
		);

		// 受调试程序读取 ``stopei`` 响应该中断后, IMSIC 已无挂起的中断.
		imsic::imsic_topei_claim_iid(&mut state.imsic.s, EXT_IID);
		assert_eq!(
			state.imsic.s.eip_ext_any.load(Ordering::Acquire),
			0,
			"claim 之后 eip_ext_any 缓存必须归零"
		);

		// eip_ext_any 归零后, step_interrupts 在每条指令上的同步据以清除 SEIP.
		imsic::sync_imsic(&mut state);
		assert_eq!(
			state.mip.load(Ordering::Acquire) & (1 << 9),
			0,
			"claim 之后 SEIP 必须清除, 否则该 hart 反复进入 SEI 陷态处理而无中断可响应"
		);
	}

	/// ``eip`` 全部为 0 时, ``ext_irq`` 的处理不得置位 ``eidelivery`` 不为 0 的线路
	/// 对应的 mip 位; 该位由 ``step_interrupts`` 清除.
	#[test]
	fn ext_irq_drain_leaves_mip_alone_when_imsic_eip_empty() {
		let mut ext = FfiExtIrqCtx {
			pending: 1,
			sources: 0,
			max_priority: 0,
			host_work: 0,
			device_work: 0,
		};
		let ext_ptr: *mut FfiExtIrqCtx = &mut ext;

		let mut state: HartState = unsafe { std::mem::zeroed() };
		state.imsic.s.present = 1;
		state.imsic.s.eidelivery = 1;
		// 模拟其他路径已置位 SEIP 且受调试程序尚未响应该中断, 例如 WFI 唤醒路径.
		state.mip.store(1 << 9, Ordering::Release);

		assert!(sync_ext_irq_mip(&mut state, ext_ptr));
		assert_ne!(
			state.mip.load(Ordering::Acquire) & (1 << 9),
			0,
			"eip 为空时 ext_irq 排空不得清除 SEIP"
		);
	}
}
