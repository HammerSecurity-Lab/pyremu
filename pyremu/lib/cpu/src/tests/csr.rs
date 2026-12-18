//! CSR 读取、写入与陷态处理的单元测试.

use crate::consts::riscv_mode;
use crate::consts::CFG_AIA;
use crate::csr::*;
use crate::ffi::InstrToBeExec;
use crate::instr::isa_ext::IsaExt;
use crate::mem::pmp::{PmpCtx, PMP_A_TOR, PMP_L};
use crate::shared::IrqCtx;
use crate::state::HartState;
use std::sync::atomic::Ordering;

fn test_state() -> HartState {
	let mut s: HartState = unsafe { std::mem::zeroed() };
	s.mode = riscv_mode::M;
	s
}

fn test_pmp() -> PmpCtx {
	PmpCtx {
		cfg: std::ptr::null_mut(),
		addr: std::ptr::null_mut(),
		num: 0,
	}
}

/// 创建一个 ``IrqCtx``, 其中 ``mtime`` 指向真实计数器,
/// 使测试中的 ``ctx.mtime()`` 可用. ``mtimecmp`` 与 ``msip`` 为空指针,
/// 需要推进定时器的测试必须自行设置.
fn test_clint(mtime_val: u64) -> IrqCtx {
	let mtime_box = Box::new(std::sync::atomic::AtomicU64::new(mtime_val));
	let mtime_ptr = Box::into_raw(mtime_box) as *const std::sync::atomic::AtomicU64;
	IrqCtx {
		timer: crate::shared::TimerCtx {
			base: 0,
			mtime: mtime_ptr,
			mtime_frac: std::ptr::null(),
			mtimecmp: std::ptr::null(),
			timebase_hz: 0,
		},
		harts: crate::shared::HartTable {
			msip: std::ptr::null(),
			harts_num: 1,
			msip_pending: std::cell::Cell::new(std::ptr::null()),
			hart_threads: std::cell::Cell::new(std::ptr::null()),
			hart_states: std::cell::Cell::new(std::ptr::null()),
		},
	}
}

fn test_csr_ctx<'a>(state: &'a mut HartState, clint: &'a IrqCtx) -> CsrContext<'a> {
	// 使测试过程中，引用具有 'static 生命周期.
	CsrContext::new(state, 0, Box::leak(Box::new(test_pmp())), clint)
}

fn test_csr_ctx_pmp<'a>(
	state: &'a mut HartState,
	pmp: &'a PmpCtx,
	clint: &'a IrqCtx,
) -> CsrContext<'a> {
	CsrContext::new(state, 0, pmp, clint)
}

#[test]
fn read_mstatus() {
	let mut s = test_state();
	s.mstatus = 0x1880; // MPP 为 S, MPIE 为 1
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx(&mut s, &clint);
	let (v, st) = csr_read(&mut ctx, MSTATUS);
	assert_eq!(st, CSR_OK);
	assert_eq!(v, 0x1880 | MSTATUS_UXL_64, "UXL 读出恒为 2");
}

/// sstatus 不含 MPRV. 旧掩码包含该位时, 读出的 sstatus 会带出 M 模式的访存特权位.
#[test]
fn read_sstatus_excludes_mprv() {
	let mut s = test_state();
	s.mstatus = MSTATUS_MPRV | MSTATUS_SIE;
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx(&mut s, &clint);
	let (v, st) = csr_read(&mut ctx, SSTATUS);
	assert_eq!(st, CSR_OK);
	assert_eq!(v & MSTATUS_MPRV, 0, "sstatus 不得出现 MPRV");
	assert_eq!(v & MSTATUS_SIE, MSTATUS_SIE);
}

/// sstatus.UXL 在 RV64 上只读, 读出为 2, 写入被忽略.
#[test]
fn read_sstatus_uxl_is_two() {
	let mut s = test_state();
	let clint = test_clint(0);
	{
		let mut ctx = test_csr_ctx(&mut s, &clint);
		let st = csr_write(&mut ctx, SSTATUS, MSTATUS_UXL);
		assert_eq!(st, CSR_OK);
	}
	let mut ctx = test_csr_ctx(&mut s, &clint);
	let (v, st) = csr_read(&mut ctx, SSTATUS);
	assert_eq!(st, CSR_OK);
	assert_eq!(
		v & MSTATUS_UXL,
		MSTATUS_UXL_64,
		"UXL 读出值为 2, 写入不改变该值"
	);
	assert_eq!(s.mstatus & MSTATUS_UXL, 0, "存储值不保存 UXL");
}

/// SD 由 FS、VS、XS 三个字段是否为 3 得出, 写入 mstatus 的 SD 位被忽略.
#[test]
fn mstatus_sd_derived_from_fs() {
	let mut s = test_state();
	let clint = test_clint(0);
	{
		let mut ctx = test_csr_ctx(&mut s, &clint);
		assert_eq!(csr_write(&mut ctx, MSTATUS, 1 << 13), CSR_OK);
	}
	let mut ctx = test_csr_ctx(&mut s, &clint);
	let (v, _) = csr_read(&mut ctx, MSTATUS);
	assert_eq!(v & MSTATUS_SD, 0, "FS 不为 3 时 SD 为 0");
	{
		let mut ctx = test_csr_ctx(&mut s, &clint);
		assert_eq!(
			csr_write(&mut ctx, MSTATUS, MSTATUS_FS | MSTATUS_SD),
			CSR_OK
		);
	}
	let mut ctx = test_csr_ctx(&mut s, &clint);
	let (v, _) = csr_read(&mut ctx, MSTATUS);
	assert_eq!(v & MSTATUS_SD, MSTATUS_SD, "FS 为 3 时 SD 为 1");
	// 清除 FS 后 SD 随之清除, 不受写入的 SD 位影响
	{
		let mut ctx = test_csr_ctx(&mut s, &clint);
		assert_eq!(csr_write(&mut ctx, MSTATUS, 0), CSR_OK);
	}
	let mut ctx = test_csr_ctx(&mut s, &clint);
	let (v, _) = csr_read(&mut ctx, MSTATUS);
	assert_eq!(v & MSTATUS_SD, 0, "FS 清零后 SD 为 0");
}

#[test]
fn read_sstatus_view() {
	let mut s = test_state();
	s.mstatus = MSTATUS_SIE | MSTATUS_SPIE | MSTATUS_SPP;
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx(&mut s, &clint);
	let (v, st) = csr_read(&mut ctx, SSTATUS);
	assert_eq!(st, CSR_OK);
	assert_eq!(
		v & SSTATUS_READ_MASK,
		MSTATUS_SIE | MSTATUS_SPIE | MSTATUS_SPP | MSTATUS_UXL_64
	);
}

#[test]
fn write_satp_flushes_tlb() {
	let mut s = test_state();
	s.mmu_mode = 8;
	// 预先设置好 TLB
	s.itlb[0].valid = 1;
	s.dtlb[0].valid = 1;
	// 写入 satp
	{
		let clint = test_clint(0);
		let mut ctx = test_csr_ctx(&mut s, &clint);
		let st = csr_write(&mut ctx, SATP, 0x8000000000000000u64); // Sv39 模式, PPN 为 0
		assert_eq!(st, CSR_OK);
	}
	assert_eq!(s.mmu_mode, 8);
	// 两个 TLB 的条目均应失效
	assert_eq!(s.itlb[0].valid, 0);
	assert_eq!(s.dtlb[0].valid, 0);
}

/// satp 的 ASID 位 [59:44] 固定为 0, TLB 条目不使用 ASID 标记.
/// 写入全 1 的 ASID 后读回必须为 0, MODE 与 PPN 保持不变.
/// 测试取值 satp 为 0x8000100000082f1b, 即 Sv39 模式, ASID 为 1, PPN 为 0x82f1b.
#[test]
fn write_satp_asid_hardwired_zero() {
	let mut s = test_state();
	// 写入全 1 的 ASID, 再读回检查可写位
	let probe = 0x8000000000000000u64 | (0xFFFFu64 << 44) | 0x82f1b;
	{
		let clint = test_clint(0);
		let mut ctx = test_csr_ctx(&mut s, &clint);
		let st = csr_write(&mut ctx, SATP, probe);
		assert_eq!(st, CSR_OK);
		let (v, st) = csr_read(&mut ctx, SATP);
		assert_eq!(st, CSR_OK);
		assert_eq!(
			v, 0x8000000000082f1b,
			"ASID must read back as 0; MODE/PPN preserved"
		);
		assert_ne!(v, probe, "old behavior (raw ASID stored) must not reappear");
	}
	// 掩码不得影响 MODE 与 PPN
	assert_eq!(s.mmu_mode, 8);
}

#[test]
fn write_sstatus_updates_mstatus_fields() {
	let mut s = test_state();
	// 通过 sstatus 写入 SIE 位
	{
		let clint = test_clint(0);
		let mut ctx = test_csr_ctx(&mut s, &clint);
		let st = csr_write(&mut ctx, SSTATUS, MSTATUS_SIE);
		assert_eq!(st, CSR_OK);
	}
	assert_eq!(s.mstatus & MSTATUS_SIE, MSTATUS_SIE);
}

#[test]
fn write_unknown_csr_triggers_exit() {
	let mut s = test_state();
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx(&mut s, &clint);
	let st = csr_write(&mut ctx, 0x7C0, 0); // 自定义 CSR, 加速引擎未实现
	assert_eq!(st, CSR_EXIT);
}

/// sie 位于 0x104, 是 mie 位于 0x304 的受限视图.
/// 写入 sie 只更新 mideleg 委派的位在 mie 中的值.
#[test]
fn write_sie_updates_mie() {
	let mut s = test_state();
	s.mideleg = 1 << 5; // STIE 已委派
	s.mie = 0;
	{
		let clint = test_clint(0);
		let mut ctx = test_csr_ctx(&mut s, &clint);
		let st = csr_write(&mut ctx, SIE, 1 << 5); // 通过 sie 写入 STIE
		assert_eq!(st, CSR_OK);
	}
	assert_eq!(
		s.mie & (1 << 5),
		1 << 5,
		"mie.STIE must be set when sie.STIE is written"
	);
	// 未委派的位不得写入 mie
	s.mideleg = 1 << 5;
	s.mie = 0;
	{
		let clint = test_clint(0);
		let mut ctx = test_csr_ctx(&mut s, &clint);
		let st = csr_write(&mut ctx, SIE, (1 << 5) | (1 << 3)); // STIE 与 MSIP
		assert_eq!(st, CSR_OK);
	}
	assert_eq!(
		s.mie & (1 << 3),
		0,
		"non-delegated bits in sie write must be masked"
	);
	assert_eq!(s.mie & (1 << 5), 1 << 5, "delegated STIE must still be set");
}

/// 读取 sie 返回 mie 与 mideleg 的交集, 只显示已委派的位.
#[test]
fn read_sie_shows_delegated_bits() {
	// 构造具有指定 mie 与 mideleg 的状态
	let mut s2 = test_state();
	s2.mideleg = (1 << 5) | (1 << 1); // STIE 与 SSIE 已委派
	s2.mie = (1 << 5) | (1 << 3); // mie 中 STIE 与 MSIE 置位
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx(&mut s2, &clint);
	let (v, st) = csr_read(&mut ctx, SIE);
	assert_eq!(st, CSR_OK);
	assert_eq!(
		v,
		1 << 5,
		"sie must only show delegated bits (STIE), not MSIE"
	);
}

/// sip 位于 0x144
#[test]
fn write_sip_updates_mip() {
	let mut s = test_state();
	s.mideleg = 1 << 1; // 已委派 SSIP
	s.mip.store(0, Ordering::Release);
	{
		let clint = test_clint(0);
		let mut ctx = test_csr_ctx(&mut s, &clint);
		let st = csr_write(&mut ctx, SIP, 1 << 1); // 通过 sip 写入 SSIP
		assert_eq!(st, CSR_OK);
	}
	assert_eq!(
		s.mip.load(Ordering::Acquire) & (1 << 1),
		1 << 1,
		"mip.SSIP must be set when sip.SSIP is written"
	);
}

/// sip 位于 0x144, 与 sie 不同: 只有 SSIP 即位 1 可写, STIP 与 SEIP
/// 由 SSTC 定时器与 PLIC 驱动, 不得被 ``csrw sip`` 覆写. 写回陈旧 sip 时,
/// STIP 与 SEIP 的挂起状态必须保留.
#[test]
fn write_sip_preserves_stip_and_seip() {
	let mut s = test_state();
	// STIP, SEIP 与 SSIP 全部委派到 S 模式.
	s.mideleg = (1 << 5) | (1 << 9) | (1 << 1);
	s.mip
		.store((1 << 5) | (1 << 9) | (1 << 1), Ordering::Release);
	{
		let clint = test_clint(0);
		let mut ctx = test_csr_ctx(&mut s, &clint);
		let st = csr_write(&mut ctx, SIP, 0); // 尝试清除全部挂起位
		assert_eq!(st, CSR_OK);
	}
	let mip = s.mip.load(Ordering::Acquire);
	assert_eq!(
		mip & (1 << 5),
		1 << 5,
		"STIP is hardware-driven, must be preserved through sip write"
	);
	assert_eq!(
		mip & (1 << 9),
		1 << 9,
		"SEIP is hardware-driven, must be preserved through sip write"
	);
	assert_eq!(
		mip & (1 << 1),
		0,
		"SSIP is the only writable bit through sip, must be cleared"
	);
}

/// mip 位于 0x344: SSIP、STIP 与 SEIP 可写. 对 SEIP 的写入只改变软件位,
/// 外部中断线的取值保留在 ``mip`` 的位 9 中.
#[test]
fn write_mip_writes_stip_and_software_seip() {
	let mut s = test_state();
	s.mip
		.store((1 << 5) | (1 << 9) | (1 << 1), Ordering::Release);
	{
		let clint = test_clint(0);
		let mut ctx = test_csr_ctx(&mut s, &clint);
		let st = csr_write(&mut ctx, MIP, 0); // 尝试清除全部挂起位
		assert_eq!(st, CSR_OK);
	}
	let mip = s.mip.load(Ordering::Acquire);
	assert_eq!(
		mip & (1 << 5),
		0,
		"STIP is software-writable, must be cleared"
	);
	assert_eq!(
		mip & (1 << 9),
		1 << 9,
		"the external SEIP line must be preserved through csrw mip"
	);
	assert_eq!(s.software_seip, 0, "the software SEIP bit must be cleared");
	assert_eq!(
		mip & (1 << 1),
		0,
		"SSIP is software-writable, must be cleared"
	);

	// 写入置位 STIP: M 模式固件据此把 S 模式定时器中断交给 S 模式.
	{
		let clint = test_clint(0);
		let mut ctx = test_csr_ctx(&mut s, &clint);
		let st = csr_write(&mut ctx, MIP, 1 << 5);
		assert_eq!(st, CSR_OK);
	}
	assert_eq!(
		s.mip.load(Ordering::Acquire) & (1 << 5),
		1 << 5,
		"STIP must be settable through csrw mip"
	);
}

/// USIP、UTIP 与 UEIP 在 mip 中只读, 写入被忽略.
#[test]
fn write_mip_ignores_read_only_u_bits() {
	let mut s = test_state();
	s.mip.store(0, Ordering::Release);
	{
		let clint = test_clint(0);
		let mut ctx = test_csr_ctx(&mut s, &clint);
		let st = csr_write(&mut ctx, MIP, (1 << 0) | (1 << 4) | (1 << 8));
		assert_eq!(st, CSR_OK);
	}
	assert_eq!(
		s.mip.load(Ordering::Acquire) & ((1 << 0) | (1 << 4) | (1 << 8)),
		0,
		"U 级的挂起位由硬件驱动, csrw mip 不得置位"
	);
}

/// csrs mip, SSIP 的写入掩码不含位 9, 不得把外部中断线记成软件位.
///
/// 外部中断线为高时 mip 的读出值位 9 为 1, CSRRS 的写入值由读出值算出,
/// 写入路径若按该值的位 9 设置软件位, 中断控制器撤销外部线之后该位仍为 1.
#[test]
fn csrs_mip_ssip_does_not_latch_software_seip() {
	let mut s = test_state();
	s.mip.store(1 << 9, Ordering::Release); // 外部中断线为高
	s.gprs[5] = 1 << 1; // t0 的位 1 为 1, 位 9 为 0
	let mut r = make_instr_group();
	{
		let clint = test_clint(0);
		let mut ctx = test_csr_ctx(&mut s, &clint);
		// CSRRS x0, mip, t0: funct3 为 010, rs1 为 5, rd 为 0, csr 为 0x344
		let adv = handle_csr(&mut ctx, 0, 5, MIP, 0b010, 0x3442A073, &mut r);
		assert_eq!(adv, 4);
	}
	assert_eq!(
		s.mip.load(Ordering::Acquire) & (1 << 1),
		1 << 1,
		"SSIP 应被置位"
	);
	assert_eq!(s.software_seip, 0, "写入掩码不含位 9, 软件 SEIP 不得被置位");
	s.mip.fetch_and(!(1 << 9), Ordering::AcqRel); // 中断控制器撤销外部线
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx(&mut s, &clint);
	let (v, _) = csr_read(&mut ctx, MIP);
	assert_eq!(v & (1 << 9), 0, "撤销外部线后 SEIP 必须为 0");
}

/// csrc mip, SSIP 同样不写位 9, 撤销外部线后 SEIP 为 0.
#[test]
fn csrc_mip_ssip_does_not_latch_software_seip() {
	let mut s = test_state();
	s.mip.store((1 << 9) | (1 << 1), Ordering::Release);
	s.gprs[5] = 1 << 1;
	let mut r = make_instr_group();
	{
		let clint = test_clint(0);
		let mut ctx = test_csr_ctx(&mut s, &clint);
		// CSRRC x0, mip, t0: funct3 为 011, rs1 为 5, rd 为 0, csr 为 0x344
		let adv = handle_csr(&mut ctx, 0, 5, MIP, 0b011, 0x3442B073, &mut r);
		assert_eq!(adv, 4);
	}
	assert_eq!(s.mip.load(Ordering::Acquire) & (1 << 1), 0, "SSIP 应被清除");
	assert_eq!(s.software_seip, 0, "写入掩码不含位 9, 软件 SEIP 不得被置位");
	s.mip.fetch_and(!(1 << 9), Ordering::AcqRel);
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx(&mut s, &clint);
	let (v, _) = csr_read(&mut ctx, MIP);
	assert_eq!(v & (1 << 9), 0, "撤销外部线后 SEIP 必须为 0");
}

/// csrw mip 写全部位: 写入值的位 9 为 0 时清除软件 SEIP 位.
#[test]
fn csrw_mip_clears_software_seip() {
	let mut s = test_state();
	s.software_seip = 1;
	s.gprs[5] = 0;
	let mut r = make_instr_group();
	{
		let clint = test_clint(0);
		let mut ctx = test_csr_ctx(&mut s, &clint);
		// CSRRW x0, mip, t0: funct3 为 001, rs1 为 5, rd 为 0, csr 为 0x344
		let adv = handle_csr(&mut ctx, 0, 5, MIP, 0b001, 0x34429073, &mut r);
		assert_eq!(adv, 4);
	}
	assert_eq!(s.software_seip, 0, "csrw mip, 0 应清除软件 SEIP 位");
}

/// csrs mip, SEIP 的写入掩码含位 9, 软件位随写入值置位.
#[test]
fn csrs_mip_seip_sets_software_seip() {
	let mut s = test_state();
	s.mip.store(0, Ordering::Release); // 外部中断线为低
	s.gprs[5] = 1 << 9;
	let mut r = make_instr_group();
	{
		let clint = test_clint(0);
		let mut ctx = test_csr_ctx(&mut s, &clint);
		let adv = handle_csr(&mut ctx, 0, 5, MIP, 0b010, 0x3442A073, &mut r);
		assert_eq!(adv, 4);
	}
	assert_eq!(s.software_seip, 1, "写入掩码含位 9 时软件 SEIP 应被置位");
}

/// 写入 mip.SEIP 只置位软件位; 外部线撤除后读出值仍为 1, 软件清除后
/// 读出值才变为 0. 外部线撤除不得影响软件位, 软件位也不得覆盖外部线.
#[test]
fn mip_seip_reads_software_or_external() {
	let mut s = test_state();
	// sip 的读出值为 mip 与 mideleg 按位与, 委派 SEI 后 sip 才可见该位
	s.mideleg |= 1 << 9;
	let clint = test_clint(0);
	{
		let mut ctx = test_csr_ctx(&mut s, &clint);
		let st = csr_write(&mut ctx, MIP, 1 << 9);
		assert_eq!(st, CSR_OK);
		let (v, _) = csr_read(&mut ctx, MIP);
		assert_eq!(v & (1 << 9), 1 << 9, "软件位须体现在 mip 的读出值中");
	}
	// 此时只有软件位, 外部线为 0.
	assert_eq!(s.mip.load(Ordering::Acquire) & (1 << 9), 0);
	// 外部线拉高.
	s.mip.fetch_or(1 << 9, Ordering::AcqRel);
	{
		let mut ctx = test_csr_ctx(&mut s, &clint);
		let (v, _) = csr_read(&mut ctx, MIP);
		assert_eq!(v & (1 << 9), 1 << 9);
		let (sv, _) = csr_read(&mut ctx, SIP);
		assert_eq!(sv & (1 << 9), 1 << 9, "sip 的读出值同样取或");
	}
	// 软件清除 SEIP, 外部线仍在.
	{
		let mut ctx = test_csr_ctx(&mut s, &clint);
		let st = csr_write(&mut ctx, MIP, 0);
		assert_eq!(st, CSR_OK);
		let (v, _) = csr_read(&mut ctx, MIP);
		assert_eq!(
			v & (1 << 9),
			1 << 9,
			"外部线仍在时, 软件清除 SEIP 后读出值必须仍为 1"
		);
	}
	// 外部线撤除, 读出值随之变为 0.
	s.mip.fetch_and(!(1 << 9), Ordering::AcqRel);
	{
		let mut ctx = test_csr_ctx(&mut s, &clint);
		let (v, _) = csr_read(&mut ctx, MIP);
		assert_eq!(v & (1 << 9), 0, "外部线与软件位均为 0 时读出值为 0");
	}
}

#[test]
fn read_time() {
	let mut s = test_state();
	let clint = test_clint(123456789);
	let mut ctx = test_csr_ctx(&mut s, &clint);
	let (v, st) = csr_read(&mut ctx, 0xC01);
	assert_eq!(st, CSR_OK);
	assert_eq!(v, 123456789);
}

/// timeh 只在 RV32 上存在, RV64 访问该地址即为非法.
#[test]
fn read_timeh_is_illegal_on_rv64() {
	let mut s = test_state();
	let clint = test_clint(0x123456789AB);
	let mut ctx = test_csr_ctx(&mut s, &clint);
	let (_, st) = csr_read(&mut ctx, 0xC81);
	assert_eq!(st, CSR_ILL, "RV64 上 timeh 的访问必须判为非法");
}

/// mcycle 与 cycle 由本 hart 已执行完成的指令数换算.
#[test]
fn read_mcycle_from_per_hart_instr_count() {
	let mut s = test_state();
	s.total_instrs = 5;
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx(&mut s, &clint);
	let (v, st) = csr_read(&mut ctx, MCYCLE);
	assert_eq!(st, CSR_OK);
	assert_eq!(v, 5 * CYCLES_PER_INSTR);
	let (v, st) = csr_read(&mut ctx, CYCLE);
	assert_eq!(st, CSR_OK);
	assert_eq!(v, 5 * CYCLES_PER_INSTR);
}

/// 写入只读编码的 CSR 返回 IllInstr; 写入掩码为 0 时不算写入.
#[test]
fn write_read_only_csr_checks_write_mask() {
	let mut s = test_state();
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx(&mut s, &clint);
	assert_eq!(csr_write(&mut ctx, CYCLE, 0), CSR_ILL);
	assert_eq!(csr_write(&mut ctx, MVENDORID, 0), CSR_ILL);
	assert_eq!(csr_write_masked(&mut ctx, CYCLE, 0, 0), CSR_OK);
}

/// minstret 与 instret 的读取退回 Python 侧, 由软件写入偏移决定取值.
#[test]
fn read_minstret_exits_to_python() {
	let mut s = test_state();
	s.total_instrs = 0x1_2345_6789;
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx(&mut s, &clint);
	assert_eq!(csr_read(&mut ctx, MINSTRET), (0, CSR_EXIT));
	assert_eq!(csr_read(&mut ctx, INSTRET), (0, CSR_EXIT));
}

/// 高半计数器 CSR 仅 RV32 存在, RV64 上读取触发 IllInstr.
#[test]
fn read_counter_high_halves_illegal_on_rv64() {
	let mut s = test_state();
	s.total_instrs = 0x1_2345_6789;
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx(&mut s, &clint);
	assert_eq!(csr_read(&mut ctx, MCYCLEH).1, CSR_ILL);
	assert_eq!(csr_read(&mut ctx, CYCLEH).1, CSR_ILL);
	assert_eq!(csr_read(&mut ctx, MINSTRETH).1, CSR_ILL);
	assert_eq!(csr_read(&mut ctx, INSTRETH).1, CSR_ILL);
	// 低半部分仍可读
	let (v, st) = csr_read(&mut ctx, CYCLE);
	assert_eq!(st, CSR_OK);
	assert_eq!(v, 0x1_2345_6789u64.wrapping_mul(CYCLES_PER_INSTR));
}

/// 两个 hart 的计数器互不影响: 各自的读数只由自身的指令数给出.
#[test]
fn counter_reads_are_independent_between_harts() {
	let mut s0 = test_state();
	let mut s1 = test_state();
	s0.total_instrs = 3;
	s1.total_instrs = 7;
	let clint = test_clint(0);
	let (v0, st0) = {
		let mut ctx = test_csr_ctx(&mut s0, &clint);
		csr_read(&mut ctx, MCYCLE)
	};
	let (v1, st1) = {
		let mut ctx = test_csr_ctx(&mut s1, &clint);
		csr_read(&mut ctx, MCYCLE)
	};
	assert_eq!((v0, st0), (3 * CYCLES_PER_INSTR, CSR_OK));
	assert_eq!((v1, st1), (7 * CYCLES_PER_INSTR, CSR_OK));
}

/// U 模式读计数器要求 mcounteren 与 scounteren 的对应位同时置位.
///
#[test]
fn counter_read_in_u_mode_requires_both_counteren() {
	let clint = test_clint(0);

	// mcounteren 置位而 scounteren 未置位: 拒绝.
	let mut s = test_state();
	s.mode = riscv_mode::U;
	s.mcounteren = 0b111;
	s.scounteren = 0;
	{
		let mut ctx = test_csr_ctx(&mut s, &clint);
		assert_eq!(csr_read(&mut ctx, CYCLE).1, CSR_ILL);
	}

	// mcounteren 未置位而 scounteren 置位: 拒绝.
	let mut s = test_state();
	s.mode = riscv_mode::U;
	s.mcounteren = 0;
	s.scounteren = 0b111;
	{
		let mut ctx = test_csr_ctx(&mut s, &clint);
		assert_eq!(csr_read(&mut ctx, CYCLE).1, CSR_ILL);
	}

	// 二者同时置位: 允许.
	let mut s = test_state();
	s.mode = riscv_mode::U;
	s.mcounteren = 0b111;
	s.scounteren = 0b111;
	{
		let mut ctx = test_csr_ctx(&mut s, &clint);
		assert_eq!(csr_read(&mut ctx, CYCLE).1, CSR_OK);
	}
}

/// 计数器的 counteren 检查只作用于低半部分, 高半部分在 RV64 上不存在.
#[test]
fn counter_high_half_illegal_on_rv64() {
	let clint = test_clint(0);
	let mut s = test_state();
	s.mode = riscv_mode::U;
	s.mcounteren = 0b001;
	s.scounteren = 0b001;
	let mut ctx = test_csr_ctx(&mut s, &clint);
	assert_eq!(csr_read(&mut ctx, CYCLE).1, CSR_OK);
	assert_eq!(csr_read(&mut ctx, CYCLEH).1, CSR_ILL);
	assert_eq!(csr_read(&mut ctx, INSTRET).1, CSR_ILL);
	assert_eq!(csr_read(&mut ctx, INSTRETH).1, CSR_ILL);
}

/// S 模式是否可读计数器只由 mcounteren 判定, 不读取 scounteren.
#[test]
fn counter_read_in_s_mode_uses_mcounteren_only() {
	let clint = test_clint(0);
	let mut s = test_state();
	s.mode = riscv_mode::S;
	s.mcounteren = 0b010;
	s.scounteren = 0;
	let mut ctx = test_csr_ctx(&mut s, &clint);
	assert_eq!(csr_read(&mut ctx, TIME).1, CSR_OK);
	assert_eq!(csr_read(&mut ctx, TIMEH).1, CSR_ILL, "timeh 仅 RV32 存在");
	assert_eq!(csr_read(&mut ctx, CYCLE).1, CSR_ILL);
}

/// M 模式读计数器不受 counteren 限制.
#[test]
fn counter_read_in_m_mode_ignores_counteren() {
	let clint = test_clint(0);
	let mut s = test_state();
	s.mcounteren = 0;
	s.scounteren = 0;
	let mut ctx = test_csr_ctx(&mut s, &clint);
	assert_eq!(csr_read(&mut ctx, CYCLE).1, CSR_OK);
	assert_ne!(csr_read(&mut ctx, INSTRET).1, CSR_ILL);
}

/// ``csrrs a0, mcycle, x0`` 必须在一轮加速执行内完成:
/// 读路径给出计数, 回写路径返回成功, 不退出到 Python.
#[test]
fn csrrs_mcycle_stays_in_acceleration() {
	let mut s = test_state();
	s.total_instrs = 123;
	let mut r = make_instr_group();
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx(&mut s, &clint);
	let adv = handle_csr(&mut ctx, 10, 0, MCYCLE, 0b010, 0xB000_2573, &mut r);
	assert_eq!(adv, 4, "rdmcycle 必须在一轮加速执行中完成");
	assert_eq!(r.exit_reason, 0, "rdmcycle 不得设置退出原因");
	assert_eq!(ctx.state.gprs[10], 123 * CYCLES_PER_INSTR);
}

#[test]
fn csr_priv_check() {
	assert!(csr_priv_ok(riscv_mode::M, 3));
	assert!(csr_priv_ok(riscv_mode::M, 1));
	assert!(!csr_priv_ok(riscv_mode::S, 3));
	assert!(csr_priv_ok(riscv_mode::S, 1));
	assert!(csr_priv_ok(riscv_mode::U, 0));
	assert!(!csr_priv_ok(riscv_mode::U, 1));
}

// ---- handle_csr 测试: rd 为 x0 的情形 ----

fn make_instr_group() -> InstrToBeExec {
	unsafe { std::mem::zeroed() }
}

/// csrrw x0, mscratch, t0.
/// 即使 rd 为 x0 也必须写入 CSR, 只跳过把旧值写入 rd.
#[test]
fn handle_csr_write_with_rd_x0() {
	let mut s = test_state();
	s.gprs[5] = 0xDEAD_BEEF; // t0 为待写入的值
	let mut r = make_instr_group();
	let (advance, mscratch_val) = {
		let clint = test_clint(0);
		let mut ctx = test_csr_ctx(&mut s, &clint);
		// CSRRW x0, mscratch, t0: funct3 为 001, rs1 为 5 即 t0, rd 为 0, csr 为 0x340
		let adv = handle_csr(&mut ctx, 0, 5, MSCRATCH, 0b001, 0x34051073, &mut r);
		(adv, ctx.state.mscratch)
	};
	assert_eq!(advance, 4);
	assert_eq!(
		mscratch_val, 0xDEAD_BEEF,
		"mscratch must be written even though rd==x0"
	);
}

/// csrrwi x0, mscratch, 5.
#[test]
fn handle_csr_write_imm_with_rd_x0() {
	let mut s = test_state();
	let mut r = make_instr_group();
	let (advance, mscratch_val) = {
		let clint = test_clint(0);
		let mut ctx = test_csr_ctx(&mut s, &clint);
		// CSRRWI x0, mscratch, 5: funct3 为 101, rs1 字段为 5, rd 为 0, csr 为 0x340
		let adv = handle_csr(&mut ctx, 0, 5, MSCRATCH, 0b101, 0x340552f3, &mut r);
		(adv, ctx.state.mscratch)
	};
	assert_eq!(advance, 4);
	assert_eq!(
		mscratch_val, 5,
		"mscratch must be written via csrwi even though rd==x0"
	);
}

/// csrrs t0, mscratch, x0: rd 为 t0, rs1 为 x0, 无写入位.
/// 旧值写入 rd, CSR 保持不变.
#[test]
fn handle_csr_read_to_rd() {
	let mut s = test_state();
	s.mscratch = 0xCAFE;
	let mut r = make_instr_group();
	let (advance, mscratch_val, gpr5_val) = {
		let clint = test_clint(0);
		let mut ctx = test_csr_ctx(&mut s, &clint);
		// CSRRS t0, mscratch, x0: funct3 为 010, rs1 为 0, rd 为 5
		let adv = handle_csr(&mut ctx, 5, 0, MSCRATCH, 0b010, 0x3402b2f3, &mut r);
		(adv, ctx.state.mscratch, ctx.state.gprs[5])
	};
	assert_eq!(advance, 4);
	assert_eq!(mscratch_val, 0xCAFE, "mscratch unchanged on read");
	assert_eq!(gpr5_val, 0xCAFE, "old value written to rd");
}

// ---- PMP CSR 写入测试，不退出到 Python ----

/// 构造 PmpCtx, 使 PMP CSR 的写入可以与底层存储比对.
fn test_pmp_real(num: u8) -> (PmpCtx, Vec<u8>, Vec<u64>) {
	let mut cfg = vec![0u8; num as usize];
	let mut addr = vec![0u64; num as usize];
	let ctx = PmpCtx {
		cfg: cfg.as_mut_ptr(),
		addr: addr.as_mut_ptr(),
		num,
	};
	(ctx, cfg, addr)
}

#[test]
fn pmpcfg_write_packs_bytes() {
	let (pmp, cfg, _addr) = test_pmp_real(16);
	let mut s = test_state();
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx_pmp(&mut s, &pmp, &clint);
	// pmpcfg0 位于 0x3A0, 覆盖条目 0 至 7.
	// 写入条目 0 为 0xAB, 条目 2 为 0xCD, 分别位于字节位置 0 与 2.
	let val: u64 = 0xAB | (0xCDu64 << 16);
	let st = csr_write(&mut ctx, 0x3A0, val);
	assert_eq!(st, CSR_OK);
	assert_eq!(cfg[0], 0xAB);
	assert_eq!(cfg[1], 0x00);
	assert_eq!(cfg[2], 0xCD);
	// 条目 7 后的字节不得改动.
	assert_eq!(cfg[8], 0x00);
}

#[test]
fn pmpcfg_write_out_of_range_is_noop() {
	// num 为 4, 但分配 8 字节 cfg 缓冲区, 以便断言条目 4 至 7 未被写入;
	// pmpcfg0 的 8 字节写若越过 num, 会污染堆内存.
	let mut cfg = vec![0u8; 8];
	let mut addr = vec![0u64; 4];
	let pmp = PmpCtx {
		cfg: cfg.as_mut_ptr(),
		addr: addr.as_mut_ptr(),
		num: 4,
	};
	let mut s = test_state();
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx_pmp(&mut s, &pmp, &clint);
	// pmpcfg0 写入条目 0 至 7, 但 num 为 4, 只存在条目 0 至 3.
	let st = csr_write(&mut ctx, 0x3A0, 0xFF_FF_FF_FF_FF_FF_FF_FFu64);
	assert_eq!(st, CSR_OK);
	// 有效条目 0 至 3 被写入.
	assert_eq!(cfg[0], 0xFF);
	assert_eq!(cfg[1], 0xFF);
	assert_eq!(cfg[2], 0xFF);
	assert_eq!(cfg[3], 0xFF);
	// 越界条目 4 至 7 不得被写入.
	assert_eq!(cfg[4], 0x00);
	assert_eq!(cfg[5], 0x00);
	assert_eq!(cfg[6], 0x00);
	assert_eq!(cfg[7], 0x00);
}

#[test]
fn pmpcfg_odd_returns_ill() {
	let (pmp, _cfg, _addr) = test_pmp_real(8);
	let mut s = test_state();
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx_pmp(&mut s, &pmp, &clint);
	// pmpcfg1 位于 0x3A1, 在 RV64 上非法.
	let st = csr_write(&mut ctx, 0x3A1, 0);
	assert_eq!(st, CSR_ILL);
}

#[test]
fn pmpaddr_write_works() {
	let (pmp, _cfg, addr) = test_pmp_real(16);
	let mut s = test_state();
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx_pmp(&mut s, &pmp, &clint);
	// pmpaddr3 位于 0x3B3, 写入条目 3.
	let st = csr_write(&mut ctx, 0x3B3, 0xDEAD_BEEF_CAFE_BABEu64);
	assert_eq!(st, CSR_OK);
	assert_eq!(addr[3], 0xDEAD_BEEF_CAFE_BABE);
	assert_eq!(addr[2], 0, "adjacent entries untouched");
	assert_eq!(addr[4], 0, "adjacent entries untouched");
}

/// 后一条目锁定且为 TOR 时, 本条目地址寄存器是已锁定范围的下界, 写入被忽略.
#[test]
fn pmpaddr_write_ignored_when_next_entry_is_locked_tor() {
	let mut cfg = vec![0u8; 2];
	let mut addr = vec![0u64; 2];
	cfg[1] = PMP_L | PMP_A_TOR;
	let pmp = PmpCtx {
		cfg: cfg.as_mut_ptr(),
		addr: addr.as_mut_ptr(),
		num: 2,
	};
	let mut s = test_state();
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx_pmp(&mut s, &pmp, &clint);
	assert_eq!(csr_write(&mut ctx, 0x3B0, 0x400), CSR_OK);
	assert_eq!(addr[0], 0, "锁定 TOR 条目的下界不得改写");
	assert_eq!(addr[1], 0);
}

/// 后一条目为 TOR 但未锁定时, 本条目地址寄存器可写.
#[test]
fn pmpaddr_write_allowed_when_next_entry_is_unlocked_tor() {
	let mut cfg = vec![0u8; 2];
	let mut addr = vec![0u64; 2];
	cfg[1] = PMP_A_TOR;
	let pmp = PmpCtx {
		cfg: cfg.as_mut_ptr(),
		addr: addr.as_mut_ptr(),
		num: 2,
	};
	let mut s = test_state();
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx_pmp(&mut s, &pmp, &clint);
	assert_eq!(csr_write(&mut ctx, 0x3B0, 0x400), CSR_OK);
	assert_eq!(addr[0], 0x400);
}

/// 后一条目锁定但匹配方式不是 TOR 时, 本条目地址寄存器可写.
#[test]
fn pmpaddr_write_allowed_when_next_entry_is_locked_without_tor() {
	let mut cfg = vec![0u8; 2];
	let mut addr = vec![0u64; 2];
	cfg[1] = PMP_L;
	let pmp = PmpCtx {
		cfg: cfg.as_mut_ptr(),
		addr: addr.as_mut_ptr(),
		num: 2,
	};
	let mut s = test_state();
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx_pmp(&mut s, &pmp, &clint);
	assert_eq!(csr_write(&mut ctx, 0x3B0, 0x400), CSR_OK);
	assert_eq!(addr[0], 0x400);
}

#[test]
fn pmpaddr_write_out_of_range_is_noop() {
	let (pmp, _cfg, addr) = test_pmp_real(4);
	let mut s = test_state();
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx_pmp(&mut s, &pmp, &clint);
	// pmpaddr4 位于 0x3B4, 但 num 为 4, 有效索引为 0 至 3.
	let st = csr_write(&mut ctx, 0x3B4, 0xFFFF_FFFF_FFFF_FFFFu64);
	assert_eq!(st, CSR_OK);
	assert_eq!(addr[3], 0, "last valid entry untouched");
}

#[test]
fn pmp_write_does_not_exit() {
	let (pmp, _cfg, _addr) = test_pmp_real(8);
	let mut s = test_state();
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx_pmp(&mut s, &pmp, &clint);
	// 全部 PMP 写入都应返回 CSR_OK, 不退出到 Python.
	assert_eq!(csr_write(&mut ctx, 0x3A0, 0), CSR_OK); // pmpcfg0
	assert_eq!(csr_write(&mut ctx, 0x3A2, 0), CSR_OK); // pmpcfg2
	assert_eq!(csr_write(&mut ctx, 0x3B0, 0), CSR_OK); // pmpaddr0
	assert_eq!(csr_write(&mut ctx, 0x3B7, 0), CSR_OK); // pmpaddr7
	assert_eq!(csr_write(&mut ctx, 0x3EF, 0), CSR_OK); // pmpaddr63, 最后一个条目
}

//  AIA CSR 的可用性, 由编译期常量 CFG_AIA 分发期望值
//
// CFG_AIA 为 false 时全部 AIA CSR 返回 CSR_ILL, 防止内核探测到
// 不存在的 IMSIC 硬件. CFG_AIA 为 true 时返回 CSR_OK, IMSIC 寄存器
// 可正常读写.
//
// 期望值按 CFG_AIA 计算而非硬编码, 使测试在两种构建配置下都正确.

const AIA_CSRS: [(u16, &str); 8] = [
	(MISELECT, "miselect"),
	(MIREG, "mireg"),
	(SISELECT, "siselect"),
	(SIREG, "sireg"),
	(MTOPEI, "mtopei"),
	(STOPEI, "stopei"),
	(0xFB0, "mtopi"),
	(0xDB0, "stopi"),
];

fn aia_expected_status() -> u8 {
	if CFG_AIA {
		CSR_OK
	} else {
		CSR_ILL
	}
}

#[test]
fn aia_csr_read_status() {
	let mut s = test_state();
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx(&mut s, &clint);
	let expected = aia_expected_status();
	for (addr, name) in &AIA_CSRS {
		let (_val, st) = csr_read(&mut ctx, *addr);
		assert_eq!(st, expected, "{name} (0x{addr:X}) read status mismatch");
	}
}

#[test]
fn aia_csr_write_status() {
	let mut s = test_state();
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx(&mut s, &clint);
	let expected = aia_expected_status();
	for (addr, name) in &AIA_CSRS {
		// mtopi 与 stopi 的 CSR 地址编码为只读, 有写入掩码时触发 IllInstr.
		let want = if *addr == 0xFB0 || *addr == 0xDB0 {
			CSR_ILL
		} else {
			expected
		};
		let st = csr_write(&mut ctx, *addr, 0xDEAD_BEEFu64);
		assert_eq!(st, want, "{name} (0x{addr:X}) write status mismatch");
	}
}

/// stopi 位于 0xDB0, 回写必须不执行任何操作.
///
/// ``csrr stopi`` 读出主标识 SEI, IID 为 9; 内核读改写回写该值时,
/// 若在此处得到响应最高的 eip, 会提前清除外部中断, 使后续 STOPEI 的
/// csr_swap 读到空值, IPI 握手无法完成. 同时，回写后 eip 位必须保持挂起.
#[test]
fn stopi_write_back_does_not_claim_external_eip() {
	if !CFG_AIA {
		return; // 仅在 AIA 构建下有意义
	}
	let mut s = test_state();
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx(&mut s, &clint);

	// 准备 S 文件: eidelivery 为 1, eie 与 eip 置位 IID 10 对应的位.
	ctx.state.imsic_s.present = 1;
	ctx.state.imsic_s.eidelivery = 1;
	ctx.state.imsic_s.eie[0].store(1 << 10, Ordering::Relaxed);
	ctx.state.imsic_s.eip[0].store(1 << 10, Ordering::Relaxed);
	crate::interrupt::imsic::imsic_update_eip_ext_any(&mut ctx.state.imsic_s);

	// csrr stopi 读出主标识 SEI, 高 16 位为 9, 低半为优先级.
	let (val, st) = csr_read(&mut ctx, 0xDB0);
	assert_eq!(st, CSR_OK);
	assert_eq!(
		(val >> 16) & 0x7FF,
		9,
		"stopi must report SEI major identity"
	);

	// 读改写回写的写入掩码为 0; 必须不执行任何操作并保持 eip 挂起.
	let wst = csr_write_masked(&mut ctx, 0xDB0, val, 0);
	assert_eq!(wst, CSR_OK);
	assert_ne!(
		ctx.state.imsic_s.eip[0].load(Ordering::Acquire) & (1 << 10),
		0,
		"stopi write-back must NOT claim the external eip"
	);
}

/// mtopi 位于 0xFB0.
#[test]
fn mtopi_write_back_does_not_claim_external_eip() {
	if !CFG_AIA {
		return; // 仅在 AIA 构建下有意义
	}
	let mut s = test_state();
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx(&mut s, &clint);

	ctx.state.imsic_m.present = 1;
	ctx.state.imsic_m.eidelivery = 1;
	ctx.state.imsic_m.eie[0].store(1 << 10, Ordering::Relaxed);
	ctx.state.imsic_m.eip[0].store(1 << 10, Ordering::Relaxed);
	crate::interrupt::imsic::imsic_update_eip_ext_any(&mut ctx.state.imsic_m);

	let (val, st) = csr_read(&mut ctx, 0xFB0);
	assert_eq!(st, CSR_OK);
	assert_eq!(
		(val >> 16) & 0x7FF,
		11,
		"mtopi must report MEI major identity"
	);

	let wst = csr_write_masked(&mut ctx, 0xFB0, val, 0);
	assert_eq!(wst, CSR_OK);
	assert_ne!(
		ctx.state.imsic_m.eip[0].load(Ordering::Acquire) & (1 << 10),
		0,
		"mtopi write-back must NOT claim the external eip"
	);
}

/// handle_csr: CFG_AIA 为 false 时读取 AIA CSR 应产生 IllInstr 陷态.
#[test]
fn handle_csr_aia_miselect_read() {
	let mut s = test_state();
	let mut r = make_instr_group();
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx(&mut s, &clint);
	// csrrs t0, miselect, x0: funct3 为 CSRRS, rd 为 5, rs1 为 0, csr 为 0x350
	let advance = handle_csr(&mut ctx, 5, 0, MISELECT, 0b010, 0x3502F073u32, &mut r);
	if CFG_AIA {
		assert_eq!(advance, 4, "AIA enabled -> normal advance");
		assert_eq!(ctx.state.mcause, 0, "mcause must not be set");
	} else {
		assert_eq!(advance, 0, "AIA disabled -> IllInstr redirects PC");
		assert_eq!(
			ctx.state.mcause & 0x7FFF_FFFF_FFFF_FFFF,
			2,
			"mcause must be IllInstr (2)"
		);
	}
}

/// handle_csr: CFG_AIA 为 false 时写入 AIA CSR 应产生 IllInstr 陷态.
#[test]
fn handle_csr_aia_miselect_write() {
	let mut s = test_state();
	s.gprs[10] = 0x70; // a0 为 IMSIC_EITHRESHOLD 的选择值
	let mut r = make_instr_group();
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx(&mut s, &clint);
	// csrrw x0, miselect, a0: funct3 为 CSRRW, rd 为 0, rs1 为 10, csr 为 0x350
	let advance =
		handle_csr(&mut ctx, 0, 10, MISELECT, 0b001, 0x35051073u32, &mut r);
	if CFG_AIA {
		assert_eq!(advance, 4, "AIA enabled -> normal advance");
		assert_eq!(ctx.state.imsic_m.select, 0x70, "miselect stored");
	} else {
		assert_eq!(advance, 0, "AIA disabled -> IllInstr redirects PC");
		assert_eq!(ctx.state.mcause & 0x7FFF_FFFF_FFFF_FFFF, 2);
	}
}

/// handle_csr: OpenSBI 用 csr_read_allowed(CSR_MTOPI) 探测 AIA 是否存在.
/// CFG_AIA 为 false 时该读取必须触发 IllInstr 并设置 mcause.
#[test]
fn handle_csr_mtopi_read() {
	let mut s = test_state();
	s.pc = 0x8000_0000; // 模拟真实的取指地址
	let mut r = make_instr_group();
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx(&mut s, &clint);
	// csrrs t1, mtopi, x0: funct3 为 CSRRS, rd 为 6, rs1 为 0, csr 为 0xFB0
	let advance = handle_csr(&mut ctx, 6, 0, 0xFB0, 0b010, 0xFB032F73u32, &mut r);
	if CFG_AIA {
		assert_eq!(advance, 4, "AIA enabled -> normal advance");
	} else {
		assert_eq!(advance, 0, "AIA disabled -> IllInstr redirects PC");
		assert_eq!(ctx.state.mcause & 0x7FFF_FFFF_FFFF_FFFF, 2);
		assert_ne!(ctx.state.mepc, 0, "mepc must be saved by trap delivery");
	}
}

#[test]
fn interrupt_no_act_for_mdid_and_pmpsplit() {
	let mut s = test_state();
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx(&mut s, &clint);

	let (_v, st) = csr_read(&mut ctx, 0x5C0);
	assert_eq!(st, CSR_OK, "mdid read always OK");
	assert_eq!(csr_write(&mut ctx, 0x5C0, 3), CSR_OK);
	assert_eq!(ctx.state.mdid, 3);

	// pmpsplit 位于 0x5C1
	assert_eq!(csr_write(&mut ctx, 0x5C1, 1), CSR_OK);
	assert_eq!(ctx.state.pmpsplit, 1);
}

#[test]
fn full_width_write_mdid() {
	let mut s = test_state();
	let clint = test_clint(0);
	let mut ctx = test_csr_ctx(&mut s, &clint);

	// 300 大于 u8 的最大值 255, 写入后读回仍为 300.
	assert_eq!(csr_write(&mut ctx, 0x5C0, 300), CSR_OK);
	assert_eq!(ctx.state.mdid, 300);

	assert_eq!(csr_write(&mut ctx, 0x5C0, 256), CSR_OK);
	assert_eq!(ctx.state.mdid, 256);

	// 读回与写一致
	let (v, st) = csr_read(&mut ctx, 0x5C0);
	assert_eq!(st, CSR_OK);
	assert_eq!(v, 256);
}

/// misa 的单字母扩展位取自扩展开关, S 与 U 两位恒置位, MXL 取 RV64.
#[test]
fn misa_follows_extension_switches() {
	let mut exts: crate::instr::isa_ext::IsaExtBits = unsafe { std::mem::zeroed() };
	let base = (2u64 << 62) | (1 << 18) | (1 << 20);
	assert_eq!(misa_value(&exts), base);

	exts.enable(IsaExt::I);
	exts.enable(IsaExt::M);
	exts.enable(IsaExt::C);
	let want = base | (1 << 8) | (1 << 12) | (1 << 2);
	assert_eq!(misa_value(&exts), want);

	// 多字母扩展不产生 misa 位
	exts.enable(IsaExt::Zbb);
	exts.enable(IsaExt::Sstc);
	assert_eq!(misa_value(&exts), want);
}
