use crate::ffi::FfiExtIrqCtx;
use crate::interrupt::{clint::sync_msip, clint::sync_mtip, ext_line, imsic_topei_peek};
use crate::peripheral::bus::BusCtx;
use crate::shared::{IrqCtx, ModuleState, StopInfo};
use crate::state::{exit_reason, riscv_mode, HartState};
use std::sync::atomic::Ordering;

/// 进入等待前检查全部中断源并同步到 ``mip``, 返回 ``(woke, msip_pending)``.
///
/// 中断源包括 CLINT 的定时器与电平位 MSIP、IMSIC 文件挂起的中断、终端输入输出
/// 守护线程写入的 ``ext_irq.pending``, 以及设备经 ``BusCtx`` 报告的宿主事件.
#[inline]
pub(crate) fn wfi_sync_and_check(
	state: &mut HartState,
	clint: &IrqCtx,
	ext_irq: *mut FfiExtIrqCtx,
	bus: &BusCtx,
) -> (bool, bool) {
	sync_mtip(state, clint);
	sync_msip(state, clint);
	// 外部线路的归属与两位的写入集中在 interrupt::ext_line. 传统 PLIC 模式下
	// 以其仲裁结果整体覆盖两位; ext_irq.pending 只对无人接管的线路置位, 并在
	// PLIC 已清位时不再产生无法投递的挂起位.
	let lines = ext_line::refresh_for_wfi(state, bus, ext_irq);
	let plic_owns = lines.plic_owns;
	let mfile_owns = lines.m_file_owns;
	let sfile_owns = lines.s_file_owns;
	let ext_irq_pending = lines.ext_pending;

	if state.imsic_m.present != 0
		&& (state.mip.load(Ordering::Acquire) & (1 << 11)) != 0
		&& (state.mie & (1 << 11)) == 0
	{
		state.mie |= 1 << 11; // MEIE 置位
	}
	if state.imsic_s.present != 0
		&& (state.mip.load(Ordering::Acquire) & (1 << 9)) != 0
		&& (state.mie & (1 << 9)) == 0
	{
		state.mie |= 1 << 9; // SEIE 置位
	}

	let rx_ready = bus.has_pending_event();
	let msip_pending = (state.mip.load(Ordering::Acquire) & (1 << 3)) != 0;

	// 唤醒判定不使用 mip.MEIP. IMSIC M 文件存在且 eidelivery 为 0 时, 外部中断使
	// mip.MEIP 置位后没有来源清除该位, 受调试程序经 mtopei 响应中断只清除 eip, 而强制
	// 使能又置位 MEIE; 按 mip 与 mie 判定的唤醒条件因此恒成立, WFI 无法进入等待.
	//
	// 故此处与 trap 分发路径 compute_mtopi 一致, 不采信 mip.MEIP, 改为直接查询
	// IMSIC 是否仍有挂起的中断.
	let mfile_pending =
		state.imsic_m.present != 0 && imsic_topei_peek(&state.imsic_m).0 != 0;
	let mut wake_mask = state.mie;
	if state.imsic_m.present != 0 {
		wake_mask &= !(1 << 11); // MEIP 排除, 改由上面的 IMSIC 直查承担
	}

	// M 模式的唤醒判定排除已委派的中断, 即 SEI、SSI、STI: 这些中断在 M 模式保持挂起,
	// M 模式陷态处理函数也不处理它们, 为其醒来只会在 WFI 与跳过之间反复, hart 降到
	// S 模式后才投递. 未委派的机器级中断 MEI、MSI、MTI 一律唤醒.
	let level_pending = if state.mode == riscv_mode::M {
		(state.mip_value() & wake_mask & !state.mideleg) != 0
	} else {
		(state.mip_value() & wake_mask) != 0
	};
	// IMSIC 有挂起的中断时, 仍要求 mie 中的 MEIE 已使能, 才作为唤醒来源.
	let imsic_pending = mfile_pending && (state.mie & (1 << 11)) != 0;
	// 唤醒条件取「存在已使能且挂起的中断」; 未使能的中断源不唤醒 hart.
	// rx_ready 与 ext_irq_pending 为宿主机侧的事件, 仅使 hart 退出等待.
	// 外部中断线路由 PLIC 仲裁或 IMSIC 文件负责时, ext_irq.pending 只表示设备
	// 曾拉高过中断线, 该标志到轮次结束才清除; 此时可投递状态由仲裁或文件给出,
	// 不能据此唤醒. 对应线路无人负责时, 该标志是唯一来源, 仍需唤醒.
	let ext_owned = plic_owns || (mfile_owns && sfile_owns);
	let ext_wake = ext_irq_pending && !ext_owned;
	let woke = level_pending || imsic_pending || rx_ready || ext_wake;
	(woke, msip_pending)
}

#[allow(dead_code)]
pub(crate) fn wfi_check_all_idle(
	state: &mut HartState,
	hart_id: usize,
	clint: &IrqCtx,
	module: &ModuleState,
	msip_pending: bool,
) -> Option<bool> {
	// 其余 hart 的 CLINT MSIP 边沿尚未被消费时不得以 WFI_WAIT 结束本轮:
	// 边沿存放在本轮的共享槽位中, 批次结束后即丢弃. 唤醒目标 hart 后继续等待,
	// 由它在下一次循环顶部把边沿并入 mip.
	let states = clint.harts.hart_states.get();
	for hid in 0..clint.harts.harts_num as usize {
		if hid == hart_id {
			continue;
		}
		let slot = clint.msip_pending_slot(hid);
		if slot.is_null() || (unsafe { &*slot }).load(Ordering::Acquire) == 0 {
			continue;
		}
		if !states.is_null() && (unsafe { &*states.add(hid) }).halted != 0 {
			continue;
		}
		crate::shared::kick_hart(hid);
		return None;
	}

	let cur_mtime = (unsafe { &*clint.timer.mtime }).load(Ordering::Relaxed);
	let mut earliest: u64 = u64::MAX;

	for hid in 0..clint.harts.harts_num as usize {
		let cmp = (unsafe { &*clint.timer.mtimecmp.add(hid) }).load(Ordering::Relaxed);
		if cmp > 0 && cmp > cur_mtime && cmp < earliest {
			earliest = cmp;
		}
	}

	// 同时扫描 stimecmp 的截止时刻; stimecmp 由 SSTC 管理, 与 mtimecmp 相互独立,
	// 两个来源都需检查.
	let hart_states_ptr = clint.harts.hart_states.get();
	if !hart_states_ptr.is_null() {
		for hid in 0..clint.harts.harts_num as usize {
			let st = unsafe { &*hart_states_ptr.add(hid) };
			if st.stimecmp > 0 && st.stimecmp > cur_mtime && st.stimecmp < earliest {
				earliest = st.stimecmp;
			}
		}
	}

	if msip_pending {
		// 本 hart 已有挂起的 MSIP, 继续自旋, 直到该中断得到处理; 不得因定时器截止而退出.
		// 若在此处先走定时器分支, 挂起的 MSIP 会随加速执行退出而不再被检查, 发送方
		// 永远等待该 IPI 的确认, 形成 TLB shootdown 死锁.
		return None;
	}

	if earliest != u64::MAX {
		if clint.timer.timebase_hz == 0 {
			// 时钟源不可推进, 引擎内无法等到截止时刻, 交回 Python 侧等待.
			module.request_stop(StopInfo {
				reason: exit_reason::WFI_WAIT,
				hart_id: hart_id as u8,
				pc: state.pc,
				..StopInfo::empty()
			});
			module.wfi_flags[hart_id].store(0, Ordering::Release);
			module.wfi_count.fetch_sub(1, Ordering::Release);
			return Some(false);
		}
		// 存在定时器截止时刻: 由时钟线程推进 mtime 并在到期时唤醒本 hart,
		// 本 hart 在 eventfd 上等待, 不退出加速执行.
		return None;
	}

	let mut any_hart_msip = false;
	for hid in 0..clint.harts.harts_num as usize {
		if ((unsafe { (*clint.harts.msip.add(hid)).load(Ordering::Relaxed) }) & 1) != 0 {
			any_hart_msip = true;
			break;
		}
	}
	if any_hart_msip {
		return None; // 其他 hart 的唤醒正在进行, 继续自旋
	}
	sync_msip(state, clint);
	if (state.mip.load(Ordering::Acquire) & (1 << 3)) != 0 {
		state.waiting = 0;
		state.wfi_woken = 1;
		return Some(true); // 退出 WFI 后投递陷态
	}
	if clint.timer.timebase_hz != 0 {
		// 时钟源可推进, 且没有已装定的截止时刻: 在 eventfd 上等待设备中断、
		// 跨 hart 唤醒或停止请求, 不退出加速执行.
		return None;
	}
	module.request_stop(StopInfo {
		reason: exit_reason::WFI_WAIT,
		hart_id: hart_id as u8,
		pc: state.pc,
		..StopInfo::empty()
	});
	module.wfi_flags[hart_id].store(0, Ordering::Release);
	module.wfi_count.fetch_sub(1, Ordering::Release);
	return Some(false); // 退出加速执行
}

pub(crate) fn wfi_spin(
	state: &mut HartState,
	hart_id: usize,
	clint: &IrqCtx,
	module: &ModuleState,
	stop_flag: *const u8,
	ext_irq: *mut FfiExtIrqCtx,
	bus: &BusCtx,
) -> bool {
	module.wfi_flags[hart_id].store(1, Ordering::Release);
	module.wfi_count.fetch_add(1, Ordering::Release);
	crate::shared::kick_clock();

	// 本 hart 在 eventfd 上等待, 由设备中断、定时器到期、跨 hart 唤醒与停止请求
	// 唤醒; 唤醒只是重新检查中断状态, 不影响中断本身.
	loop {
		// 同步中断并检查唤醒
		let (woke, msip_pending) =
			wfi_sync_and_check(state, clint, ext_irq, bus);
		if woke {
			state.waiting = 0;
			state.wfi_woken = 1;
			break;
		}

		// 调试器暂停标志
		if module.stop_flag.load(Ordering::Acquire)
			|| (!stop_flag.is_null() && (unsafe { *stop_flag != 0 }))
		{
			sync_msip(state, clint);
			module.wfi_flags[hart_id].store(0, Ordering::Release);
			module.wfi_count.fetch_sub(1, Ordering::Release);
			return false;
		}

		if module.all_in_wfi() {
			match wfi_check_all_idle(state, hart_id, clint, module, msip_pending) {
				Some(true) => break,
				Some(false) => return false,
				None => {}
			}
		}
		crate::shared::wait_wake(hart_id);
	}

	module.wfi_flags[hart_id].store(0, Ordering::Release);
	module.wfi_count.fetch_sub(1, Ordering::Release);
	// 通知时钟线程结束空闲区间, 空闲期间按宿主时间推进 mtime.
	crate::shared::kick_clock();
	true
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::ffi::{FfiExtIrqCtx, FfiPlicCtx};
	use crate::interrupt::{imsic_topei_claim_iid, IID_M_IPI};
	use crate::peripheral::DevCtx;
	use crate::shared::SharedDevCtx;
	use std::cell::Cell;
	use std::sync::atomic::{AtomicU64, AtomicU8};
	use std::sync::mpsc;
	use std::sync::Arc;
	use std::time::Duration;

	/// 构造不登记任何设备的设备表.
	fn empty_bus<'a>(clint: &'a IrqCtx) -> BusCtx<'a> {
		bus_with(clint, std::ptr::null_mut())
	}

	/// 构造只登记 PLIC 的设备表.
	fn bus_with<'a>(clint: &'a IrqCtx, plic: *mut FfiPlicCtx) -> BusCtx<'a> {
		let dev = SharedDevCtx {
			virtio_base: 0,
			virtio_raw: std::ptr::null_mut(),
			plic,
			aplic_base: 0,
			aplic_eoi: std::ptr::null(),
			aplic_num: 0,
			addrs: std::ptr::null(),
			num: 0,
			uart: std::ptr::null(),
			clint: clint as *const IrqCtx,
		};
		BusCtx::new(
			DevCtx {
				addrs: std::ptr::null(),
				num: 0,
			},
			clint,
			&dev,
		)
	}

	/// ``wfi_check_all_idle`` 判定 ``any_hart_msip`` 时只检查 bit 0, MSIP 字节的
	/// bits 7:1 为边沿计的二进制值. 电平位为 0 而边沿计数非零时,
	/// 该函数返回 ``Some(false)``, 即退出加速执行.
	#[test]
	fn wfi_check_all_idle_ignores_edge_counter_bits() {
		let mut state: HartState = unsafe { std::mem::zeroed() };
		state.mhartid = 0;
		state.mode = riscv_mode::M;
		state.pc = 0x1000;
		state.mip.store(0, Ordering::Release);
		state.mie = 0;

		let mtime = AtomicU64::new(0);
		let mtimecmp = AtomicU64::new(0);
		let msip = AtomicU8::new(0b110); // 电平位为 0, 边沿计数为 3
		let clint = IrqCtx {
			timer: crate::shared::TimerCtx {
				base: 0x2000000,
				mtime: &mtime as *const AtomicU64,
				mtime_frac: std::ptr::null(),
				mtimecmp: &mtimecmp as *const AtomicU64,
				timebase_hz: 0,
			},
			harts: crate::shared::HartTable {
				msip: &msip as *const AtomicU8,
				harts_num: 1,
				msip_pending: Cell::new(std::ptr::null()),
				hart_threads: Cell::new(std::ptr::null()),
				hart_states: Cell::new(std::ptr::null()),
			},
		};
		let module = ModuleState::new(
			1,
			1,
			0,
			vec![0].into_boxed_slice(),
			false,
			0,
			Box::new([]),
		);

		// 本 hart 无挂起的 MSIP, 也无定时器截止时刻, 但 MSIP 字节的边沿计数非零.
		// 判定只检查电平位, 故返回 Some(false).
		let result = wfi_check_all_idle(&mut state, 0, &clint, &module, false);
		assert_eq!(
			result,
			Some(false),
			"edge counter 非零但电平位=0 时 WFI 应正常退出"
		);
	}

	/// 未登记 eventfd 时 ``wfi_spin`` 以线程 park 阻塞; 停止请求与 unpark 使
	/// 其返回并重新检查 stop_flag.
	#[test]
	fn wfi_spin_exits_on_stop_without_any_unpark() {
		// 本轮登记表生效期间不能有其它 run_harts 改写全局唤醒表.
		let _run_guard = crate::concurrent::RUN_LOCK.lock().unwrap();
		let mut state: HartState = unsafe { std::mem::zeroed() };
		state.mhartid = 0;
		state.mode = riscv_mode::M;
		state.pc = 0x1000;
		state.mip.store(0, Ordering::Release);
		state.mie = 0;

		let mtime = AtomicU64::new(0);
		let mtimecmp = AtomicU64::new(0);
		let msip = AtomicU8::new(0);
		let clint = IrqCtx {
			timer: crate::shared::TimerCtx {
				base: 0x2000000,
				mtime: &mtime as *const AtomicU64,
				mtime_frac: std::ptr::null(),
				mtimecmp: &mtimecmp as *const AtomicU64,
				timebase_hz: 0,
			},
			harts: crate::shared::HartTable {
				msip: &msip as *const AtomicU8,
				harts_num: 1,
				msip_pending: Cell::new(std::ptr::null()),
				hart_threads: Cell::new(std::ptr::null()),
				hart_states: Cell::new(std::ptr::null()),
			},
		};
		// active_hart_num 取 4, 大于 wfi_count 的 1, all_in_wfi() 返回 false, 本 hart
		// 不进入全部 hart 空闲的分支, 而在 wait_wake 的线程 park 回退中阻塞.
		let module = Arc::new(ModuleState::new(
			1,
			4,
			0,
			vec![0].into_boxed_slice(),
			false,
			0,
			Box::new([]),
		));
		let module2 = Arc::clone(&module);
		let (tx, rx) = mpsc::channel();

		let handle = std::thread::spawn(move || {
			let s = &mut state;
			let bus = empty_bus(&clint);
			let result = wfi_spin(
				s,
				0,
				&clint,
				&module2,
				std::ptr::null(),
				std::ptr::null_mut(),
				&bus,
			);
			let _ = tx.send(result);
		});

		// 使 hart 进入 park, 随后设置 stop_flag 并按其唤醒方式 unpark.
		std::thread::sleep(Duration::from_millis(50));
		module.request_stop(StopInfo {
			reason: exit_reason::TIMEOUT,
			..StopInfo::empty()
		});
		handle.thread().unpark();

		// kick 唤醒 park 后循环重查 stop_flag, 本 hart 返回 false.
		match rx.recv_timeout(Duration::from_millis(500)) {
			Ok(false) => {}
			Ok(v) => {
				panic!("stop_flag 置位后 WFI hart 应返回 false (exit), 实际 {v:?}")
			}
			Err(_) => panic!(
				"stop_flag 置位后 WFI hart 未在有界时间内退出 (旧行为: 无限 park)"
			),
		}
	}

	/// 构造 IMSIC 存在且 M 文件与 S 文件的 eidelivery 均为 0 的 hart 状态, 用于验证
	/// WFI 唤醒判定只查询 IMSIC 的挂起状态, 不使用 ``mip.MEIP``.
	fn make_state_aia_no_mfile_delivery() -> (HartState, IrqCtx) {
		let mut state: HartState = unsafe { std::mem::zeroed() };
		state.mhartid = 0;
		state.mode = riscv_mode::M;
		state.pc = 0x1000;
		state.mip.store(0, Ordering::Release);
		state.mie = 0;
		state.imsic_m.present = 1;
		state.imsic_m.eidelivery = 0;
		state.imsic_s.present = 1;
		state.imsic_s.eidelivery = 0;
		(state, make_clint_ctx())
	}

	/// 构造全零的 CLINT 上下文: mtime 与 mtimecmp 均为 0, MSIP 无挂起.
	fn make_clint_ctx() -> IrqCtx {
		// ``IrqCtx`` 只保存这三个原子变量的原始指针, 这些变量必须在上下文的
		// 使用期内保持有效, 故用 ``Box::leak`` 保留到进程结束.
		let mtime: &'static AtomicU64 = Box::leak(Box::new(AtomicU64::new(0)));
		let mtimecmp: &'static AtomicU64 = Box::leak(Box::new(AtomicU64::new(0)));
		let msip: &'static AtomicU8 = Box::leak(Box::new(AtomicU8::new(0)));
IrqCtx {
			timer: crate::shared::TimerCtx {
				base: 0x2000000,
				mtime: mtime as *const AtomicU64,
				mtime_frac: std::ptr::null(),
				mtimecmp: mtimecmp as *const AtomicU64,
				timebase_hz: 0,
			},
			harts: crate::shared::HartTable {
				msip: msip as *const AtomicU8,
				harts_num: 1,
				msip_pending: Cell::new(std::ptr::null()),
				hart_threads: Cell::new(std::ptr::null()),
				hart_states: Cell::new(std::ptr::null()),
			},
		}
	}

	/// 其余 hart 的 CLINT MSIP 边沿尚未消费时, 全部 hart 空闲也不得以 WFI_WAIT
	/// 结束本轮: 边沿存放在本轮的共享槽位中, 批次结束后即丢弃.
	#[test]
	fn wfi_check_all_idle_waits_for_pending_msip_edge() {
		use crate::shared::MSIP_PENDING_STRIDE;

		let mtime = AtomicU64::new(0);
		let mtimecmp = [AtomicU64::new(0), AtomicU64::new(0)];
		let msip = [AtomicU8::new(0), AtomicU8::new(0)];
		let slots: Vec<AtomicU64> = (0..2 * MSIP_PENDING_STRIDE)
			.map(|_| AtomicU64::new(0))
			.collect();
		let mut states: [HartState; 2] =
			[unsafe { std::mem::zeroed() }, unsafe { std::mem::zeroed() }];
		states[0].mhartid = 0;
		states[1].mhartid = 1;
		let clint = IrqCtx {
			timer: crate::shared::TimerCtx {
				base: 0x2000000,
				mtime: &mtime as *const AtomicU64,
				mtime_frac: std::ptr::null(),
				mtimecmp: mtimecmp.as_ptr(),
				timebase_hz: 0,
			},
			harts: crate::shared::HartTable {
				msip: msip.as_ptr(),
				harts_num: 2,
				msip_pending: Cell::new(slots.as_ptr()),
				hart_threads: Cell::new(std::ptr::null()),
				hart_states: Cell::new(states.as_ptr()),
			},
		};
		let module = ModuleState::new(
			2,
			2,
			0,
			vec![0; 2].into_boxed_slice(),
			false,
			0,
			Box::new([]),
		);
		slots[MSIP_PENDING_STRIDE].store(1 << 3, Ordering::Release);

		let mut state: HartState = unsafe { std::mem::zeroed() };
		state.mhartid = 0;
		assert_eq!(
			wfi_check_all_idle(&mut state, 0, &clint, &module, false),
			None,
			"目标 hart 有未消费的 MSIP 边沿时必须继续等待, 不得结束本轮"
		);
		assert!(
			!module.stop_flag.load(Ordering::Acquire),
			"不得请求停止本轮"
		);
	}

	#[test]
	fn wfi_meip_not_stale_after_mfile_ipi_claim_without_eidelivery() {
		let (mut state, clint) = make_state_aia_no_mfile_delivery();
		// M 文件中有一个挂起的软件中断, IID 为 3
		state.imsic_m.eip[0].store(1 << IID_M_IPI, Ordering::Relaxed);

		let (woke_before, _) = wfi_sync_and_check(
			&mut state,
			&clint,
			std::ptr::null_mut(),
			&empty_bus(&clint),
		);
		assert!(
			woke_before,
			"挂起 IPI 期间 WFI 必须醒来处理该 IPI, 唤醒判定不可过弱"
		);

		// 受调试程序读取 mtopei 响应该中断, IMSIC 的 eip 对应位随之清除
		imsic_topei_claim_iid(&mut state.imsic_m, IID_M_IPI);

		// 响应之后 IMSIC 已无挂起的中断, WFI 应当能够进入等待.
		let (woke_after, _) = wfi_sync_and_check(
			&mut state,
			&clint,
			std::ptr::null_mut(),
			&empty_bus(&clint),
		);
		assert!(
			!woke_after,
			"mtopei claim 之后 MEIP 残留 (mip=0x{:x} mie=0x{:x}) -> WFI 永远无法进入等待",
			state.mip.load(Ordering::Acquire),
			state.mie
		);
	}
	/// 传统 PLIC 模式下 ext_irq.pending 只表示设备曾拉高中断线, 不能单独唤醒
	/// 或置位外部中断位; 只有 PLIC 仲裁出可投递的源时才唤醒.
	#[test]
	fn wfi_plic_arbitration_is_the_only_wake_source() {
		let mtime = AtomicU64::new(0);
		let mtimecmp = AtomicU64::new(u64::MAX);
		let msip = AtomicU8::new(0);
		let clint = IrqCtx {
			timer: crate::shared::TimerCtx {
				base: 0x0200_0000,
				mtime: &mtime as *const AtomicU64,
				mtime_frac: std::ptr::null(),
				mtimecmp: &mtimecmp as *const AtomicU64,
				timebase_hz: 0,
			},
			harts: crate::shared::HartTable {
				msip: &msip as *const AtomicU8,
				harts_num: 1,
				msip_pending: Cell::new(std::ptr::null()),
				hart_threads: Cell::new(std::ptr::null()),
				hart_states: Cell::new(std::ptr::null()),
			},
		};

		let mut state: HartState = unsafe { std::mem::zeroed() };
		state.mhartid = 0;
		state.mode = riscv_mode::S;
		state.mie = 1 << 9; // SEIE
		state.mip.store(0, Ordering::Release);

		let mut priority = vec![0u8; 33];
		let mut pending = vec![0u8; 33];
		let mut level = vec![0u8; 33];
		let mut enable = vec![0u32; 2];
		let mut threshold = vec![0u8; 2];
		let mut claimed = vec![0u32; 2];
		let plic = FfiPlicCtx {
			base: 0x0c00_0000,
			irqs_num: 32,
			num_contexts: 2,
			priority: priority.as_mut_ptr(),
			pending: pending.as_mut_ptr(),
			level: level.as_mut_ptr(),
			enable: enable.as_mut_ptr(),
			threshold: threshold.as_mut_ptr(),
			claimed: claimed.as_mut_ptr(),
		};
		let mut ext: FfiExtIrqCtx = unsafe { std::mem::zeroed() };
		ext.pending = 1;
		let ext_ptr = &mut ext as *mut FfiExtIrqCtx;
		let plic_ptr = &plic as *const FfiPlicCtx as *mut FfiPlicCtx;
		let bus = bus_with(&clint, plic_ptr);

		// PLIC 没有挂起点且没有使能: 设备标志不得唤醒.
		let (woke, _) = wfi_sync_and_check(
			&mut state,
			&clint,
			ext_ptr,
			&bus,
		);
		assert!(!woke, "PLIC 无挂起源时设备标志不得唤醒 WFI");
		assert_eq!(state.mip.load(Ordering::Acquire) & (1 << 9), 0);

		// 挂起并使能中断源 3 (hart0 的 S 模式上下文 1): 必须唤醒并置位 SEIP.
		pending[3] = 1;
		priority[3] = 1;
		enable[1] = 1 << 3;
		let (woke, _) = wfi_sync_and_check(
			&mut state,
			&clint,
			ext_ptr,
			&bus,
		);
		assert!(woke, "PLIC 给出可投递的源时必须唤醒");
		assert_ne!(state.mip.load(Ordering::Acquire) & (1 << 9), 0);

		// 没有 PLIC 时, 设备标志本身仍是唤醒来源.
		state.mip.store(0, Ordering::Release);
		let (woke, _) = wfi_sync_and_check(
			&mut state,
			&clint,
			ext_ptr,
			&empty_bus(&clint),
		);
		assert!(woke, "没有 PLIC 时设备标志必须唤醒");
	}

	/// IMSIC 文件负责外部中断投递时, 设备标志不得单独唤醒; 线路无人负责时仍需唤醒.
	#[test]
	fn wfi_imsic_files_own_the_external_line() {
		let mtime = AtomicU64::new(0);
		let mtimecmp = AtomicU64::new(u64::MAX);
		let msip = AtomicU8::new(0);
		let clint = IrqCtx {
			timer: crate::shared::TimerCtx {
				base: 0x0200_0000,
				mtime: &mtime as *const AtomicU64,
				mtime_frac: std::ptr::null(),
				mtimecmp: &mtimecmp as *const AtomicU64,
				timebase_hz: 0,
			},
			harts: crate::shared::HartTable {
				msip: &msip as *const AtomicU8,
				harts_num: 1,
				msip_pending: Cell::new(std::ptr::null()),
				hart_threads: Cell::new(std::ptr::null()),
				hart_states: Cell::new(std::ptr::null()),
			},
		};

		let mut state: HartState = unsafe { std::mem::zeroed() };
		state.mhartid = 0;
		state.mode = riscv_mode::S;
		state.mie = (1 << 9) | (1 << 11);
		state.mip.store(0, Ordering::Release);
		state.imsic_m.present = 1;
		state.imsic_m.eidelivery = 1;
		state.imsic_s.present = 1;
		state.imsic_s.eidelivery = 1;
		let mut ext: FfiExtIrqCtx = unsafe { std::mem::zeroed() };
		ext.pending = 1;
		let ext_ptr = &mut ext as *mut FfiExtIrqCtx;

		let (woke, _) = wfi_sync_and_check(
			&mut state,
			&clint,
			ext_ptr,
			&empty_bus(&clint),
		);
		assert!(!woke, "IMSIC 负责投递且无挂起 MSI 时设备标志不得唤醒");
		assert_eq!(
			state.mip.load(Ordering::Acquire) & ((1 << 9) | (1 << 11)),
			0
		);

		// M 文件的 eidelivery 为 0, MEIP 无人负责: 设备标志必须唤醒并置位 MEIP.
		state.imsic_m.eidelivery = 0;
		let (woke, _) = wfi_sync_and_check(
			&mut state,
			&clint,
			ext_ptr,
			&empty_bus(&clint),
		);
		assert!(woke, "有线路无人负责时设备标志必须唤醒");
		assert_ne!(state.mip.load(Ordering::Acquire) & (1 << 11), 0);
	}
}
