use super::clock::timer_deadline_own;
use crate::interrupt::{IrqCtx, MSIP_PENDING_STRIDE};
use crate::state::HartState;
use std::cell::Cell;
use std::sync::atomic::{AtomicU8, Ordering};

/// mtimecmp 写入处理
///
/// - ``val == 0``: 禁用定时器, 清除 MTIP 并把 deadline 置 0。
/// - ``val <= now_mtime``, 即已到期: 立即置位 MTIP 并把 deadline 置 0。
/// - ``val > now_mtime``, 清除 MTIP, deadline 取写入时刻本 hart 的
///   指令计数加上剩余 tick 换算出的指令数。
///
/// 清除只发生在写入未来值或 0 时; 以未来值写入后, ``sync_mtip`` 在本 hart 的指令
/// 计数到达 deadline 或该位已置位时按共享 mtime 复核, 未到期即清除该位。
pub(crate) fn write_mtimecmp(
	state: &mut HartState,
	now_mtime: u64,
	val: u64,
	timebase_hz: u64,
) {
	if val == 0 {
		state.mip.fetch_and(!(1 << 7), Ordering::AcqRel);
		state.timer.mtip_deadline = 0;
	} else if val <= now_mtime {
		state.timer.mtip_deadline = 0;
		state.mip.fetch_or(1 << 7, Ordering::AcqRel);
	} else {
		state.timer.mtip_deadline =
			timer_deadline_own(state.total_instrs, now_mtime, val, timebase_hz);
		state.mip.fetch_and(!(1 << 7), Ordering::AcqRel);
	}
}

/// stimecmp 写入处理, 与 ``write_mtimecmp`` 对称。
/// stimecmp 仅由本 hart 写入, 故只取 ``&mut HartState``。
pub(crate) fn write_stimecmp(
	state: &mut HartState,
	now_mtime: u64,
	val: u64,
	timebase_hz: u64,
) {
	if val == 0 {
		state.mip.fetch_and(!(1 << 5), Ordering::AcqRel);
		state.timer.stip_deadline = 0;
	} else if val <= now_mtime {
		state.timer.stip_deadline = 0;
		state.mip.fetch_or(1 << 5, Ordering::AcqRel);
	} else {
		let deadline =
			timer_deadline_own(state.total_instrs, now_mtime, val, timebase_hz);
		state.timer.stip_deadline = deadline;
		state.mip.fetch_and(!(1 << 5), Ordering::AcqRel);
	}
}

/// 写入 mtimecmp (CLINT MMIO) 后, 为目标 hart 的 MTIP 设定 deadline。
///
/// 目标通常为本 hart,也支持跨 hart 写入: 经 ``hart_states`` 数组取得目标 HartState,
/// 以原始指针加原子对齐 u64 读写, 与 clint_write_msip_concurrent 的跨 hart mip 访问相同。
/// ``hart_states`` 未初始化时跳过设定, MTIP 退化为共享 mtime 比较。
#[inline]
pub(crate) fn write_mtimecmp_for_target(irq: &IrqCtx, target: usize, val: u64) {
	let now = (unsafe { &*irq.timer.mtime }).load(Ordering::Acquire);
	let hart_states = irq.harts.hart_states.get();
	if !hart_states.is_null() && target < (irq.harts.harts_num as usize) {
		let ts = unsafe { &mut *(hart_states.add(target) as *mut HartState) };
		write_mtimecmp(ts, now, val, irq.timer.timebase_hz);
	}
}

/// 设置 ``mip``; 已置位时不改变任何值。
///
/// 位已置位时 ``fetch_or`` 不改变任何值, 故跳过与执行等价
#[inline]
fn set_mip_bit(state: &mut HartState, bit: u64) {
	if (state.mip.load(Ordering::Acquire) & bit) == 0 {
		state.mip.fetch_or(bit, Ordering::AcqRel);
	}
}

/// 清除 ``mip`` 的一位; 该位已清零时不改变任何值。
#[inline]
fn clear_mip_bit(state: &mut HartState, bit: u64) {
	if (state.mip.load(Ordering::Acquire) & bit) != 0 {
		state.mip.fetch_and(!bit, Ordering::AcqRel);
	}
}

/// 按共享 mtime 与比较值 ``cmp`` 的大小关系设置或清除定时器中断位 ``bit``。
///
/// ``cmp`` 为 0, 即比较值未设定时目标恒为清除, 该分支不读取共享 mtime; mtime 由
/// 全部 hart 以取最大值写入, 是唯一被并发写入的共享行。
#[inline]
fn sync_timer_bit_shared(state: &mut HartState, irq: &IrqCtx, bit: u64, cmp: u64) {
	if cmp == 0 {
		clear_mip_bit(state, bit);
		return;
	}
	if (unsafe { &*irq.timer.mtime }).load(Ordering::Acquire) >= cmp {
		set_mip_bit(state, bit);
	} else {
		clear_mip_bit(state, bit);
	}
}

/// 以共享 mtime 复核定时器中断位 ``bit`` 并给出下一次复核的 deadline。
///
/// 共享 mtime 由指令计数与宿主侧空闲等待共同推进, 只增不减。本 hart 指令换算的
/// 时间可能落后于 mtime: 此时 mtime 尚未越过 ``cmp``, 到达 deadline 不代表定时器
/// 到期。到期时置位并返回传入的 deadline, 未到期时清除该位并按剩余差值重设
/// deadline, 返回的新 deadline 仍以本 hart 的指令计数为基准, 避免逐条指令读取
/// 共享 mtime。
///
/// 清除是必需的: ``bit`` 可能由上层的 ``HartState.mip`` 带入, 例如 Python 侧
/// 观察到中断已置位后执行单步, 置位来源与本次比较无关。
#[inline]
fn confirm_timer_deadline(
	state: &mut HartState,
	irq: &IrqCtx,
	bit: u64,
	cmp: u64,
	deadline: u64,
) -> u64 {
	let now = (unsafe { &*irq.timer.mtime }).load(Ordering::Acquire);
	if cmp != 0 && now >= cmp {
		set_mip_bit(state, bit);
		return deadline;
	}
	clear_mip_bit(state, bit);
	timer_deadline_own(state.total_instrs, now, cmp, irq.timer.timebase_hz)
}

/// 判定是否需要在到达 deadline 之前复核定时器中断位 ``bit``。
///
/// 已置位的位同样需要复核: 该位可能来自带入的 ``HartState.mip``, 且 mtime 与
/// mtimecmp 的比较结果在此期间可能已经变化。
#[inline]
fn needs_timer_confirm(
	state: &HartState,
	mip: u64,
	bit: u64,
	deadline: u64,
) -> bool {
	state.total_instrs >= deadline || (mip & bit) != 0
}

/// 读取本 hart 的 mtimecmp.
#[inline]
fn mtimecmp_of(irq: &IrqCtx, hart_id: usize) -> u64 {
	(unsafe { &*irq.timer.mtimecmp.add(hart_id) }).load(Ordering::Acquire)
}

pub(crate) fn sync_mtip(state: &mut HartState, irq: &IrqCtx) {
	let hart_id = state.mhartid as usize;
	let sstc_cmp = state.timer.stimecmp;
	// 两处复核共用一次读取; MTIP 与 STIP 是不同的位, 前一处写入不影响后一处.
	let mip = if state.exec.waiting == 0
		&& (state.timer.mtip_deadline != 0
			|| (sstc_cmp != 0 && state.timer.stip_deadline != 0))
	{
		state.mip.load(Ordering::Acquire)
	} else {
		0
	};

	// MTIP 位 7: CLINT 的 mtimecmp

	if state.exec.waiting != 0 {
		// 等待中的 hart 按共享 mtime 比较。其他 hart 的进度推进共享 mtime 后本 hart
		// 随之醒来; 受调试程序的 rdtime 读取共享 mtime, 定时器到期即在共享时间中越过
		// mtimecmp。
		sync_timer_bit_shared(state, irq, 1 << 7, mtimecmp_of(irq, hart_id));
	} else if state.timer.mtip_deadline != 0
		&& needs_timer_confirm(state, mip, 1 << 7, state.timer.mtip_deadline)
	{
		// 活跃且已设定 deadline: 本 hart 的指令计数越过写入时固定的 deadline, 或该位
		// 已置位时, 以共享 mtime 复核, 仅在 mtime 已越过 mtimecmp 时保留置位。
		let deadline = state.timer.mtip_deadline;
		state.timer.mtip_deadline = confirm_timer_deadline(
			state,
			irq,
			1 << 7,
			mtimecmp_of(irq, hart_id),
			deadline,
		);
	} else if state.timer.mtip_deadline == 0 {
		// 活跃且 deadline 为 0: 写入未经过 ``write_mtimecmp``, 例如 Python 单步执行
		// 路径写入、测试直接写字段或写入即到期; 此时按共享 mtime 比较。已设定 deadline
		// 的定时器不会进入此分支。
		sync_timer_bit_shared(state, irq, 1 << 7, mtimecmp_of(irq, hart_id));
	}

	// STIP 位 5: SSTC 的 stimecmp
	// stimecmp 为 0 表示本 hart 未使用 sstc 定时器, 例如设备树未声明 sstc 时固件以
	// mtimecmp 承担 S 模式定时器. 此时 STIP 由 M 模式软件经 ``csrw mip`` 写入, 本
	// 函数不改动该位.
	if sstc_cmp == 0 {
		// 保留软件写入的 STIP
	} else if state.exec.waiting != 0 {
		// 按共享 mtime 比较, 用于在定时器到期时唤醒本 hart。
		sync_timer_bit_shared(state, irq, 1 << 5, sstc_cmp);
	} else if state.timer.stip_deadline != 0
		&& needs_timer_confirm(state, mip, 1 << 5, state.timer.stip_deadline)
	{
		// 活跃且已设定 deadline: 与 MTIP 相同, 到达 deadline 或该位已置位时以共享
		// mtime 复核。
		let deadline = state.timer.stip_deadline;
		state.timer.stip_deadline =
			confirm_timer_deadline(state, irq, 1 << 5, sstc_cmp, deadline);
	} else if state.timer.stip_deadline == 0 {
		// 活跃且 deadline 为 0: Python 单步执行路径或写入即到期, 此时按共享 mtime 比较。
		sync_timer_bit_shared(state, irq, 1 << 5, sstc_cmp);
	}
}

/// 由跨线程的 ``msip_pending`` 原子通道和 CLINT 电平位同步 ``mip.MSIP``。全部模式下
/// 都读取 ``msip_pending``, 非零时把读到的位并入 ``mip``; 旧有 PLIC 模式, 即
/// ``present == 0`` 或 ``eidelivery == 0`` 时, ``mip.MSIP`` 跟随 CLINT 电平位的当前
/// 取值, 电平为 0 时清除该位。AIA 模式下本次未读到边沿、CLINT 电平位为 0 且 IMSIC
/// 没有挂起的 IPI 时, 清除残留的 ``mip.MSIP``, 否则 MEI 先于 MSI 投递而
/// ``deliver_trap`` 只清 MEIP, 残留位使 MTOPI 循环反复分发同一 IPI。
#[inline]
pub(crate) fn sync_msip(state: &mut HartState, irq: &IrqCtx) {
	let hid = state.mhartid as usize;
	let in_aia_active = state.imsic.m.present != 0 && state.imsic.m.eidelivery != 0;

	// 读取跨线程 MSIP 通道
	let pending_ptr = irq.msip_pending_slot(hid);
	let mut had_edge = false;
	let mut _cross = 0;
	if !pending_ptr.is_null() {
		let slot = unsafe { &*pending_ptr };
		// 无事件时为 0。先普通读取, 为 0 则跳过交换, 交换在槽位为 0 时不改变
		// 任何值。读取与交换之间到达的设置留到下一次调用读取, 延迟一条指令。
		if slot.load(Ordering::Acquire) != 0 {
			_cross = slot.swap(0, Ordering::Acquire);
			if _cross != 0 {
				state.mip.fetch_or(_cross, Ordering::AcqRel);
				had_edge = true;
			}
		}
	}

	// AIA 模式: 边沿触发, 清除残留位
	// AIA 模式下 IMSIC 的 IPI 经 MEIP 与 SEIP 投递, 不经过 MSIP, ``msip_pending``
	// 边沿通道不会被 IPI 操作写入。此处清除旧有操作或直接写 CLINT 留下的
	// ``mip.MSIP``; IMSIC eip 中仍有挂起的 IPI 时不清除, 此时 MEIP 优先级更高,
	// 先于 MSIP 投递。
	if in_aia_active {
		if had_edge || hid >= (irq.harts.harts_num as usize) {
			return;
		}
		let raw = (unsafe { &*irq.harts.msip.add(hid) }).load(Ordering::Acquire);
		let no_imsic_ipi = state.imsic.m.present == 0
			|| state.imsic.m.eidelivery == 0
			|| ({
				let eip0 = state.imsic.m.eip[0].load(Ordering::Acquire);
				(eip0 & ((1u32 << 3) | (1u32 << 1))) == 0
			});
		if (raw & 1) == 0 && no_imsic_ipi {
			clear_mip_bit(state, 1 << 3);
		}
		return;
	}

	// 旧有 PLIC 模式: CLINT MSIP 为电平触发, ``mip.MSIP`` 跟随电平位的当前取值。
	// 电平位本身只由软件经 CLINT MMIO 写入, 此处不改变它。
	if hid >= (irq.harts.harts_num as usize) {
		return;
	}
	let raw = (unsafe { &*irq.harts.msip.add(hid) }).load(Ordering::Acquire);
	// 边沿表示接收方尚未处理的软件中断: 发送方置位电平后, 接收方可能先于本次
	// 同步清除电平, 仅按电平复核会丢失该中断.
	if (raw & 1) != 0 || had_edge {
		set_mip_bit(state, 1 << 3);
	} else {
		clear_mip_bit(state, 1 << 3);
	}
}

pub(crate) fn clint_write_msip_concurrent(irq: &IrqCtx, target: usize, val: u8) {
	if target >= (irq.harts.harts_num as usize) {
		return;
	}
	store_msip_level(irq.harts.msip as *mut u8, target, val);
	if (val & 1) != 0 {
		// 设置 CLINT 电平位, 并经 ``msip_pending`` 通道原子通知目标 hart。
		// 这样避免对 ``(*states).mip`` 做非原子读改写, 进而与目标 hart 的
		// ``sync_mtip``、``sync_msip`` 形成并发访问。
		crate::smp::wake::kick_clock();
		let pending = irq.msip_pending_slot(target);
		if !pending.is_null() {
			(unsafe { &*pending }).fetch_or(1 << 3, Ordering::Release);
		}
		// 唤醒目标 hart; 唤醒计数在 eventfd 中保留, 先于等待到达也不会丢失.
		crate::smp::wake::kick_hart(target);
		return;
	}
	// 接收方清电平表示该次软件中断已处理, 丢弃未消费的边沿; 否则下一次
	// sync_msip 会把 mip.MSIP 重新置位, 形成 M 模式 MSI 循环.
	let pending = irq.msip_pending_slot(target);
	if !pending.is_null() {
		unsafe { &*pending }.fetch_and(!(1 << 3), Ordering::Release);
	}
	crate::smp::wake::kick_clock();
	// 发送方已设置 ``msip_pending``, 下一次 ``sync_msip`` 读到边沿后仍需按 CLINT
	// 电平位复核, 电平已为 0 时 ``mip.MSIP`` 不再置位。
	let hart_states = irq.harts.hart_states.get();
	if !hart_states.is_null() {
		// 共享引用, mip 为 AtomicU64, 可安全并发访问。
		let ts = unsafe { &*(hart_states.add(target) as *const HartState) };
		ts.mip.fetch_and(!(1 << 3), Ordering::AcqRel);
	}
}

/// 访问宽度对应的字节掩码, ``size`` 取 8 时为全部 64 位。
#[inline]
fn width_mask(size: u64) -> u64 {
	if size >= 8 {
		u64::MAX
	} else {
		(1u64 << (size * 8)) - 1
	}
}

/// 按字节偏移 ``lane`` 与访问宽度 ``size`` 取出 64 位寄存器中的对应字节段。
#[inline]
fn extract_lane(reg: u64, lane: u64, size: u64) -> u64 {
	(reg >> (lane * 8)) & width_mask(size)
}

/// 把写入值按字节偏移 ``lane`` 与访问宽度 ``size`` 并入 64 位寄存器, 未覆盖的
/// 字节保持原值。
#[inline]
fn merge_lane(reg: u64, lane: u64, size: u64, value: u64) -> u64 {
	let mask = width_mask(size) << (lane * 8);
	(reg & !mask) | ((value << (lane * 8)) & mask)
}

/// 内联处理一次 CLINT MMIO 访问的并发安全版本。
pub(crate) fn try_handle_clint_concurrent(
	pa: u64,
	is_write: bool,
	write_data: u64,
	size: u64,
	_state: &mut HartState,
	irq: &IrqCtx,
) -> Option<u64> {
	if irq.timer.base == 0 {
		return None;
	}
	let offset = pa.wrapping_sub(irq.timer.base);

	if offset < 0x4000 {
		// MSIP 区域
		let target = (offset / 4) as usize;
		if target >= (irq.harts.harts_num as usize) {
			return Some(0);
		}
		if !is_write {
			let val = ((unsafe { &*irq.harts.msip.add(target) })
				.load(Ordering::Relaxed) as u64)
				& 1;
			return Some(val);
		}
		clint_write_msip_concurrent(irq, target, (write_data & 1) as u8);
		return Some(0);
	} else if offset < 0xbff8 {
		// MTIMECMP 区域
		let reg_offset = offset - 0x4000;
		let target = (reg_offset / 8) as usize;
		if target >= (irq.harts.harts_num as usize) {
			return Some(0);
		}
		let lane = reg_offset % 8;
		if lane + size > 8 {
			return Some(0);
		}
		let reg = unsafe { &*irq.timer.mtimecmp.add(target) };
		if is_write {
			// 一次访问只覆盖寄存器中的 size 个字节, 未覆盖的字节保持原值。
			let merged =
				merge_lane(reg.load(Ordering::Relaxed), lane, size, write_data);
			reg.store(merged, Ordering::Release);
			// 写入后按合并结果为目标 hart 的 MTIP 设定 deadline。
			write_mtimecmp_for_target(irq, target, merged);
			crate::smp::wake::kick_clock();
			Some(0)
		} else {
			Some(extract_lane(reg.load(Ordering::Relaxed), lane, size))
		}
	} else if offset < 0xc000 {
		// MTIME 区域
		if is_write {
			None // 应交由 Python 侧处理
		} else {
			let lane = offset - 0xbff8;
			Some(extract_lane(
				(unsafe { &*irq.timer.mtime }).load(Ordering::Relaxed),
				lane,
				size,
			))
		}
	} else {
		None
	}
}

pub struct ClintCtx {
	pub base: u64,
	pub mtime: *mut u64,
	pub mtimecmp: *mut u64,
	pub msip: *mut u8,
	pub states: *mut HartState,
	pub harts_num: u32,
	/// mtime 时钟源频率, 单位为 Hz; 为 0 表示未提供时钟源,
	/// 此时不推进时钟。用于 mtimecmp 写入后把 MTIP deadline 换算到指令计数空间。
	pub timebase_hz: u64,
	/// 本 hart 向另一个 hart 写 MSIP=1 时置位。分发循环检查该标志并提前让出当前 hart
	/// 的时间片, 使目标 hart 在同一轮内响应 IPI。
	pub yield_for_ipi: Cell<bool>,
	/// 最近一次跨 hart 发送 MSIP 的 hart 标识。该 hart 获得较短的时间片, 使接收方在
	/// 发送方恢复自旋等待之前完成 IPI 触发的工作, 包括 TLB 刷新与同步计数递减。
	pub ipi_sender_hart: Cell<u8>,
	/// 每次发送新的 MSIP 时重置为初始计数。
	pub ipi_sender_rounds: Cell<u8>,
	/// 指向并发 MSIP 待处理数组的引用,
	/// 在压缩指令路径写入 IMSIC seteipnum 时, 用于唤醒目标 hart。
	pub msip_pending: Cell<*const std::sync::atomic::AtomicU64>,
	/// 指向并发 hart 线程句柄的引用, 未登记 eventfd 时以 ``unpark()`` 唤醒.
	/// 由并发加速执行引擎中的 ``exec_compressed_concurrent`` 填充。
	pub hart_threads: Cell<*const std::thread::Thread>,
	/// 指向并发每 hart HartState 数组的引用, 用于跨 hart 修改 IMSIC eip。由并发加速
	/// 执行引擎中的 ``exec_compressed_concurrent`` 填充。
	pub hart_states: Cell<*const crate::state::HartState>,
}

/// 写入 CLINT MSIP 的电平位, 并维护边沿计数.
///
/// 字节编码为 ``level | (edge << 1)``: 置位时只有电平由 0 变 1 才把边沿计数
/// 按 128 取模加一; 清除时只清电平, 保留边沿计数. 并发路径与压缩指令路径共用
/// 本函数, 两侧对同一次软件中断看到相同的边沿.
#[inline]
fn store_msip_level(msip: *mut u8, target: usize, val: u8) {
	let p = unsafe { &*(msip.add(target) as *const AtomicU8) };
	if (val & 1) == 0 {
		p.fetch_and(!1, Ordering::Release);
		return;
	}
	let mut cur = p.load(Ordering::Acquire);
	loop {
		let edge = (cur >> 1) & 0x7F;
		let next_edge = if (cur & 1) == 0 {
			(edge + 1) & 0x7F
		} else {
			edge
		};
		let next = 1 | (next_edge << 1);
		match p.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
		{
			Ok(_) => break,
			Err(v) => cur = v,
		}
	}
}

/// 为目标 hart 写 MSIP 并更新其 mip, 在目标为另一个 hart 时设置跨 hart 让出标志。
#[inline]
pub(crate) fn clint_write_msip(
	clint: &ClintCtx,
	target: usize,
	current: usize,
	val: u8,
) {
	if target >= (clint.harts_num as usize) {
		return;
	}
	store_msip_level(clint.msip, target, val);
	if clint.states.is_null() {
		return;
	}
	// 目标 hart 由另一个线程持有, 只经原子字段访问其 mip.
	let ts = unsafe { &*(clint.states.add(target) as *const HartState) };
	let base = clint.msip_pending.get();
	let slot = if base.is_null() {
		std::ptr::null()
	} else {
		unsafe { base.add(target * MSIP_PENDING_STRIDE) }
	};
	if val == 0 {
		// 接收方清除电平即表示该次软件中断已处理, 同时丢弃边沿, 避免已处理
		// 的中断再次投递.
		if !slot.is_null() && target == current {
			unsafe { (*slot).store(0, Ordering::Release) };
		}
		ts.mip.fetch_and(!(1 << 3), Ordering::AcqRel);
		return;
	}
	ts.mip.fetch_or(1 << 3, Ordering::AcqRel);
	if !slot.is_null() {
		unsafe { (*slot).fetch_or(1 << 3, Ordering::Release) };
	}
	crate::smp::wake::kick_hart(target);
	crate::smp::wake::kick_clock();
	if target != current {
		clint.yield_for_ipi.set(true);
		clint.ipi_sender_hart.set(current as u8);
		clint.ipi_sender_rounds.set(16);
	}
}
