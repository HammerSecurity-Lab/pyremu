//! CLINT 的单元测试.

use crate::interrupt::clint::*;
use crate::interrupt::{IrqCtx, MSIP_PENDING_STRIDE};
use crate::state::HartState;
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};

/// 相邻 hart 用于暂存 MSIP 待处理请求的内存区域相距 64 字节。
///
/// 设置方 ``clint_write_msip_concurrent`` 与读取方 ``sync_msip`` 必须取到同一个
/// 内存区域; 不一致时 IPI 会写到错误的位置, 导致目标 hart 永远收不到软件中断。
#[test]
fn msip_pending_slots_are_distinct_and_addressed_consistently() {
	const NUM_HARTS: usize = 3;
	let slots: Vec<AtomicU64> = (0..NUM_HARTS * MSIP_PENDING_STRIDE)
		.map(|_| AtomicU64::new(0))
		.collect();
	let mtime = AtomicU64::new(0);
	let mtimecmp: Vec<AtomicU64> =
		(0..NUM_HARTS).map(|_| AtomicU64::new(0)).collect();
	let msip: Vec<AtomicU8> = (0..NUM_HARTS).map(|_| AtomicU8::new(0)).collect();

	let irq = IrqCtx {
		timer: crate::interrupt::TimerCtx {
			base: 0x2000000,
			mtime: &mtime as *const AtomicU64,
			mtime_frac: std::ptr::null(),
			mtimecmp: mtimecmp.as_ptr(),
			timebase_hz: 0,
		},
		harts: crate::interrupt::HartTable {
			msip: msip.as_ptr(),
			harts_num: NUM_HARTS as u32,
			msip_pending: Cell::new(slots.as_ptr()),
			hart_threads: Cell::new(std::ptr::null()),
			hart_states: Cell::new(std::ptr::null()),
		},
	};

	// 相距 64 字节且互不相同。
	let mut seen = Vec::new();
	for hid in 0..NUM_HARTS {
		let addr = irq.msip_pending_slot(hid) as usize;
		let base = slots.as_ptr() as usize;
		assert_eq!(
			addr - base,
			hid * MSIP_PENDING_STRIDE * std::mem::size_of::<AtomicU64>(),
			"hart {hid} 的槽位偏移必须为 hart 索引乘跨步的字节数"
		);
		assert!(
			!seen.contains(&addr),
			"hart {hid} 的槽位与已出现的槽位重复: {addr:#x}"
		);
		seen.push(addr);
	}

	// 向 hart 2 发送 IPI 后, 只有 hart 2 的 mip.MSIP 应被置位。
	clint_write_msip_concurrent(&irq, 2, 1);
	for hid in 0..NUM_HARTS {
		let mut state: HartState = unsafe { std::mem::zeroed() };
		state.mhartid = hid as u64;
		sync_msip(&mut state, &irq);
		let msip_set = state.mip.load(Ordering::Acquire) & (1 << 3);
		if hid == 2 {
			assert_eq!(msip_set, 1 << 3, "hart 2 必须读到发往自己的 IPI 边沿");
		} else {
			assert_eq!(msip_set, 0, "hart {hid} 不得读到发往 hart 2 的 IPI 边沿");
		}
	}
}

#[test]
fn sync_msip_sets_mip_on_level_high() {
	// CLINT MSIP 电平为 1 时, sync_msip 必须置位 mip.MSIP。该位为电平触发,
	// sync_msip 不自动清除电平位, 只有 M 模式处理函数向 CLINT MSIP 写 0 才清除,
	// 与真实硬件一致。msip_pending 原子通道另行提供边沿触发的投递。
	let mut state: HartState = unsafe { std::mem::zeroed() };
	state.mhartid = 0;
	state.mie = 1 << 3;

	let msip_byte = std::sync::atomic::AtomicU8::new(1);
	let mtime = std::sync::atomic::AtomicU64::new(0);
	let mtimecmp = std::sync::atomic::AtomicU64::new(0);

	let irq = IrqCtx {
		timer: crate::interrupt::TimerCtx {
			base: 0x2000000,
			mtime: &mtime as *const AtomicU64,
			mtime_frac: std::ptr::null(),
			mtimecmp: &mtimecmp as *const AtomicU64,
			timebase_hz: 0,
		},
		harts: crate::interrupt::HartTable {
			msip: &msip_byte as *const AtomicU8,
			harts_num: 1,
			msip_pending: Cell::new(std::ptr::null()),
			hart_threads: Cell::new(std::ptr::null()),
			hart_states: Cell::new(std::ptr::null()),
		},
	};

	assert_eq!(msip_byte.load(Ordering::Relaxed) & 1, 1);
	assert_eq!(state.mip.load(Ordering::Acquire) & (1 << 3), 0);

	sync_msip(&mut state, &irq);

	assert_eq!(
		state.mip.load(Ordering::Acquire) & (1 << 3),
		1 << 3,
		"sync_msip must set mip.MSIP when level=1"
	);
	assert_eq!(
		msip_byte.load(Ordering::Relaxed) & 1,
		1,
		"sync_msip must NOT auto-clear CLINT level bit (level-triggered)"
	);
}

#[test]
fn sync_msip_clears_mip_when_level_zero() {
	// CLINT 电平为 0 时 sync_msip 必须清除 mip.MSIP. 陷态投递不再代为清除中断
	// 源, 由 M 模式处理函数向 CLINT MSIP 写 0; 若此处不清除, 该位保持置位,
	// hart 返回后立即再次进入陷态, 形成不终止的 M 模式循环.
	let mut state: HartState = unsafe { std::mem::zeroed() };
	state.mhartid = 0;
	state.mip.store(1 << 3, Ordering::Release);

	let msip_byte = std::sync::atomic::AtomicU8::new(0);
	let mtime = std::sync::atomic::AtomicU64::new(0);
	let mtimecmp = std::sync::atomic::AtomicU64::new(0);

	let irq = IrqCtx {
		timer: crate::interrupt::TimerCtx {
			base: 0x2000000,
			mtime: &mtime as *const AtomicU64,
			mtime_frac: std::ptr::null(),
			mtimecmp: &mtimecmp as *const AtomicU64,
			timebase_hz: 0,
		},
		harts: crate::interrupt::HartTable {
			msip: &msip_byte as *const AtomicU8,
			harts_num: 1,
			msip_pending: Cell::new(std::ptr::null()),
			hart_threads: Cell::new(std::ptr::null()),
			hart_states: Cell::new(std::ptr::null()),
		},
	};

	sync_msip(&mut state, &irq);

	assert_eq!(
		state.mip.load(Ordering::Acquire) & (1 << 3),
		0,
		"sync_msip must clear mip.MSIP when CLINT level=0"
	);
}

#[test]
fn sync_msip_edge_with_level_zero_does_not_leave_msip_set() {
	// 处理函数在读取 ``ipi_type`` 期间到达的第二次 IPI 会留下边沿位, 而处理函数
	// 随后向 CLINT MSIP 写 0 已清除电平. 此时 mip.MSIP 不得由边沿通道单独置位,
	// 否则该位没有对应的中断源, 陷态反复投递.
	let slots: Vec<AtomicU64> = (0..MSIP_PENDING_STRIDE)
		.map(|_| AtomicU64::new(0))
		.collect();
	let mut state: HartState = unsafe { std::mem::zeroed() };
	state.mhartid = 0;

	let msip_byte = std::sync::atomic::AtomicU8::new(1);
	let mtime = std::sync::atomic::AtomicU64::new(0);
	let mtimecmp = std::sync::atomic::AtomicU64::new(0);

	let irq = IrqCtx {
		timer: crate::interrupt::TimerCtx {
			base: 0x2000000,
			mtime: &mtime as *const AtomicU64,
			mtime_frac: std::ptr::null(),
			mtimecmp: &mtimecmp as *const AtomicU64,
			timebase_hz: 0,
		},
		harts: crate::interrupt::HartTable {
			msip: &msip_byte as *const AtomicU8,
			harts_num: 1,
			msip_pending: Cell::new(slots.as_ptr()),
			hart_threads: Cell::new(std::ptr::null()),
			hart_states: Cell::new(std::ptr::null()),
		},
	};

	clint_write_msip_concurrent(&irq, 0, 1);
	msip_byte.store(0, Ordering::Release);
	// 接收方清除电平的同时丢弃边沿.
	slots[0].store(0, Ordering::Release);

	sync_msip(&mut state, &irq);

	assert_eq!(
		state.mip.load(Ordering::Acquire) & (1 << 3),
		0,
		"CLINT 电平为 0 时边沿通道不得单独置位 mip.MSIP"
	);
	assert_eq!(
		(unsafe { &*irq.msip_pending_slot(0) }).load(Ordering::Acquire),
		0,
		"边沿位在本次同步中已被取走"
	);
}

/// ``mtime`` 等于 ``stimecmp`` 时 STIP 置位, 判定用 ``>=``.
/// 若改为严格的 ``>``, mtime 被推进到恰好等于 stimecmp 时 STIP 不会置位, 定时发起
/// 的定时中断无法唤醒 hart.
#[test]
fn sync_mtip_sets_stip_at_deadline_boundary() {
	let mut state: HartState = unsafe { std::mem::zeroed() };
	state.mhartid = 0;
	state.timer.stimecmp = 100;

	let mtime = AtomicU64::new(100); // mtime 等于 stimecmp, 恰在截止时刻
	let mtimecmp = AtomicU64::new(0); // MTIP 必须保持清除
	let msip = AtomicU8::new(0);

	let irq = IrqCtx {
		timer: crate::interrupt::TimerCtx {
			base: 0x2000000,
			mtime: &mtime as *const AtomicU64,
			mtime_frac: std::ptr::null(),
			mtimecmp: &mtimecmp as *const AtomicU64,
			timebase_hz: 0,
		},
		harts: crate::interrupt::HartTable {
			msip: &msip as *const AtomicU8,
			harts_num: 1,
			msip_pending: Cell::new(std::ptr::null()),
			hart_threads: Cell::new(std::ptr::null()),
			hart_states: Cell::new(std::ptr::null()),
		},
	};

	sync_mtip(&mut state, &irq);

	assert_eq!(
		state.mip.load(Ordering::Acquire) & (1 << 5),
		1 << 5,
		"sync_mtip must set STIP when mtime == stimecmp (>= comparison)"
	);
	assert_eq!(
		state.mip.load(Ordering::Acquire) & (1 << 7),
		0,
		"MTIP must stay clear when mtimecmp is unarmed (0)"
	);
}

/// 共享 mtime 被其他 hart 推进时, 不得提前触发刚重新设置的定时器.
///
/// ``write_stimecmp`` 在写入时刻把截止时刻换算到本 hart 的指令计数, 只有本 hart
/// 执行到该计数才设置 STIP. 若按逐条指令的共享比较 ``cur_mtime >= stimecmp`` 判定,
/// 其它 hart 经 fetch_max 推进的 mtime 越过刚写入的未来 stimecmp 后, 本 hart 的
/// ``sync_mtip`` 立即设置 STIP, 导致本 hart 自 mret 返回后立即再次返回中断处理逻辑.
#[test]
fn stimecmp_deadline_decouples_from_cross_hart_mtime_inflation() {
	let mut state: HartState = unsafe { std::mem::zeroed() };
	state.mhartid = 0;
	state.total_instrs = 1000;
	state.mie = 1 << 5;

	let mtime = AtomicU64::new(5000);
	let mtimecmp = AtomicU64::new(0);
	let msip = AtomicU8::new(0);

	let irq = IrqCtx {
		timer: crate::interrupt::TimerCtx {
			base: 0x2000000,
			mtime: &mtime as *const AtomicU64,
			mtime_frac: std::ptr::null(),
			mtimecmp: &mtimecmp as *const AtomicU64,
			timebase_hz: 10_000_000,
		},
		harts: crate::interrupt::HartTable {
			msip: &msip as *const AtomicU8,
			harts_num: 1,
			msip_pending: Cell::new(std::ptr::null()),
			hart_threads: Cell::new(std::ptr::null()),
			hart_states: Cell::new(std::ptr::null()),
		},
	};

	state.timer.stimecmp = 5100;
	write_stimecmp(&mut state, 5000, 5100, 10_000_000);
	assert_eq!(
		state.timer.stip_deadline,
		1000 + 500,
		"deadline 固定到写入时刻 own 指令计数空间"
	);
	assert_eq!(
		state.mip.load(Ordering::Acquire) & (1 << 5),
		0,
		"未来值写入必须清 STIP"
	);

	mtime.store(5150, Ordering::Release);
	sync_mtip(&mut state, &irq);
	assert_eq!(
		state.mip.load(Ordering::Acquire) & (1 << 5),
		0,
		"共享 mtime 数值被异常推高不得提前触发刚重新设置的 STIP"
	);

	// 本 hart 再执行 500 条指令到达截止时刻, 此时才设置.
	state.total_instrs = 1500;
	sync_mtip(&mut state, &irq);
	assert_eq!(
		state.mip.load(Ordering::Acquire) & (1 << 5),
		1 << 5,
		"own 指令计数越过 deadline 才置位 STIP"
	);
}

/// hart A 跨 hart 写 hart B 的 mtimecmp 时, 同样按目标
/// hart B 的指令计数设定截止时刻, 不因共享 mtime 被 A 推进而提前触发.
#[test]
fn mtimecmp_cross_hart_write_arms_target_deadline_not_shared_compare() {
	let mut b: HartState = unsafe { std::mem::zeroed() };
	b.mhartid = 1;
	b.total_instrs = 2000;
	b.mie = 1 << 7;

	let a: HartState = unsafe { std::mem::zeroed() };
	let mut states = [a, b];

	let mtime = AtomicU64::new(7000);
	// mtimecmp 按 hart 标识索引: sync_mtip 为 hart B 读取下标 1 的一项, 与真实
	// CLINT mtimecmp 数组每个 hart 一项的布局一致.
	let mtimecmp = [AtomicU64::new(0), AtomicU64::new(0)];
	let msip = AtomicU8::new(0);

	let irq = IrqCtx {
		timer: crate::interrupt::TimerCtx {
			base: 0x2000000,
			mtime: &mtime as *const AtomicU64,
			mtime_frac: std::ptr::null(),
			mtimecmp: mtimecmp.as_ptr(),
			timebase_hz: 10_000_000,
		},
		harts: crate::interrupt::HartTable {
			msip: &msip as *const AtomicU8,
			harts_num: 2,
			msip_pending: Cell::new(std::ptr::null()),
			hart_threads: Cell::new(std::ptr::null()),
			hart_states: Cell::new(states.as_mut_ptr() as *const HartState),
		},
	};

	// hart A 写 hart B 的 mtimecmp=7200: 距当前共享 mtime=7000 还有 200 ticks, 换算为
	// 1000 条指令. 与真实 CLINT MMIO 写路径一致: 先存 mtimecmp 值, 该值是共享比较的
	// 读取源, 再设定截止时刻. 旧实现读到 mtimecmp=7200 后, 在 mtime=7300 时会提前置位.
	(unsafe { &*irq.timer.mtimecmp.add(1) }).store(7200, Ordering::Release);
	write_mtimecmp_for_target(&irq, 1, 7200);
	let b = &mut states[1];
	assert_eq!(
		b.timer.mtip_deadline,
		2000 + 1000,
		"跨 hart 写入按目标 own 指令计数设定 deadline"
	);
	assert_eq!(
		b.mip.load(Ordering::Acquire) & (1 << 7),
		0,
		"未来值写入必须清 MTIP"
	);

	// A 经 fetch_max 把共享 mtime 推进到 7300, 越过 mtimecmp=7200, 即旧实现的触发
	// 条件; B 未推进指令.
	mtime.store(7300, Ordering::Release);
	sync_mtip(b, &irq);
	assert_eq!(
		b.mip.load(Ordering::Acquire) & (1 << 7),
		0,
		"共享 mtime 数值被异常推高不得提前触发跨 hart 刚重新设置的 MTIP"
	);

	// B 再执行 1000 条指令到达截止时刻, 此时才置位.
	b.total_instrs = 3000;
	sync_mtip(b, &irq);
	assert_eq!(
		b.mip.load(Ordering::Acquire) & (1 << 7),
		1 << 7,
		"own 指令计数越过 deadline 才置位 MTIP"
	);
}

/// 构造单 hart 的 CLINT 上下文, 共享 mtime 与 mtimecmp 由调用方持有.
fn clint_with(mtime: &AtomicU64, mtimecmp: &AtomicU64) -> (IrqCtx, AtomicU8) {
	let msip = AtomicU8::new(0);
	let irq = IrqCtx {
		timer: crate::interrupt::TimerCtx {
			base: 0x2000000,
			mtime: mtime as *const AtomicU64,
			mtime_frac: std::ptr::null(),
			mtimecmp: mtimecmp as *const AtomicU64,
			timebase_hz: 0,
		},
		harts: crate::interrupt::HartTable {
			msip: &msip as *const AtomicU8,
			harts_num: 1,
			msip_pending: Cell::new(std::ptr::null()),
			hart_threads: Cell::new(std::ptr::null()),
			hart_states: Cell::new(std::ptr::null()),
		},
	};
	(irq, msip)
}

/// MTIP 与 STIP 已置位后, 比较值变为不成立时必须在同一次 ``sync_mtip`` 中清除.
///
/// ``sync_mtip`` 的置位与清除均先读取该位, 位已处于目标状态时跳过加锁的读改写.
/// 该跳过只用于不改变任何值的读改写: 若一次本应生效的清除被跳过, MTIP 与 STIP
/// 保持置位, 受调试程序从定时器处理函数返回后立即再次陷入, 每条指令陷入一次而
/// 没有进展.
///
/// 覆盖两条清除路径: 比较值已设定但未到期; 比较值未设定, 即取值为 0, 该分支不
/// 读取共享 mtime 而直接清除.
#[test]
fn sync_mtip_clears_already_set_timer_bits_when_condition_clears() {
	let mut state: HartState = unsafe { std::mem::zeroed() };
	state.mhartid = 0;
	state.mip.fetch_or((1 << 7) | (1 << 5), Ordering::AcqRel);

	let mtime = AtomicU64::new(100);
	let mtimecmp = AtomicU64::new(200);
	let (irq, _msip) = clint_with(&mtime, &mtimecmp);

	// 比较值已设定为 200, 共享 mtime 为 100 未越过比较值: 两位必须清除.
	state.timer.stimecmp = 200;
	state.exec.waiting = 0;
	sync_mtip(&mut state, &irq);
	assert_eq!(
		state.mip.load(Ordering::Acquire) & ((1 << 7) | (1 << 5)),
		0,
		"比较值未到期时必须清除已置位的 MTIP/STIP"
	);

	// 越过比较值: 两位必须置位.
	mtime.store(200, Ordering::Release);
	sync_mtip(&mut state, &irq);
	assert_eq!(
		state.mip.load(Ordering::Acquire) & ((1 << 7) | (1 << 5)),
		(1 << 7) | (1 << 5),
		"越过比较值时必须置位 MTIP/STIP"
	);

	// 比较值未设定, 即取值为 0: MTIP 必须清除, 且该路径不读取共享 mtime;
	// STIP 此时由 M 模式软件写入维护, 本函数不改动该位.
	state.timer.stimecmp = 0;
	mtimecmp.store(0, Ordering::Release);
	sync_mtip(&mut state, &irq);
	let mip = state.mip.load(Ordering::Acquire);
	assert_eq!(mip & (1 << 7), 0, "比较值未设定时必须清除已置位的 MTIP");
	assert_ne!(mip & (1 << 5), 0, "stimecmp 为 0 时必须保留 mip.STIP");
}

/// stimecmp 为 0 时, ``sync_mtip`` 不得清除 M 模式软件写入的 mip.STIP.
///
/// 设备树未声明 sstc 时, 固件以 mtimecmp 承担 S 模式定时器: MTI 陷态处理函数
/// 经 ``csrw mip`` 置位 STIP 转交 S 模式, 并在重新装定 mtimecmp 时清除该位,
/// stimecmp 全程为 0. 若 ``sync_mtip`` 按未装定的比较值清除 STIP, S 模式定时器
/// 中断永不投递.
#[test]
fn sync_mtip_preserves_software_stip_when_sstc_unused() {
	let mut state: HartState = unsafe { std::mem::zeroed() };
	state.mhartid = 0;
	state.mip.fetch_or(1 << 5, Ordering::AcqRel);
	state.timer.stimecmp = 0;

	let mtime = AtomicU64::new(100);
	let mtimecmp = AtomicU64::new(200);
	let (irq, _msip) = clint_with(&mtime, &mtimecmp);

	sync_mtip(&mut state, &irq);
	assert_ne!(
		state.mip.load(Ordering::Acquire) & (1 << 5),
		0,
		"活跃 hart 的同步不得清除软件写入的 STIP"
	);

	state.exec.waiting = 1;
	sync_mtip(&mut state, &irq);
	assert_ne!(
		state.mip.load(Ordering::Acquire) & (1 << 5),
		0,
		"等待中的 hart 的同步不得清除软件写入的 STIP"
	);
}

/// 构造单 hart、时钟频率 10 MHz 的 CLINT 上下文, 该频率下 5 条指令一个 tick。
fn clint_10mhz<'a>(
	mtime: &'a AtomicU64,
	mtimecmp: &'a AtomicU64,
	msip: &'a AtomicU8,
) -> IrqCtx {
	IrqCtx {
		timer: crate::interrupt::TimerCtx {
			base: 0x2000000,
			mtime: mtime as *const AtomicU64,
			mtime_frac: std::ptr::null(),
			mtimecmp: mtimecmp as *const AtomicU64,
			timebase_hz: 10_000_000,
		},
		harts: crate::interrupt::HartTable {
			msip: msip as *const AtomicU8,
			harts_num: 1,
			msip_pending: Cell::new(std::ptr::null()),
			hart_threads: Cell::new(std::ptr::null()),
			hart_states: Cell::new(std::ptr::null()),
		},
	}
}

/// 本 hart 的指令计数到达 deadline 时共享 mtime 尚未越过 mtimecmp, 不得置位 MTIP。
///
/// 设备树未声明 sstc 时, 固件以 mtimecmp 承担定时器, MTI 陷态处理函数在事件未
/// 到期时既不重装 mtimecmp 也不清除 MTIP。共享 mtime 由指令计数与宿主侧空闲等待
/// 共同推进, 只增不减: 空闲等待推进 mtime 之后, 本 hart 指令换算的时间落后于
/// mtime, 按指令计数到达 deadline 时 mtime 尚未越过 mtimecmp。此时置位 MTIP 会使
/// hart 从陷态返回后立即再次陷入, 受调试程序不再前进。
#[test]
fn mtip_not_set_when_shared_mtime_lags_deadline() {
	let mut state: HartState = unsafe { std::mem::zeroed() };
	state.mhartid = 0;
	state.total_instrs = 1000;
	state.mie = 1 << 7;
	// 写 mtimecmp=5100 时 mtime=5000, 相差 100 tick 即 500 条指令。
	state.timer.mtip_deadline = 1000;

	let mtime = AtomicU64::new(5000);
	let mtimecmp = AtomicU64::new(5100);
	let msip = AtomicU8::new(0);
	let irq = clint_10mhz(&mtime, &mtimecmp, &msip);

	sync_mtip(&mut state, &irq);
	assert_eq!(
		state.mip.load(Ordering::Acquire) & (1 << 7),
		0,
		"共享 mtime 未越过 mtimecmp 时不得置位 MTIP"
	);
	assert_eq!(
		state.timer.mtip_deadline,
		1000 + 500,
		"未到期时按剩余差值以本 hart 指令计数重设 deadline"
	);

	state.total_instrs = 1500;
	mtime.store(5100, Ordering::Release);
	sync_mtip(&mut state, &irq);
	assert_ne!(
		state.mip.load(Ordering::Acquire) & (1 << 7),
		0,
		"共享 mtime 到达 mtimecmp 后置位 MTIP"
	);
}

/// 带入已置位的 MTIP 时, 即使本 hart 的指令计数未到 deadline 也须以共享 mtime 复核。
///
/// ``HartState.mip`` 在每轮加速执行开始时由 Python 侧写入, 位一旦置位就随每一轮
/// 带入。此后 mtimecmp 被写入更大的未来值而本 hart 没有执行 ``write_mtimecmp`` 时,
/// 写入路径不会清除该位; 若复核只在本 hart 的指令计数到达 deadline 时进行, 该位在
/// deadline 之前的整段时间内保持置位, 中断处理函数返回后立即再次陷入。
#[test]
fn mtip_cleared_when_bit_carried_in_before_deadline() {
	let mut state: HartState = unsafe { std::mem::zeroed() };
	state.mhartid = 0;
	state.total_instrs = 1000;
	state.mie = 1 << 7;
	state.mip.store(1 << 7, Ordering::Release);
	state.timer.mtip_deadline = 1500;

	let mtime = AtomicU64::new(5000);
	let mtimecmp = AtomicU64::new(5100);
	let msip = AtomicU8::new(0);
	let irq = clint_10mhz(&mtime, &mtimecmp, &msip);

	sync_mtip(&mut state, &irq);
	assert_eq!(
		state.mip.load(Ordering::Acquire) & (1 << 7),
		0,
		"共享 mtime 未越过 mtimecmp 时, 带入的 MTIP 必须清除"
	);
	assert_eq!(state.timer.mtip_deadline, 1500, "未到期时不改动 deadline");

	// 同一 hart 的指令计数仍在 deadline 之前, 但 mtime 已越过 mtimecmp:
	// 带入的位反映真实到期状态, 保留。
	state.mip.store(1 << 7, Ordering::Release);
	mtime.store(5100, Ordering::Release);
	sync_mtip(&mut state, &irq);
	assert_ne!(
		state.mip.load(Ordering::Acquire) & (1 << 7),
		0,
		"共享 mtime 到达 mtimecmp 后保留带入的 MTIP"
	);
}

/// 向 mtimecmp 写入 4 字节时只覆盖对应字节, 其余字节保持原值。
///
/// 固件按 32 位宽度写 64 位 mtimecmp: ``writel_relaxed(-1U, addr)`` 先写低字,
/// 再写高字, 最后写低字。整条存储指令的 64 位源寄存器直接存入寄存器时, 每次
/// 写入都覆盖另半部分, 低字写入还带上源寄存器高 32 位的取值。
#[test]
fn mtimecmp_partial_write_keeps_untouched_bytes() {
	let mut state: HartState = unsafe { std::mem::zeroed() };
	let mtime = AtomicU64::new(5000);
	let mtimecmp = AtomicU64::new(0x0000_0000_cff1_5000);
	let msip = AtomicU8::new(0);
	let irq = clint_10mhz(&mtime, &mtimecmp, &msip);

	// 高字写入 7, 低字保持原值。4 字节存储只取源寄存器低 32 位。
	try_handle_clint_concurrent(
		irq.timer.base + 0x4004,
		true,
		0xffff_ffff_0000_0007,
		4,
		&mut state,
		&irq,
	);
	assert_eq!(
		mtimecmp.load(Ordering::Acquire),
		0x0000_0007_cff1_5000,
		"高字写入不得改动低字"
	);

	// 低字写入, 高 32 位的取值不参与写入。
	try_handle_clint_concurrent(
		irq.timer.base + 0x4000,
		true,
		0xffff_ffff_dead_beef,
		4,
		&mut state,
		&irq,
	);
	assert_eq!(
		mtimecmp.load(Ordering::Acquire),
		0x0000_0007_dead_beef,
		"低字写入不得改动高字"
	);
}

/// 读取 mtimecmp 时返回自访问偏移起的对应字节。
#[test]
fn mtimecmp_partial_read_returns_addressed_bytes() {
	let mut state: HartState = unsafe { std::mem::zeroed() };
	let mtime = AtomicU64::new(5000);
	let mtimecmp = AtomicU64::new(0x1234_5678_9abc_def0);
	let msip = AtomicU8::new(0);
	let irq = clint_10mhz(&mtime, &mtimecmp, &msip);

	assert_eq!(
		try_handle_clint_concurrent(
			irq.timer.base + 0x4000,
			false,
			0,
			4,
			&mut state,
			&irq
		),
		Some(0x9abc_def0),
		"低字读出第 0 至 31 位"
	);
	assert_eq!(
		try_handle_clint_concurrent(
			irq.timer.base + 0x4004,
			false,
			0,
			4,
			&mut state,
			&irq
		),
		Some(0x1234_5678),
		"高字读出第 32 至 63 位"
	);
	assert_eq!(
		try_handle_clint_concurrent(
			irq.timer.base + 0x4002,
			false,
			0,
			2,
			&mut state,
			&irq
		),
		Some(0x9abc),
		"偏移 2 起读出 2 字节"
	);
}

/// 经 CLINT MMIO 写 MSIP: 置位目标电平与边沿并通过待处理槽位通知目标;
/// 写 0 清除电平、槽位与目标 hart 的 mip.MSIP.
#[test]
fn clint_mmio_msip_write_and_clear_update_pending_and_mip() {
	let slots: Vec<AtomicU64> = (0..2 * MSIP_PENDING_STRIDE)
		.map(|_| AtomicU64::new(0))
		.collect();
	let msip: Vec<AtomicU8> = (0..2).map(|_| AtomicU8::new(0)).collect();
	let mtime = AtomicU64::new(0);
	let mtimecmp: Vec<AtomicU64> = (0..2).map(|_| AtomicU64::new(0)).collect();
	let states: Vec<HartState> = (0..2)
		.map(|hid| {
			let mut state: HartState = unsafe { std::mem::zeroed() };
			state.mhartid = hid;
			state
		})
		.collect();
	let irq = IrqCtx {
		timer: crate::interrupt::TimerCtx {
			base: 0x200_0000,
			mtime: &mtime as *const AtomicU64,
			mtime_frac: std::ptr::null(),
			mtimecmp: mtimecmp.as_ptr(),
			timebase_hz: 0,
		},
		harts: crate::interrupt::HartTable {
			msip: msip.as_ptr(),
			harts_num: 2,
			msip_pending: Cell::new(slots.as_ptr()),
			hart_threads: Cell::new(std::ptr::null()),
			hart_states: Cell::new(states.as_ptr()),
		},
	};
	let mut dummy: HartState = unsafe { std::mem::zeroed() };

	assert_eq!(
		try_handle_clint_concurrent(0x200_0004, true, 1, 4, &mut dummy, &irq),
		Some(0)
	);
	let raw = msip[1].load(Ordering::Acquire);
	assert_eq!(raw & 1, 1, "写 MSIP 应置位目标电平");
	assert_eq!(raw >> 1, 1, "电平由 0 变 1 应记录一次边沿");
	let slot = irq.msip_pending_slot(1);
	assert_eq!(
		unsafe { &*slot }.load(Ordering::Acquire) & (1 << 3),
		1 << 3,
		"跨 hart 写 MSIP 应置位目标的待处理槽位"
	);
	let mut target: HartState = unsafe { std::mem::zeroed() };
	target.mhartid = 1;
	sync_msip(&mut target, &irq);
	assert_eq!(
		target.mip.load(Ordering::Acquire) & (1 << 3),
		1 << 3,
		"目标同步后应置位 mip.MSIP"
	);

	states[1].mip.fetch_or(1 << 3, Ordering::AcqRel);
	assert_eq!(
		try_handle_clint_concurrent(0x200_0004, true, 0, 4, &mut dummy, &irq),
		Some(0)
	);
	assert_eq!(
		msip[1].load(Ordering::Acquire) & 1,
		0,
		"写 0 应清除目标电平"
	);
	assert_eq!(
		unsafe { &*slot }.load(Ordering::Acquire) & (1 << 3),
		0,
		"写 0 应清除待处理槽位"
	);
	assert_eq!(
		states[1].mip.load(Ordering::Acquire) & (1 << 3),
		0,
		"写 0 应清除目标 hart 的 mip.MSIP"
	);
}
