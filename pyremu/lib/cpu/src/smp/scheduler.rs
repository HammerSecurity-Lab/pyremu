//! 看门狗与系统时钟线程: 运行超时、停止请求与定时器到期唤醒.

use std::sync::atomic::Ordering;

use crate::consts::exit_reason;
use crate::interrupt::clock::deliver_due_timers;
use crate::peripheral::bus::BusCtx;
use crate::interrupt::IrqCtx;
use crate::utils::tick::monotonic_ns;

use super::state::{ModuleState, StopInfo};
use super::wake::write_wake_fd;

/// 唤醒所有已注册的 hart 线程.
///
/// WFI 在各自的 eventfd 上阻塞, 其余等待以线程 park 实现; 两种方式同时使用,
/// 多余的唤醒只引起一次中断重查.
pub(super) fn unpark_all_harts(irq: &IrqCtx) {
	let ptr = irq.harts.hart_threads.get();
	if ptr.is_null() {
		return;
	}
	// 安全前提: ``hart_threads`` 由 ``run_harts`` 在线程全部创建后写入,
	// 并在 ``join`` 之前保持有效; 本函数只在 ``run_harts`` 的生命周期内调用.
	let slice =
		unsafe { std::slice::from_raw_parts(ptr, irq.harts.harts_num as usize) };
	for (hid, t) in slice.iter().enumerate() {
		write_wake_fd(hid);
		t.unpark();
	}
}

/// 系统时钟线程: 独占虚拟时钟推进与定时器中断触发.
///
/// 维护 mtime、全部 hart 的 mtimecmp/stimecmp 与最近截止时刻; 到达截止时
/// 置位 MTIP/STIP 并唤醒对应 hart. 定时器比较值写入与停止请求经
/// ``kick_clock`` 唤醒本线程重新计算.
pub(super) fn clock_loop(
	module: &ModuleState,
	irq: &IrqCtx,
	stop_flag: *const u8,
) {
	// 未停机的 hart 全部处于 WFI 时没有指令推进时钟, 由本线程按宿主已流逝时间
	// 推进 mtime. 有 hart 运行时 mtime 只由指令条数推进, 该基值置空以避免重复
	// 计入同一段时间.
	let mut idle_base: Option<std::time::Instant> = None;
	loop {
		let now_wall = std::time::Instant::now();
		if let Some(base) = idle_base.take() {
			// 空闲区间在 hart 恢复运行、本线程再次被唤醒或本轮结束时计入.
			let ticks = now_wall.duration_since(base).as_nanos() as u64
				* irq.timer.timebase_hz
				/ crate::interrupt::clock::NS_PER_SEC;
			if ticks != 0 {
				unsafe { &*irq.timer.mtime }.fetch_add(ticks, Ordering::Relaxed);
			}
		}
		let internal_stop = module.stop_flag.load(Ordering::Acquire);
		let external_stop = !stop_flag.is_null() && unsafe { *stop_flag != 0 };
		if internal_stop
			|| external_stop
			|| module.exited_harts.load(Ordering::Acquire) >= irq.harts.harts_num
		{
			return;
		}
		idle_base = if module.all_in_wfi() {
			Some(now_wall)
		} else {
			None
		};
		let next = deliver_due_timers(irq);
		match next {
			Some(d) => std::thread::park_timeout(d),
			None => std::thread::park(),
		}
	}
}

/// 软件看门狗线程
///
/// 负责运行超时与停止请求: 越过 ``timeout_ns`` 时以 TIMEOUT 结束本轮; 停止
/// 请求与接收通知经 ``kick`` 唤醒, 本线程不进行周期性轮询.
///
/// mtime 由 ``advance_clock_source`` 按指令条数推进; 未停机的 hart 全部处于
/// WFI 时由 ``clock_loop`` 按宿主已流逝时间推进. ``wfi_check_all_idle`` 在全部
/// hart 空闲且没有已装定的截止时刻时以 WFI_WAIT 结束本轮, 交回 Python 侧等待.
pub(super) fn watchdog_loop(
	module: &ModuleState,
	irq: &IrqCtx,
	stop_flag: *const u8,
	bus: &BusCtx,
	timeout_ns: u64,
) {
	loop {
		// 1. 时钟源超时, 即终止条件: 越过 timeout_ns 时以 TIMEOUT 原因停止.
		// 以本批开始执行的时刻为基准, 等待执行锁的时间不计入超时.
		let elapsed_ns =
			monotonic_ns().saturating_sub(module.start_ns.load(Ordering::Acquire));
		if timeout_ns != 0 && elapsed_ns >= timeout_ns {
			module.request_stop(StopInfo {
				reason: exit_reason::TIMEOUT,
				..StopInfo::empty()
			});
			unpark_all_harts(irq);
			return;
		}

		// 2. 停止与 RX 检查: 有信号则唤醒全部 WFI hart, 使其自行退出.
		let internal_stop = module.stop_flag.load(Ordering::Acquire);
		let external_stop = !stop_flag.is_null() && unsafe { *stop_flag != 0 };
		let rx_ready = bus.has_pending_event();
		if internal_stop || external_stop || rx_ready {
			unpark_all_harts(irq);
		}
		if internal_stop || external_stop {
			return;
		}

		// 3. 等待停止、接收通知或运行超时; 唤醒来自设备线程的 kick.
		let timeout_wait = if timeout_ns == 0 {
			None
		} else {
			Some(std::time::Duration::from_nanos(
				timeout_ns.saturating_sub(elapsed_ns),
			))
		};
		match timeout_wait {
			Some(d) => std::thread::park_timeout(d),
			None => std::thread::park(),
		}
	}
}
