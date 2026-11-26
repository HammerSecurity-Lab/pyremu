//! 每个 hart 分配一个线程的并发执行引擎.
//!
//! ``run_parallel`` 是 FFI 入口, Python 侧得到链接库的调用执行能力.

use std::sync::Mutex;

/// 同一进程内只允许一轮加速执行使用全局线程表与时钟线程.
pub(crate) static RUN_LOCK: Mutex<()> = Mutex::new(());

/// 常驻工作线程池; hart 数变化时重建.
static POOL: Mutex<Option<Pool>> = Mutex::new(None);

mod pool;
mod scheduler;

#[cfg(test)]
mod tests;

use std::sync::{
	atomic::{AtomicU64, Ordering},
	Arc,
};

use pool::{Batch, Pool};

use crate::ffi::{
	FfiBpCtx, FfiClintCtx, FfiDevicesCtx, FfiExtIrqCtx, FfiHartCtx, FfiInterruptCtx,
	FfiMemCtx, FfiPlicCtx, FfiTlbCtx, FfiUartCtx, FfiVirtIoCtx, InstrToBeExec,
	EMPTY_UART,
};
use crate::shared::{
	ConcurrentClintCtx, ModuleState, SharedDevCtx, SharedMemCtx, SharedPmpCtx,
};
use crate::state::{exit_reason, HartState};

//  FFI 入口辅助函数

#[inline]
unsafe fn init_instr_group(instr_group: *mut InstrToBeExec) {
	(*instr_group).total_instrs = 0;
	(*instr_group).exit_reason = exit_reason::NORMAL;
	(*instr_group).exit_hart_id = 0;
	(*instr_group).exit_pc = 0;
	(*instr_group).exit_instr = 0;
	(*instr_group).trap_cause = 0;
	(*instr_group).trap_tval = 0;
	(*instr_group).trap_is_interrupt = 0;
	(*instr_group).trap_delegated = 0;
}

#[inline]
unsafe fn count_active(states: *mut HartState, harts_num: u32) -> u32 {
	let mut count: u32 = 0;
	for hid in 0..harts_num {
		if (*states.add(hid as usize)).halted == 0 {
			count += 1;
		}
	}
	count
}

#[inline]
unsafe fn build_bps(bp: *const FfiBpCtx) -> &'static [u64] {
	if bp.is_null() {
		return &[];
	}
	let bp = &*bp;
	if bp.count == 0 || bp.addrs.is_null() {
		return &[];
	}
	std::slice::from_raw_parts(bp.addrs, bp.count as usize)
}

/// 由常驻线程池执行本轮; hart 数变化时重建线程池, 等待全部线程返回.
unsafe fn run_harts(
	states: *mut HartState,
	harts_num: u32,
	stop_flag: *const u8,
	ext_irq: *mut FfiExtIrqCtx,
	shared_mem: SharedMemCtx,
	shared_pmp: SharedPmpCtx,
	shared_dev: SharedDevCtx,
	cc_clint: &ConcurrentClintCtx,
	uart_ffi: *const FfiUartCtx,
	module: &Arc<ModuleState>,
	breakpoints: &'static [u64],
	timeout_ns: u64,
) {
	let _run_guard = RUN_LOCK.lock().unwrap();
	// 本批的 PLIC 状态由 Python 重新编组, 各 hart 线程沿用上一批的仲裁缓存
	// 会读到旧结果.
	crate::peripheral::plic::invalidate_irq_cache();

	let uart_ref: &'static FfiUartCtx = if uart_ffi.is_null() {
		&EMPTY_UART
	} else {
		std::mem::transmute(&*uart_ffi)
	};
	let clint_ptr: &'static ConcurrentClintCtx = std::mem::transmute(cc_clint);

	let mut pool = POOL.lock().unwrap();
	let pool = pool.get_or_insert_with(|| Pool::new(harts_num));
	pool.ensure_capacity(harts_num);
	cc_clint.hart_threads.set(pool.hart_threads.as_ptr());
	pool.run(Batch {
		harts_num,
		states,
		stop_flag,
		ext_irq,
		uart: uart_ref,
		clint: clint_ptr,
		mem: shared_mem,
		pmp: shared_pmp,
		dev: shared_dev,
		module: Arc::clone(module),
		breakpoints,
		timeout_ns,
		uart_rx_notify: uart_ref.rx_notify as *const u8,
	});
}

#[inline]
unsafe fn collect_stop(module: &ModuleState, instr_group: *mut InstrToBeExec) {
	if let Ok(guard) = module.stop_info.lock() {
		(*instr_group).exit_reason = guard.reason;
		(*instr_group).exit_hart_id = guard.hart_id;
		(*instr_group).exit_pc = guard.pc;
		(*instr_group).exit_instr = guard.instr;
		(*instr_group).trap_cause = guard.trap_cause;
		(*instr_group).trap_tval = guard.trap_tval;
		(*instr_group).trap_is_interrupt = guard.trap_is_interrupt;
		(*instr_group).trap_delegated = guard.trap_delegated;
	}
}

#[inline]
unsafe fn sum_instrs(
	states: *mut HartState,
	harts_num: u32,
	instr_group: *mut InstrToBeExec,
) {
	let mut total: u64 = 0;
	for hid in 0..harts_num {
		total = total.wrapping_add((*states.add(hid as usize)).total_instrs);
	}
	(*instr_group).total_instrs = total;
}

/// 把本轮结束时的刷新计数写回调用方持有的两处存放位置.
///
/// 两处指针必须同时给出: 只给出其中之一时, 本轮执行循环的刷新计数从 0 起算,
/// 写回会把调用方持有的取值改小, 故一律不写回.
#[inline]
unsafe fn writeback_tlb_flush_cnt(
	flush_cnt_ptr: *mut u64,
	flush_cnt_per_hart_ptr: *mut u64,
	module: &ModuleState,
	harts_num: u32,
) {
	if flush_cnt_ptr.is_null() || flush_cnt_per_hart_ptr.is_null() {
		return;
	}
	*flush_cnt_ptr = module.tlb_flush_cnt.load(Ordering::Relaxed);
	for i in 0..harts_num as usize {
		*flush_cnt_per_hart_ptr.add(i) =
			module.tlb_flush_cnt_per_hart[i].load(Ordering::Relaxed);
	}
}

#[inline]
unsafe fn writeback_mtime(clint_raw: &FfiClintCtx, cc_clint: &ConcurrentClintCtx) {
	*clint_raw.mtime = (*cc_clint.mtime).load(Ordering::SeqCst);
}

#[no_mangle]
#[allow(dead_code)]
pub unsafe extern "C" fn run_parallel(
	hart: *const FfiHartCtx,
	mem_ctx: *const FfiMemCtx,
	intr_ctx: *const FfiInterruptCtx,
	dev_ctx: *const FfiDevicesCtx,
	bp: *const FfiBpCtx,
	tlb: *mut FfiTlbCtx,
) {
	// 1. 解包 FFI 结构体
	let hart = unsafe { &*hart };
	let mem_ctx = unsafe { &*mem_ctx };
	let intr_ctx = unsafe { &*intr_ctx };
	let dev_ctx = unsafe { &*dev_ctx };
	let states = hart.states;
	let harts_num = hart.harts_num;

	// 2. 把 instr_group 清零并构造上下文
	let (mem, pmp_raw, clint_raw, dev_raw, cc_clint, active) = unsafe {
		init_instr_group(hart.instr_group);
		(
			&*mem_ctx.mem,
			&*mem_ctx.pmp,
			&*intr_ctx.clint,
			&*dev_ctx.dev,
			ConcurrentClintCtx::from_ffi(&*intr_ctx.clint, harts_num),
			count_active(states, harts_num),
		)
	};
	// 无条件设置 stimecmp (SSTC).
	cc_clint.hart_states.set(states as *const HartState);

	// 3. 模块状态, 其中 TLB 刷新计数跨调用保留, 见 FfiTlbCtx
	let flush_cnt_ptr = if tlb.is_null() {
		std::ptr::null_mut()
	} else {
		unsafe { (*tlb).flush_cnt }
	};
	let flush_cnt_per_hart_ptr = if tlb.is_null() {
		std::ptr::null_mut()
	} else {
		unsafe { (*tlb).flush_cnt_per_hart }
	};
	// 起算. 从 0 起算时, 只要调用方一侧的刷新次数不为 0, 每个 hart 在每轮的第一条
	// 指令处都会判定为陈旧, 引擎内的翻译在每轮边界全部作废.
	let is_flush_cnt_persistent =
		!flush_cnt_ptr.is_null() && !flush_cnt_per_hart_ptr.is_null();
	let init_flush_cnt = if is_flush_cnt_persistent {
		unsafe { *flush_cnt_ptr }
	} else {
		0
	};
	let init_flush_cnt_per_hart: Box<[u64]> = if is_flush_cnt_persistent {
		(0..harts_num as usize)
			.map(|hid| unsafe { *flush_cnt_per_hart_ptr.add(hid) })
			.collect()
	} else {
		vec![0u64; harts_num as usize].into_boxed_slice()
	};
	let instr_ref_num: Box<[u64]> = (0..harts_num)
		.map(|hid| unsafe { (*states.add(hid as usize)).total_instrs })
		.collect();
	let module = Arc::new(ModuleState::new(
		harts_num,
		active,
		init_flush_cnt,
		init_flush_cnt_per_hart,
		is_flush_cnt_persistent,
		unsafe { *clint_raw.mtime },
		instr_ref_num,
	));
	cc_clint.msip_pending.set(module.msip_pending.as_ptr());

	let timeout_ns = if dev_ctx.watchdog.is_null() {
		0
	} else {
		unsafe { (*dev_ctx.watchdog).timeout_ns }
	};

	// 4. 构造共享上下文
	let virtio_raw: *mut FfiVirtIoCtx = if dev_ctx.virtio.is_null() {
		std::ptr::null_mut()
	} else {
		dev_ctx.virtio as *mut FfiVirtIoCtx
	};
	let shared_mem = SharedMemCtx {
		ram: mem.ram,
		ram_size: mem.ram_size,
		ram_base: mem.ram_base,
		shadow_base: mem.shadow_base,
		shadow_size: mem.shadow_size,
		lr_reserved: module.lr_reserved.as_ptr() as *mut AtomicU64,
	};
	let shared_pmp = SharedPmpCtx {
		cfg: pmp_raw.cfg,
		addr: pmp_raw.addr,
		num: pmp_raw.num,
	};
	let plic_raw: *mut FfiPlicCtx = if intr_ctx.plic.is_null() {
		std::ptr::null_mut()
	} else {
		intr_ctx.plic as *mut FfiPlicCtx
	};
	let shared_dev = SharedDevCtx {
		virtio_base: if virtio_raw.is_null() {
			0
		} else {
			unsafe { (*virtio_raw).base }
		},
		virtio_raw,
		plic: plic_raw,
		aplic_base: dev_ctx.aplic_base,
		aplic_eoi: dev_ctx.aplic_eoi,
		aplic_num: dev_ctx.aplic_num,
		addrs: dev_raw.addrs,
		num: dev_raw.num,
	};

	unsafe {
		// 5. 创建并等待 hart 线程
		run_harts(
			states,
			harts_num,
			hart.stop_flag,
			hart.ext_irq,
			shared_mem,
			shared_pmp,
			shared_dev,
			&cc_clint,
			dev_ctx.uart,
			&module,
			build_bps(bp),
			timeout_ns,
		);
		// 6. 在同一个 unsafe 块中收集结果
		collect_stop(&module, hart.instr_group);
		sum_instrs(states, harts_num, hart.instr_group);
		writeback_tlb_flush_cnt(
			flush_cnt_ptr,
			flush_cnt_per_hart_ptr,
			&module,
			harts_num,
		);
		writeback_mtime(clint_raw, &cc_clint);
	}
}

/// 唤醒本轮全部 hart 与看门狗线程. 供 Python 在设备中断注入后调用.
#[no_mangle]
pub extern "C" fn native_kick_harts() {
	// 设备线程先写 pending 与 level 再调用本函数, 此时各 hart 的仲裁缓存
	// 已经过期.
	crate::peripheral::plic::invalidate_irq_cache();
	crate::shared::kick_all();
}
