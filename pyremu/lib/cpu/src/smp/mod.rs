//! 每个 hart 分配一个线程的并发执行引擎.
//!
//! ``run_parallel`` 是 FFI 入口, Python 侧得到链接库的调用执行能力.

use std::sync::Mutex;

/// 同一进程内只允许一轮加速执行使用全局线程表与时钟线程.
pub(crate) static RUN_LOCK: Mutex<()> = Mutex::new(());

/// 常驻工作线程池; hart 数变化时重建.
static POOL: Mutex<Option<Pool>> = Mutex::new(None);

pub(crate) mod pool;
mod scheduler;

use std::sync::{
	atomic::{AtomicU64, Ordering},
	Arc,
};

use pool::{Batch, Pool};

use crate::consts::exit_reason;
use crate::ffi::{
	DevMMIOAddrInfo, FfiBpCtx, FfiClintCtx, FfiDevicesCtx, FfiExtIrqCtx, FfiHartCtx,
	FfiInterruptCtx, FfiMemCtx, FfiPmpCtx, FfiTlbCtx, FfiWatchdogCtx,
	InstrToBeExec, MemCtx, FFI_DEV_KIND_WATCHDOG,
};
#[cfg(feature = "trace")]
use crate::hook::HookCtx;
use crate::debug::build_breakpoints;
use crate::interrupt::plic::invalidate_irq_cache;
use crate::interrupt::IrqCtx;
use crate::mem::pmp::bump_pmp_generation;

pub(crate) use self::context::{SharedDevCtx, SharedMemCtx, SharedPmpCtx};
pub(crate) use self::state::{ModuleState, StopInfo};

mod context;
mod state;
pub(crate) mod wake;
use crate::state::HartState;

/// 一个 hart 工作线程在本轮执行中的输入.
pub(crate) struct HartRun<'a> {
	pub hart_id: u8,
	pub mem: SharedMemCtx,
	pub pmp: SharedPmpCtx,
	pub dev: SharedDevCtx,
	pub irq: &'a IrqCtx,
	pub module: &'a ModuleState,
	pub breakpoints: &'a [u64],
	pub stop_flag: *const u8,
	pub ext_irq: *mut FfiExtIrqCtx,
}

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
		if (*states.add(hid as usize)).exec.halted == 0 {
			count += 1;
		}
	}
	count
}


/// 由常驻线程池执行本轮; hart 数变化时重建线程池, 等待全部线程返回.
pub(crate) unsafe fn run_harts(batch: Batch) {
	let _run_guard = RUN_LOCK.lock().unwrap();
	// 本批的 PLIC 状态由 Python 重新编组, 各 hart 线程沿用上一批的仲裁缓存
	// 会读到旧结果.
	invalidate_irq_cache();

	let harts_num = batch.harts_num;
	batch.module.mark_started();
	let mut pool = POOL.lock().unwrap();
	let pool = pool.get_or_insert_with(|| Pool::new(harts_num));
	pool.ensure_capacity(harts_num);
	// 安全前提: 批次内的中断上下文在本轮存续期间有效.
	unsafe { &*batch.irq }
		.harts
		.hart_threads
		.set(pool.hart_threads.as_ptr());
	pool.run(batch);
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
unsafe fn writeback_mtime(clint_raw: &FfiClintCtx, irq_ctx: &IrqCtx) {
	*clint_raw.mtime = (*irq_ctx.timer.mtime).load(Ordering::SeqCst);
}

/// 本轮加速执行的宿主侧超时时间; 未登记看门狗设备时返回 0.
///
/// 看门狗不占用 MMIO, 只携带超时时间, 故按登记表中的类别取它的上下文.
unsafe fn device_timeout_ns(dev_ctx: &FfiDevicesCtx) -> u64 {
	if dev_ctx.devices.is_null() {
		return 0;
	}
	for i in 0..dev_ctx.num as usize {
		let entry = unsafe { &*dev_ctx.devices.add(i) };
		if entry.kind == FFI_DEV_KIND_WATCHDOG && !entry.ctx.is_null() {
			let watchdog = entry.ctx as *const FfiWatchdogCtx;
			return unsafe { (*watchdog).timeout_ns };
		}
	}
	0
}

unsafe fn tlb_flush_ptrs(tlb: *mut FfiTlbCtx) -> (*mut u64, *mut u64) {
	if tlb.is_null() {
		return (std::ptr::null_mut(), std::ptr::null_mut());
	}
	unsafe { ((*tlb).flush_cnt, (*tlb).flush_cnt_per_hart) }
}

/// 读取调用方持有的 TLB 刷新计数, 返回持久化标志、当前计数与每 hart 计数.
unsafe fn init_tlb_flush(
	flush_cnt_ptr: *mut u64,
	flush_cnt_per_hart_ptr: *mut u64,
	harts_num: u32,
) -> (bool, u64, Box<[u64]>) {
	// 起算. 从 0 起算时, 只要调用方一侧的刷新次数不为 0, 每个 hart 在每轮的第一条
	// 指令处都会判定为陈旧, 引擎内的翻译在每轮边界全部作废.
	let is_persistent =
		!flush_cnt_ptr.is_null() && !flush_cnt_per_hart_ptr.is_null();
	let init_cnt = if is_persistent {
		unsafe { *flush_cnt_ptr }
	} else {
		0
	};
	let init_per_hart: Box<[u64]> = if is_persistent {
		(0..harts_num as usize)
			.map(|hid| unsafe { *flush_cnt_per_hart_ptr.add(hid) })
			.collect()
	} else {
		vec![0u64; harts_num as usize].into_boxed_slice()
	};
	(is_persistent, init_cnt, init_per_hart)
}

/// 构造本轮模块状态, 返回模块与调用方持有的 TLB 刷新计数指针.
unsafe fn create_module(
	_hart: &FfiHartCtx,
	states: *mut HartState,
	harts_num: u32,
	active: u32,
	irq_ctx: &IrqCtx,
	clint_raw: &FfiClintCtx,
	tlb: *mut FfiTlbCtx,
) -> (Arc<ModuleState>, *mut u64, *mut u64) {
	let (flush_cnt_ptr, flush_cnt_per_hart_ptr) =
		unsafe { tlb_flush_ptrs(tlb) };
	let (is_persistent, init_cnt, init_per_hart) = unsafe {
		init_tlb_flush(flush_cnt_ptr, flush_cnt_per_hart_ptr, harts_num)
	};
	let instr_ref_num: Box<[u64]> = (0..harts_num)
		.map(|hid| unsafe { (*states.add(hid as usize)).total_instrs })
		.collect();
	let module = ModuleState::new(
		harts_num,
		active,
		init_cnt,
		init_per_hart,
		is_persistent,
		unsafe { *clint_raw.mtime },
		instr_ref_num,
	);
	#[cfg(feature = "trace")]
	let module = {
		let mut module = module;
		if !_hart.hook.is_null() {
			module.set_hook(unsafe { HookCtx::from_ffi(_hart.hook) });
		}
		module
	};
	let module = Arc::new(module);
	irq_ctx
		.harts
		.msip_pending
		.set(module.msip_pending.as_ptr());
	(module, flush_cnt_ptr, flush_cnt_per_hart_ptr)
}

/// 构造本轮可跨线程传递的共享内存、PMP 与设备上下文.
fn build_shared_contexts(
	mem: &MemCtx,
	pmp: &FfiPmpCtx,
	dev_ctx: &FfiDevicesCtx,
	dev_raw: &DevMMIOAddrInfo,
	module: &ModuleState,
) -> (SharedMemCtx, SharedPmpCtx, SharedDevCtx) {
	let shared_mem = SharedMemCtx {
		ram: mem.ram,
		ram_size: mem.ram_size,
		ram_base: mem.ram_base,
		shadow_base: mem.shadow_base,
		shadow_size: mem.shadow_size,
		lr_reserved: module.lr_reserved.as_ptr() as *mut AtomicU64,
	};
	let shared_pmp = SharedPmpCtx {
		cfg: pmp.cfg,
		addr: pmp.addr,
		num: pmp.num,
	};
	let shared_dev = SharedDevCtx {
		devices: dev_ctx.devices,
		dev_num: dev_ctx.num,
		addrs: dev_raw.addrs,
		addrs_num: dev_raw.num,
	};
	(shared_mem, shared_pmp, shared_dev)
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
	// Python 侧可能在两轮之间改写 PMP 条目, 本轮开始使解码缓存失效.
	bump_pmp_generation();

	// 2. 把 instr_group 清零并构造上下文
	let (mem, pmp_raw, clint_raw, dev_raw, irq_ctx, active) = unsafe {
		init_instr_group(hart.instr_group);
		(
			&*mem_ctx.mem,
			&*mem_ctx.pmp,
			&*intr_ctx.clint,
			&*dev_ctx.dev,
			IrqCtx::from_ffi(&*intr_ctx.clint, harts_num),
			count_active(states, harts_num),
		)
	};
	// 无条件设置 stimecmp (SSTC).
	irq_ctx.harts.hart_states.set(states as *const HartState);

	// 3. 构造模块状态并登记 msip_pending.
	let (module, flush_cnt_ptr, flush_cnt_per_hart_ptr) = unsafe {
		create_module(
			hart, states, harts_num, active, &irq_ctx, clint_raw, tlb,
		)
	};
	let timeout_ns = unsafe { device_timeout_ns(dev_ctx) };

	// 4. 构造共享上下文并创建 hart 线程.
	let (shared_mem, shared_pmp, shared_dev) =
		build_shared_contexts(mem, pmp_raw, dev_ctx, dev_raw, &module);
	unsafe {
		run_harts(Batch {
			harts_num,
			states,
			stop_flag: hart.stop_flag,
			ext_irq: hart.ext_irq,
			irq: &irq_ctx,
			mem: shared_mem,
			pmp: shared_pmp,
			dev: shared_dev,
			module: Arc::clone(&module),
			breakpoints: build_breakpoints(bp),
			timeout_ns,
		});
		// 5. 在同一个 unsafe 块中收集结果.
		collect_stop(&module, hart.instr_group);
		sum_instrs(states, harts_num, hart.instr_group);
		writeback_tlb_flush_cnt(
			flush_cnt_ptr,
			flush_cnt_per_hart_ptr,
			&module,
			harts_num,
		);
		writeback_mtime(clint_raw, &irq_ctx);
	}
}

/// 唤醒本轮全部 hart 与看门狗线程. 供 Python 在设备中断注入后调用.
#[no_mangle]
pub extern "C" fn native_kick_harts() {
	// 设备线程先写 pending 与 level 再调用本函数, 此时各 hart 的仲裁缓存
	// 已经过期.
	invalidate_irq_cache();
	wake::kick_all();
}
