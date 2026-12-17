//! 用户线程运行时: 线程表、clone / exit、时间片轮转调度, 以及线程类系统调用。
//!
//! futex 语义在独立的 futex.rs; 两者经本模块暴露的「阻塞队列原语」配合:
//!   - futex WAIT   阻塞当前线程: thread::block_current(wait_addr)
//!   - futex WAKE   唤醒等待者:   thread::wake_blocked(addr, nr)
//!   - futex REQUEUE 迁移等待者:  thread::requeue_blocked(...)
//!
//! 调度模型
//! - 线程表是 BSS 中的定长数组, 槽下标即内部
//!   thread_id, 0 为启动主线程。对用户可见的线程标识 = 槽下标 + 1, 恒非零:
//!   musl 以 __thread_list_lock 是否等于自身 tid 判定可重入锁持有者, 而该锁
//!   初值为 0, 故对外线程标识绝不能是 0。
//! - 每个线程有独立的 S-mode 内核栈, 栈顶下方 264 字节即汇编 SAVE_CONTEXT
//!   保存的陷态栈帧 (crate::trap::frame::TrapGprs)。线程切出后寄存器与用户 sp 留在
//!   自身帧; sepc/sstatus 记入控制块, 切入时经 activate 写回 CSR 后 sret。
//! - 切换统一经 trap_dispatch 的返回值驱动: 返回 0 不切换; 非 0 为目标线程
//!   帧基址, entry.s 据此 `mv sp, a0` 换栈后走统一恢复路径。
//!   决策函数只改状态并把目标登记进调度状态, trap.rs 在各自分支末尾调用
//!   finalize_switch 完成「记录当前线程恢复现场 + 激活目标线程」。
//!
//! 覆盖
//!   - clone / gettid / sched_yield / set_tid_address / exit(93)
//!   - 阻塞/唤醒/迁移原语
//!   - STIP 时间片轮转
//!   - 线程类系统调用粘合, 只做寄存器参数到上述原语的搬运

#![allow(dead_code)]

use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::constants::ENCLAVE_SUSPEND_IDLE;
use crate::csr;
use crate::ecall_aux;
use crate::mem;
use crate::syscall::concurrency::{futex, proc, timer};
use crate::syscall::types::Timespec;
use crate::syscall::{EAGAIN, EFAULT, EINVAL, ENOMEM};
use crate::trap::frame::{A0, SP, TP, TrapGprs};

/// 汇编 SAVE_CONTEXT 的陷态栈帧大小, 264 字节。
pub const TRAP_FRAME_SIZE: u64 = 264;

/// 每个新建线程的 S-mode 内核栈大小 (16 KiB)。
pub const THREAD_KSTACK_SIZE: u64 = 0x4000;

/// 线程表容量 (含主线程)。
pub const NUM_THREADS: usize = 32;

/// nanosleep 的阻塞地址。该地址不与任何唤醒原语的等待地址相同, 故睡眠中的线程只由
/// 自身的等待定时器经 [wake_thread] 唤醒, 不被别处的唤醒波及。
const SLEEP_WAIT_ADDR: u64 = 0x7fff_3000_0000;

// clone 标志位 (Linux 通用定义子集, include/uapi/linux/sched.h)。
const CLONE_VM: u64 = 0x0000_0100;
const CLONE_THREAD: u64 = 0x0001_0000;
const CLONE_SETTLS: u64 = 0x0008_0000;
const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
const CLONE_CHILD_SETTID: u64 = 0x0100_0000;

/// 线程状态机。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ThreadState {
	/// 槽位空闲, 可被 clone 复用。
	Free,
	/// 已就绪, 等待被调度。
	Runnable,
	/// 正在内核中执行。
	Running,
	/// 阻塞于等待地址, 由唤醒原语转为 Runnable。
	Blocked,
}

/// 线程本次进入 S 模式时的恢复点。
///
/// 每次陷阱来自 U 模式时记录一次。记录供模块故障反馈使用: 模块
/// 在运行中出错时, 出错点位于 S 模式之内, 该次陷阱的现场只有出错指令地址, 而被放弃的
/// 系统调用是哪一个、返回值应写到哪里, 只能由进入 S 模式的那次陷阱给出。
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TrapResume {
	/// 尚未记录: 当前执行流不来自 U 模式。
	None,
	/// U 模式的 ecall: 恢复点为 ecall 的下一条指令, 被放弃的调用可经 a0 交回失败结果。
	Ecall {
		/// ecall 的下一条指令地址。
		next: u64,
	},
	/// U 模式被中断: 恢复点为被中断的指令地址。没有可交回结果的位置, a0 保持原值。
	Interrupted {
		/// 被中断的指令地址。
		pc: u64,
	},
}

/// 浮点寄存器个数。
pub const NUM_FPR: usize = 32;

/// 线程的浮点现场。
///
/// 保存区与 fpu_hw.S 的 fp_save 与 fp_restore 对应: 32 个 FPR 在前, fcsr 在后,
/// 合计 264 字节。fcsr 含 fflags 与 frm。
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FpContext {
	/// f0 至 f31。
	pub fpr: [u64; NUM_FPR],
	/// 浮点控制与状态寄存器。
	pub fcsr: u64,
}

impl FpContext {
	/// 全部取零的浮点现场。
	pub const fn zero() -> Self {
		Self {
			fpr: [0; NUM_FPR],
			fcsr: 0,
		}
	}
}

/// 线程控制块。线程表槽下标即内部线程标识 thread_id, 0 为启动主线程。
#[derive(Clone, Copy)]
pub struct ThreadCtl {
	pub state: ThreadState,
	/// 所属进程的进程表槽下标
	pub proc: usize,
	/// 本线程 S-mode 内核栈顶 VA; 陷态栈帧基址 = kstack_top - TRAP_FRAME_SIZE。
	pub kstack_top: u64,
	/// 本线程切出时用户态下一条指令, 切入时写回 CSR sepc。
	pub sepc: u64,
	/// 本线程切出时的 sstatus, 切入时写回 CSR sstatus 供 sret 使用。
	pub sstatus: u64,
	/// 本线程的浮点现场, 线程切换时保存与恢复。
	pub fp_ctx: FpContext,
	/// 本线程进入 S 模式时的恢复点。
	pub trap_resume: TrapResume,
	/// 阻塞等待地址 (state == Blocked 时有效)。
	pub wait_addr: u64,
	/// 用户 TLS 控制块地址 (clone 的 tls 参数, 即 tp 寄存器的用户值)。
	pub thread_meta_info_addr: u64,
	/// 线程退出时需清零并唤醒的用户地址 (set_tid_address / CLONE_CHILD_CLEARTID)。
	pub clear_child_thread_id: u64,
}

impl ThreadCtl {
	pub const fn free() -> Self {
		Self {
			state: ThreadState::Free,
			proc: 0,
			kstack_top: 0,
			sepc: 0,
			sstatus: 0,
			fp_ctx: FpContext::zero(),
			trap_resume: TrapResume::None,
			wait_addr: 0,
			thread_meta_info_addr: 0,
			clear_child_thread_id: 0,
		}
	}
}

/// 待切换目标的空值。线程槽下标恒小于 [NUM_THREADS], 故取该值表示本次无切换。
const NO_TARGET: usize = usize::MAX;

/// 线程表。表本身不外露, 访问一律经本类型的方法。
///
/// 表以 [UnsafeCell] 承载: 对表的访问都发生在单 hart 的 S-mode 内核态, 系统调用与中断
/// 处理之间不重入 (SIE = 0), 表在其间不存在并发访问, 故把这一不变量的举证收在本类型内。
struct ThreadTable(UnsafeCell<[ThreadCtl; NUM_THREADS]>);

// SAFETY: 全表只在单 hart 的 S-mode 内核态被访问, 且各次访问之间不存在并发。
unsafe impl Sync for ThreadTable {}

impl ThreadTable {
	/// 读取线程 *thread_id* 的控制块。
	fn get(&self, thread_id: usize) -> ThreadCtl {
		unsafe { (*self.0.get())[thread_id] }
	}

	/// 写入线程 *thread_id* 的控制块。
	fn set(&self, thread_id: usize, ctl: ThreadCtl) {
		unsafe {
			(*self.0.get())[thread_id] = ctl;
		}
	}

	/// 就地改动线程 *thread_id* 的控制块, 返回 *f* 的结果。读改写的多项改动经此处一次
	/// 完成, 调用点不必先取出整个控制块再写回。
	fn with<R>(&self, thread_id: usize, f: impl FnOnce(&mut ThreadCtl) -> R) -> R {
		unsafe { f(&mut (*self.0.get())[thread_id]) }
	}

	/// 把全表复位为初始状态 (全部槽位空闲)。
	fn reset(&self) {
		unsafe {
			*self.0.get() = [ThreadCtl::free(); NUM_THREADS];
		}
	}
}

/// 线程表: BSS 零初始化后再以 init_main_thread 写入线程 0。
static THREADS: ThreadTable =
	ThreadTable(UnsafeCell::new([ThreadCtl::free(); NUM_THREADS]));

/// 调度状态: 当前线程标识、已登记的待切换目标、主线程内核栈顶与本次系统调用的重启请求。
///
/// 四项都是单 hart 的 S-mode 内核态内的标量, 故以原子量承载: 读改写都是普通的方法调用,
/// 调用点无需 `unsafe`。
struct SchedState {
	/// 当前线程的槽下标。
	current: AtomicUsize,
	/// 已登记的待切换目标槽下标; [`NO_TARGET`] 表示本次无切换。
	pending_target: AtomicUsize,
	/// 启动阶段分配的主线程内核栈顶, 由 rust_main_before_mmu 登记。
	boot_kstack_top: AtomicU64,
	/// 本次系统调用是否请求重启 (恢复点取 ecall 自身而非 ecall + 4)。
	///
	/// wait4 阻塞后被唤醒时需要重新扫描子进程, 而在切换回本线程之前无法重扫, 故只
	/// 能请求重启: 恢复点退回 ecall, a0 也不写回返回值, 由调用方在重新执行时重新
	/// 传入全部参数。
	is_restart_requested: AtomicBool,
}

impl SchedState {
	/// 当前线程的槽下标。
	fn current(&self) -> usize {
		self.current.load(Ordering::SeqCst)
	}

	/// 登记 *thread_id* 为当前线程。
	fn set_current(&self, thread_id: usize) {
		self.current.store(thread_id, Ordering::SeqCst);
	}

	/// 已登记的待切换目标; 本次无切换时为 None。
	fn pending_target(&self) -> Option<usize> {
		match self.pending_target.load(Ordering::SeqCst) {
			NO_TARGET => None,
			target => Some(target),
		}
	}

	/// 登记待切换目标。
	fn set_pending_target(&self, thread_id: usize) {
		self.pending_target.store(thread_id, Ordering::SeqCst);
	}

	/// 清除已登记的待切换目标。
	fn clear_pending_target(&self) {
		self.pending_target.store(NO_TARGET, Ordering::SeqCst);
	}

	/// 取走已登记的待切换目标, 并清除登记。
	fn take_pending_target(&self) -> Option<usize> {
		match self.pending_target.swap(NO_TARGET, Ordering::SeqCst) {
			NO_TARGET => None,
			target => Some(target),
		}
	}

	/// 主线程内核栈顶。
	fn boot_kstack_top(&self) -> u64 {
		self.boot_kstack_top.load(Ordering::SeqCst)
	}

	/// 登记主线程内核栈顶。
	fn set_boot_kstack_top(&self, kstack_top: u64) {
		self.boot_kstack_top.store(kstack_top, Ordering::SeqCst);
	}

	/// 是否请求了系统调用重启。
	fn restart_requested(&self) -> bool {
		self.is_restart_requested.load(Ordering::SeqCst)
	}

	/// 登记系统调用重启请求。
	fn set_restart_requested(&self, is_requested: bool) {
		self.is_restart_requested
			.store(is_requested, Ordering::SeqCst);
	}

	/// 取走系统调用重启请求: 返回值并清除登记。
	fn take_restart_requested(&self) -> bool {
		self.is_restart_requested.swap(false, Ordering::SeqCst)
	}
}

static SCHED: SchedState = SchedState {
	current: AtomicUsize::new(0),
	pending_target: AtomicUsize::new(NO_TARGET),
	boot_kstack_top: AtomicU64::new(0),
	is_restart_requested: AtomicBool::new(false),
};

//  登记与查询

/// 登记启动阶段已分配并在使用的主线程内核栈顶 VA。
pub fn note_boot_kstack_top(kstack_top: u64) {
	SCHED.set_boot_kstack_top(kstack_top);
}

/// 登记主线程并初始化调度状态。
///
/// 由 rust_main_after_mmu 在首次 sret 前调用一次。线程 0 的用户现场
/// 以参数显式传入, 不再从 CSR 回读: 该现场 CSR 必须在
/// 全部 ecall 之后才写入, 而本函数又必须在写入之前完成登记,
/// 两者顺序互斥, 故改由调用方传递。
pub fn init_main_thread(user_sepc: u64, user_sstatus: u64) {
	THREADS.set(
		0,
		ThreadCtl {
			state: ThreadState::Running,
			proc: 0,
			kstack_top: SCHED.boot_kstack_top(),
			sepc: user_sepc,
			sstatus: user_sstatus,
			fp_ctx: FpContext::zero(),
			trap_resume: TrapResume::None,
			wait_addr: 0,
			thread_meta_info_addr: 0,
			clear_child_thread_id: 0,
		},
	);
	SCHED.set_current(0);
	SCHED.clear_pending_target();
	SCHED.set_restart_requested(false);
}

/// 返回当前线程的内部标识。
pub fn current_thread_id() -> usize {
	SCHED.current()
}

/// 返回当前线程的对外线程标识。
pub fn gettid_handler() -> u64 {
	(SCHED.current() + 1) as u64
}

/// 返回某线程陷态栈帧基址。
pub fn frame_base(thread_id: usize) -> u64 {
	THREADS.get(thread_id).kstack_top - TRAP_FRAME_SIZE
}

/// 登记当前线程进入 S 模式时的恢复点。
///
/// 由陷阱入口在陷阱来自 U 模式时调用。S 模式内嵌套发生的陷阱不再次
/// 登记, 故 S 模式执行期间读到的值恒为进入 S 模式的那一次陷阱留下的恢复点。
pub fn note_trap_resume(resume: TrapResume) {
	let cur = SCHED.current();
	THREADS.with(cur, |ctl| {
		ctl.trap_resume = resume;
	});
}

/// 取当前线程进入 S 模式时的恢复点; 未登记时返回 [`TrapResume::None`]。
pub fn trap_resume() -> TrapResume {
	THREADS.get(SCHED.current()).trap_resume
}

/// 是否有已登记的待切换目标 (供 trap.rs 判定是否走切换路径)。
pub fn switch_pending() -> bool {
	SCHED.pending_target().is_some()
}

/// 自 1 起找第一个空闲槽位。
fn next_free_slot() -> Option<usize> {
	(1..NUM_THREADS).find(|s| THREADS.get(*s).state == ThreadState::Free)
}

/// 自 after 起按槽位顺序找下一个可运行线程 。
fn next_runnable(after: usize) -> Option<usize> {
	(1..NUM_THREADS)
		.map(|off| (after + off) % NUM_THREADS)
		.find(|s| THREADS.get(*s).state == ThreadState::Runnable)
}

/// 向用户地址写 32 位字。
fn store_user_u32(addr: u64, val: u32) {
	unsafe { ptr::write_volatile(addr as *mut u32, val) }
}

//  clone (220)

/// 创建共享地址空间线程。
///
///   a0 = flags,
///   a1 = stack,
///   a2 = ptid,
///   a3 = tls,
///   a4 = ctid.
/// 返回子线程对外标识; 失败返回{EAGAIN, ENOMEM, EINVAL}。
///
/// 子线程的首个用户现场为父帧拷贝后按 clone 语义改写:
/// - a0 = 0;
/// - CLONE_SETTLS 时 tp = tls;
/// - 用户 sp = stack : musl 已把 func/arg 存到该栈顶, 子线程自 [sp] 取用,
///   故子线程用户 sp 必须是传入的 stack, 而非父线程 sp。
pub fn clone_handler(
	gprs: &TrapGprs,
	flags: u64,
	stack: u64,
	ptid: u64,
	tls: u64,
	ctid: u64,
) -> u64 {
	// 未请求共享地址空间即为进程式 clone: 交由进程层复制地址空间。
	if proc::is_process_clone(flags) {
		return proc::clone_process(gprs, flags);
	}
	// 共享地址空间但不属同一线程组的用法本运行时不支持。
	if (flags & (CLONE_VM | CLONE_THREAD)) != (CLONE_VM | CLONE_THREAD) {
		return EINVAL;
	}
	let child = match next_free_slot() {
		Some(c) => c,
		None => {
			return EAGAIN;
		}
	};
	// 首次占用的槽位新分配内核栈; 复用的槽位保留旧栈避免页池反复消耗。
	if THREADS.get(child).kstack_top == 0 {
		let top = mem::try_alloc_thread_kstack(THREAD_KSTACK_SIZE);
		if top == 0 {
			return ENOMEM;
		}
		THREADS.with(child, |ctl| {
			ctl.kstack_top = top;
		});
	}

	// 构造子线程陷态栈帧: 先整体拷贝父帧, 再按 clone 语义改写个别槽。
	let dst = frame_base(child) as *mut TrapGprs;
	unsafe {
		ptr::copy_nonoverlapping(gprs as *const TrapGprs, dst, 1);
		let cf = &mut *dst;
		cf.regs[A0] = 0;
		if (flags & CLONE_SETTLS) != 0 {
			cf.regs[TP] = tls;
		}
		cf.regs[SP] = stack;
		cf.sp_before_trap = stack;
	}

	// 登记子线程控制块; 恢复现场取父线程此刻的 CSR。
	// clear_child_thread_id 是线程退出时的清零并唤醒地址, 由 CHILD_CLEARTID 给出
	let parent = SCHED.current();
	let parent_fp = THREADS.get(parent).fp_ctx;
	THREADS.with(child, |ctl| {
		ctl.state = ThreadState::Runnable;
		ctl.proc = THREADS.get(parent).proc;
		ctl.sepc = csr::read_sepc().wrapping_add(4);
		ctl.sstatus = csr::read_sstatus();
		ctl.fp_ctx = parent_fp;
		save_live_fp(ctl);
		ctl.trap_resume = TrapResume::None;
		ctl.wait_addr = 0;
		ctl.thread_meta_info_addr = if (flags & CLONE_SETTLS) != 0 {
			tls
		} else {
			gprs.tp()
		};
		ctl.clear_child_thread_id = if (flags & CLONE_CHILD_CLEARTID) != 0 {
			ctid
		} else {
			0
		};
	});
	// PARENT_SETTID: 父线程可经 ptid 读取子线程标识。
	if (flags & CLONE_PARENT_SETTID) != 0 {
		store_user_u32(ptid, (child + 1) as u32);
	}
	// CHILD_SETTID: 子线程自身可经 ctid 读取标识。
	if (flags & CLONE_CHILD_SETTID) != 0 {
		store_user_u32(ctid, (child + 1) as u32);
	}

	// 子线程优先运行; 父线程现场由 finalize_switch 保存。
	SCHED.set_pending_target(child);
	(child + 1) as u64
}

//  退出 (93)

/// 终止当前线程 (exit 93)。
///
/// 线程组即进程: 组内还有其它线程时只释放本线程的槽位, 由调度器切到其它线程;
/// 本线程是组内最后一个线程时整个进程退出, 该进程是启动
/// 进程时终止整个飞地。
pub fn exit_handler(code: u64) -> u64 {
	let cur = SCHED.current();
	let slot = THREADS.get(cur).proc;
	if live_thread_count(slot) <= 1 {
		proc::exit_process(slot, code);
		return 0;
	}
	// 清零 clear_child_thread_id 并唤醒一位等待者, 释放仍被本线程持有的
	// __thread_list_lock。
	let ctid = THREADS.get(cur).clear_child_thread_id;
	if ctid != 0 {
		store_user_u32(ctid, 0);
		wake_blocked(ctid, 1);
	}
	release_slot(cur);
	// 有就绪线程则让出切换; 其余线程可能因等待定时器而阻塞, 等到其截止时刻再切换;
	// 两者都不成立时整飞地退出。
	match next_runnable(cur) {
		Some(next) => {
			SCHED.set_pending_target(next);
			0
		}
		None => {
			if wait_for_runnable() {
				0
			} else {
				ecall_aux::enclave_call_exit(code)
			}
		}
	}
}

/// 释放线程槽位并把控制块复位。
///
/// 一并复位本线程的等待定时器条目: 槽位释放后没有调用方再取回该
/// 结果, 留下的条目会使定时器中断一直按它的截止时刻设定 stimecmp, 而该槽位被新线程
/// 复用时还会继承这个截止时刻。
fn release_slot(thread_id: usize) {
	THREADS.with(thread_id, |ctl| {
		ctl.state = ThreadState::Free;
		ctl.proc = 0;
		ctl.sepc = 0;
		ctl.sstatus = 0;
		ctl.trap_resume = TrapResume::None;
		ctl.wait_addr = 0;
		ctl.thread_meta_info_addr = 0;
		ctl.clear_child_thread_id = 0;
	});
	timer::reset(thread_id);
}

/// 统计某进程尚未释放的线程数。
fn live_thread_count(slot: usize) -> u64 {
	(0..NUM_THREADS)
		.filter(|s| is_live_thread_of(*s, slot))
		.count() as u64
}

/// 判断线程 *thread_id* 是否属于进程 *slot* 且尚未释放。
fn is_live_thread_of(thread_id: usize, slot: usize) -> bool {
	let ctl = THREADS.get(thread_id);
	ctl.state != ThreadState::Free && ctl.proc == slot
}

/// 释放某进程的全部线程。
pub fn free_process_threads(slot: usize) {
	for s in 0..NUM_THREADS {
		if is_live_thread_of(s, slot) {
			release_slot(s);
		}
	}
}

/// 把某进程全部阻塞的线程置回就绪: 有信号待投递时, 阻塞中的线程也必须回到可运行
/// 状态, 才能在其陷阱返回路径上取走信号。
pub fn wake_process(slot: usize) {
	for s in 0..NUM_THREADS {
		THREADS.with(s, |ctl| {
			if ctl.state == ThreadState::Blocked && ctl.proc == slot {
				ctl.state = ThreadState::Runnable;
				ctl.wait_addr = 0;
			}
		});
	}
}

//  让出 / 抢占 / set_tid_address

/// 主动让出 CPU, 返回 0。
///
/// 若存在其它可运行线程, 由 trap.rs 完成切换。
pub fn sched_yield_handler() -> u64 {
	if let Some(next) = next_runnable(SCHED.current()) {
		SCHED.set_pending_target(next);
	}
	0
}

/// STIP 时间片边界抢占。
pub fn maybe_preempt() {
	if let Some(next) = next_runnable(SCHED.current()) {
		SCHED.set_pending_target(next);
	}
}

/// 以 gprs 为模板建立某进程的首个线程, 返回其槽位; 无空闲槽位返回 None。
///
/// 供进程式 clone 调用。子线程现场为父帧拷贝后只把 a0
/// 改写为 0 —— 子进程中 clone 返回 0; 用户 sp 由调用方传入, fork 语义下即父进程
/// 此刻的用户 sp。
pub fn spawn_process_thread(
	slot: usize,
	gprs: &TrapGprs,
	usp: u64,
) -> Option<usize> {
	let child = next_free_slot()?;
	// 首次占用的槽位新分配内核栈; 复用的槽位保留旧栈避免页池反复消耗。
	if THREADS.get(child).kstack_top == 0 {
		let top = mem::try_alloc_thread_kstack(THREAD_KSTACK_SIZE);
		if top == 0 {
			return None;
		}
		THREADS.with(child, |ctl| {
			ctl.kstack_top = top;
		});
	}

	let dst = frame_base(child) as *mut TrapGprs;
	unsafe {
		ptr::copy_nonoverlapping(gprs as *const TrapGprs, dst, 1);
		let cf = &mut *dst;
		cf.regs[A0] = 0;
		cf.regs[SP] = usp;
		cf.sp_before_trap = usp;
	}

	THREADS.with(child, |ctl| {
		ctl.state = ThreadState::Runnable;
		ctl.proc = slot;
		ctl.sepc = csr::read_sepc().wrapping_add(4);
		ctl.sstatus = csr::read_sstatus();
		ctl.trap_resume = TrapResume::None;
		ctl.wait_addr = 0;
		ctl.thread_meta_info_addr = gprs.tp();
		ctl.clear_child_thread_id = 0;
	});
	Some(child)
}

/// 为进程 *slot* 建立首个线程, 从 *entry* 以用户栈 *usp* 开始执行; 无空闲槽位
/// 返回 None。
///
/// 供启动期逐项装载可信应用使用: 线程的用户现场不是父线程帧的拷贝, 而是全零的
/// 新帧, 只有陷入前的用户 sp 取 *usp*。`user_sstatus` 是该线程首次 sret 的
/// sstatus, 由调用方按启动进程的现场给出。
pub fn spawn_exec_thread(
	slot: usize,
	entry: u64,
	usp: u64,
	user_sstatus: u64,
) -> Option<usize> {
	let child = next_free_slot()?;
	// 首次占用的槽位新分配内核栈; 复用的槽位保留旧栈避免页池反复消耗。
	if THREADS.get(child).kstack_top == 0 {
		let top = mem::try_alloc_thread_kstack(THREAD_KSTACK_SIZE);
		if top == 0 {
			return None;
		}
		THREADS.with(child, |ctl| {
			ctl.kstack_top = top;
		});
	}

	// 新帧的全部通用寄存器取零, 只有陷入前的用户 sp 由参数给出: 首次切入时
	// 陷态入口按该帧恢复现场并 sret 到 *entry*。
	let dst = frame_base(child) as *mut TrapGprs;
	unsafe {
		ptr::write_bytes(dst as *mut u8, 0, TRAP_FRAME_SIZE as usize);
		(*dst).regs[SP] = usp;
		(*dst).sp_before_trap = usp;
	}

	THREADS.with(child, |ctl| {
		ctl.state = ThreadState::Runnable;
		ctl.proc = slot;
		ctl.sepc = entry;
		ctl.sstatus = user_sstatus;
		ctl.fp_ctx = FpContext::zero();
		ctl.trap_resume = TrapResume::None;
		ctl.wait_addr = 0;
		ctl.thread_meta_info_addr = 0;
		ctl.clear_child_thread_id = 0;
	});
	Some(child)
}

/// 登记待切换目标线程。
pub fn set_pending_target(thread_id: usize) {
	SCHED.set_pending_target(thread_id);
}

/// 切换到任一线程, 返回是否找到。
///
/// 与 sched_yield_handler 的区别在于返回值: 进程退出路径需据此判定本飞地是否
/// 还有可运行线程, 无则终止飞地。
pub fn switch_away() -> bool {
	match next_runnable(SCHED.current()) {
		Some(next) => {
			SCHED.set_pending_target(next);
			true
		}
		None => false,
	}
}

/// 当前线程的槽位已释放时等待一个可运行的线程, 返回是否找到。
///
/// 供进程与线程的退出路径调用。存在尚未到期的等待截止时刻时留在本 hart 上自旋到
/// 该时刻: 交还宿主期间 stimecmp 随上下文保存, 到期不再触发定时器中断, 等待因此
/// 失去唤醒来源。既无可运行线程、也无尚未到期的截止时刻时返回 false, 此时飞地内
/// 不再有能运行的线程。
pub fn wait_for_runnable() -> bool {
	loop {
		if let Some(next) = pick_switch_target(SCHED.current()) {
			SCHED.set_pending_target(next);
			return true;
		}
		if timer::next_deadline().is_none() {
			return false;
		}
	}
}

/// 请求本系统调用被重启: 恢复点取 ecall 自身, 且不写回 a0。
pub fn request_restart() {
	SCHED.set_restart_requested(true);
}

/// 取走重启请求。
pub fn take_restart() -> bool {
	SCHED.take_restart_requested()
}

/// 清除本次系统调用的重启请求。
///
/// 系统调用被放弃时调用: 放弃之后本次调用不再重新执行, 而遗留的重启请求会使下一次系统
/// 调用的恢复点退回 ecall 本身, 重新执行一次并非本意的调用。取走请求的常规位置在陷阱
/// 分发的尾部, 被放弃的调用不经过那里。
pub fn clear_restart() {
	SCHED.set_restart_requested(false);
}

/// 登记本线程的 clear_child_thread_id, 返回本线程对外标识。
///
/// musl 主线程在 libc 初始化期以此登记 __thread_list_lock 地址, 并把返回值
/// 当作自身 tid, 故必须返回非零的线程标识。
pub fn set_tid_address_handler(addr: u64) -> u64 {
	THREADS.with(SCHED.current(), |ctl| {
		ctl.clear_child_thread_id = addr;
	});
	gettid_handler()
}

//  阻塞队列原语

/// 阻塞当前线程于 wait_addr 并让出调度。
///
/// 四种返回情形, 返回值一律为单元, 由调用方重新判定等待条件:
///   - 本线程被唤醒: 唤醒方只把状态改回 Runnable, 不登记切换目标, 故此处
///     直接返回调用方, 由调用方重新判定条件是否已满足;
///   - 本飞地内另有可运行线程: 登记切换目标后返回, 由 trap.rs 完成切换;
///   - 本线程的截止时刻已到: 结束本次等待, 由调用方取回到期结果;
///   - 本飞地内已无任何可运行线程, 且表中没有尚未到期的截止时刻: 循环交还宿主。
///
/// 定时等待不在此处登记截止时刻: 截止时刻由 [timer] 设施持有,
/// 唤醒来源是截止时刻的判定而非等待地址。
pub fn block_current(wait_addr: u64) {
	let cur = SCHED.current();
	THREADS.with(cur, |ctl| {
		ctl.state = ThreadState::Blocked;
		ctl.wait_addr = wait_addr;
	});
	loop {
		// 被唤醒即返回。该判定必须在选取切换目标之前: 本线程重新可运行后不再
		// 是等待者, 继续停在选取上会把唤醒丢失, 调用方无从重新判定条件。
		if !is_blocked(cur) {
			return;
		}
		if let Some(next) = pick_switch_target(cur) {
			SCHED.set_pending_target(next);
			return;
		}
		// 本线程的截止时刻已到而定时器中断尚未送达时, 与 trap.rs 的 STIP 分支
		// 同样地结束本次等待, 使等待不依赖中断的送达时机。
		if timer::is_expired(cur) {
			wake_thread(cur);
			return;
		}
		// 表中仍有尚未到期的截止时刻时不得交还宿主: 交还宿主时飞地的 stimecmp
		// 随上下文保存, 该时刻到期不再触发定时器中断, 发起等待的系统调用因此
		// 没有唤醒来源。此时留在本 hart 上, 由下一轮循环的到期判定结束等待。
		if timer::next_deadline().is_none() {
			// 属空闲让出, 不参与时间片轮转: 本飞地已无运行空间且无尚未到期的
			// 截止时刻, 交还宿主等待网卡事件。
			let _ = ecall_aux::enclave_call_suspend(ENCLAVE_SUSPEND_IDLE);
		}
	}
}

/// 判断线程 *thread_id* 当前是否处于阻塞状态。
fn is_blocked(thread_id: usize) -> bool {
	THREADS.get(thread_id).state == ThreadState::Blocked
}

/// 判断线程 *thread_id* 是否阻塞于等待地址 *wait_addr*。
fn is_blocked_on(thread_id: usize, wait_addr: u64) -> bool {
	let ctl = THREADS.get(thread_id);
	ctl.state == ThreadState::Blocked && ctl.wait_addr == wait_addr
}

/// 把线程 *thread_id* 由阻塞改为就绪并清除其等待地址。
fn make_runnable(thread_id: usize) {
	THREADS.with(thread_id, |ctl| {
		ctl.state = ThreadState::Runnable;
		ctl.wait_addr = 0;
	});
}

/// 选取 *after* 之后的下一个可切换线程, 返回其槽下标; 没有可切换线程时返回 None。
///
/// 先按槽位顺序取可运行线程。取不到时把截止时刻不晚于当前时刻的等待定时器逐个
/// 记为已到期并唤醒其所属线程, 再取一次。定时器中断处理函数以 [timer::elapse_due]
/// 完成同一判定, 而陷态处理期间 sstatus.SIE 为 0, 该中断不会进入本 hart,
/// 其余线程的截止时刻只能在此处判定。
fn pick_switch_target(after: usize) -> Option<usize> {
	if let Some(next) = next_runnable(after) {
		return Some(next);
	}
	let now = csr::read_time();
	let mut is_woken = false;
	while let Some(waiter) = timer::elapse_due(now) {
		is_woken |= wake_thread(waiter);
	}
	if is_woken { next_runnable(after) } else { None }
}

/// 把线程 *thread_id* 由阻塞改为就绪并清除其等待地址, 返回是否确有该线程处于阻塞。
///
/// 与按等待地址匹配的 [wake_blocked] 并列: 定时器中断按线程标识唤醒, 不经等待地址。
pub fn wake_thread(thread_id: usize) -> bool {
	if THREADS.get(thread_id).state != ThreadState::Blocked {
		return false;
	}
	make_runnable(thread_id);
	true
}

/// 唤醒至多 nr 位阻塞于 wait_addr 的线程, 返回实际唤醒数。
pub fn wake_blocked(wait_addr: u64, nr: u64) -> u64 {
	let mut woken: u64 = 0;
	for s in 0..NUM_THREADS {
		if woken >= nr {
			break;
		}
		if is_blocked_on(s, wait_addr) {
			make_runnable(s);
			woken += 1;
		}
	}
	woken
}

/// FUTEX_REQUEUE 内核动作: 先唤醒至多 nr_wake 位, 再把至多 nr_requeue 位
/// 仍阻塞于 wait_addr 的等待者迁移到 target_addr。返回唤醒数。
///
/// 供 cond 广播/移交把等待者从 cond 挂到互斥锁字上, 待锁释放时一并唤醒。
pub fn requeue_blocked(
	wait_addr: u64,
	nr_wake: u64,
	nr_requeue: u64,
	target_addr: u64,
) -> u64 {
	let woken = wake_blocked(wait_addr, nr_wake);
	let mut requeued: u64 = 0;
	for s in 0..NUM_THREADS {
		if requeued >= nr_requeue {
			break;
		}
		if is_blocked_on(s, wait_addr) {
			THREADS.with(s, |ctl| {
				ctl.wait_addr = target_addr;
			});
			requeued += 1;
		}
	}
	woken
}

#[cfg(all(feature = "fpu", target_arch = "riscv64"))]
unsafe extern "C" {
	fn fp_save(dst: *mut u64);
	fn fp_restore(src: *const u64);
}

/// 保存当前线程的浮点现场。
///
/// 仅在 sstatus.FS 为 Dirty 时写入 ctl.fp_ctx: 该值表示本线程执行过浮点指令,
/// 保存区与硬件可能不一致。其余取值表示没有需要保存的修改。
#[allow(unused_variables)]
fn save_live_fp(ctl: &mut ThreadCtl) {
	#[cfg(all(feature = "fpu", target_arch = "riscv64"))]
	{
		if (ctl.sstatus & csr::SSTATUS_FS) == csr::SSTATUS_FS_DIRTY {
			unsafe {
				fp_save(ctl.fp_ctx.fpr.as_mut_ptr());
			}
		}
	}
}

/// 恢复目标线程的浮点现场。
///
/// 目标线程的 sstatus.FS 为 Off 时跳过。执行浮点指令前先确认当前 sstatus.FS
/// 不为 Off; 写入的现场随后由目标线程的 sstatus 覆盖。
#[allow(unused_variables)]
fn restore_saved_fp(ctl: &ThreadCtl) {
	#[cfg(all(feature = "fpu", target_arch = "riscv64"))]
	{
		if (ctl.sstatus & csr::SSTATUS_FS) != 0 {
			let live = csr::read_sstatus();
			if (live & csr::SSTATUS_FS) == 0 {
				csr::write_sstatus(live | csr::SSTATUS_FS_DIRTY);
			}
			unsafe {
				fp_restore(ctl.fp_ctx.fpr.as_ptr());
			}
		}
	}
}

/// 完成一次切换: 先记录当前线程的恢复现场, 再激活已登记的切换目标。
///
/// resume_sepc 为当前线程下次恢复的用户 PC。返回目标线程帧基址; 无目标返回 0。
pub fn finalize_switch(resume_sepc: u64) -> u64 {
	let cur = SCHED.current();
	// 当前线程存活则保存现场 (已 Free 的退出线程无需保存)。
	if THREADS.get(cur).state != ThreadState::Free {
		THREADS.with(cur, |ctl| {
			ctl.sepc = resume_sepc;
			ctl.sstatus = csr::read_sstatus();
			save_live_fp(ctl);
			if ctl.state == ThreadState::Running {
				ctl.state = ThreadState::Runnable;
			}
		});
	}
	match SCHED.take_pending_target() {
		Some(target) => {
			THREADS.with(target, |ctl| {
				ctl.state = ThreadState::Running;
			});
			SCHED.set_current(target);
			// 目标线程属另一进程时切换地址空间. 必须在写完 sepc/sstatus 之前
			// 完成: 此后不再有对本地址空间的访问, 而目标帧位于共享的 S 模式
			// 内核栈上, 切换后仍可达.
			let target_ctl = THREADS.get(target);
			restore_saved_fp(&target_ctl);
			proc::activate(target_ctl.proc);
			csr::write_sepc(target_ctl.sepc);
			csr::write_sstatus(target_ctl.sstatus);
			frame_base(target)
		}
		None => 0,
	}
}

//  线程类系统调用

//
// 只做寄存器参数到本模块与 futex 模块原语的搬运; 返回值为要写入 a0 的值,
// 负 errno 以无符号补码表示。
/// futex, 参数:
///   a0 = uaddr,
///   a1 = op,
///   a2 = val,
///   a3 = timeout, REQUEUE 时为 nr_requeue,
///   a4 = uaddr2.
pub fn futex_handler(uaddr: u64, op: u64, val: u64, arg3: u64, uaddr2: u64) -> u64 {
	futex::futex(uaddr, op, val, arg3, uaddr2)
}

/// nanosleep.
///   a0 = req,
///   a1 = rem.
///
/// 睡眠时长交给 [timer], 故等待 5 ms 的调用在 5 ms 后唤醒, 不受时间片周期限制。
/// *rem* 不写回: 本运行时的阻塞系统调用在唤醒后重启整个调用,
/// 不向载荷返回 EINTR, 没有剩余时长需要报告。
/// 时长为 0 或为负时不进入阻塞, 立即返回 0; 指针为 0 返回 EFAULT, 时长字段越界
/// 返回 EINVAL。
pub fn nanosleep_handler(req: u64, rem: u64) -> u64 {
	let _ = rem;
	if req == 0 {
		return EFAULT;
	}
	let ts = unsafe { ptr::read_unaligned(req as *const Timespec) };
	if ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
		return EINVAL;
	}
	let nsec = (ts.tv_sec as u64)
		.saturating_mul(1_000_000_000)
		.saturating_add(ts.tv_nsec as u64);

	let me = current_thread_id();
	// 被中断后重新执行本调用时沿用表中已有的截止时刻, 不重新计一段完整的时长。
	if !timer::has_wait_timer(me) {
		timer::set_wait_timer(me, nsec);
	}
	loop {
		if timer::is_expired(me) {
			timer::reset(me);
			return 0;
		}
		block_current(SLEEP_WAIT_ADDR);
		// 有切换目标时退回 ecall 之前重新执行本次调用, 使睡眠期间让出的线程在别处
		// 运行; 无切换目标说明是被定时器唤醒而来不及登记切换, 重新检查到期。
		if switch_pending() {
			request_restart();
			return 0;
		}
	}
}

#[cfg(test)]
pub mod tests {
	use super::*;

	/// 把线程表与调度状态复位: 槽位全部空闲, 当前线程为主线程, 已登记的调度目标与重启
	/// 请求清除。主线程的内核栈顶取 *main_kstack_top*。
	///
	/// 线程表、调度目标与重启请求都是进程内的全局量, 飞地内由 SIE = 0 保证串行, 主机侧
	/// 用例须先取得入口的全局锁。
	pub fn reset_scheduler(main_kstack_top: u64) {
		THREADS.reset();
		SCHED.set_boot_kstack_top(main_kstack_top);
		init_main_thread(0, 0);
	}

	/// 清除已登记的调度目标。
	///
	/// 用例以它模拟「被重启的系统调用重新执行」这一步: 本次切换已由引擎完成, 下一次进入
	/// 调用时 [switch_pending] 为假。
	pub fn clear_switch() {
		SCHED.clear_pending_target();
	}

	/// 判断线程 *thread_id* 当前是否处于阻塞状态。
	pub fn is_blocked(thread_id: usize) -> bool {
		super::is_blocked(thread_id)
	}

	/// 取线程 *thread_id* 的控制块。
	pub fn ctl(thread_id: usize) -> ThreadCtl {
		THREADS.get(thread_id)
	}

	/// 取线程 *thread_id* 的陷态栈帧。
	pub fn trap_frame(thread_id: usize) -> &'static TrapGprs {
		unsafe { &*(frame_base(thread_id) as *const TrapGprs) }
	}

	/// 取线程 *thread_id* 的陷态栈帧的可写引用。
	pub fn trap_frame_mut(thread_id: usize) -> &'static mut TrapGprs {
		unsafe { &mut *(frame_base(thread_id) as *mut TrapGprs) }
	}

	/// 释放线程槽位, 供用例复现槽位复用。
	pub fn release(thread_id: usize) {
		release_slot(thread_id);
	}

	/// 把线程 *thread_id* 置为阻塞于 *wait_addr*, 供用例构造等待中的线程。
	pub fn block_on(thread_id: usize, wait_addr: u64) {
		THREADS.with(thread_id, |ctl| {
			ctl.state = ThreadState::Blocked;
			ctl.wait_addr = wait_addr;
		});
	}

	/// 选取 *after* 之后的下一个可切换线程, 与 [block_current] 的循环体使用同一判定。
	pub fn pick_switch_target(after: usize) -> Option<usize> {
		super::pick_switch_target(after)
	}

	/// 浮点保存区与 fpu_hw.S 使用的偏移一致。
	#[test]
	fn test_fp_context_layout_matches_save_area() {
		assert_eq!(core::mem::size_of::<FpContext>(), 264);
		assert_eq!(core::mem::align_of::<FpContext>(), 8);
		assert_eq!(core::mem::offset_of!(FpContext, fpr), 0);
		assert_eq!(core::mem::offset_of!(FpContext, fcsr), 256);
	}
}
