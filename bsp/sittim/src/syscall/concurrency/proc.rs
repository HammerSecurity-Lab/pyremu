//! 进程模型: 进程表、独立地址空间、父子关系与等待, 以及间隔定时器。
//!
//! 本模块同时承载进程类与信号类系统调用的粘合层: 只做寄存器参数到本模块原语的
//! 搬运, 与线程类系统调用落在 thread.rs 的分工一致。
//!
//! 与 `thread` 模块的分工: 线程表在 thread.rs,
//! 本模块只维护进程级状态 —— 地址空间根表、父子关系与退出状态、间隔定时器。
//! 信号自身的状态与信号帧在 sig.rs, 本模块只做投递决策与进程终止。
//! 每个线程经 `ThreadCtl::proc` 归属一个进程, 线程组即进程。
//!
//! 调度模型
//! - 进程表是 BSS 中的定长数组, 槽下标即内部进程标识, 0 为启动进程。对用户可见
//!   的进程标识 (getpid) 自 1 起单调递增, 与槽下标无关: 槽位会被回收复用, 而
//!   载荷会把 pid 当作长期有效的键。
//! - 地址空间之间共享 S 模式的那一半页表, U 模式的另一半在进程 clone 时逐页复制
//!   进程切换时由 thread::finalize_switch 经 activate 写 satp 完成地址空间切换。
//! - 间隔定时器 (ITIMER_REAL) 的检查在每次定时器中断时进行, 且遍历全部进程而不
//!   只当前进程 —— 父进程的 SIGALRM 常在子进程正在运行时到期。

use core::ptr;

use crate::consts::{
	CHUNK_2M_PAGES, PAGE_SHIFT, TIMER_FREQ, TIMER_FREQ_NONZERO,
	UMODE_HEAP_START_ALIGNED,
};
use crate::ext_mod::{runtime, table};
use crate::prim::arith::{self, align_up};
use crate::syscall::concurrency::sig::{self, SigState};
use crate::syscall::concurrency::thread;
use crate::syscall::{EAGAIN, ECHILD, EINTR, EINVAL, ENODEV, ENOMEM, ESRCH};
use crate::trap::frame::{A0, TrapGprs};
use crate::{csr, ecall_aux, paging};

use super::proc_state::{
	NO_PARENT, ProcCtl, TaMemCtx, fork_child_state, trap_proc, wait_status_word,
};

/// 进程表容量。启动进程占用槽位 0。
pub const NUM_PROCS: usize = 8;

/// wait4 的阻塞地址基址。该地址与 futex 的等待地址同属一类: 只参与唤醒匹配,
/// 内核从不解引用。每个进程一个, 父进程等待子进程与子进程退出唤醒父进程使用
/// 同一个值。
const WAIT_ADDR_BASE: u64 = 0x7fff_0000_0000;

// clone 标志位中与进程式 clone 有关的取值 (Linux 通用定义子集)。
const CLONE_VM: u64 = 0x0000_0100;
const CLONE_VFORK: u64 = 0x0000_4000;

static mut PROCS: [ProcCtl; NUM_PROCS] = [ProcCtl::free(); NUM_PROCS];

/// 当前进程槽下标。
static mut CURRENT_PROC: usize = 0;

/// 下一个对外进程标识。
static mut NEXT_PID: u64 = 1;

/// rt_sigreturn 恢复出的 sepc, 由 trap.rs 在系统调用返回后取走。
static mut SIGRETURN_SEPC: Option<u64> = None;

//  登记与查询

/// 登记启动进程及其地址空间。
///
/// 由 rust_main_after_mmu 在首次 sret 前调用。启动页表根不是从 S 模式页池分配的,
/// 其可解引用地址是 `context::root_pa()` 在当前映射下取到的值, 物理地址则从 satp
/// 反解 —— 两者不能由同一个表达式得到, 故在此一并登记。
pub fn init_main_process() {
	let satp = csr::read_satp();
	let root_pa = (satp & 0xf_ffff_ffff) << PAGE_SHIFT;
	let root_va = crate::context::root_pa();
	paging::set_root(root_va);
	unsafe {
		PROCS[0] = ProcCtl::free();
		PROCS[0].used = true;
		PROCS[0].pid = 1;
		PROCS[0].ppid = 0;
		PROCS[0].root_pa = root_pa;
		PROCS[0].parent = NO_PARENT;
		CURRENT_PROC = 0;
		NEXT_PID = 2;
		SIGRETURN_SEPC = None;
	}
}

/// 为一份已装载的可信应用登记进程, 返回进程槽下标; 无空闲槽位返回 None。
///
/// 该应用的地址空间与首个线程由调用方建立: 本函数只登记进程控制块, 记录页表根与
/// 内存上下文的初值。它不改变当前进程, 也不改动任何地址空间。
pub fn install_ta_process(root_pa: u64) -> Option<usize> {
	let slot = next_free_proc_slot()?;
	unsafe {
		let mut proc = ProcCtl::free();
		proc.used = true;
		proc.pid = NEXT_PID;
		NEXT_PID += 1;
		proc.ppid = 0;
		proc.root_pa = root_pa;
		proc.parent = NO_PARENT;
		proc.mem_ctx = TaMemCtx {
			heap_top: UMODE_HEAP_START_ALIGNED,
			heap_mapped_end: UMODE_HEAP_START_ALIGNED,
			mmap_pages_used: 0,
			curr_mmap_pa: 0,
		};
		PROCS[slot] = proc;
	}
	Some(slot)
}

/// 取当前进程的信号状态。
fn current_sig() -> &'static mut SigState {
	unsafe {
		let slot = trap_proc();
		&mut *core::ptr::addr_of_mut!(PROCS[slot].sig)
	}
}

/// 当前进程槽下标。
#[inline]
pub fn current_slot() -> usize {
	trap_proc()
}

/// 在陷态入口记录本次陷阱所属的进程槽.
pub fn note_trap_proc() {
	unsafe {
		super::proc_state::note_trap_proc(CURRENT_PROC);
	}
}

/// 当前进程的对用户可见标识 (getpid 172)。
pub fn getpid() -> u64 {
	unsafe { PROCS[trap_proc()].pid }
}

/// 当前进程的父进程标识 (getppid 173)。
pub fn getppid() -> u64 {
	unsafe { PROCS[trap_proc()].ppid }
}

/// 按对用户可见的标识查找进程槽位。
fn slot_of_pid(pid: u64) -> Option<usize> {
	for s in 0..NUM_PROCS {
		unsafe {
			let p = &*core::ptr::addr_of!(PROCS[s]);
			if p.used && p.pid == pid {
				return Some(s);
			}
		}
	}
	None
}

/// 自 1 起找第一个空闲进程槽位。
fn next_free_proc_slot() -> Option<usize> {
	for s in 1..NUM_PROCS {
		unsafe {
			let p = &*core::ptr::addr_of!(PROCS[s]);
			if !p.used {
				return Some(s);
			}
		}
	}
	None
}

/// 进程的 wait4 阻塞地址。
#[inline]
fn wait_addr(slot: usize) -> u64 {
	WAIT_ADDR_BASE + (slot as u64) * 8
}

//  地址空间切换

/// 正在运行的可信应用的内存上下文。
///
/// 取 EnclaveContext 中的实时取值。进程控制块中的同名副本在应用被
/// 切换时写入, 正在运行的应用在其中的副本停留在它上一次被切换走时的取值
/// 启动应用自引导起从未被切换走, 副本仍是初值。
fn current_ta_mem_ctx() -> TaMemCtx {
	let ctx = crate::context::ctx();
	TaMemCtx {
		heap_top: ctx.umode_heap_top,
		heap_mapped_end: ctx.umode_heap_mapped_end,
		mmap_pages_used: ctx.umode_mmap_pages_used,
		curr_mmap_pa: ctx.umode_curr_mmap_pa,
	}
}

/// fork 之后子进程的内存上下文。
///
/// 堆的两个取值直接继承: 子进程的堆页是父进程那些页的副本, 双方此后的 brk 扩堆各自
/// 经 mem::grow_umode_va 取新的物理页, 同一虚拟地址在两进程中对应不同的物理页。
///
/// 映射区的两个取值须调整。curr_mmap_pa 指向父进程映射区当前分块的物理内存, 而该
/// 分块的页已按父进程的映射区虚拟地址段交出; 子进程若沿用, 双方的下一次小块映射会
/// 从同一物理地址取后备内存并映射到相同的虚拟地址, 匿名映射因此不再私有。子进程的
/// 页计数推进到下一个 2 MiB 分块的边界并清空分块基址, 使其另取后备内存; 代价是当前
/// 分块剩余的虚拟地址空间被放弃, 与请求达到一整块时的
/// 处理一致, 无物理代价。
fn forked_mem_ctx(parent: TaMemCtx) -> TaMemCtx {
	TaMemCtx {
		heap_top: parent.heap_top,
		heap_mapped_end: parent.heap_mapped_end,
		mmap_pages_used: if parent.curr_mmap_pa == 0 {
			parent.mmap_pages_used
		} else {
			align_up(parent.mmap_pages_used, CHUNK_2M_PAGES)
		},
		curr_mmap_pa: 0,
	}
}

/// 切换到某进程的地址空间。
///
/// 由 thread::finalize_switch 在目标线程属于另一个进程时调用。两个地址空间共享
/// S 模式的全部映射 (运行时自身段、线性窗口、页池、内核栈), 故切换 satp 后仍在
/// 执行的陷阱处理代码、正要返回的陷态栈帧与页表根自身都依然可达。
pub fn activate(slot: usize) {
	let from = unsafe { CURRENT_PROC };
	if from == slot {
		return;
	}
	unsafe {
		PROCS[from].mem_ctx = current_ta_mem_ctx();
	}
	let mem_ctx = unsafe { PROCS[slot].mem_ctx };
	let ctx = crate::context::ctx_mut();
	ctx.umode_heap_top = mem_ctx.heap_top;
	ctx.umode_heap_mapped_end = mem_ctx.heap_mapped_end;
	ctx.umode_mmap_pages_used = mem_ctx.mmap_pages_used;
	ctx.umode_curr_mmap_pa = mem_ctx.curr_mmap_pa;

	let root_pa = unsafe { PROCS[slot].root_pa };
	paging::set_root(paging::pool_root_va(root_pa));
	csr::write_satp(paging::init_satp(root_pa));
	// satp 的 ASID 恒为 0, 硬件不区分地址空间, 切换后必须整体刷新 TLB。
	unsafe {
		core::arch::asm!("sfence.vma");
		CURRENT_PROC = slot;
	}
}

//  进程式 clone (fork)

/// clone 是否为进程式: 未请求共享地址空间。
///
/// musl 的 fork 与 _Fork 都调用 `clone(SIGCHLD, 0)`, 标志位里没有 CLONE_VM;
/// 线程创建 pthread_create 则必定带 CLONE_VM | CLONE_THREAD。
#[inline]
pub fn is_process_clone(flags: u64) -> bool {
	(flags & CLONE_VM) == 0
}

/// 进程式 clone: 复制当前地址空间, 建立新进程并把当前线程现场作为其首个线程。
///
/// 参数与线程式 clone 相同 (Linux rv64 clone):
///   a0 = flags,
///   a1 = stack,
///   a2 = ptid,
///   a3 = tls,
///   a4 = ctid.
/// fork 语义下 stack 为 0, 子进程沿用父进程的用户 sp; 子线程现场为父帧拷贝,
/// 仅把 a0 改写为 0 (子进程中 clone 返回 0)。
///
/// 返回新进程的对用户可见标识; 失败返回负 errno。
pub fn clone_process(gprs: &TrapGprs, flags: u64) -> u64 {
	// CLONE_VFORK 要求父进程阻塞至子进程 exec 或退出, 且总是与 CLONE_VM 同时出现
	// (musl 的 vfork 即 0x100 | 0x4000 | SIGCHLD)。本运行时未实现「共享地址空间
	// 加父进程阻塞」这一组合, 明确拒绝而不退化处理, 以免调用方在共享内存的前提下
	// 按独立副本推断行为。
	if (flags & CLONE_VFORK) != 0 {
		return EINVAL;
	}

	let child_slot = match next_free_proc_slot() {
		Some(s) => s,
		None => {
			return EAGAIN;
		}
	};

	let child_root = paging::fork_address_space();
	if child_root == !0u64 {
		return ENOMEM;
	}

	let child_thread =
		match thread::spawn_process_thread(child_slot, gprs, gprs.sp_before_trap) {
			Some(t) => t,
			None => {
				return EAGAIN;
			}
		};

	// 子进程的内存上下文取自正在运行的父进程, 不取自父进程控制块中的副本: 该副本
	// 只在父进程被切换走时写入, 而 fork 可以发生在父进程从未被切换走的时候。
	let child_mem_ctx = forked_mem_ctx(current_ta_mem_ctx());

	unsafe {
		let parent_slot = trap_proc();
		let child = fork_child_state(
			&PROCS[parent_slot],
			parent_slot,
			NEXT_PID,
			child_root,
			child_mem_ctx,
		);
		NEXT_PID += 1;
		let child_pid = child.pid;
		PROCS[child_slot] = child;

		// 子进程先运行; 父进程现场由 finalize_switch 保存。
		thread::set_pending_target(child_thread);
		child_pid
	}
}

//  退出与回收

/// 终止整个进程 (exit_group 94, 以及信号默认处置为终止时)。
///
/// 飞地内已无其它可运行线程时终止整个飞地; 其余应用仍在运行时只释放本进程的线程,
/// 由调度器切换过去。批量装载的各应用互为对等者, 启动进程退出不终止其余应用,
/// 飞地在最后一个应用退出时终止, 退出码取该应用的退出码。
///
/// 其余进程转为已退出待回收: 其全部线程被释放,
/// 地址空间不再被调度, 退出码保留到父进程 wait4 回收。子进程的物理页与页表不在
/// 此归还 —— 本运行时没有物理页回收路径, 页池只前进不回退, 释放线程槽位即代表
/// 该进程不再占用调度资源。
pub fn exit_process(slot: usize, code: u64) {
	finish_process(slot, code, 0);
}

/// 按默认信号处置终止进程. 进程的等待状态记为被信号终止, 飞地退出码仍取
/// 128 + 信号编号.
pub fn exit_process_by_signal(slot: usize, sig_num: u64) {
	finish_process(
		slot,
		sig::SIGNAL_EXIT_OFFSET + sig_num,
		(sig_num & 0x7f) as u8,
	);
}

fn finish_process(slot: usize, code: u64, term_signal: u8) {
	let parent = unsafe { PROCS[slot].parent };
	unsafe {
		PROCS[slot].exited = true;
		PROCS[slot].exit_code = code;
		PROCS[slot].term_signal = term_signal;
		PROCS[slot].sig.clear_pending();
		PROCS[slot].itimer_next = 0;
		PROCS[slot].itimer_interval = 0;
	}
	// 若当前正在运行的就是本进程的线程, 其地址空间必须换出: 换出动作由随后的
	// 进程切换完成, 这里先把本进程的线程全部释放, 使调度器不会再次选中它们。
	thread::free_process_threads(slot);

	// 唤醒父进程: 父进程可能正阻塞在 wait4 上等待本进程退出。
	if parent != NO_PARENT {
		thread::wake_blocked(wait_addr(parent), 1);
	}

	if !thread::switch_away() && !thread::wait_for_runnable() {
		// 飞地内已无任何可运行线程, 也没有尚未到期的等待截止时刻: 没有继续执行的主体,
		// 终止飞地。
		ecall_aux::enclave_call_exit(code);
	}
}

/// 终止当前线程所属的整个进程 (exit_group 94)。
pub fn exit_group_current(code: u64) -> u64 {
	exit_process(trap_proc(), code);
	0
}

/// wait4 (260)。
///
/// 参数:
///   a0 = pid,
///   a1 = status,
///   a2 = options,
///   a3 = rusage.
/// 回收一个已退出的子进程并回写其退出状态; 无已退出的子进程时, 若仍有存活子进程
/// 则阻塞等待, WNOHANG 置位时立即返回 0; 完全没有子进程时返回 -ECHILD。
///
/// 阻塞经线程的等待地址实现: 本线程置为阻塞后调度到子进程, 子进程退出时按父进程
/// 的等待地址唤醒。被唤醒后需要重新扫描子进程, 故本系统调用在登记切换的同时请求
/// 重启 (thread::request_restart), 唤醒后从 ecall 处重新执行。
///
/// 进入阻塞之前若存在可投递信号则返回 -EINTR, 使信号在陷阱返回路径投递; 否则被
/// 唤醒后再次阻塞, 信号永远得不到投递时机。
pub fn wait4(pid: u64, status: u64, options: u64) -> u64 {
	/// WNOHANG (musl bits/waitflags.h)。
	const WNOHANG: u64 = 1;
	/// pid 取该值表示等待任意子进程。
	const WAIT_ANY: u64 = !0u64;

	let parent = trap_proc();
	loop {
		let mut has_child = false;
		let mut zombie: Option<usize> = None;
		for s in 1..NUM_PROCS {
			let p = unsafe { &*core::ptr::addr_of!(PROCS[s]) };
			if !p.used || p.parent != parent {
				continue;
			}
			has_child = true;
			let wanted = pid == WAIT_ANY || pid == 0 || pid == p.pid;
			if p.exited && wanted {
				zombie = Some(s);
				break;
			}
		}

		if let Some(s) = zombie {
			let (child_pid, code, term_signal) =
				unsafe { (PROCS[s].pid, PROCS[s].exit_code, PROCS[s].term_signal) };
			if status != 0 {
				let word = wait_status_word(code, term_signal);
				unsafe {
					ptr::write_volatile(status as *mut u32, word);
				}
			}
			// 回收槽位; 至此该进程不再出现在进程表中。
			unsafe {
				PROCS[s].used = false;
			}
			return child_pid;
		}

		if !has_child {
			return ECHILD;
		}
		if (options & WNOHANG) != 0 {
			return 0;
		}

		if sig::has_deliverable(current_sig()) {
			return EINTR;
		}
		thread::block_current(wait_addr(parent));
		if thread::switch_pending() {
			// 已调度到子进程; 唤醒后必须重新扫描, 故请求从 ecall 处重启本调用。
			thread::request_restart();
			return 0;
		}
	}
}

//  信号: 处置、屏蔽与投递

/// rt_sigaction (134)。
pub fn sigaction(sig_num: u64, new_action: u64, old_action: u64) -> u64 {
	sig::action(current_sig(), sig_num, new_action, old_action)
}

/// rt_sigprocmask (135)。
pub fn sigprocmask(how: u64, set: u64, oldset: u64, sigsetsize: u64) -> u64 {
	sig::procmask(current_sig(), how, set, oldset, sigsetsize)
}

/// kill (129) / tkill (130) / tgkill (131): 把信号置入目标进程的待投递集合。
///
/// pid 为目标进程的对用户可见标识; 0 与自身标识都指向当前进程。信号 0 只做存在性
/// 检查, 不投递。信号编号超出登记范围返回 EINVAL。
pub fn kill(pid: u64, sig: u64) -> u64 {
	if sig == 0 {
		return 0;
	}
	if sig >= (sig::NSIG as u64) {
		return EINVAL;
	}
	let cur = trap_proc();
	let target = if pid == 0 || pid == (unsafe { PROCS[cur].pid }) {
		cur
	} else {
		match slot_of_pid(pid) {
			Some(s) => s,
			None => {
				return ESRCH;
			}
		}
	};

	unsafe {
		sig::post(&mut PROCS[target].sig, sig as usize);
	}
	// 目标进程若有线程正阻塞, 需要让它回到可运行状态, 才能在其陷阱返回路径上
	// 取走信号。
	if target != cur {
		thread::wake_process(target);
	}
	0
}

/// 取出当前进程一个可投递的信号并构造信号帧, 返回处理函数地址 (即恢复时应写入
/// sepc 的值); 不需要投递时返回 None。
///
/// 由 trap.rs 在返回 U 模式之前调用。
pub fn deliver_pending(gprs: &mut TrapGprs, sepc: u64) -> Option<u64> {
	let slot = trap_proc();
	let state = current_sig();
	let sig_num = sig::take_pending(state)?;
	match sig::disposition(state, sig_num) {
		sig::Disposition::Ignore => None,
		sig::Disposition::Terminate => {
			exit_process_by_signal(slot, sig_num as u64);
			None
		}
		sig::Disposition::Handle(handler) => {
			Some(sig::build_frame(state, sig_num, handler, gprs, sepc))
		}
	}
}

/// rt_sigreturn (139): 从当前用户 sp 指向的信号帧恢复现场。
///
/// 恢复出的 sepc 经 SIGRETURN_SEPC 交给 trap.rs —— 本系统调用返回后不能按常规
/// 路径把 sepc 推进到 ecall 的下一条指令, 而要回到信号送达时被中断的位置。
pub fn sigreturn(gprs: &mut TrapGprs) -> u64 {
	let sepc = sig::restore_frame(current_sig(), gprs);
	unsafe {
		SIGRETURN_SEPC = Some(sepc);
	}
	gprs.regs[A0]
}

/// 取走 rt_sigreturn 恢复出的 sepc。
pub fn take_sigreturn() -> Option<u64> {
	unsafe {
		let v = SIGRETURN_SEPC;
		SIGRETURN_SEPC = None;
		v
	}
}

//  模块故障反馈

/// 处置一次由模块引起的故障: 注销该模块并清空它的操作表缓存, 把该次故障交回用户态。
///
/// 处置分三步。
///    1. 把该模块的槽位转为失败态: 取入过程中的槽位回到空闲, 已登记的槽位不再交出取用器
///    2. 清除该模块的操作表缓存, 使该模块的下一次调用重新取一次操作表
///    3. 按可信应用对 [`SIGBUS`](sig::SIGBUS) 的处置把故障交回用户态
///
/// 返回陷阱入口换栈所用的目标帧基址, 即进入 S 模式的那次陷阱所留的帧; 当前执行流不来自
/// U 模式时返回 None, 由调用方按管理程序自身缺陷处理。
pub fn deliver_module_fault(module_id: u32) -> Option<u64> {
	// 进入 S 模式的那次陷阱留下的恢复点: 被放弃的系统调用与它的返回值位置都由它给出。
	// 没有该记录说明当前执行流不来自 U 模式, 本次故障没有可交回的可信应用。
	let (resume_pc, is_failed_call) = match thread::trap_resume() {
		thread::TrapResume::None => {
			return None;
		}
		thread::TrapResume::Ecall { next } => (next, true),
		thread::TrapResume::Interrupted { pc } => (pc, false),
	};

	// 槽位转为失败态, 出错那份映像此后不再被调入。取入期间出错时该槽位正处在取入状态, 而
	// 请求交付的那个调用不会再返回, 本行是该槽位唯一的释放点。
	table::mark_failed(module_id);
	// 出错那份映像登记的操作表此后不再交出。
	runtime::clear_module_cache(module_id);
	// 被放弃的调用不再重新执行, 遗留的重启请求须一并清除。
	thread::clear_restart();
	// 用户帧即进入 S 模式的那次陷阱所留的帧, 与 S 模式当前所用的栈不重叠。本次陷阱来自
	// S 模式之内, 该帧未被改动, 仍保有用户态的寄存器现场。
	let frame_base = thread::frame_base(thread::current_thread_id());
	let outer = unsafe { &mut *(frame_base as *mut TrapGprs) };
	if is_failed_call {
		outer.regs[A0] = ENODEV;
	}

	// 本次陷阱来自 S 模式, sstatus.SPP 为 1 而 SPIE 为 0。回到 U 模式要求 SPP 为 0 而
	// SPIE 为 1: 二者既是本次 sret 的返回目标与中断使能状态, 也随信号帧保存下来供处理
	// 函数返回时恢复现场。
	let sstatus = csr::read_sstatus();
	csr::write_sstatus((sstatus & !csr::SSTATUS_SPP) | csr::SSTATUS_SPIE);

	let state = current_sig();
	let sepc = match sig::disposition(state, sig::SIGBUS) {
		sig::Disposition::Handle(handler) => {
			sig::build_frame(state, sig::SIGBUS, handler, outer, resume_pc)
		}
		sig::Disposition::Terminate => {
			exit_process_by_signal(trap_proc(), sig::SIGBUS as u64);
			resume_pc
		}
		// 可信应用忽略该信号: 本次故障除弃用该模块之外不产生别的作用。
		sig::Disposition::Ignore => resume_pc,
	};

	// 终止进程可能已登记切换目标，恢复好 sepc 与 sstatus。
	if thread::switch_pending() {
		return Some(thread::finalize_switch(sepc));
	}
	csr::write_sepc(sepc);
	Some(frame_base)
}

/// mtime 当前计数值, 频率定义为 config.mk 的 TIMER_FREQ。
#[inline]
fn read_mtime() -> u64 {
	let v: u64;
	unsafe {
		core::arch::asm!("csrr {0}, time", out(reg) v);
	}
	v
}

/// 由秒与微秒换算 mtime 计数值。
#[inline]
fn to_ticks(sec: u64, usec: u64) -> u64 {
	sec.saturating_mul(TIMER_FREQ) + usec.saturating_mul(TIMER_FREQ) / 1_000_000
}

/// 由 mtime 计数值换算秒与微秒。
#[inline]
fn from_ticks(ticks: u64) -> (u64, u64) {
	arith::ticks_to_sec_usec(ticks, TIMER_FREQ_NONZERO)
}

/// setitimer (103).
///   a0 = which,
///   a1 = new_value,
///   a2 = old_value.
///
/// musl 的 alarm() 即经本接口实现, 故此处同时是 alarm 的实现。
pub fn setitimer(which: u64, new_value: u64, old_value: u64) -> u64 {
	/// ITIMER_REAL。
	const ITIMER_REAL: u64 = 0;

	let now = read_mtime();
	unsafe {
		let slot = trap_proc();
		let p = &mut *core::ptr::addr_of_mut!(PROCS[slot]);
		if old_value != 0 {
			let (isec, iusec) = from_ticks(p.itimer_interval);
			let (rsec, rusec) = from_ticks(p.itimer_next.saturating_sub(now));
			ptr::write_volatile(old_value as *mut u64, isec);
			ptr::write_volatile((old_value + 8) as *mut u64, iusec);
			ptr::write_volatile((old_value + 16) as *mut u64, rsec);
			ptr::write_volatile((old_value + 24) as *mut u64, rusec);
		}
		if which != ITIMER_REAL {
			return 0;
		}
		if new_value != 0 {
			let isec = ptr::read_volatile(new_value as *const u64);
			let iusec = ptr::read_volatile((new_value + 8) as *const u64);
			let vsec = ptr::read_volatile((new_value + 16) as *const u64);
			let vusec = ptr::read_volatile((new_value + 24) as *const u64);
			let value = to_ticks(vsec, vusec);
			if value == 0 {
				p.itimer_next = 0;
				p.itimer_interval = 0;
			} else {
				p.itimer_next = now + value;
				p.itimer_interval = to_ticks(isec, iusec);
			}
		}
	}
	0
}

/// 让某进程的间隔定时器到达下一次到期。返回本次是否投递了 SIGALRM。
fn advance_itimer(slot: usize, now: u64) -> bool {
	unsafe {
		super::proc_state::expire_itimer(
			&mut *core::ptr::addr_of_mut!(PROCS[slot]),
			now,
		)
	}
}

/// 定时器中断的间隔定时器检查。
///
/// 遍历全部进程而不只当前进程: 父进程的 SIGALRM 常在子进程正在运行时到期, 只检查
/// 当前进程会使父进程的定时器永不触发。
pub fn tick() {
	let now = read_mtime();
	for s in 0..NUM_PROCS {
		if advance_itimer(s, now) {
			// 该进程若有线程正阻塞, 需要让它回到可运行状态, 才能在其陷阱返回路径
			// 上取走信号。
			thread::wake_process(s);
		}
	}
}

/// exit_group (94): 终止当前线程所属的整个进程。该进程是启动进程时终止整个飞地。
/// musl 的 _exit 与 exit 都归到本调用。
pub fn exit_group_handler(code: u64) -> u64 {
	exit_group_current(code)
}

/// getpid (172): 返回当前进程的对用户可见标识。
pub fn getpid_handler() -> u64 {
	getpid()
}

/// getppid (173): 返回当前进程的父进程标识。
pub fn getppid_handler() -> u64 {
	getppid()
}

/// wait4 (260), 参数 (Linux rv64):
///   a0 = pid,
///   a1 = status,
///   a2 = options,
///   a3 = rusage.
/// rusage 本运行时不写。
pub fn wait4_handler(pid: u64, status: u64, options: u64, _rusage: u64) -> u64 {
	wait4(pid, status, options)
}

/// setitimer (103), 参数 (Linux rv64):
///   a0 = which,
///   a1 = new_value,
///   a2 = old_value.
pub fn setitimer_handler(which: u64, new_value: u64, old_value: u64) -> u64 {
	setitimer(which, new_value, old_value)
}

/// kill (129).
///   a0 = pid,
///   a1 = sig.
/// 本运行时以进程为信号的处置单位, 目标进程的任一线程返回 U 模式之前即可取走信号。
pub fn kill_handler(pid: u64, sig: u64) -> u64 {
	kill(pid, sig)
}

/// tkill (130).
///   a0 = tid,
///   a1 = sig.
/// 本运行时不区分线程标识与进程标识, 按进程处理。
pub fn tkill_handler(tid: u64, sig: u64) -> u64 {
	kill(tid, sig)
}

/// tgkill (131).
///   a0 = tgid,
///   a1 = tid,
///   a2 = sig.
/// 以线程组标识确定目标进程。
///
/// 这是 musl abort() 的必经之路: 它先 raise(SIGABRT), 若信号被处理函数拦下且
/// 处理函数返回, 才落到 a_crash()。若此处返回 ENOSYS, abort 直接走到 a_crash,
/// 载荷以 139 (SIGSEGV) 退出并掩盖真实终止原因 (例如 Rust std 的 panic)。
pub fn tgkill_handler(tgid: u64, _tid: u64, sig: u64) -> u64 {
	kill(tgid, sig)
}

/// rt_sigaction (134), 参数 (Linux rv64):
///   a0 = sig,
///   a1 = new_action,
///   a2 = old_action,
///   a3 = sigsetsize.
/// sigsetsize 只描述信号集合宽度, 本运行时不读 new_action 的 mask 栏.
pub fn sigaction_handler(
	sig_num: u64,
	new_action: u64,
	old_action: u64,
	_sigsetsize: u64,
) -> u64 {
	sigaction(sig_num, new_action, old_action)
}

/// rt_sigprocmask (135), 参数 (Linux rv64):
///   a0 = how,
///   a1 = set,
///   a2 = oldset,
///   a3 = sigsetsize.
///
/// 非法的 how 返回 EINVAL, 这是 libunwind 判断地址可读性的依赖 —— 它以 ~0 充当
/// how 调用本接口, 断言该调用必然失败并置 errno
pub fn sigprocmask_handler(how: u64, set: u64, oldset: u64, sigsetsize: u64) -> u64 {
	sigprocmask(how, set, oldset, sigsetsize)
}

/// rt_sigreturn (139): 从当前用户 sp 指向的信号帧恢复现场。返回值写入 a0 后又会被
/// 帧内快照覆盖 (帧内含 a0), 故返回值只用于满足调用点的形状。
pub fn sigreturn_handler(gprs: &mut TrapGprs) -> u64 {
	sigreturn(gprs)
}
