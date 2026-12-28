//! 进程控制块与只依赖信号状态的纯逻辑.
//!
//! 本模块把进程控制块、fork 时的子进程状态构造与间隔定时器的到期判定从 proc.rs
//! 分出. 这三项的输入与输出都是普通数据结构, 不触及页表、调度器与 ecall, 因而可以
//! 在主机侧单独测试.
//!
//! 进程身份在陷态入口取一次快照: 投递信号、恢复信号帧、读取 pid 与 fork 的父进程
//! 取值都使用该快照, 不在同一次陷阱处理内各读一次全局量.

use core::sync::atomic::{AtomicUsize, Ordering};

use super::sig::{self, SigState};

/// 启动进程的 parent 取值.
pub const NO_PARENT: usize = !0;

/// 进程控制块. 所有字段都在 BSS 中, 跨 SUSPEND/RESUME 存活.
#[derive(Clone, Copy)]
pub struct ProcCtl {
	/// 槽位是否占用. 退出后仍为 true, 直到被父进程回收.
	pub(crate) used: bool,
	/// 对用户可见的进程标识, 自 1 起单调递增.
	pub(crate) pid: u64,
	/// 父进程的对用户可见标识; 启动进程为 0.
	pub(crate) ppid: u64,
	/// 已退出待回收, 此时不再有线程被调度.
	pub(crate) exited: bool,
	/// 退出码.
	pub(crate) exit_code: u64,
	/// 终止本进程的信号编号; 0 表示正常退出.
	pub(crate) term_signal: u8,
	/// 页表根物理地址.
	pub(crate) root_pa: u64,
	/// 父进程槽下标; NO_PARENT 表示无父进程.
	pub(crate) parent: usize,
	/// 信号状态 (处置表、屏蔽集合、待投递集合).
	pub(crate) sig: SigState,
	/// 间隔定时器的下次到期时刻 (mtime 计数值); 0 表示未装载.
	pub(crate) itimer_next: u64,
	/// 间隔定时器的重装周期 (mtime 计数值); 0 表示单次.
	pub(crate) itimer_interval: u64,
	/// 本应用地址空间的内存上下文.
	pub(crate) mem_ctx: TaMemCtx,
}

/// 一个可信应用的内存上下文: 其地址空间上五个推进位置的取值.
///
/// 五个取值随地址空间走而不随线程走. 进程式 clone 之后父子进程各自继续调用 brk 与
/// mmap, 共享同一组取值会使一方的映射落在另一方已经用过的虚拟地址上, 或使双方从
/// 同一段物理内存取得后备. 正在运行的那个应用的一份在 EnclaveContext 中, 其余应用
/// 的一份随进程控制块保存, 由 activate 在进程切换时换入换出.
#[derive(Clone, Copy)]
pub struct TaMemCtx {
	/// U 模式堆顶, 即 brk 的返回值.
	pub heap_top: u64,
	/// U 模式堆已映射到的虚拟地址上界, 按 2 MiB 对齐.
	pub heap_mapped_end: u64,
	/// 映射区已交付的 4 KiB 页计数, 自映射区基址起算.
	pub mmap_pages_used: u64,
	/// 映射区当前 2 MiB 分块的物理基址; 0 表示当前分块未取后备内存.
	pub curr_mmap_pa: u64,
}

impl ProcCtl {
	pub(crate) const fn free() -> Self {
		Self {
			used: false,
			pid: 0,
			ppid: 0,
			exited: false,
			exit_code: 0,
			term_signal: 0,
			root_pa: 0,
			parent: NO_PARENT,
			sig: SigState::new(),
			itimer_next: 0,
			itimer_interval: 0,
			mem_ctx: TaMemCtx {
				heap_top: 0,
				heap_mapped_end: 0,
				mmap_pages_used: 0,
				curr_mmap_pa: 0,
			},
		}
	}
}

/// 由父进程控制块构造 fork 出的子进程控制块.
///
/// 子进程继承父进程的处置表与屏蔽集合, 待投递集合清零, 间隔定时器不继承.
pub fn fork_child_state(
	parent: &ProcCtl,
	parent_slot: usize,
	child_pid: u64,
	root_pa: u64,
	mem_ctx: TaMemCtx,
) -> ProcCtl {
	ProcCtl {
		used: true,
		pid: child_pid,
		ppid: parent.pid,
		exited: false,
		exit_code: 0,
		term_signal: 0,
		root_pa,
		parent: parent_slot,
		sig: parent.sig.inherited_from(),
		itimer_next: 0,
		itimer_interval: 0,
		mem_ctx,
	}
}

/// 构造 wait4 写出的 32 位状态字.
///
/// 被信号终止时低 7 位为信号编号; 正常退出时高 8 位为退出码低 8 位.
pub fn wait_status_word(exit_code: u64, term_signal: u8) -> u32 {
	if term_signal != 0 {
		return (term_signal & 0x7f) as u32;
	}
	((exit_code & 0xff) << 8) as u32
}

/// 让一个进程的间隔定时器到达下一次到期. 返回本次是否投递了 SIGALRM.
///
/// 一次性定时器到期后清 0, 周期定时器把下次到期时刻加上周期.
pub fn expire_itimer(p: &mut ProcCtl, now: u64) -> bool {
	if !p.used || p.exited || p.itimer_next == 0 || now < p.itimer_next {
		return false;
	}
	p.itimer_next = if p.itimer_interval != 0 {
		p.itimer_next + p.itimer_interval
	} else {
		0
	};
	sig::post(&mut p.sig, sig::SIGALRM);
	true
}

/// 本 hart 进入 S 模式时的进程槽快照.
static TRAP_PROC: AtomicUsize = AtomicUsize::new(0);

/// 在陷态入口记录当时的进程槽.
pub fn note_trap_proc(slot: usize) {
	TRAP_PROC.store(slot, Ordering::Relaxed);
}

/// 本次陷阱所属的进程槽. 同一次陷阱处理内保持不变.
pub fn trap_proc() -> usize {
	TRAP_PROC.load(Ordering::Relaxed)
}
