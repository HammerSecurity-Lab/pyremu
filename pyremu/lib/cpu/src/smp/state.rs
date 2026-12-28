//! 每轮加速执行共享的模块状态与停止信息.

use std::sync::{
	atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering},
	Mutex,
};

use crate::consts::exit_reason;
#[cfg(feature = "trace")]
use crate::hook::HookCtx;
use crate::interrupt::MSIP_PENDING_STRIDE;
use crate::utils::tick::monotonic_ns;

use super::wake::kick_all;

/// hart 置位全局停止标志的原因.
#[derive(Clone, Copy)]
pub struct StopInfo {
	pub reason: u8,
	pub hart_id: u8,
	pub pc: u64,
	pub instr: u32,
	pub trap_cause: u32,
	pub trap_tval: u64,
	pub trap_is_interrupt: u8,
	pub trap_delegated: u8,
}

impl StopInfo {
	pub const fn empty() -> Self {
		StopInfo {
			reason: exit_reason::NORMAL,
			hart_id: 0,
			pc: 0,
			instr: 0,
			trap_cause: 0,
			trap_tval: 0,
			trap_is_interrupt: 0,
			trap_delegated: 0,
		}
	}
}

/// 各 hart 线程共享的全局协调状态.
///
/// 每次 ``run_parallel`` 调用对应一个实例
pub struct ModuleState {
	/// 为真时, 全部 hart 线程必须在下一条指令退出.
	pub stop_flag: AtomicBool,
	/// 停止事件的具体信息, 由触发停止的 hart 写入.
	/// 由 ``Mutex`` 保护, 保证只有一个 hart 写入.
	pub stop_info: Mutex<StopInfo>,
	/// 当前处于 WFI 自旋等待的 hart 数量.
	pub wfi_count: AtomicU32,
	/// 已退出的 hart 线程数, 供时钟与看门狗线程在全部 hart 结束后退出.
	pub exited_harts: AtomicU32,
	/// 每个 hart 的 WFI 状态标志, 下标为 hart_id.
	/// hart 进入 WFI 时把自身槽位置为 1, 离开时置为 0.
	pub wfi_flags: Box<[AtomicU8]>,
	/// 未停机的 hart 数量. 在线程创建之前设置一次, 之后只读.
	pub active_hart_num: u32,
	/// 已发生的 TLB 刷新次数. 使既有翻译条目失效的动作各算一次: 受调试程序
	/// 执行 SFENCE.VMA 或改写 satp, 调试器刷新 TLB 或回滚快照, 装入固件.
	/// 该计数由调用方持有, 引擎在每轮开始时装入, 结束时写回, 故两次调用之间
	/// 发生的刷新对引擎内的条目同样生效.
	///
	/// 用计数而不是一个"已失效"标志: 标志上的清除与置位并发时, 清除可能覆盖
	/// 紧随其后的置位, 使某个 hart 漏掉一次失效; 计数只增不减, 各 hart 比较
	/// 取值即可判定, 多标记不影响正确性. 由此不必为跨 hart 失效发送核间中断.
	pub tlb_flush_cnt: AtomicU64,
	/// 各 hart 上次见到的 ``tlb_flush_cnt``. 与 ``tlb_flush_cnt`` 不相等时,
	/// 该 hart 在取下一条指令或访问数据之前把自己两个 TLB 的条目全部标为陈旧,
	/// 下一次访问重新遍历页表.
	pub tlb_flush_cnt_per_hart: Box<[AtomicU64]>,
	/// 调用方是否给出了上述两处计数的存放位置. 为真时计数跨调用保留, 引擎
	/// 进入执行循环时不清空任何条目. 为假时计数只在本轮内有效, 各 hart 在
	/// 进入执行循环之前清空自己的两个 TLB: 上一轮留下的条目是否仍然有效
	/// 没有判定依据.
	pub is_flush_cnt_persistent: bool,
	/// 每个 hart 的 LR 与 SC 预留内存空间. 用于保存该 hart 预留的物理地址,
	/// 0 表示没有预留. 任一存储指令写入同一物理地址时清除所有 hart 上匹配
	/// 的预留, 保证多 hart 下 LR 与 SC 的语义正确. RISC-V 规范 §8.2 规定:
	/// 某 hart 上成功的 SC 使该 hart 上的任何 LR 失效, 任何 hart 上成功的
	/// AMO、SC 或存储指令写入预留集合时, 使该 hart 上的任何 LR 失效.
	pub lr_reserved: Box<[AtomicU64]>,
	/// 每个 hart 的跨线程 MSIP 通知. 其余 hart 写入该 hart 的 CLINT MSIP 时,
	/// 在此处以 Release 原子地置位; 本 hart 的 ``sync_msip`` 以 swap(0, Acquire)
	/// 读出并清除, 再合并进 ``HartState.mip``. 这样避免了发送方直接写入与接收方
	/// ``sync_mtip`` 与 ``sync_msip`` 调用之间对 ``HartState.mip`` 的非原子读改写竞争.
	pub msip_pending: Box<[AtomicU64]>,
	pub st_time_val: std::time::Instant,
	/// 本批开始执行的时刻, 单位为相对进程参考时刻的纳秒.
	///
	/// 由 ``run_harts`` 在取得执行锁之后写入. 看门狗以它为超时基准, 等待执行
	/// 锁的时间不计入超时.
	pub start_ns: AtomicU64,
	/// ``marshall_hart`` 写入的 mtime 基准值.
	pub time_base_val: u64,
	/// 每 hart 在本轮加速执行开始时的指令计数, 由 ``marshall_hart`` 记录.
	/// ``advance_clock_source`` 用 ``state.total_instrs - instr_ref_num[hid]``
	pub instr_ref_num: Box<[u64]>,
	/// 本轮已换算为 mtime 的最大指令增量. 各 hart 以取最大值的方式推进它,
	/// 只有领先的增量才计入 mtime.
	pub max_progress: AtomicU64,
	/// 本轮注册的执行钩子; 未注册时为 None.
	#[cfg(feature = "trace")]
	pub hook: Option<HookCtx>,
}

impl ModuleState {
	pub fn new(
		harts_num: u32,
		active_hart_num: u32,
		init_flush_cnt: u64,
		init_flush_cnt_per_hart: Box<[u64]>,
		is_flush_cnt_persistent: bool,
		time_base_val: u64,
		instr_ref_num: Box<[u64]>,
	) -> Self {
		let mut v = Vec::with_capacity(harts_num as usize);
		let mut gv = Vec::with_capacity(harts_num as usize);
		let mut rv = Vec::with_capacity(harts_num as usize);
		let mut mv = Vec::with_capacity((harts_num as usize) * MSIP_PENDING_STRIDE);
		for hid in 0..harts_num as usize {
			v.push(AtomicU8::new(0));
			gv.push(AtomicU64::new(init_flush_cnt_per_hart[hid]));
			rv.push(AtomicU64::new(0));
		}
		for _ in 0..(harts_num as usize) * MSIP_PENDING_STRIDE {
			mv.push(AtomicU64::new(0));
		}
		ModuleState {
			stop_flag: AtomicBool::new(false),
			stop_info: Mutex::new(StopInfo::empty()),
			wfi_count: AtomicU32::new(0),
			exited_harts: AtomicU32::new(0),
			wfi_flags: v.into_boxed_slice(),
			active_hart_num,
			tlb_flush_cnt: AtomicU64::new(init_flush_cnt),
			tlb_flush_cnt_per_hart: gv.into_boxed_slice(),
			is_flush_cnt_persistent,
			lr_reserved: rv.into_boxed_slice(),
			msip_pending: mv.into_boxed_slice(),
			st_time_val: std::time::Instant::now(),
			start_ns: AtomicU64::new(monotonic_ns()),
			time_base_val,
			instr_ref_num,
			max_progress: AtomicU64::new(0),
			#[cfg(feature = "trace")]
			hook: None,
		}
	}

	/// 登记本轮执行钩子.
	#[cfg(feature = "trace")]
	pub fn set_hook(&mut self, hook: Option<HookCtx>) {
		self.hook = hook;
	}

	/// 记录本批开始执行的时刻.
	pub fn mark_started(&self) {
		self.start_ns.store(monotonic_ns(), Ordering::Release);
	}

	/// 使能停止标志并记录原因. 只有第一个调用方生效, 后续调用方被忽略.
	pub fn request_stop(&self, info: StopInfo) {
		if self.stop_flag.swap(true, Ordering::Release) {
			return; // 已处于停止状态
		}
		if let Ok(mut guard) = self.stop_info.lock() {
			*guard = info;
		}
		kick_all();
	}

	/// 判定未停机的 hart 是否全部处于 WFI 等待.
	#[inline]
	pub fn all_in_wfi(&self) -> bool {
		self.wfi_count.load(Ordering::Acquire) >= self.active_hart_num
	}
}
