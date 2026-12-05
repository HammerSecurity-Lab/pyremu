//! 不可恢复故障的处置.

use core::sync::atomic::{AtomicU64, Ordering};

/// 不可恢复故障的处置.
pub enum FatalAction {
	/// 交回失败结论并终止本飞地, 退出码为给定的值.
	Exit(u64),
	/// 冻结挂起并保持中断打开, 由宿主终止本飞地.
	Park,
}

/// 终止本飞地时交回的退出码; 0 表示冻结挂起.
static TERMINATE_CODE: AtomicU64 = AtomicU64::new(0);

/// 设置不可恢复故障的处置: 终止本飞地时交回的退出码, 0 表示冻结挂起.
pub fn set_terminate(exit_code: u64) {
	TERMINATE_CODE.store(exit_code, Ordering::Relaxed);
}

/// 本飞地不可恢复故障的处置.
pub fn current_fatal_action() -> FatalAction {
	let exit_code = TERMINATE_CODE.load(Ordering::Relaxed);
	if exit_code == 0 {
		FatalAction::Park
	} else {
		FatalAction::Exit(exit_code)
	}
}
