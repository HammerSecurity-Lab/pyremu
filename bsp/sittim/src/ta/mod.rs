//! 可信应用: 映像装载、签名清单与批次校验.
//!
//! `elf` 子模块解析并映射可信应用映像; `manifest` 子模块定义清单布局并做有界
//! 解析; `loader` 子模块取得清单、验签, 并逐项核对载荷与 argv.

use crate::boot::BootArgs;
use crate::trap::fatal;

pub mod elf;

mod loader;
mod manifest;

pub use loader::{Item, MAX_ITEMS, load_failed, verify_all, verify_member};

/// 按启动参数记录批成员身份, 并设置不可恢复故障的处置.
///
/// 批成员由调度循环运行, 没有宿主为它处理终止后的现场: 成员内的不可恢复故障
/// 必须终止本成员, 否则整批的等待永远得不到满足.
pub fn note_boot_args(args: &BootArgs) {
	if args.manifest_pa != 0 {
		fatal::set_terminate(1);
	}
}
