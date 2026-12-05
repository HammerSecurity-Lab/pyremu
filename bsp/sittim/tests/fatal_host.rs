//! 不可恢复故障处置在主机目标上的单元测试入口.

#![allow(dead_code)]

#[path = "../src/trap/fatal.rs"]
mod fatal;

use fatal::{FatalAction, current_fatal_action, set_terminate};

#[test]
fn terminate_code_selects_disposition() {
	set_terminate(1);
	assert!(matches!(current_fatal_action(), FatalAction::Exit(1)));
	set_terminate(0);
	assert!(matches!(current_fatal_action(), FatalAction::Park));
}
