//! 宿主侧执行看门狗的跨 FFI 结构.

/// 跨 FFI 边界的宿主侧执行看门狗.
///
/// 同样定义于 FfiDevicesCtx, 但不含任何设备寄存器,
/// 只携带本轮加速执行的超时时间 ``timeout_ns``, 取 0 表示不启用.
/// 看门狗线程 ``watchdog_loop`` 以 ``module.st_time_val`` 为起点, 真实流逝时间达到
/// ``timeout_ns`` 后经 ``request_stop`` 与 ``unpark_all_harts`` 以
/// ``exit_reason::TIMEOUT`` 终止本轮加速执行.
#[repr(C)]
pub struct FfiWatchdogCtx {
	pub timeout_ns: u64,
}
