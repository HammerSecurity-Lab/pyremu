use std::sync::LazyLock;

static CLOCK_EPOCH: LazyLock<std::time::Instant> =
	LazyLock::new(std::time::Instant::now);

/// 当前时刻相对进程参考时刻的纳秒数.
pub(crate) fn monotonic_ns() -> u64 {
	CLOCK_EPOCH.elapsed().as_nanos() as u64
}
