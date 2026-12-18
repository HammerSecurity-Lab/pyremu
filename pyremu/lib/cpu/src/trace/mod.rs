//! 基本块在物理内存上的执行轨迹追踪.
//!
//! 追踪器在加速执行路径上记录每个基本块的起始物理地址、字节长度与 hart 编号.
//! 基本块在取指物理地址不连续或执行控制转移、陷入类指令时结束; 记录写入由
//! Python 侧提供的共享缓冲区, 缓冲区满时只累加丢弃计数.
//!
//! 追踪逻辑由 Cargo 特性 ``trace`` 开启; 未开启时只保留 FFI 数据结构以维持
//! Python ctypes 布局一致.

#[cfg(feature = "trace")]
pub mod block;
pub mod ffi;
#[cfg(feature = "trace")]
pub mod recorder;

#[cfg(feature = "trace")]
pub use block::{is_block_end_16, is_block_end_32};
pub use ffi::{FfiTraceCtx, TraceRecord};
#[cfg(feature = "trace")]
pub use recorder::BlockRecorder;

/// 返回当前加速执行库是否以 trace 特性构建.
#[no_mangle]
pub extern "C" fn trace_supported() -> u8 {
	u8::from(cfg!(feature = "trace"))
}
