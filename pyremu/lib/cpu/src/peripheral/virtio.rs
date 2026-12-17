//! 在加速执行引擎内处理 virtio 设备的 MMIO 访问, 寄存器读写无需退出到 Python.
//!
//! 设备特性、队列描述符与配置空间的读都由 Rust 直接处理. 偏移 0x050 的
//! ``QueueNotify`` 对未启用内联队列的设备返回 ``None``, 由调用方强制 MMIO 退出;
//! 队列在退出链接库执行上下文后由 Python 清空, 并跳过重复的执行. 网卡启用
//! ``net_offload`` 后由引擎内联处理收发队列.

use crate::ffi::{FfiVirtIoCtx, VIRTIO_CFG_SPACE_BYTES, VIRTIO_MAX_QUEUES};
use crate::peripheral::virtio_net;
use crate::state::HartState;

/// 偏移 0x100 起的配置空间起始地址.
const CONFIG_OFFSET: u64 = 0x100;

/// 当前选中的队列下标; 越界时与 Python 侧一致地退回队列 0.
#[inline]
fn current_queue(ctx: &FfiVirtIoCtx) -> usize {
	let sel = ctx.queue_sel as usize;
	if sel < ctx.num_queues as usize && sel < VIRTIO_MAX_QUEUES {
		sel
	} else {
		0
	}
}

/// 读取配置空间中以 ``local`` 为起始的 4 字节小端字, 越界部分补 0.
fn read_cfg_word(ctx: &FfiVirtIoCtx, local: u64) -> u64 {
	if local >= VIRTIO_CFG_SPACE_BYTES as u64 {
		return 0;
	}
	let start = local as usize;
	let mut val = 0u64;
	for i in 0..4 {
		if start + i < VIRTIO_CFG_SPACE_BYTES {
			val |= (ctx.cfg_space[start + i] as u64) << (8 * i);
		}
	}
	val
}

/// 在加速执行引擎内就地处理 virtio 设备的 MMIO 访问. ``raw`` 指向 FFI 的
/// virtio 状态, 基址取自其中的 ``base`` 字段. 返回值:
/// - ``Some(data)``: 读成功, 调用方把 data 写入目标寄存器.
/// - ``Some(0)``: 写成功.
/// - ``None``: pa 不在 virtio MMIO 范围内, 或该访问必须强制 MMIO 退出:
///   ``QueueNotify``、``QueueReady`` 与写入 0 的 ``Status`` 交由 Python 重新执行
///   存储指令并处理队列或复位; 清空全部中断位的 ``InterruptACK`` 同样强制退出,
///   由 Python 拉低 PLIC 中断线.
pub fn try_handle_virtio(
	pa: u64,
	is_write: bool,
	write_data: u64,
	_size: u8,
	raw: *mut FfiVirtIoCtx,
	state: &mut HartState,
) -> Option<u64> {
	if raw.is_null() {
		return None;
	}
	let ctx = unsafe { &mut *raw };
	if ctx.base == 0 {
		return None;
	}
	let offset = pa.wrapping_sub(ctx.base);
	if offset >= 0x200 {
		return None;
	}
	if is_write {
		virtio_write(offset, write_data, ctx, state)
	} else {
		virtio_read(offset, ctx)
	}
}

/// 就地处理 virtio 的 MMIO 写, 返回值约定见 ``try_handle_virtio``.
fn virtio_write(
	offset: u64,
	write_data: u64,
	ctx: &mut FfiVirtIoCtx,
	state: &mut HartState,
) -> Option<u64> {
	match offset {
		// DeviceFeaturesSel: 0x014, 选择设备特性页
		0x014 => {
			ctx.device_features_sel = write_data as u32;
			Some(0)
		}
		// DriverFeatures: 0x020, 按 driver_features_sel 选择要写入的特性页
		0x020 => {
			let sel = ctx.driver_features_sel;
			if sel < 2 {
				let shift = sel * 32;
				let mask = 0xFFFF_FFFFu64 << shift;
				let val = ((write_data as u64) & 0xFFFF_FFFF) << shift;
				ctx.driver_features = (ctx.driver_features & !mask) | val;
			}
			Some(0)
		}
		// DriverFeaturesSel: 0x024, 选择驱动特性页
		0x024 => {
			ctx.driver_features_sel = write_data as u32;
			Some(0)
		}
		// QueueSel: 0x030, 选择队列
		0x030 => {
			ctx.queue_sel = write_data as u32;
			Some(0)
		}
		// QueueNum: 0x038, 取值不超过 queue_num_max
		0x038 => {
			let q = current_queue(ctx);
			ctx.queue_num[q] = core::cmp::min(write_data as u32, ctx.queue_num_max);
			Some(0)
		}
		// QueueReady: 0x044. 写该寄存器时 Python 侧重置队列消费位置,
		// 故强制退出由 Python 侧设备模型处理.
		0x044 => None,
		// QueueNotify: 0x050. 网卡在 net_offload 时由引擎内联处理队列,
		// 其余设备强制 MMIO 退出, 交由 Python 侧处理队列.
		0x050 => {
			if ctx.net_offload != 0 && ctx.device_id == 1 {
				virtio_net::handle_notify(ctx, write_data as u8, state);
				return Some(0);
			}
			ctx.notify_pending = 1;
			ctx.notify_queue = write_data as u8;
			None
		}
		// InterruptStatus: 0x060, 写入即置位中断位
		0x060 => {
			ctx.interrupt_status |= write_data as u32;
			Some(0)
		}
		// InterruptACK: 0x064, 清空中断位. 网卡内联路径在引擎内同步中断线;
		// 其余设备在 ACK 前 ISR 非零且 ACK 后归零时强制 MMIO 退出.
		0x064 => {
			let old = ctx.interrupt_status;
			let new = old & !(write_data as u32);
			if new == 0 && old != 0 {
				if ctx.net_offload != 0 && ctx.device_id == 1 {
					ctx.interrupt_status = new;
					virtio_net::publish_irq(ctx, state, false);
					return Some(0);
				}
				return None;
			}
			ctx.interrupt_status = new;
			Some(0)
		}
		// Status: 0x070, 写入 0 复位设备. 复位强制 MMIO 退出, 由 Python 侧的
		// 设备模型执行: 队列的消费位置与中断线电平不由本结构体持有, 在此只清零
		// 寄存器字段会使驱动从 avail ring 索引 0 重新提交之后, 设备仍按旧的消费
		// 位置比较, 重复处理驱动已经回收的描述符并把数据写入已改作他用的缓冲区.
		0x070 => {
			if write_data != 0 {
				ctx.status = write_data as u32;
				return Some(0);
			}
			None
		}
		// QueueDescLow 与 QueueDescHigh: 0x080 与 0x084
		0x080 => {
			let q = current_queue(ctx);
			ctx.queue_desc[q] = (ctx.queue_desc[q] & 0xFFFF_FFFF_0000_0000)
				| (write_data as u64 & 0xFFFF_FFFF);
			Some(0)
		}
		0x084 => {
			let q = current_queue(ctx);
			ctx.queue_desc[q] = (ctx.queue_desc[q] & 0xFFFF_FFFF)
				| ((write_data as u64 & 0xFFFF_FFFF) << 32);
			Some(0)
		}
		// QueueDriverLow 与 QueueDriverHigh: 0x090 与 0x094
		0x090 => {
			let q = current_queue(ctx);
			ctx.queue_driver[q] = (ctx.queue_driver[q] & 0xFFFF_FFFF_0000_0000)
				| (write_data as u64 & 0xFFFF_FFFF);
			Some(0)
		}
		0x094 => {
			let q = current_queue(ctx);
			ctx.queue_driver[q] = (ctx.queue_driver[q] & 0xFFFF_FFFF)
				| ((write_data as u64 & 0xFFFF_FFFF) << 32);
			Some(0)
		}
		// QueueDeviceLow 与 QueueDeviceHigh 分别对应 0x0A0 与 0x0A4
		0x0A0 => {
			let q = current_queue(ctx);
			ctx.queue_device[q] = (ctx.queue_device[q] & 0xFFFF_FFFF_0000_0000)
				| (write_data as u64 & 0xFFFF_FFFF);
			Some(0)
		}
		0x0A4 => {
			let q = current_queue(ctx);
			ctx.queue_device[q] = (ctx.queue_device[q] & 0xFFFF_FFFF)
				| ((write_data as u64 & 0xFFFF_FFFF) << 32);
			Some(0)
		}
		// 配置空间位于 0x100 起, 只读。其余未定义偏移的写入同样无效果.
		_ => Some(0),
	}
}

/// 处理 virtio 的 MMIO 读, 返回值约定见 ``try_handle_virtio``.
fn virtio_read(offset: u64, ctx: &FfiVirtIoCtx) -> Option<u64> {
	match offset {
		// MagicValue: 0x000
		0x000 => Some(0x74726976),
		// Version: 0x004
		0x004 => Some(0x2),
		// DeviceID: 0x008, 1 为网卡, 2 为块设备
		0x008 => Some(ctx.device_id as u64),
		// VendorID: 0x00C
		0x00C => Some(0x0),
		// DeviceFeatures: 0x010, 按 device_features_sel 选择特性页
		0x010 => {
			let sel = ctx.device_features_sel;
			if sel < 2 {
				Some((ctx.dev_feats >> (sel * 32)) & 0xFFFF_FFFF)
			} else {
				Some(0)
			}
		}
		// QueueNumMax: 0x034
		0x034 => Some(ctx.queue_num_max as u64),
		// InterruptStatus: 0x060
		0x060 => Some(ctx.interrupt_status as u64),
		// Status: 0x070
		0x070 => Some(ctx.status as u64),
		// ConfigGeneration: 0x0FC
		0x0FC => Some(0),
		// 配置空间: 0x100 起
		off if off >= CONFIG_OFFSET => Some(read_cfg_word(ctx, off - CONFIG_OFFSET)),
		_ => Some(0),
	}
}

#[cfg(test)]
mod tests {
	use super::try_handle_virtio;
	use crate::ffi::FfiVirtIoCtx;
	use crate::state::HartState;

	fn handle(
		pa: u64,
		is_write: bool,
		data: u64,
		size: u8,
		ctx: *mut FfiVirtIoCtx,
	) -> Option<u64> {
		let mut state: HartState = unsafe { std::mem::zeroed() };
		try_handle_virtio(pa, is_write, data, size, ctx, &mut state)
	}

	fn make_ctx() -> FfiVirtIoCtx {
		let mut ctx: FfiVirtIoCtx = unsafe { std::mem::zeroed() };
		ctx.base = 0x1000_8000;
		ctx.device_id = 2;
		ctx.num_queues = 1;
		ctx.queue_num_max = 256;
		ctx
	}

	/// ACK 清空全部中断位时必须强制 MMIO 退出, 返回 ``None``: 否则 PLIC complete
	/// 的处理会读到过时的高电平, pending 被重新置位, 产生虚假中断.
	#[test]
	fn ack_clearing_all_bits_forces_mmio_exit() {
		let mut ctx = make_ctx();
		ctx.interrupt_status = 1;
		let r = handle(
			0x1000_8000 + 0x064,
			true,
			1,
			4,
			&mut ctx as *mut FfiVirtIoCtx,
		);
		assert_eq!(r, None, "ACK 清空全部中断位应强制 MMIO 退出以同步拉低电平");
	}

	/// ACK 只清除部分中断位且 ISR 仍非零时就地处理, 不退出加速执行, 无需拉低中断线电平.
	#[test]
	fn ack_clearing_partial_bits_stays_inline() {
		let mut ctx = make_ctx();
		ctx.interrupt_status = 0b11;
		let r = handle(
			0x1000_8000 + 0x064,
			true,
			1,
			4,
			&mut ctx as *mut FfiVirtIoCtx,
		);
		assert_eq!(r, Some(0), "部分清除应内联处理");
		assert_eq!(ctx.interrupt_status, 0b10, "应仅清除 ACK 指定位");
	}

	/// ACK 写入 0 时不改变 ISR, 就地处理.
	#[test]
	fn ack_zero_stays_inline() {
		let mut ctx = make_ctx();
		ctx.interrupt_status = 1;
		let r = handle(
			0x1000_8000 + 0x064,
			true,
			0,
			4,
			&mut ctx as *mut FfiVirtIoCtx,
		);
		assert_eq!(r, Some(0));
		assert_eq!(ctx.interrupt_status, 1);
	}

	/// 写 Status=0 复位设备时必须强制 MMIO 退出, 返回 ``None``, 且不改动本结构体.
	///
	/// 队列的消费位置 ``last_avail_idx`` 与中断线电平由 Python 侧的设备模型持有.
	/// 若在引擎内直接清零寄存器字段, 驱动复位后从 avail ring 索引 0 重新提交时,
	/// 设备仍按复位之前的消费位置比较 ``avail.idx``, 会继续消费其后并不存在的
	/// 条目, 重复处理驱动已经回收的描述符, 并把旧数据写入已改作他用的缓冲区.
	#[test]
	fn status_zero_forces_mmio_exit_without_touching_state() {
		let mut ctx = make_ctx();
		ctx.status = 0x0F; // DRIVER_OK 等位均置位
		ctx.queue_ready[0] = 1;
		ctx.queue_desc[0] = 0x1000;
		ctx.queue_driver[0] = 0x2000;
		ctx.queue_device[0] = 0x3000;

		let r = handle(
			0x1000_8000 + 0x070,
			true,
			0,
			4,
			&mut ctx as *mut FfiVirtIoCtx,
		);

		assert_eq!(r, None, "复位必须移交 Python 侧设备模型执行");
		assert_eq!(ctx.status, 0x0F, "复位写不得在引擎内改动状态");
		assert_eq!(ctx.queue_ready[0], 1);
		assert_eq!(ctx.queue_desc[0], 0x1000);
		assert_eq!(ctx.queue_driver[0], 0x2000);
		assert_eq!(ctx.queue_device[0], 0x3000);
	}

	/// 写入非零的 Status 就地置位, 不退出加速执行.
	#[test]
	fn status_nonzero_stays_inline() {
		let mut ctx = make_ctx();
		ctx.status = 1;
		let r = handle(
			0x1000_8000 + 0x070,
			true,
			3,
			4,
			&mut ctx as *mut FfiVirtIoCtx,
		);
		assert_eq!(r, Some(0));
		assert_eq!(ctx.status, 3);
	}

	/// 写 QueueReady 时强制 MMIO 退出, 由 Python 侧重置队列消费位置.
	#[test]
	fn queue_ready_forces_mmio_exit() {
		let mut ctx = make_ctx();
		let r = handle(
			0x1000_8000 + 0x044,
			true,
			1,
			4,
			&mut ctx as *mut FfiVirtIoCtx,
		);
		assert_eq!(r, None);
		assert_eq!(ctx.queue_ready[0], 0, "寄存器由 Python 侧改写");
	}

	/// QueueNotify 记录队列索引并强制退出.
	#[test]
	fn queue_notify_records_queue_and_forces_exit() {
		let mut ctx = make_ctx();
		ctx.num_queues = 2;
		let r = handle(
			0x1000_8000 + 0x050,
			true,
			1,
			4,
			&mut ctx as *mut FfiVirtIoCtx,
		);
		assert_eq!(r, None);
		assert_eq!(ctx.notify_pending, 1);
		assert_eq!(ctx.notify_queue, 1);
	}

	/// 网卡启用内联队列后 QueueNotify 不再强制退出, 且不置位待处理标志.
	#[test]
	fn net_offload_queue_notify_stays_inline() {
		let mut ctx = make_ctx();
		ctx.device_id = 1;
		ctx.net_offload = 1;
		ctx.num_queues = 2;
		let r = handle(
			0x1000_8000 + 0x050,
			true,
			1,
			4,
			&mut ctx as *mut FfiVirtIoCtx,
		);
		assert_eq!(r, Some(0));
		assert_eq!(ctx.notify_pending, 0);
	}

	/// 网卡启用内联队列后, 清空全部中断位的 ACK 在引擎内完成并清零状态.
	#[test]
	fn net_offload_ack_clearing_all_bits_stays_inline() {
		let mut ctx = make_ctx();
		ctx.device_id = 1;
		ctx.net_offload = 1;
		ctx.interrupt_status = 1;
		let r = handle(
			0x1000_8000 + 0x064,
			true,
			1,
			4,
			&mut ctx as *mut FfiVirtIoCtx,
		);
		assert_eq!(r, Some(0));
		assert_eq!(ctx.interrupt_status, 0);
	}

	/// 队列地址寄存器按 QueueSel 写入对应队列的字段, 不影响另一条队列.
	#[test]
	fn queue_address_writes_follow_queue_sel() {
		let mut ctx = make_ctx();
		ctx.num_queues = 2;
		ctx.queue_desc[0] = 0xAAAA;
		// 选择队列 1 并写入描述符表地址的低 32 位与高 32 位.
		handle(
			0x1000_8000 + 0x030,
			true,
			1,
			4,
			&mut ctx as *mut FfiVirtIoCtx,
		);
		handle(
			0x1000_8000 + 0x080,
			true,
			0x1234_5678,
			4,
			&mut ctx as *mut FfiVirtIoCtx,
		);
		handle(
			0x1000_8000 + 0x084,
			true,
			0x9ABC_DEF0,
			4,
			&mut ctx as *mut FfiVirtIoCtx,
		);
		assert_eq!(ctx.queue_desc[1], 0x9ABC_DEF0_1234_5678);
		assert_eq!(ctx.queue_desc[0], 0xAAAA, "另一条队列不得被改写");

		// 队列下标越界时退回队列 0.
		handle(
			0x1000_8000 + 0x030,
			true,
			7,
			4,
			&mut ctx as *mut FfiVirtIoCtx,
		);
		handle(
			0x1000_8000 + 0x080,
			true,
			0xDEAD_BEEF,
			4,
			&mut ctx as *mut FfiVirtIoCtx,
		);
		assert_eq!(ctx.queue_desc[0], 0xDEAD_BEEF);
	}

	/// 网卡的设备编号、特性与配置空间读与设备上下文一致.
	#[test]
	fn net_device_id_features_and_config_space_read() {
		let mut ctx = make_ctx();
		ctx.device_id = 1;
		ctx.dev_feats = (1u64 << 32) | (1u64 << 5);
		ctx.cfg_space[..6].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
		ctx.cfg_space[6] = 1; // 链路状态置位

		let base = 0x1000_8000;
		assert_eq!(handle(base + 0x008, false, 0, 4, &mut ctx), Some(1));
		// 特性页选择为 1 时读出高 32 位, 含 VIRTIO_F_VERSION_1.
		handle(base + 0x014, true, 1, 4, &mut ctx);
		assert_eq!(handle(base + 0x010, false, 0, 4, &mut ctx), Some(1));
		handle(base + 0x014, true, 0, 4, &mut ctx);
		assert_eq!(handle(base + 0x010, false, 0, 4, &mut ctx), Some(1 << 5));
		// 配置空间按 4 字节小端字返回 MAC 与链路状态.
		assert_eq!(
			handle(base + 0x100, false, 0, 4, &mut ctx),
			Some(0x0000_0002)
		);
		assert_eq!(
			handle(base + 0x104, false, 0, 4, &mut ctx),
			Some(0x0001_0100)
		);
		assert_eq!(
			handle(base + 0x200, false, 0, 4, &mut ctx),
			None,
			"窗口外访问不由本设备处理"
		);
	}
}
