//! 常驻工作线程池: hart 线程、看门狗线程与时钟线程跨批次复用.
//!
//! 每轮 ``run_parallel`` 把本轮的全部指针写入一个批次快照, 唤醒等待中的线程,
//! 全部线程返回后由调用方收回. hart 线程与 eventfd 按需增长: 首次调用与随后
//! 更大的 hart 数都会补建, 之后较小批次让多余线程留在等待槽中.
//!
//! 线程句柄与 eventfd 的缓冲区按 ``MAX_POOL_HARTS`` 预留容量, 增长时不重新
//! 分配, 因此唤醒目标表只需登记一次; 本批活动的 hart 数在派发前单独更新.

use std::sync::{Arc, Condvar, Mutex};

use crate::ffi::FfiExtIrqCtx;
use crate::state::hart_worker;
use super::context::{SharedDevCtx, SharedMemCtx, SharedPmpCtx};
use super::state::ModuleState;
use super::wake;
use crate::interrupt::IrqCtx;
use crate::state::HartState;

use super::scheduler::{clock_loop, watchdog_loop};
use super::HartRun;

/// 线程池允许的 hart 数上限. 缓冲区按此容量预留, 扩容不重新分配.
/// 池内线程总数为该值加看门狗线程与时钟线程共 2 个; termio 的守护线程
/// 不属于线程池, 不计入此上限.
const MAX_POOL_HARTS: u32 = 256;

/// 一轮加速执行所需的上下文. 全部指针只在调用方等待本轮的期间有效.
pub(crate) struct Batch {
	pub harts_num: u32,
	pub states: *mut HartState,
	pub stop_flag: *const u8,
	pub ext_irq: *mut FfiExtIrqCtx,
	pub irq: *const IrqCtx,
	pub mem: SharedMemCtx,
	pub pmp: SharedPmpCtx,
	pub dev: SharedDevCtx,
	pub module: Arc<ModuleState>,
	pub breakpoints: &'static [u64],
	pub timeout_ns: u64,
}

unsafe impl Send for Batch {}
unsafe impl Sync for Batch {}

struct Slot {
	generation: u64,
	done: u32,
	job: Option<Arc<Batch>>,
	shutdown: bool,
}

/// 工作线程与调用方共享的调度槽.
struct Shared {
	slot: Mutex<Slot>,
	cv: Condvar,
}

impl Shared {
	/// 取得下一批; 线程池关闭时返回 None.
	///
	/// 新扩容出来的线程可能在两批之间开始等待: 此时序号已是上一批的取值,
	/// 但批次槽为空. 必须继续等待到有批次可执行, 不能把它当成关闭.
	fn next_batch(&self, seen: &mut u64) -> Option<Arc<Batch>> {
		let mut slot = self.slot.lock().unwrap();
		loop {
			if slot.shutdown {
				return None;
			}
			if slot.generation != *seen && slot.job.is_some() {
				*seen = slot.generation;
				return slot.job.clone();
			}
			slot = self.cv.wait(slot).unwrap();
		}
	}

	/// 报告本批完成.
	fn finish(&self) {
		let mut slot = self.slot.lock().unwrap();
		slot.done += 1;
		drop(slot);
		self.cv.notify_all();
	}
}

pub(crate) struct Pool {
	shared: Arc<Shared>,
	handles: Vec<std::thread::JoinHandle<()>>,
	/// 前 capacity 项与 hart 编号一一对应, 供 ``unpark_all_harts`` 按下标取用.
	pub(crate) hart_threads: Vec<std::thread::Thread>,
	capacity: u32,
	fds: Vec<i32>,
	table: usize,
}

impl Pool {
	pub(crate) fn new(harts_num: u32) -> Pool {
		let shared = Arc::new(Shared {
			slot: Mutex::new(Slot {
				generation: 0,
				done: 0,
				job: None,
				shutdown: false,
			}),
			cv: Condvar::new(),
		});

		let mut fds: Vec<i32> = Vec::with_capacity(MAX_POOL_HARTS as usize);
		let mut handles: Vec<std::thread::JoinHandle<()>> =
			Vec::with_capacity(MAX_POOL_HARTS as usize + 2);
		let mut hart_threads: Vec<std::thread::Thread> =
			Vec::with_capacity(MAX_POOL_HARTS as usize);
		for hid in 0..harts_num {
			fds.push(unsafe { libc::eventfd(0, libc::EFD_NONBLOCK) });
			let sh = Arc::clone(&shared);
			let handle = std::thread::spawn(move || hart_loop(sh, hid));
			hart_threads.push(handle.thread().clone());
			handles.push(handle);
		}

		let sh = Arc::clone(&shared);
		let wd = std::thread::spawn(move || watchdog_loop_pool(sh));
		let watchdog_thread = wd.thread().clone();
		handles.push(wd);

		let sh = Arc::clone(&shared);
		let clk = std::thread::spawn(move || clock_loop_pool(sh));
		let clock_thread = clk.thread().clone();
		handles.push(clk);

		// fds 与 hart_threads 的缓冲区容量固定, 后续扩容不会移动它们,
		// 因此唤醒目标表与线程句柄切片只登记一次.
		let table = wake::publish_wake_table(fds.as_ptr(), harts_num);
		unsafe { &*table }.set_threads(hart_threads.as_ptr());
		wake::set_kick_watchdog(watchdog_thread.clone());
		wake::set_clock_thread(clock_thread.clone());

		Pool {
			shared,
			handles,
			hart_threads,
			capacity: harts_num,
			fds,
			table: table as usize,
		}
	}

	/// 按需扩容: 补建缺少的 hart 线程与 eventfd.
	pub(crate) fn ensure_capacity(&mut self, harts_num: u32) {
		assert!(
			harts_num <= MAX_POOL_HARTS,
			"hart 数 {harts_num} 超过线程池上限 {MAX_POOL_HARTS}"
		);
		if harts_num <= self.capacity {
			return;
		}
		for hid in self.capacity..harts_num {
			let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK) };
			self.fds.push(fd);
			let sh = Arc::clone(&self.shared);
			let handle = std::thread::spawn(move || hart_loop(sh, hid));
			self.hart_threads.push(handle.thread().clone());
			self.handles.push(handle);
		}
		self.capacity = harts_num;
	}

	/// 清除上批遗留的唤醒计数, 派发本批并等待全部线程返回.
	pub(crate) fn run(&self, batch: Batch) {
		drain_fds(&self.fds);
		unsafe { &*(self.table as *const wake::WakeTable) }
			.set_num(batch.harts_num);
		let total = batch.harts_num + 2;
		let batch = Arc::new(batch);
		let mut slot = self.shared.slot.lock().unwrap();
		slot.job = Some(Arc::clone(&batch));
		slot.done = 0;
		slot.generation = slot.generation.wrapping_add(1);
		self.shared.cv.notify_all();
		while slot.done < total {
			slot = self.shared.cv.wait(slot).unwrap();
		}
		slot.job = None;
	}
}

fn drain_fds(fds: &[i32]) {
	for &fd in fds {
		if fd < 0 {
			continue;
		}
		let mut count: u64 = 0;
		unsafe {
			libc::read(fd, &mut count as *mut u64 as *mut libc::c_void, 8);
		}
	}
}

impl Drop for Pool {
	/// 通知全部线程退出, 等待它们结束后释放 wake table 与 eventfd.
	fn drop(&mut self) {
		{
			let mut slot = self.shared.slot.lock().unwrap();
			slot.shutdown = true;
			slot.generation = slot.generation.wrapping_add(1);
		}
		self.shared.cv.notify_all();
		for handle in self.handles.drain(..) {
			let _ = handle.join();
		}
		if self.table != 0 {
			let table = self.table as *mut wake::WakeTable;
			self.table = 0;
			unsafe { Box::from_raw(table) }.unpublish();
		}
		for fd in self.fds.drain(..) {
			if fd >= 0 {
				unsafe { libc::close(fd) };
			}
		}
	}
}

fn hart_loop(shared: Arc<Shared>, hid: u32) {
	let mut seen: u64 = 0;
	while let Some(batch) = shared.next_batch(&mut seen) {
		if hid >= batch.harts_num {
			// 本批不需要这个 hart; 不执行也不计入完成数.
			continue;
		}
		unsafe { run_hart(&batch, hid) };
		shared.finish();
	}
}

unsafe fn run_hart(batch: &Batch, hid: u32) {
	let irq = unsafe { &*batch.irq };
	let state = unsafe { &mut *batch.states.add(hid as usize) };
	let pmp = if batch.pmp.num > 0 {
		SharedPmpCtx {
			cfg: batch.pmp.cfg.add(hid as usize * batch.pmp.num as usize),
			addr: batch.pmp.addr.add(hid as usize * batch.pmp.num as usize),
			num: batch.pmp.num,
		}
	} else {
		batch.pmp
	};
	let run = HartRun {
		hart_id: hid as u8,
		mem: batch.mem,
		pmp,
		dev: batch.dev,
		irq,
		module: &batch.module,
		breakpoints: batch.breakpoints,
		stop_flag: batch.stop_flag,
		ext_irq: batch.ext_irq,
	};
	hart_worker(state, &run);
	let _ = batch
		.module
		.exited_harts
		.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
	wake::kick_all();
}

fn watchdog_loop_pool(shared: Arc<Shared>) {
	let mut seen: u64 = 0;
	while let Some(batch) = shared.next_batch(&mut seen) {
		let irq = unsafe { &*batch.irq };
		let bus = crate::peripheral::bus::BusCtx::new(
			crate::peripheral::DevCtx {
				addrs: batch.dev.addrs,
				num: batch.dev.addrs_num,
			},
			irq,
			&batch.dev,
		);
		watchdog_loop(
			&batch.module,
			irq,
			batch.stop_flag,
			&bus,
			batch.timeout_ns,
		);
		shared.finish();
	}
}

fn clock_loop_pool(shared: Arc<Shared>) {
	let mut seen: u64 = 0;
	while let Some(batch) = shared.next_batch(&mut seen) {
		let irq = unsafe { &*batch.irq };
		clock_loop(&batch.module, irq, batch.stop_flag);
		shared.finish();
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	/// 扩容出来的线程在批次间隙进入等待时, 不得把空批次槽误判为关闭.
	#[test]
	fn next_batch_waits_for_job_instead_of_treating_empty_slot_as_shutdown() {
		let shared = Arc::new(Shared {
			slot: Mutex::new(Slot {
				generation: 7,
				done: 0,
				job: None,
				shutdown: false,
			}),
			cv: Condvar::new(),
		});
		let worker = {
			let sh = Arc::clone(&shared);
			std::thread::spawn(move || {
				let mut seen = 0u64;
				sh.next_batch(&mut seen).is_some()
			})
		};
		{
			let mut slot = shared.slot.lock().unwrap();
			slot.generation = slot.generation.wrapping_add(1);
			slot.job = Some(Arc::new(test_batch()));
		}
		shared.cv.notify_all();
		assert!(worker.join().unwrap(), "空批次槽之后的真实批次应被线程取得");

		{
			let mut slot = shared.slot.lock().unwrap();
			slot.shutdown = true;
		}
		shared.cv.notify_all();
		let mut seen = 0u64;
		assert!(shared.next_batch(&mut seen).is_none(), "关闭后应返回 None");
	}

	fn test_batch() -> Batch {
		Batch {
			harts_num: 0,
			states: std::ptr::null_mut(),
			stop_flag: std::ptr::null(),
			ext_irq: std::ptr::null_mut(),
			irq: std::ptr::null(),
			mem: crate::smp::SharedMemCtx {
				ram: std::ptr::null_mut(),
				ram_size: 0,
				ram_base: 0,
				shadow_base: 0,
				shadow_size: 0,
				lr_reserved: std::ptr::null_mut(),
			},
			pmp: crate::smp::SharedPmpCtx {
				cfg: std::ptr::null_mut(),
				addr: std::ptr::null_mut(),
				num: 0,
			},
			dev: crate::smp::SharedDevCtx {
				devices: std::ptr::null(),
				dev_num: 0,
				addrs: std::ptr::null(),
				addrs_num: 0,
			},
			module: Arc::new(ModuleState::new(
				1,
				1,
				0,
				vec![0].into_boxed_slice(),
				false,
				0,
				Box::new([]),
			)),
			breakpoints: &[],
			timeout_ns: 0,
		}
	}
}
