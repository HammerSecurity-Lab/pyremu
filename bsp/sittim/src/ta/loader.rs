//! 可信应用装载: 清单验签与逐项摘要.
//!
//! 清单的结构与有界解析位于 `manifest` 子模块; 本模块负责取回清单、验签, 并在
//! 每一项取回之后核对字节数、计算摘要. 任一项不符就交回取消结论并终止飞地,
//! 不留半个批次在运行. 全部通过时交回通过结论, 调用方再逐项装载;
//! 载荷暂存分段保持数据类, ELF 各段在装载时另取物理页.

use crate::attest;
use crate::consts::*;
use crate::ecall_aux;
use crate::paging;
use crate::println;
use crate::trap::hang::fault_halt;

use super::manifest::Manifest;

/// 一个批次可容纳的项数.
///
/// 每项装载为一个进程, 进程表容量 `concurrency::proc::NUM_PROCS` 为 8; 固件的
/// `MAX_AS_ONE_ITEMS` 与驱动取同一上界.
pub const MAX_ITEMS: usize = 8;

/// 一项待装载的可信应用.
#[derive(Clone, Copy)]
pub struct Item {
	/// 载荷的物理基址.
	pub pa: u64,
	/// 载荷的字节数.
	pub size: u64,
	/// argv 所在分区的物理基址.
	pub argv_pa: u64,
	/// 参数个数.
	pub argc: u64,
}

impl Item {
	pub const fn empty() -> Self {
		Self {
			pa: 0,
			size: 0,
			argv_pa: 0,
			argc: 0,
		}
	}
}

/// 交回取消结论并终止飞地. 宿主观测到飞地以非零码退出,
/// 暂存的分区由终止路径一并归还.
fn reject(index: u64, reason: &str) -> ! {
	ecall_aux::notify_as_one_verdict(1, index);
	if !crate::context::ctx().console_quiet {
		println!("sittim: as_one rejected at item {}: {}\n", index, reason);
	}
	ecall_aux::enclave_call_exit(1)
}

/// 校验通过之后的装载或登记失败: 输出失败项并终止飞地.
///
/// 此时批次记录已由通过结论清空, 没有可交回的取消结论; 暂存的分区仍归本飞地所有,
/// 随飞地终止一并归还.
pub fn load_failed(index: usize) -> ! {
	if !crate::context::ctx().console_quiet {
		println!("sittim: as_one load failed at item {}\n", index);
	}
	ecall_aux::enclave_call_exit(1)
}

/// 把清单的物理区映射成可读取的字节切片.
///
/// 调用方已确认 `[pa, pa+len)` 落在池内并通过 `map_linear_range` 建立别名.
unsafe fn manifest_bytes(pa: u64, len: u64) -> &'static [u8] {
	unsafe {
		core::slice::from_raw_parts(
			(pa + LINEAR_MAP_OFFSET) as *const u8,
			len as usize,
		)
	}
}

/// 校验整批并逐项取回载荷与 argv, 返回项数.
///
/// 任何一步不成立都按整批取消处理. 全部通过时交回通过结论, 固件归还清单分区.
pub fn verify_all(items: &mut [Item; MAX_ITEMS]) -> usize {
	let (manifest_pa, manifest_len, count) = ecall_aux::get_as_one_manifest();
	if manifest_pa == 0 || count == 0 || count > MAX_ITEMS as u64 {
		reject(0, "manifest address or count");
	}
	if !paging::map_linear_range(manifest_pa, manifest_pa + manifest_len) {
		reject(0, "manifest is not mappable");
	}
	let raw = unsafe { manifest_bytes(manifest_pa, manifest_len) };
	let manifest = match Manifest::parse(raw) {
		Some(manifest) => manifest,
		None => reject(0, "manifest header"),
	};
	if manifest.count() as u64 != count {
		reject(0, "manifest item count");
	}
	if !attest::verify_signed_slice(raw) {
		reject(0, "manifest signature");
	}

	for i in 0..count {
		let (payload_pa, payload_size, argv_pa, argc) =
			match ecall_aux::get_as_one_item(i) {
				Some(item) => item,
				None => reject(i, "item not available"),
			};
		let entry = match manifest.entry(i as usize) {
			Some(entry) => entry,
			None => reject(i, "manifest item count"),
		};
		if entry.len != payload_size {
			reject(i, "entry length");
		}
		if !paging::map_linear_range(payload_pa, payload_pa + payload_size) {
			reject(i, "payload is not mappable");
		}

		let payload = unsafe {
			core::slice::from_raw_parts(
				(payload_pa + LINEAR_MAP_OFFSET) as *const u8,
				payload_size as usize,
			)
		};
		let digest = attest::digest(payload);
		if !entry.matches(&digest) {
			reject(i, "digest mismatch");
		}

		items[i as usize] = Item {
			pa: payload_pa,
			size: payload_size,
			argv_pa,
			argc,
		};
	}

	// 交回通过结论并释放清单分区.
	let ret = ecall_aux::notify_as_one_verdict(0, 0);
	if ret != 0 {
		fault_halt("ta: verdict rejected\n");
	}
	count as usize
}

/// 核对批成员自己那一项: 验证清单签名、魔数与项数, 再比对本章的长度与摘要.
///
/// 每个成员各验一次清单签名, 因而每个成员都能独立判断清单的完整性. 不通过时
/// 交回取消结论并终止本成员; 通过时交回通过结论, 固件据此把本项载荷改判为
/// 指令类.
pub fn verify_member(manifest_pa: u64, manifest_len: u64, index: u64, item: &Item) {
	if manifest_pa == 0 {
		reject(index, "manifest address");
	}
	if !paging::map_linear_range(manifest_pa, manifest_pa + manifest_len) {
		reject(index, "manifest is not mappable");
	}
	let raw = unsafe { manifest_bytes(manifest_pa, manifest_len) };
	let manifest = match Manifest::parse(raw) {
		Some(manifest) => manifest,
		None => reject(index, "manifest header"),
	};
	if !attest::verify_signed_slice(raw) {
		reject(index, "manifest signature");
	}
	let entry = match manifest.entry(index as usize) {
		Some(entry) => entry,
		None => reject(index, "manifest item count"),
	};
	if entry.len != item.size {
		reject(index, "entry length");
	}
	if !paging::map_linear_range(item.pa, item.pa + item.size) {
		reject(index, "payload is not mappable");
	}
	let payload = unsafe {
		core::slice::from_raw_parts(
			(item.pa + LINEAR_MAP_OFFSET) as *const u8,
			item.size as usize,
		)
	};
	let digest = attest::digest(payload);
	if !entry.matches(&digest) {
		reject(index, "digest mismatch");
	}

	let ret = ecall_aux::notify_as_one_verdict(0, index);
	if ret != 0 {
		fault_halt("ta: verdict rejected\n");
	}
}
