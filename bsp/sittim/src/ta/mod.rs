//! 可信应用: 映像装载、签名清单与批次校验.
//!
//! `elf` 子模块解析并映射可信应用映像; `manifest` 子模块定义清单布局并做有界
//! 解析; `loader` 子模块取得清单、验签, 并逐项核对载荷与 argv.

pub mod elf;

mod loader;
mod manifest;

pub use loader::{Item, MAX_ITEMS, load_failed, verify_all, verify_member};
