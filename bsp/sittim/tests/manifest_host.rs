//! 签名清单结构解析在主机目标上的单元测试入口.

#![allow(dead_code)]

#[path = "../src/constants.rs"]
mod constants;

#[path = "../src/ta/manifest.rs"]
mod manifest;

use manifest::{ENTRY_LEN, Entry, HEADER_LEN, MAGIC, Manifest};

fn build_manifest(count: u32) -> Vec<u8> {
	let mut raw = Vec::new();
	raw.extend_from_slice(&MAGIC.to_le_bytes());
	raw.extend_from_slice(&count.to_le_bytes());
	for i in 0..count {
		raw.extend_from_slice(&(0x1000u64 + i as u64).to_le_bytes());
		raw.extend_from_slice(&[(i & 0xFF) as u8; constants::SHA256_DIGEST]);
	}
	raw.extend_from_slice(&[0x5A; constants::SIG_LEN]);
	raw
}

#[test]
fn parse_valid_manifest_and_entries() {
	let raw = build_manifest(2);
	let manifest = Manifest::parse(&raw).expect("valid manifest");

	assert_eq!(manifest.count(), 2);
	let first = manifest.entry(0).expect("entry 0");
	assert_eq!(first.len, 0x1000);
	assert_eq!(first.digest, &[0u8; constants::SHA256_DIGEST][..]);
	let second = manifest.entry(1).expect("entry 1");
	assert_eq!(second.len, 0x1001);
	assert_eq!(second.digest, &[1u8; constants::SHA256_DIGEST][..]);
	assert!(manifest.entry(2).is_none());
	assert_eq!(raw.len(), HEADER_LEN + 2 * ENTRY_LEN + constants::SIG_LEN);
}

#[test]
fn parse_rejects_wrong_magic() {
	let mut raw = build_manifest(1);
	raw[0] ^= 0xFF;
	assert!(Manifest::parse(&raw).is_none());
}

#[test]
fn parse_rejects_zero_count() {
	assert!(Manifest::parse(&build_manifest(0)).is_none());
}

#[test]
fn parse_rejects_truncated_entries() {
	let mut raw = build_manifest(2);
	raw.truncate(HEADER_LEN + ENTRY_LEN + constants::SIG_LEN - 1);
	assert!(Manifest::parse(&raw).is_none());
}

#[test]
fn entry_matches_digest() {
	let raw = build_manifest(1);
	let manifest = Manifest::parse(&raw).expect("valid manifest");
	let entry: Entry<'_> = manifest.entry(0).expect("entry 0");
	assert!(entry.matches(&[0u8; constants::SHA256_DIGEST]));
	assert!(!entry.matches(&[0xFFu8; constants::SHA256_DIGEST]));
}
