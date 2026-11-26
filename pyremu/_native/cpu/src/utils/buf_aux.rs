//! 字节缓冲区的定点写入辅助.

// 当前调用方为测试用例; 发布构建不导出这两个函数.
#![allow(dead_code)]

/// 以小端序把 16 位值写入 ``buf`` 的 ``offset`` 处.
#[inline]
pub fn write_u16_le(buf: &mut [u8], offset: usize, val: u16) {
	buf[offset] = val as u8;
	buf[offset + 1] = (val >> 8) as u8;
}

/// 以小端序把 32 位值写入 ``buf`` 的 ``offset`` 处.
#[inline]
pub fn write_u32_le(buf: &mut [u8], offset: usize, val: u32) {
	buf[offset] = val as u8;
	buf[offset + 1] = (val >> 8) as u8;
	buf[offset + 2] = (val >> 16) as u8;
	buf[offset + 3] = (val >> 24) as u8;
}
