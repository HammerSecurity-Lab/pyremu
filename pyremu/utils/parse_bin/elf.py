#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""ELF 解析: 提取 LOAD 段与符号表."""

from dataclasses import dataclass
import os
import struct

lazy import lief

from pyremu.basic_types import IntPair
from pyremu.basic_types.exceptions import ElfFormatError
from pyremu.utils.parse_bin.common import (
    ELF_MAGIC,
    FirmwareImage,
    FirmwareSegment,
    SymbolRanges,
)

# Elf64_Sym: 24 bytes
#   st_name  (u32, offset 0)
#   st_info  (u8,  offset 4)
#   st_other (u8,  offset 5)
#   st_shndx (u16, offset 6)
#   st_value (u64, offset 8)
#   st_size  (u64, offset 16)
ELF64_SYM_FMT = "<IBBHQQ"  # little-endian: u32, u8, u8, u16, u64, u64
ELF64_SYM_SIZE = struct.calcsize(ELF64_SYM_FMT)  # 24

# 符号绑定 (bits 7:4 of st_info)
STB_LOCAL = 0
# 符号类型 (bits 3:0 of st_info): ELF64 STT_* 常量
_STT_NOTYPE = 0
_STT_OBJECT = 1
STT_FUNC = 2
_STT_SECTION = 3
_STT_FILE = 4

ELF_HEADER_SIZE = 64
SECTION_HEADER_SIZE = 64
PROGRAM_HEADER_SIZE = 56

SHT_NOBITS = 8
SHT_SYMTAB = 2
SHT_DYNSYM = 11

SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4

PT_LOAD = 1

# 超过该条目数时跳过 LOCAL 的非函数符号
LOCAL_SYMBOL_SKIP_THRESHOLD = 500_000


def parse_elf_entry(raw: bytes) -> int:
    """校验 64 位小端 ELF 文件头并返回入口地址."""
    if len(raw) < ELF_HEADER_SIZE:
        raise ElfFormatError("文件长度不足一个 ELF 头")
    if raw[:4] != ELF_MAGIC:
        raise ElfFormatError("不是 ELF 文件")
    if raw[4] != 2:
        raise ElfFormatError("不是 64 位 ELF")
    if raw[5] != 1:
        raise ElfFormatError("不是小端 ELF")
    return int(struct.unpack_from("<Q", raw, 24)[0])


@dataclass
class ElfSection:
    """ELF 节头中与符号加载有关的字段."""

    index: int
    sh_type: int
    flags: int
    addr: int
    offset: int
    size: int
    link: int
    entsize: int


ElfSectionPair = tuple[ElfSection, ElfSection]
FileSpan = IntPair
ParsedSymbols = tuple[dict[str, int], SymbolRanges]


@dataclass
class ElfProgram:
    """ELF 程序头中与校验样本定位有关的字段."""

    p_type: int
    offset: int
    vaddr: int
    filesz: int
    memsz: int


class ElfFile:
    """已解析头部表的 ELF 文件, 按偏移读取任意区间."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._fd = os.open(path, os.O_RDONLY)
        try:
            self._load_headers()
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        if self._fd >= 0:
            os.close(self._fd)
            self._fd = -1

    def pread(self, offset: int, size: int) -> bytes:
        if size <= 0:
            return b""
        return os.pread(self._fd, size, offset)

    def _load_headers(self) -> None:
        self.file_size = os.fstat(self._fd).st_size
        head = self.pread(0, ELF_HEADER_SIZE)
        self.entry = parse_elf_entry(head)
        phoff = struct.unpack_from("<Q", head, 32)[0]
        shoff = struct.unpack_from("<Q", head, 40)[0]
        phentsize = struct.unpack_from("<H", head, 54)[0]
        phnum = struct.unpack_from("<H", head, 56)[0]
        shentsize = struct.unpack_from("<H", head, 58)[0]
        shnum = struct.unpack_from("<H", head, 60)[0]

        if shnum == 0:
            raise ElfFormatError("没有节头表")
        if shentsize != SECTION_HEADER_SIZE:
            raise ElfFormatError(f"节头长度非法: {shentsize}")
        if shoff + shnum * SECTION_HEADER_SIZE > self.file_size:
            raise ElfFormatError("节头表越出文件")
        if phnum and phentsize != PROGRAM_HEADER_SIZE:
            raise ElfFormatError(f"程序头长度非法: {phentsize}")
        if phnum and phoff + phnum * PROGRAM_HEADER_SIZE > self.file_size:
            raise ElfFormatError("程序头表越出文件")

        self.sections = self._read_sections(shoff, shnum)
        self.programs = self._read_programs(phoff, phnum)

    def _read_sections(self, shoff: int, shnum: int) -> list[ElfSection]:
        data = self.pread(shoff, shnum * SECTION_HEADER_SIZE)
        sections: list[ElfSection] = []
        for i in range(shnum):
            off = i * SECTION_HEADER_SIZE
            sh_type = struct.unpack_from("<I", data, off + 4)[0]
            flags = struct.unpack_from("<Q", data, off + 8)[0]
            addr = struct.unpack_from("<Q", data, off + 16)[0]
            offset = struct.unpack_from("<Q", data, off + 24)[0]
            size = struct.unpack_from("<Q", data, off + 32)[0]
            link = struct.unpack_from("<I", data, off + 40)[0]
            entsize = struct.unpack_from("<Q", data, off + 56)[0]
            sections.append(
                ElfSection(
                    index=i,
                    sh_type=sh_type,
                    flags=flags,
                    addr=addr,
                    offset=offset,
                    size=size,
                    link=link,
                    entsize=entsize,
                )
            )
        return sections

    def _read_programs(self, phoff: int, phnum: int) -> list[ElfProgram]:
        if phnum == 0:
            return []
        data = self.pread(phoff, phnum * PROGRAM_HEADER_SIZE)
        programs: list[ElfProgram] = []
        for i in range(phnum):
            off = i * PROGRAM_HEADER_SIZE
            p_type = struct.unpack_from("<I", data, off)[0]
            offset = struct.unpack_from("<Q", data, off + 8)[0]
            vaddr = struct.unpack_from("<Q", data, off + 16)[0]
            filesz = struct.unpack_from("<Q", data, off + 32)[0]
            memsz = struct.unpack_from("<Q", data, off + 40)[0]
            programs.append(
                ElfProgram(
                    p_type=p_type,
                    offset=offset,
                    vaddr=vaddr,
                    filesz=filesz,
                    memsz=memsz,
                )
            )
        return programs

    def find_symbol_table(self) -> ElfSectionPair | None:
        """返回符号表节与其字符串表节; 优先 .symtab, 退回 .dynsym."""
        symtab = None
        for sec in self.sections:
            if sec.sh_type == SHT_SYMTAB:
                symtab = sec
                break
        if symtab is None:
            for sec in self.sections:
                if sec.sh_type == SHT_DYNSYM:
                    symtab = sec
                    break
        if symtab is None:
            return None
        if symtab.link >= len(self.sections):
            raise ElfFormatError(f"符号表的字符串表索引非法: {symtab.link}")
        if symtab.offset + symtab.size > self.file_size:
            raise ElfFormatError("符号表越出文件")
        strtab = self.sections[symtab.link]
        if strtab.offset + strtab.size > self.file_size:
            raise ElfFormatError("符号表的字符串表越出文件")
        return symtab, strtab


def is_local_symbol_skipped(st_info: int, skip_local: bool) -> bool:
    """跳过 LOCAL 的非函数符号."""
    if not skip_local:
        return False
    return (st_info >> 4) == STB_LOCAL and (st_info & 0xF) != STT_FUNC


def _parse_symtab_raw(
    path: str,
    symtab_span: FileSpan,
    strtab_span: FileSpan,
    skip_local_noise: bool = False,
) -> ParsedSymbols:
    """直接从 ELF 文件解析 .symtab + .strtab, 不依赖 LIEF.

    绕过 LIEF (<=0.17) 的 1,000,000 符号默认上限.
    大文件 (~1.8M 符号) 约 0.5s.

    Args:
        path: ELF 文件路径.
        symtab_span: .symtab 节的文件偏移与大小 (字节).
        strtab_span: .strtab 节的文件偏移与大小 (字节).
        skip_local_noise: True 时跳过 LOCAL 非 FUNC 符号
            (FILE/SECTION/NOTYPE 等).
            LOCAL 的 STT_FUNC 始终保留: 它们在大型 ELF (如 Linux vmlinux)
            中占比约 50%, 缺少会导致栈回溯函数名解析错误.

    Returns:
        (symbols, ranges) 二元组:
        - symbols: 符号名到 VA 的映射
        - ranges:  (start, end, name) 列表, 按 start 升序排列
    """
    symtab_offset, symtab_size = symtab_span
    strtab_offset, strtab_size = strtab_span
    count = symtab_size // ELF64_SYM_SIZE
    symbols: dict[str, int] = {}
    ranges: SymbolRanges = []
    with open(path, "rb") as fh:
        fh.seek(strtab_offset)
        strtab = fh.read(strtab_size)
        fh.seek(symtab_offset)
        symtab_data = fh.read(symtab_size)

    for i in range(count):
        off = i * ELF64_SYM_SIZE
        st_name, st_info, _st_other, st_shndx, st_value, st_size = (
            struct.unpack_from(ELF64_SYM_FMT, symtab_data, off)
        )
        # 跳过未定义符号与地址为 0 的符号
        if st_shndx == 0 or st_value == 0:
            continue
        # 大型 ELF (如 Linux vmlinux): 跳过 LOCAL 的非函数符号
        # (FILE/SECTION/NOTYPE/OBJECT) 以减少噪声, 但 STT_FUNC
        # 始终保留: 无论 binding 是 LOCAL 还是 GLOBAL.
        if is_local_symbol_skipped(st_info, skip_local_noise):
            continue
        # 从 strtab 提取名称
        end = strtab.find(b"\x00", st_name)
        if end == -1 or end <= st_name:
            continue
        name = strtab[st_name:end].decode("utf-8", errors="replace")
        if not name:
            continue
        symbols[name] = st_value
        if st_size > 0:
            ranges.append((st_value, st_value + st_size, name))

    ranges.sort(key=lambda r: r[0])
    return symbols, ranges


def parse_elf(
    path: str,
) -> FirmwareImage:
    """解析 ELF 文件, 提取 LOAD 段和入口地址。

    使用 LIEF 的 ELF 解析器读取 program headers,
    提取类型为 PT_LOAD 的段 (内核/固件加载器实际使用的映射方式)。
    入口地址取自 ELF header 的 e_entry 字段。
    """
    binary = lief.ELF.parse(path)
    if binary is None:
        raise ValueError(f"LIEF failed to parse ELF file: {path}")

    # ELF header 的 e_entry 即为入口虚拟地址
    entry_point = binary.entrypoint

    segments: list[FirmwareSegment] = []
    for seg in binary.segments:
        if seg.type != lief.ELF.Segment.TYPE.LOAD:
            continue
        # 将每个节拆为独立的 FirmwareSegment, 便于逐节展示
        for sec in seg.sections:
            if not sec.name:
                continue
            # SHT_NOBITS (.bss) 的 file offset 可能指向无关数据;
            # 必须用空 data + memsz 触发零填充, 不可直接取 content
            is_nobits = sec.type == lief.ELF.Section.TYPE.NOBITS
            sec_data = b"" if is_nobits else bytes(sec.content)
            # 跳过零尺寸且无内容的标记节
            if sec.size == 0 and len(sec_data) == 0:
                continue
            sec_name: str = (
                sec.name.decode("utf-8", errors="replace")
                if isinstance(sec.name, bytes)
                else str(sec.name)
            )
            segments.append(
                FirmwareSegment(
                    vaddr=sec.virtual_address,
                    data=sec_data,
                    memsz=sec.size,
                    name=sec_name,
                )
            )

    # 提取已定义的符号, 即函数名与变量名到地址的映射
    # 优先用原始解析绕过 LIEF 的 1M 符号上限, Linux vmlinux 有 1.8M+ 符号
    symbols: dict[str, int] = {}
    symbol_ranges: SymbolRanges = []

    # 定位 .symtab 和 .strtab 节
    symtab_sec = binary.get_section(".symtab")
    strtab_sec = binary.get_section(".strtab")
    if symtab_sec and strtab_sec:
        # 大型 ELF (>500K 符号, 如 Linux vmlinux) 跳过 LOCAL 非函数符号
        # (FILE/SECTION/NOTYPE 等) 以减少噪声; STT_FUNC 始终保留,
        # 无论是 LOCAL 还是 GLOBAL: 否则栈回溯会因缺少静态函数而解析错误.
        sym_count = symtab_sec.size // ELF64_SYM_SIZE
        symbols, symbol_ranges = _parse_symtab_raw(
            path,
            (symtab_sec.file_offset, symtab_sec.size),
            (strtab_sec.file_offset, strtab_sec.size),
            skip_local_noise=(sym_count > LOCAL_SYMBOL_SKIP_THRESHOLD),
        )
    else:
        # 降级: 无节表时使用 LIEF 迭代器 (PE / 损坏的 ELF)
        for exp in binary.symtab_symbols:
            tmp = str(exp.name)
            if len(tmp) > 0:
                symbols[tmp] = exp.value

    for exp in binary.dynamic_symbols:
        tmp = str(exp.name)
        if len(tmp) > 0:
            symbols[tmp] = exp.value

    return FirmwareImage(
        entry_point=entry_point,
        segments=segments,
        format="elf",
        symbols=symbols,
        symbol_ranges=symbol_ranges,
    )
