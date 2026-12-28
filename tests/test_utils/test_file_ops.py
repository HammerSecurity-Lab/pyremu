#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""文件路径辅助测试.

覆盖: 逐级拼接路径 / 判定文件与路径是否存在 / 列出一个目录内的文件.
"""

from pathlib import Path

import pytest

from pyremu.utils.file_ops import (
    copy_file_prefix,
    file_digest,
    get_abs_filename_arr_from_dir,
    get_file_flags,
    is_file,
    is_path_existed,
    reloc_path,
    resolve_file_target,
)


class TestRelocPath:
    """逐级拼接路径."""

    def test_single_level(self):
        """一段中间目录拼在源路径之后."""
        assert reloc_path("/base", "sub") == "/base/sub"

    def test_multiple_levels_are_applied_in_order(self):
        """多段中间目录按给出的次序逐级拼接."""
        assert reloc_path("/base", "sub", "deep") == "/base/sub/deep"

    def test_without_intermediate_returns_source(self):
        """不给中间目录时返回源路径本身."""
        assert reloc_path("/base") == "/base"

    def test_accepts_path_like_source(self):
        """源路径可取 Path 对象, 返回值一律为字符串."""
        result = reloc_path(Path("/base"), Path("sub"))
        assert isinstance(result, str)
        assert result == "/base/sub"


class TestPathPredicates:
    """文件与路径的存在性判定."""

    def test_existed_file(self, tmp_path):
        """已创建的文件的路径存在, 且判定为文件."""
        target = tmp_path / "some_file.bin"
        target.write_bytes(b"\x01\x02")
        assert is_path_existed(str(target))
        assert is_file(target)

    def test_missing_path(self, tmp_path):
        """未创建的路径不存在, 也不判定为文件."""
        missing = tmp_path / "no_such_file.bin"
        assert not is_path_existed(str(missing))
        assert not is_file(missing)

    def test_directory_is_not_a_file(self, tmp_path):
        """目录本身存在, 但不判定为文件."""
        assert is_path_existed(str(tmp_path))
        assert not is_file(tmp_path)


class TestListFilesInDir:
    """列出一个目录内的文件."""

    def test_only_files_are_returned(self, tmp_path):
        """目录中的子目录不出现在结果里, 文件全部出现."""
        (tmp_path / "a.bin").write_bytes(b"a")
        (tmp_path / "b.bin").write_bytes(b"b")
        (tmp_path / "sub").mkdir()

        found = get_abs_filename_arr_from_dir(tmp_path)

        assert sorted(p.name for p in found) == ["a.bin", "b.bin"]

    def test_empty_dir_yields_empty_list(self, tmp_path):
        """空目录返回空列表."""
        assert get_abs_filename_arr_from_dir(tmp_path) == []


def test_file_digest_hashes_contents(tmp_path: Path) -> None:
    target = tmp_path / "data.bin"
    target.write_bytes(b"abc")

    assert file_digest(target) == file_digest(target)
    assert file_digest(target, "md5") != file_digest(target)


def test_copy_file_prefix_copies_limited_bytes(tmp_path: Path) -> None:
    source = tmp_path / "source.bin"
    source.write_bytes(b"0123456789")
    destination = tmp_path / "nested" / "target.bin"

    copy_file_prefix(source, destination, 4)
    assert destination.read_bytes() == b"0123"

    copy_file_prefix(source, destination, 20)
    assert destination.read_bytes() == b"0123456789"


def test_copy_file_prefix_truncates_same_file(tmp_path: Path) -> None:
    target = tmp_path / "result.bin"
    target.write_bytes(b"0123456789")

    copy_file_prefix(target, target, 3)
    assert target.read_bytes() == b"012"

    copy_file_prefix(target, target, 8)
    assert target.read_bytes() == b"012"


class TestGetFileFlags:
    """一次 stat 取得的文件大小、权限位与归属."""

    @pytest.mark.parametrize(
        ("mode", "expected", "perm_text"),
        [
            (0o640, (True, True, False), "rw-"),
            (0o500, (True, False, True), "r-x"),
            (0o000, (False, False, False), "---"),
        ],
    )
    def test_flags_follow_mode_bits(self, tmp_path, mode, expected, perm_text):
        target = tmp_path / "flags.bin"
        target.write_bytes(b"abc")
        target.chmod(mode)

        flags = get_file_flags(target)

        assert flags is not None
        assert (flags.is_readable, flags.is_writable, flags.is_executable) == (
            expected
        )
        assert flags.perm_text == perm_text
        assert flags.size == 3
        assert flags.mode & 0o777 == mode
        assert flags.uid == target.stat().st_uid
        assert flags.gid == target.stat().st_gid

    def test_missing_path_returns_none(self, tmp_path):
        assert get_file_flags(tmp_path / "absent") is None


class TestResolveFileTarget:
    """校验并规范化目标文件路径."""

    def test_relative_path_is_rejected(self):
        with pytest.raises(ValueError, match="绝对路径"):
            resolve_file_target(Path("relative.snap"), ".snap")

    def test_directory_and_trailing_separator_are_rejected(self, tmp_path):
        with pytest.raises(ValueError, match="目录"):
            resolve_file_target(tmp_path, ".snap")
        with pytest.raises(ValueError, match="不能是目录"):
            resolve_file_target(f"{tmp_path / 'x.snap'}/", ".snap")

    def test_suffix_and_parent_must_match(self, tmp_path):
        with pytest.raises(ValueError, match="文件名须以"):
            resolve_file_target(tmp_path / "state.bin", ".snap")
        with pytest.raises(ValueError, match="目标目录不存在"):
            resolve_file_target(
                tmp_path / "missing" / "state.snap",
                ".snap",
            )

    def test_existing_directory_target_is_rejected(self, tmp_path):
        target = tmp_path / "state.snap"
        target.mkdir()
        with pytest.raises(ValueError, match="不能是目录"):
            resolve_file_target(target, ".snap")

    def test_existing_regular_file_and_new_path_are_accepted(self, tmp_path):
        existing = tmp_path / "state.snap"
        existing.write_bytes(b"x")
        assert resolve_file_target(existing, ".snap") == existing.resolve()
        created = tmp_path / "new.snap"
        assert resolve_file_target(created, ".snap") == created.resolve()
