#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Created at 2026/06/05 星期五 13:16:26
# Last modified at 2026/06/06 星期六 16:48:21
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import os
from os import PathLike
from pathlib import Path
import tempfile

from pyremu.basic_types import IntQuad
from pyremu.utils.wrapper import seize_err_if_any, silent_on_err

ACCESS_READ_ONLY = "ro"
ACCESS_WRITE_ONLY = "wo"
ACCESS_READ_WRITE = "rw"
ACCESS_MODES = frozenset(
    (
        ACCESS_READ_ONLY,
        ACCESS_WRITE_ONLY,
        ACCESS_READ_WRITE,
    )
)


def abs_dir(p: PathLike) -> Path:
    return Path(p).parent.resolve()


def reloc_path(src: PathLike, *intermidate: str | PathLike) -> str:
    ret = Path(src)
    for mid in intermidate:
        ret = ret.joinpath(mid)
    return str(ret)


def is_file(path: PathLike | str) -> bool:
    return Path(path).is_file()


def is_path_existed(path: str) -> bool:
    return Path(path).exists()


def is_file_readable(path: str | PathLike) -> bool:
    """判定文件当前是否可读."""
    return os.access(path, os.R_OK)


def is_file_writable(path: str | PathLike) -> bool:
    """判定文件当前是否可写."""
    return os.access(path, os.W_OK)


def is_file_executable(path: str | PathLike) -> bool:
    """判定文件当前是否可执行."""
    return os.access(path, os.X_OK)


def file_size_bytes(path: str | PathLike) -> int:
    """返回文件的字节数."""
    return Path(path).stat().st_size


@seize_err_if_any()
def get_abs_filename_arr_from_dir(dir_path: str | PathLike) -> list[Path]:
    return [f for f in Path(dir_path).iterdir() if f.is_file()]


def iter_regular_files(dir_path: str | PathLike) -> list[Path]:
    """非递归列出目录下的普通文件, 按名称升序.

    符号链接按其目标判定, 指向普通文件的列入.
    目录不存在、不是目录、无读取权限时, 异常向上传递.
    """
    entries = [p for p in Path(dir_path).iterdir() if p.is_file()]
    entries.sort(key=lambda p: p.name)
    return entries


@dataclass(frozen=True, kw_only=True)
class FileFlags:
    """一次 stat 取得的文件大小、权限位与归属."""

    size: int
    mode: int = 0
    uid: int = -1
    gid: int = -1
    is_readable: bool = False
    is_writable: bool = False
    is_executable: bool = False

    @property
    def perm_text(self) -> str:
        """把可读、可写与可执行写成 ``rwx`` 形式的三个字符."""
        return (
            ("r" if self.is_readable else "-")
            + ("w" if self.is_writable else "-")
            + ("x" if self.is_executable else "-")
        )


def get_file_flags(path: str | PathLike) -> FileFlags | None:
    """一次 stat 取得文件大小、权限位、归属与 rwx 判定.

    权限位取当前有效用户所属的属主、属组或其他一类; 不展开 ACL.
    路径不存在或不可 stat 时返回 None.
    """
    try:
        st = os.stat(path)
    except OSError:
        return None
    mode = st.st_mode
    if os.geteuid() == st.st_uid:
        shift = 6
    elif os.getegid() == st.st_gid or st.st_gid in os.getgroups():
        shift = 3
    else:
        shift = 0
    return FileFlags(
        size=st.st_size,
        mode=mode,
        uid=st.st_uid,
        gid=st.st_gid,
        is_readable=bool(mode & (0o4 << shift)),
        is_writable=bool(mode & (0o2 << shift)),
        is_executable=bool(mode & (0o1 << shift)),
    )


def file_digest(path: str | PathLike, algorithm: str = "sha256") -> str:
    """按块读取文件并返回十六进制哈希摘要."""
    digest = hashlib.new(algorithm)
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def copy_file_prefix(
    source: str | PathLike,
    destination: str | PathLike,
    length: int,
) -> None:
    """把文件前 length 字节写入目标; 源与目标同一路径时原地截断."""
    if length < 0:
        raise ValueError("文件前缀长度不能为负")
    source_path = Path(source)
    destination_path = Path(destination)
    if source_path == destination_path:
        with source_path.open("r+b") as stream:
            size = os.fstat(stream.fileno()).st_size
            stream.truncate(min(length, size))
        return
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    with source_path.open("rb") as src, destination_path.open("wb") as dst:
        remaining = length
        while remaining > 0:
            chunk = src.read(min(1 << 20, remaining))
            if not chunk:
                break
            dst.write(chunk)
            remaining -= len(chunk)


@silent_on_err
def read_text_safe(
    path: str | PathLike,
    encoding: str = "utf-8",
    errors: str = "replace",
) -> str | None:
    """读取文本文件; 不存在或读取失败时返回 None."""
    return Path(path).read_text(encoding=encoding, errors=errors)


def path_join(dir_path: str | PathLike, name: str | None = None) -> Path:
    """拼接目录与文件名; *name* 为 None 时返回目录本身.

    返回 ``Path`` 而非 str: configs_aux 中的 partial 预绑定 ``dir_path``
    后即成为目录/文件路径工厂, 调用方需要 ``.exists()`` 等 pathlib API.
    """
    base = Path(dir_path)
    return base / name if name else base


def resolve_file_target(path: PathLike, suffix: str) -> Path:
    """校验并规范化目标文件路径.

    路径须为绝对路径, 文件名以 suffix 结尾且不为单独后缀, 父目录存在,
    现有目标须为普通文件; 目录与尾随分隔符均拒绝.
    """
    raw = str(path)
    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        raise ValueError("目标路径须为绝对路径")
    if raw.endswith(("/", "\\")):
        raise ValueError(f"目标路径须指向 {suffix} 文件, 不能是目录")
    target = candidate.resolve()
    if target.is_dir():
        raise ValueError("目标路径不能是目录")
    if not target.name.endswith(suffix) or target.name == suffix:
        raise ValueError(f"目标文件名须以 {suffix} 结尾")
    if not target.parent.is_dir():
        raise ValueError(f"目标目录不存在: {target.parent}")
    if target.exists() and not target.is_file():
        raise ValueError("目标路径须指向普通文件")
    return target


def write_text_atomic(
    path: PathLike,
    text: str,
    encoding: str = "utf-8",
) -> None:
    """通过同目录临时文件写入文本并替换目标路径."""
    target = Path(path)
    fd, temp_name = tempfile.mkstemp(
        dir=str(target.parent),
        prefix=f".{target.name}.",
        suffix=".tmp",
    )
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "w", encoding=encoding) as stream:
            stream.write(text)
        os.replace(temp_path, target)
    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise


def write_bytes_atomic(
    path: PathLike,
    data: bytes | bytearray | memoryview,
) -> None:
    """通过同目录临时文件写入字节并替换目标路径."""
    target = Path(path)
    fd, temp_name = tempfile.mkstemp(
        dir=str(target.parent),
        prefix=f".{target.name}.",
        suffix=".tmp",
    )
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        os.replace(temp_path, target)
    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise


def write_if_changed(
    path: PathLike,
    text: str,
    encoding: str = "utf-8",
) -> bool:
    """内容变化时原子写入文本并返回是否发生写入."""
    target = Path(path)
    if target.exists() and target.read_text(encoding=encoding) == text:
        return False
    write_text_atomic(target, text, encoding=encoding)
    return True


def write_generated(path: PathLike, text: str) -> None:
    """生成物内容变化时写入并打印刷新提示."""
    if write_if_changed(path, text):
        print(f"refresh {Path(path).name}")


def is_path_text(value: str) -> bool:
    """判断文本是否为单个路径表示."""
    return value.startswith("/") or ("/" in value and len(value.split()) == 1)


def resolve_against(value: str, root: PathLike) -> str:
    """返回以 root 为基准解析相对路径后的文本."""
    path = Path(value)
    if not path.is_absolute():
        path = Path(root) / path
    return str(path)


def file_signature(path: PathLike) -> IntQuad:
    """返回用于判定文件变化的元数据签名."""
    stat = Path(path).lstat()
    return (stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns, stat.st_ino)


@contextmanager
def file_lock(path: PathLike) -> Iterator[None]:
    """以独占文件锁串行化多进程对共享文件的读改写."""
    lock_path = Path(path)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+b") as stream:
        fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
