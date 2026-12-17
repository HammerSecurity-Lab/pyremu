# SPDX-LICENSE-IDENTIFIER: MIT
"""当前轮 output 与 build 产物的中断清理保护."""

from __future__ import annotations

from contextlib import suppress
import os
from pathlib import Path
import shutil
import tempfile

from bsp.trig_proto.session import RunConfig
from pyremu.utils.file_ops import file_signature


def _artifact_roots(config: RunConfig) -> tuple[Path, ...]:
    """列出当前轮可能写入的 output 与 build 根目录."""
    candidates: list[Path] = [config.output]
    if config.snapshot_dir is not None:
        candidates.append(config.snapshot_dir)
    if config.corpus_dir is not None:
        candidates.append(config.corpus_dir)
    candidates.extend(
        image.payload.parent
        for image in (config.deployment.sender, config.deployment.receiver)
        if image.payload is not None and config.snapshot_dir is None
    )
    roots: list[Path] = []
    for path in sorted(
        {candidate.resolve() for candidate in candidates},
        key=lambda item: len(item.parts),
    ):
        if any(path.is_relative_to(root) for root in roots):
            continue
        roots.append(path)
    return tuple(roots)


def _scan_artifacts(
    roots: tuple[Path, ...],
    ignore: Path | None = None,
) -> tuple[dict[Path, tuple[int, int, int, int]], set[Path]]:
    files: dict[Path, tuple[int, int, int, int]] = {}
    dirs: set[Path] = set()
    for root in roots:
        if not root.exists() or root.is_symlink():
            continue
        if root.is_file():
            files[root] = file_signature(root)
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            base = Path(dirpath)
            dirs.add(base)
            if ignore is not None and base == ignore:
                dirnames.clear()
                continue
            for name in dirnames:
                dirs.add(base / name)
            for name in filenames:
                path = base / name
                with suppress(OSError):
                    files[path] = file_signature(path)
    return files, dirs


class RoundArtifacts:
    """记录一轮测试开始前的产物状态, 中断时清理本轮生成的 output 与 build."""

    def __init__(self, config: RunConfig) -> None:
        self._roots = _artifact_roots(config)
        self._before_files, self._before_dirs = _scan_artifacts(self._roots)
        self._backup_dir: Path | None = None
        self._backups: dict[Path, Path] = {}
        if config.corpus_dir is not None:
            self._backup_corpus(config.corpus_dir / "corpus.json")

    def __enter__(self) -> RoundArtifacts:
        return self

    def __exit__(self, exc_type, _exc, _traceback) -> bool:
        if exc_type is not None and issubclass(exc_type, KeyboardInterrupt):
            self.clean()
        self.discard()
        return False

    def _backup_corpus(self, corpus_path: Path) -> None:
        if not corpus_path.is_file():
            return
        corpus_path = corpus_path.resolve()
        backup_dir = Path(
            tempfile.mkdtemp(
                prefix=".test-proto-artifacts-",
                dir=corpus_path.parent,
            )
        ).resolve()
        self._backup_dir = backup_dir
        backup_path = backup_dir / corpus_path.name
        try:
            os.link(corpus_path, backup_path)
        except OSError:
            shutil.copy2(corpus_path, backup_path)
        self._backups[corpus_path] = backup_path

    def clean(self) -> None:
        current_files, current_dirs = _scan_artifacts(
            self._roots,
            ignore=self._backup_dir,
        )
        for path, meta in current_files.items():
            if self._before_files.get(path) == meta:
                continue
            with suppress(OSError):
                path.unlink()
        new_dirs = [
            path for path in current_dirs if path not in self._before_dirs
        ]
        for path in sorted(
            new_dirs,
            key=lambda item: len(item.parts),
            reverse=True,
        ):
            with suppress(OSError):
                path.rmdir()
        for original, backup in self._backups.items():
            if not backup.exists():
                continue
            if original.is_file() and (
                file_signature(original) == self._before_files.get(original)
            ):
                continue
            with suppress(OSError):
                original.parent.mkdir(parents=True, exist_ok=True)
                backup.replace(original)
        self.discard()

    def discard(self) -> None:
        if self._backup_dir is not None:
            shutil.rmtree(self._backup_dir, ignore_errors=True)
            self._backup_dir = None


__all__ = ["RoundArtifacts"]
