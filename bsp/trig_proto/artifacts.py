# SPDX-LICENSE-IDENTIFIER: MIT
"""当前轮 output 与 build 产物的中断清理保护."""

from __future__ import annotations

from contextlib import suppress
import os
from pathlib import Path

from bsp.trig_proto.types import RunConfig
from pyremu.basic_types import IntQuad
from pyremu.proto_diff.fuzz.corpus import CoverageCorpus
from pyremu.utils.file_ops import file_signature

PathList = tuple[Path, ...]
ArtifactScan = tuple[dict[Path, IntQuad], set[Path]]


def _artifact_roots(config: RunConfig) -> PathList:
    """列出当前轮可能写入的 output 与 build 根目录."""
    candidates: list[Path] = [config.paths.output]
    if config.paths.snapshot_dir is not None:
        candidates.append(config.paths.snapshot_dir)
    if config.paths.corpus_dir is not None:
        candidates.append(config.paths.corpus_dir)
    candidates.extend(
        image.payload_path.parent
        for image in (config.deployment.sender, config.deployment.receiver)
        if image.payload_path is not None and config.paths.snapshot_dir is None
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
    roots: PathList,
) -> ArtifactScan:
    files: dict[Path, IntQuad] = {}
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
            for name in dirnames:
                dirs.add(base / name)
            for name in filenames:
                path = base / name
                with suppress(OSError):
                    files[path] = file_signature(path)
    return files, dirs


class RoundArtifacts:
    """记录一轮测试开始前的产物状态, 中断时清理本轮生成的 output 与 build."""

    def __init__(
        self,
        config: RunConfig,
        is_full_scan: bool = True,
    ) -> None:
        self._roots = (
            _artifact_roots(config) if is_full_scan else (config.paths.output,)
        )
        self._before_files, self._before_dirs = _scan_artifacts(self._roots)
        self._backups: dict[Path, bytes] = {}
        self._backup_links: dict[Path, Path] = {}
        if config.paths.corpus_dir is not None:
            self._backup_corpus(
                config.paths.corpus_dir / CoverageCorpus.FILENAME
            )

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
        resolved = corpus_path.resolve()
        backup = resolved.with_name(
            f".{resolved.name}.{os.getpid()}.{id(self)}.backup"
        )
        try:
            if backup.exists():
                backup.unlink()
            os.link(resolved, backup)
        except OSError:
            with suppress(OSError):
                self._backups[resolved] = resolved.read_bytes()
            return
        self._backup_links[resolved] = backup
        self._before_files[resolved] = file_signature(resolved)

    def _restore_links(self) -> None:
        for original, backup in self._backup_links.items():
            try:
                if not backup.exists():
                    continue
                if original.is_file() and (
                    file_signature(original) == self._before_files.get(original)
                ):
                    backup.unlink()
                else:
                    original.parent.mkdir(parents=True, exist_ok=True)
                    os.replace(backup, original)
                self._before_files[original] = file_signature(original)
            except OSError:
                continue
        self._backup_links.clear()

    def clean(self) -> None:
        self._restore_links()
        current_files, current_dirs = _scan_artifacts(self._roots)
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
        for original, content in self._backups.items():
            if original.is_file() and (
                file_signature(original) == self._before_files.get(original)
            ):
                continue
            with suppress(OSError):
                original.parent.mkdir(parents=True, exist_ok=True)
                original.write_bytes(content)
        self.discard()

    def discard(self) -> None:
        for backup in self._backup_links.values():
            with suppress(OSError):
                backup.unlink()
        self._backup_links.clear()
        self._backups.clear()


__all__ = ["RoundArtifacts"]
