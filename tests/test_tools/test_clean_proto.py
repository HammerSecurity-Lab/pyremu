#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""test-proto 载荷产物保留与清理规则: 只有内核崩溃才保留."""

from __future__ import annotations

from pathlib import Path
import subprocess

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "tools" / "clean" / "clean_proto.sh"


def _setup(tmp_path: Path, log_text: str) -> tuple[Path, Path]:
    payload = tmp_path / "proto_diff"
    output = tmp_path / "output"
    (payload / "stage-tx").mkdir(parents=True)
    (payload / "stage-tx" / "init").write_text("x")
    (payload / "initramfs-tx-1-hci.cpio.gz").write_text("x")
    (payload / "freebsd-init-loader").write_text("x")
    output.mkdir()
    (output / "tx.log").write_text(log_text, encoding="utf-8")
    (output / "summary.json").write_text('{"is_success": false}\n')
    return payload, output


def _run(payload: Path, output: Path, status: int) -> None:
    subprocess.run(
        [str(SCRIPT), str(payload), str(output), str(status)],
        check=True,
    )


def test_user_space_failure_is_cleaned(tmp_path: Path) -> None:
    """用户态失败不保留载荷产物."""
    payload, output = _setup(tmp_path, "RX read failed: Connection timed out\n")
    _run(payload, output, 1)
    assert not (payload / "stage-tx").exists()
    assert not (payload / "initramfs-tx-1-hci.cpio.gz").exists()
    assert not (payload / "freebsd-init-loader").exists()


def test_kernel_crash_is_retained(tmp_path: Path) -> None:
    """端点日志出现内核崩溃时保留载荷产物."""
    payload, output = _setup(
        tmp_path,
        "[    1.234] Kernel panic - not syncing: Attempted to kill init!\n",
    )
    _run(payload, output, 1)
    assert (payload / "stage-tx").exists()
    assert (payload / "initramfs-tx-1-hci.cpio.gz").exists()


def test_success_is_cleaned(tmp_path: Path) -> None:
    """正常结束且无内核崩溃时清理载荷产物."""
    payload, output = _setup(tmp_path, "RX bytes=4096 verify=ok\n")
    (output / "summary.json").write_text('{"is_success": true}\n')
    _run(payload, output, 0)
    assert not (payload / "stage-tx").exists()


def test_timeout_is_cleaned_and_exits_zero(tmp_path: Path) -> None:
    """超时且无内核崩溃时清理产物并以退出码 0 结束."""
    payload, output = _setup(tmp_path, "RX interface ready\n")
    (output / "summary.json").write_text(
        '{"timed_out": true, "is_success": false}\n'
    )
    completed = subprocess.run(
        [str(SCRIPT), str(payload), str(output), "1"],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "超时" in completed.stdout
    assert not (payload / "stage-tx").exists()


def test_timeout_with_crash_retains_and_exits_zero(tmp_path: Path) -> None:
    """超时并检测到内核崩溃时保留产物并以退出码 0 结束."""
    payload, output = _setup(
        tmp_path,
        "[    1.234] Kernel panic - not syncing: test\n",
    )
    (output / "summary.json").write_text(
        '{"timed_out": true, "is_success": false}\n'
    )
    completed = subprocess.run(
        [str(SCRIPT), str(payload), str(output), "1"],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "超时" in completed.stdout
    assert (payload / "stage-tx").exists()


def test_force_cleans_even_on_crash(tmp_path: Path) -> None:
    """--force 无条件清理."""
    payload, output = _setup(tmp_path, "Oops: kernel page fault\n")
    subprocess.run([str(SCRIPT), "--force", str(payload)], check=True)
    assert not (payload / "stage-tx").exists()


def test_nested_crash_is_retained(tmp_path: Path) -> None:
    """输出目录嵌套时任一端点日志的内核崩溃均保留载荷产物."""
    payload = tmp_path / "proto_diff"
    payload.mkdir()
    (payload / "init-tx-1-10-hci").write_text("x")
    output = tmp_path / "output"
    case = output / "size-1" / "size-1-chunk-10"
    case.mkdir(parents=True)
    (case / "tx.log").write_text(
        "[    1.234] Kernel panic - not syncing: test\n",
        encoding="utf-8",
    )
    (case / "summary.json").write_text('{"is_success": false}\n')
    _run(payload, output, 1)
    assert (payload / "init-tx-1-10-hci").exists()
