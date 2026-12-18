"""协议测试梯度运行脚本的用例."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "tools" / "run" / "run_proto_cases.sh"


def test_failed_case_does_not_stop_gradient(tmp_path: Path) -> None:
    """单个用例失败后继续运行剩余组合, 结束时汇总失败数."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "calls.log"
    fake_make = bin_dir / "make"
    fake_make.write_text(
        "#!/bin/sh\n"
        'printf "%s\\n" "$*" >> "$CALL_LOG"\n'
        'case "$*" in *PROTO_BYTES=1*) exit 1 ;; esac\n'
        "exit 0\n"
    )
    fake_make.chmod(0o755)
    environment = dict(os.environ)
    environment["PATH"] = f"{bin_dir}:{environment['PATH']}"
    environment["CALL_LOG"] = str(log)
    environment["PROTO_FUZZ_TIME"] = "0"
    environment["PROTO_JOBS"] = "1"
    completed = subprocess.run(
        [
            str(SCRIPT),
            "test",
            "0 1 2",
            "10 20",
            str(tmp_path / "out"),
            "1",
        ],
        env=environment,
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 1
    calls = log.read_text().splitlines()
    assert len(calls) == 6
    assert any("PROTO_BYTES=0" in call for call in calls)
    assert any("PROTO_PHASE=run" in call for call in calls)
    assert any("PROTO_BYTES=2 PROTO_CHUNK_SIZE=20" in call for call in calls)
    assert "2 个用例失败" in completed.stderr


def test_zero_payload_is_skipped_only_for_fuzz(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "calls.log"
    fake_make = bin_dir / "make"
    fake_make.write_text(
        '#!/bin/sh\nprintf "%s\\n" "$*" >> "$CALL_LOG"\nexit 0\n'
    )
    fake_make.chmod(0o755)
    environment = dict(os.environ)
    environment["PATH"] = f"{bin_dir}:{environment['PATH']}"
    environment["CALL_LOG"] = str(log)
    environment["PROTO_FUZZ_TIME"] = "30"
    environment["PROTO_JOBS"] = "1"
    completed = subprocess.run(
        [
            str(SCRIPT),
            "test",
            "0 1",
            "10",
            str(tmp_path / "out"),
            "1",
        ],
        env=environment,
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0
    calls = log.read_text().splitlines()
    assert not any("PROTO_BYTES=0" in call for call in calls)
    assert any("PROTO_BYTES=1" in call for call in calls)
    assert completed.stdout.count("skip zero-length fuzz payload") == 1

    prepared = subprocess.run(
        [
            str(SCRIPT),
            "prepare",
            "0 1",
            "10",
            str(tmp_path / "out"),
            "1",
        ],
        env=environment,
        check=False,
        capture_output=True,
        text=True,
    )
    assert prepared.returncode == 0
    assert "skip zero-length fuzz payload" not in prepared.stdout


def test_parallel_gradient_runs_every_job_and_counts_failures(
    tmp_path: Path,
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "calls.log"
    fake_make = bin_dir / "make"
    fake_make.write_text(
        "#!/bin/sh\n"
        'printf "%s\\n" "$*" >> "$CALL_LOG"\n'
        'case "$*" in *PROTO_BYTES=2*) exit 1 ;; esac\n'
        "exit 0\n"
    )
    fake_make.chmod(0o755)
    environment = dict(os.environ)
    environment["PATH"] = f"{bin_dir}:{environment['PATH']}"
    environment["CALL_LOG"] = str(log)
    environment["PROTO_FUZZ_TIME"] = "0"
    environment["PROTO_JOBS"] = "2"
    completed = subprocess.run(
        [
            str(SCRIPT),
            "test",
            "1 2 3 4",
            "10",
            str(tmp_path / "out"),
            "1",
        ],
        env=environment,
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 1
    calls = log.read_text().splitlines()
    assert len(calls) == 4
    assert any("PROTO_BYTES=2" in call for call in calls)
    assert any("PROTO_BYTES=4" in call for call in calls)
    assert "1 个用例失败" in completed.stderr
