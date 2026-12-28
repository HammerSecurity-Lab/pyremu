# SPDX-LICENSE-IDENTIFIER: MIT
"""耗时统计与种子复现入口的用例."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from bsp.trig_proto import run_test
from bsp.trig_proto.args import build_run_config
from bsp.trig_proto.replay import SequenceReplayPolicy
from bsp.trig_proto.run_test import timing, verify
from bsp.trig_proto.types import RunConfig


class _FakePool:
    is_usable = False
    result_images: dict[str, Path] = {}

    def __init__(self, config: RunConfig) -> None:
        self.config = config

    def close(self) -> None:
        return


def _config(tmp_path: Path, seed: Path) -> RunConfig:
    return build_run_config(
        [
            "--output",
            str(tmp_path / "out"),
            "--coverage",
            "--verify-seed",
            str(seed),
            "--verify-repeats",
            "2",
            "--tx-firmware",
            str(tmp_path / "fw"),
            "--rx-firmware",
            str(tmp_path / "fw"),
            "--tx-kernel",
            str(tmp_path / "kernel"),
            "--rx-kernel",
            str(tmp_path / "kernel"),
            "--tx-initrd",
            str(tmp_path / "initrd"),
            "--rx-initrd",
            str(tmp_path / "initrd"),
        ]
    )


def test_args_enable_coverage_and_verify(tmp_path: Path) -> None:
    seed = tmp_path / "seed.json"
    seed.write_text('{"frames": []}\n', encoding="utf-8")
    config = _config(tmp_path, seed)
    assert config.fuzz.is_coverage_enabled is True
    assert config.fuzz.verify_seed == seed
    assert config.fuzz.verify_repeats == 2


def test_timing_accumulation_and_summary() -> None:
    totals: dict[str, float] = {}
    timing.accumulate_timings(
        totals,
        {
            "session": {"setup_ms": 10.0, "wait_ms": 20.0},
            "tx": {"restore_ms": 5.0, "total_ms": 30.0},
        },
    )
    timing.accumulate_timings(totals, {"tx": {"restore_ms": 7.0}})
    summary = timing.timing_summary(totals, 2)
    assert summary["total_ms"]["session.wait_ms"] == 20.0
    assert summary["total_ms"]["tx.restore_ms"] == 12.0
    assert summary["avg_ms"]["tx.restore_ms"] == 6.0


def test_run_verify_replays_seed_and_reports_crashes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    seed = tmp_path / "seed.json"
    seed.write_text(
        json.dumps(
            {
                "frames": [
                    {"tx": "00112233"},
                ]
            }
        ),
        encoding="utf-8",
    )
    config = _config(tmp_path, seed)
    calls: list[Path] = []

    def fake_round(runner, **kwargs) -> int:
        output = runner.config.paths.output
        calls.append(output)
        output.mkdir(parents=True, exist_ok=True)
        (output / "summary.json").write_text(
            '{"payload_bytes": 4, "is_success": false}\n', encoding="utf-8"
        )
        return 0

    def fake_outcome(
        output_dir, result_paths=None, coverage=None
    ) -> SimpleNamespace:
        return SimpleNamespace(
            is_crashed=True,
            status="crash",
            signature="abcd1234",
        )

    monkeypatch.setattr(verify, "EndpointWorkerPool", _FakePool)
    monkeypatch.setattr(run_test.RoundExecutor, "run_round_guarded", fake_round)
    monkeypatch.setattr(verify, "analyze_round_outcome", fake_outcome)
    code = run_test.TestRunner(config).run_verify()
    assert code == 0
    assert [path.name for path in calls] == ["verify-001", "verify-002"]
    output = capsys.readouterr().out
    assert "crashed=2/2" in output
    assert isinstance(
        config.transport.policy, (SequenceReplayPolicy, type(None))
    )


def test_run_verify_fails_when_crash_not_reproduced(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seed = tmp_path / "seed.json"
    seed.write_text(
        '{"frames": [{"tx": "00"}]}\n',
        encoding="utf-8",
    )
    config = _config(tmp_path, seed)

    def fake_round(runner, **kwargs) -> int:
        output = runner.config.paths.output
        output.mkdir(parents=True, exist_ok=True)
        (output / "summary.json").write_text(
            '{"payload_bytes": 1, "is_success": true}\n', encoding="utf-8"
        )
        return 0

    def fake_outcome(
        output_dir, result_paths=None, coverage=None
    ) -> SimpleNamespace:
        return SimpleNamespace(is_crashed=False, status="ok", signature="ok")

    monkeypatch.setattr(verify, "EndpointWorkerPool", _FakePool)
    monkeypatch.setattr(run_test.RoundExecutor, "run_round_guarded", fake_round)
    monkeypatch.setattr(verify, "analyze_round_outcome", fake_outcome)
    assert run_test.TestRunner(config).run_verify() == 1
