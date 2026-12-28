"""响应流程与结果差分分析的用例."""

from __future__ import annotations

import json
from pathlib import Path

from bsp.trig_proto.deploy import Deployment
from bsp.trig_proto.report import (
    analyze_round_outcome,
    compare_os_outputs,
    format_os_diff_report,
    write_differential_report,
)
from bsp.trig_proto.session import RunSession
from bsp.trig_proto.types import (
    EndpointImage,
    RunConfig,
    RunPaths,
    TimeoutConfig,
    TransportConfig,
)
from pyremu.proto_diff import cli
from pyremu.proto_diff.differential.response import (
    ResponseFlow,
    ResponseFlowReport,
)
from pyremu.proto_diff.event_log import (
    EventLog,
    EventLogWriter,
    FeedbackRecord,
    FrameRecord,
    read_log,
)
from pyremu.proto_diff.protocols import eth
from pyremu.proto_diff.protocols.tcp.consts import (
    TCP_FLAG_ACK,
    TCP_FLAG_SYN,
)
from pyremu.proto_diff.protocols.tcp.frames import tcp_frame


def _write_log(
    path: Path,
    *,
    variant: str,
    endpoints: dict,
    feedbacks: tuple[FeedbackRecord, ...],
) -> EventLog:
    writer = EventLogWriter(
        path,
        run_id=path.stem,
        variant=variant,
        endpoints=endpoints,
    )
    for item in feedbacks:
        writer.write_feedback(item)
    writer.close()
    return read_log(path)


def _feedback(**overrides) -> FeedbackRecord:
    values = {
        "protocol": "tcp",
        "kind": "ok_resp",
        "direction": "rx->tx",
        "rule": "tcp.syn",
        "request_direction": "tx->rx",
        "request_frame": 1,
        "response_frame": 1,
        "fields": {},
        "record_seq": 1,
    }
    values.update(overrides)
    return FeedbackRecord(**values)


def _two_os_logs(tmp_path: Path) -> tuple[EventLog, EventLog]:
    left = _write_log(
        tmp_path / "left.jsonl.gz",
        variant="linux->linux",
        endpoints={
            "tx": {"name": "tx", "os": "linux"},
            "rx": {"name": "rx", "os": "linux"},
        },
        feedbacks=(
            _feedback(
                kind="ok_resp",
                rule="tcp.syn",
                direction="rx->tx",
                request_direction="tx->rx",
                request_frame=1,
                response_frame=1,
                fields={"ack_delta": 0},
            ),
        ),
    )
    right = _write_log(
        tmp_path / "right.jsonl.gz",
        variant="linux->bsd",
        endpoints={
            "tx": {"name": "tx", "os": "linux"},
            "rx": {"name": "rx", "os": "bsd"},
        },
        feedbacks=(
            _feedback(
                kind="miss_resp",
                rule="tcp.syn",
                direction="tx->rx",
                request_direction="tx->rx",
                request_frame=3,
                response_frame=None,
            ),
        ),
    )
    return left, right


def test_analyze_response_flow_extracts_os_and_steps(tmp_path: Path) -> None:
    log = _write_log(
        tmp_path / "events.jsonl.gz",
        variant="linux->bsd",
        endpoints={
            "tx": {"name": "tx", "os": "linux"},
            "rx": {"name": "rx", "os": "bsd"},
        },
        feedbacks=(
            _feedback(
                kind="ok_resp",
                rule="tcp.syn",
                direction="rx->tx",
                request_direction="tx->rx",
                request_frame=1,
                response_frame=1,
                fields={"ack_delta": 0},
            ),
            _feedback(
                kind="miss_resp",
                rule="tcp.data",
                direction="tx->rx",
                request_direction="tx->rx",
                request_frame=2,
                response_frame=None,
                fields={"expected_ack_kind": "ack"},
            ),
            _feedback(
                kind="unexp_resp",
                rule="tcp.rst",
                direction="rx->tx",
                request_direction=None,
                request_frame=None,
                response_frame=3,
            ),
        ),
    )

    flow = ResponseFlow.from_log(log)

    assert flow.variant == "linux->bsd"
    assert flow.endpoints == (("rx", "bsd"), ("tx", "linux"))
    assert flow.steps[0].request_direction == "tx->rx"
    assert flow.steps[0].response_direction == "rx->tx"
    assert flow.steps[1].response_direction == "rx->tx"
    assert flow.steps[2].request_direction == "tx->rx"
    assert flow.result_counts() == {
        "tcp": {
            "miss_resp": 1,
            "ok_resp": 1,
            "unexp_resp": 1,
        }
    }
    data = flow.to_json()
    assert data["endpoints"] == {"rx": "bsd", "tx": "linux"}
    syn = next(item for item in data["flows"] if item["rule"] == "tcp.syn")
    assert syn["responder"] == "rx"
    assert syn["responder_os"] == "bsd"


def test_compare_response_flows_ignores_frame_numbers_and_os(
    tmp_path: Path,
) -> None:
    left = _write_log(
        tmp_path / "left.jsonl.gz",
        variant="linux->linux",
        endpoints={
            "tx": {"name": "tx", "os": "linux"},
            "rx": {"name": "rx", "os": "linux"},
        },
        feedbacks=(
            _feedback(
                kind="ok_resp",
                rule="tcp.syn",
                direction="rx->tx",
                request_direction="tx->rx",
                request_frame=1,
                response_frame=1,
                fields={"ack_delta": 0},
            ),
        ),
    )
    right = _write_log(
        tmp_path / "right.jsonl.gz",
        variant="linux->bsd",
        endpoints={
            "tx": {"name": "tx", "os": "linux"},
            "rx": {"name": "rx", "os": "bsd"},
        },
        feedbacks=(
            _feedback(
                kind="ok_resp",
                rule="tcp.syn",
                direction="rx->tx",
                request_direction="tx->rx",
                request_frame=7,
                response_frame=8,
                fields={"ack_delta": 0},
            ),
        ),
    )

    report = ResponseFlowReport.from_logs(left, right)

    assert report.is_match
    data = report.as_dict()
    assert data["result"] == "match"
    assert data["left"]["endpoints"] == {"rx": "linux", "tx": "linux"}
    assert data["right"]["endpoints"] == {"rx": "bsd", "tx": "linux"}


def test_compare_response_flows_reports_flow_and_result_difference(
    tmp_path: Path,
) -> None:
    left, right = _two_os_logs(tmp_path)

    report = ResponseFlowReport.from_logs(left, right)

    assert not report.is_match
    assert [item.rule for item in report.differences] == [
        "response.flow",
        "response.result",
    ]
    data = report.as_dict()
    assert data["result"] == "mismatch"
    assert [item["rule"] for item in data["mismatches"]] == [
        "response.flow",
        "response.result",
    ]


def test_cli_response_diff_reports_mismatch_and_match(
    tmp_path: Path,
    capsys,
) -> None:
    left, right = _two_os_logs(tmp_path)
    assert (
        cli.main(
            [
                "response-diff",
                "--a",
                str(left_path := tmp_path / "left.jsonl.gz"),
                "--b",
                str(tmp_path / "right.jsonl.gz"),
            ]
        )
        == 1
    )
    data = json.loads(capsys.readouterr().out)
    assert data["result"] == "mismatch"
    assert data["mismatches"][0]["rule"] == "response.flow"

    same_path = tmp_path / "same.jsonl.gz"
    _write_log(
        same_path,
        variant="linux->linux",
        endpoints=left.header["endpoints"],
        feedbacks=left.feedback,
    )
    assert (
        cli.main(
            [
                "response-diff",
                "--a",
                str(left_path),
                "--b",
                str(same_path),
            ]
        )
        == 0
    )
    same_data = json.loads(capsys.readouterr().out)
    assert same_data["result"] == "match"


def test_session_records_endpoint_os_in_broker_config(tmp_path: Path) -> None:
    tx = EndpointImage(
        os="linux",
        firmware_path=tmp_path / "fw",
        kernel_path=tmp_path / "kernel",
        initrd_path=tmp_path / "initrd",
    )
    rx = EndpointImage(
        os="bsd",
        firmware_path=tmp_path / "fw-bsd",
        kernel_path=tmp_path / "kernel-bsd",
        disk_image_path=tmp_path / "disk",
    )
    config = RunConfig(
        deployment=Deployment(tx, rx),
        paths=RunPaths(output=tmp_path),
        transport=TransportConfig(payload_bytes=4, mode="socket"),
        timeouts=TimeoutConfig(timeout_s=1.0),
    )

    session = RunSession(config)
    broker = session._broker_config()

    assert broker.variant == "linux->bsd"
    assert broker.endpoint_os == {"tx": "linux", "rx": "bsd"}


def test_differential_report_includes_response_flow(tmp_path: Path) -> None:
    left, right = _two_os_logs(tmp_path)
    output = tmp_path / "output"
    output.mkdir()
    (output / "broker.jsonl.gz").write_bytes(
        (tmp_path / "left.jsonl.gz").read_bytes()
    )
    (output / "summary.json").write_text(
        json.dumps({"payload_bytes": 0, "is_success": True}),
        encoding="utf-8",
    )
    (output / "tx.log").write_text("", encoding="utf-8")
    (output / "rx.log").write_text("", encoding="utf-8")

    data = write_differential_report(
        output,
        tmp_path / "right.jsonl.gz",
        "tcp",
    )
    assert data["response_flow"]["result"] == "mismatch"
    assert len(data["response_flow"]["mismatches"]) == 2
    outcome = analyze_round_outcome(output)
    assert outcome.semantic.mismatches == 2
    assert "semantic_diff(2)" in outcome.status


def test_compare_response_flows_reports_order_difference(
    tmp_path: Path,
) -> None:
    endpoints = {
        "tx": {"name": "tx", "os": "linux"},
        "rx": {"name": "rx", "os": "linux"},
    }
    left = _write_log(
        tmp_path / "left.jsonl.gz",
        variant="linux->linux",
        endpoints=endpoints,
        feedbacks=(
            _feedback(rule="tcp.syn", record_seq=1),
            _feedback(rule="tcp.fin", record_seq=2),
        ),
    )
    right = _write_log(
        tmp_path / "right.jsonl.gz",
        variant="linux->linux",
        endpoints=endpoints,
        feedbacks=(
            _feedback(rule="tcp.fin", record_seq=1),
            _feedback(rule="tcp.syn", record_seq=2),
        ),
    )
    report = ResponseFlowReport.from_logs(left, right)
    assert [item.rule for item in report.differences] == ["response.order"]


def _write_trace_log(path: Path, frame_bytes: bytes) -> None:
    writer = EventLogWriter(
        path,
        run_id=path.stem,
        variant="",
        endpoints={
            "tx": {"name": "tx", "os": "linux"},
            "rx": {"name": "rx", "os": "linux"},
        },
    )
    meta = eth.default_frame_parser().parse(frame_bytes)
    writer.write(
        FrameRecord(
            direction="tx->rx",
            frame=1,
            action="pass",
            output=meta,
        )
    )
    writer.close()


def test_compare_os_outputs_includes_protocol_trace(tmp_path: Path) -> None:
    root = tmp_path / "root"
    case = "size-16-chunk-8"
    frames = {
        "linux-linux": tcp_frame(10, 0, TCP_FLAG_SYN),
        "linux-bsd": tcp_frame(10, 0, TCP_FLAG_SYN | TCP_FLAG_ACK),
    }
    for pair, frame in frames.items():
        case_dir = root / f"os-{pair}" / case
        case_dir.mkdir(parents=True)
        (case_dir / "summary.json").write_text(
            json.dumps({"frame": "tcp"}),
            encoding="utf-8",
        )
        _write_trace_log(case_dir / "broker.jsonl.gz", frame)

    report = compare_os_outputs(root, "linux-linux")

    assert report["mismatch_count"] == 1
    item = report["cases"][0]
    assert item["report"].is_match
    assert item["trace"] is not None
    assert not item["trace"].is_match
    lines = format_os_diff_report(report)
    assert any("os-diff trace tcp.control" in line for line in lines)
