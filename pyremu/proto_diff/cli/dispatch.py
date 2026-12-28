# SPDX-LICENSE-IDENTIFIER: MIT
"""proto_diff 子命令分发与实现."""

from __future__ import annotations

import argparse
from collections.abc import Callable

from loguru import logger

from pyremu.cli import setup_logger
from pyremu.proto_diff.broker import BrokerConfig, BrokerServer
from pyremu.proto_diff.differential.compare import compare_logs
from pyremu.proto_diff.differential.response import ResponseFlowReport
from pyremu.proto_diff.endpoint import EndpointConfig, MinimalEndpoint
from pyremu.proto_diff.event_log import read_log
from pyremu.proto_diff.link import FrameSchedule
from pyremu.proto_diff.protocols import registry
from pyremu.sock.net_link import SocketNetLink
from pyremu.utils.txt_fmt import encode_json


class DispatchOps:
    """命令行子命令分发与各子命令实现."""

    _DISPATCH_HANDLERS: dict[str, Callable[[DispatchOps], int]] = {
        "dump": lambda self: self.cmd_dump(),
        "compare": lambda self: self.cmd_compare(),
        "response-diff": lambda self: self.cmd_response_diff(),
        "broker": lambda self: self.cmd_broker(),
        "endpoint": lambda self: self.cmd_endpoint(),
    }

    def __init__(self, args: argparse.Namespace) -> None:
        self._args = args

    def dispatch(self) -> int:
        """按子命令名调用对应命令方法."""
        return self._DISPATCH_HANDLERS[self._args.command](self)

    def cmd_dump(self) -> int:
        """转储事件日志为 JSON 行."""
        log = read_log(self._args.log)
        print(encode_json(log.header, is_sorted=True))
        for record in (*log.frames, *log.feedback):
            print(encode_json(record.to_json(), is_sorted=True))
        print(encode_json(log.footer, is_sorted=True))
        return 0

    def cmd_compare(self) -> int:
        """比较两份日志并输出轨迹差异."""
        args = self._args
        profile = registry.frame_profile(args.frame)
        report = compare_logs(
            read_log(args.a),
            read_log(args.b),
            profile.normalizers(args.semantic_feedback),
            profile.comparators(args.profile),
        )
        if args.json:
            print(encode_json(report.as_dict()))
            return 1
        elif report.is_match:
            print("轨迹一致")
            return 0
        for item in report.mismatches:
            print(
                f"{item.rule} {item.direction} #{item.index}: "
                f"expected={item.expected} actual={item.actual}"
            )
        return 1

    def cmd_response_diff(self) -> int:
        """比较两份事件日志的响应流程与结果."""
        args = self._args
        report = ResponseFlowReport.from_logs(
            read_log(args.a),
            read_log(args.b),
        )
        print(encode_json(report.as_dict(), is_sorted=True))
        return 0 if report.is_match else 1

    def cmd_broker(self) -> int:
        """启动帧级 Broker 并等待结束."""
        args = self._args
        setup_logger(args.log_level)
        profile = registry.frame_profile(args.frame)
        semantic_model = None
        if args.semantic_feedback:
            try:
                semantic_model = profile.semantic_model()
            except ValueError as exc:
                logger.error(str(exc))
                return 2
        schedule = (
            FrameSchedule.load(args.schedule)
            if args.schedule is not None
            else FrameSchedule(events={})
        )
        server = BrokerServer(
            BrokerConfig(
                socket_path=args.socket,
                frame_parser=profile.parser(),
                schedule=schedule,
                capture=args.capture,
                log_path=args.log,
                variant=args.variant,
                profile=args.profile,
                run_id=args.run_id,
                semantic_model=semantic_model,
            )
        )
        server.start()
        logger.info("listening on {}", args.socket)
        try:
            server.wait()
        except KeyboardInterrupt:
            pass
        finally:
            server.stop()
            logger.info(server.summary())
        return 0

    def cmd_endpoint(self) -> int:
        """连接 Broker 并运行最小端点."""
        args = self._args
        endpoint = MinimalEndpoint(
            EndpointConfig(
                send_frames=tuple(
                    bytes.fromhex(item) for item in args.send_hex
                ),
                echo=args.echo,
                expect=args.count,
                timeout_s=args.timeout,
            )
        )
        received = endpoint.run(SocketNetLink(path=args.socket))
        for frame in received:
            print(frame.hex())
        if args.count and len(received) < args.count:
            return 2
        return 0


__all__ = ["DispatchOps"]
