#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
"""Broker 服务端: 接受端点连接并按动作表转发帧."""

from __future__ import annotations

from contextlib import suppress
import queue
import threading
import time

from pyremu.basic_types import StrValues
from pyremu.proto_diff.broker.config import BrokerConfig
from pyremu.proto_diff.broker.connections import BrokerConnections
from pyremu.proto_diff.broker.state import BrokerState
from pyremu.proto_diff.event_log import EventLogWriter, MutationRecords
from pyremu.proto_diff.fuzz.corpus import CoverageSet
from pyremu.proto_diff.link import FrameLink, FrameLinkConfig
from pyremu.proto_diff.semantics import SemanticFeedbacks
from pyremu.sock.errors import NetLinkError
from pyremu.sock.net_link import NetLink
from pyremu.utils.tick import monotonic_ms

IncomingItem = tuple[str, bytes, int]


class BrokerServer:
    """接受收发端并按动作表转发帧."""

    def __init__(
        self,
        config: BrokerConfig,
        links: dict[str, NetLink] | None = None,
    ) -> None:
        self.config = config
        self._connections = BrokerConnections(config.names, links)
        self._state = BrokerState()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._connections.provided_links is None:
            self._connections.listen(self.config.socket_path)
        self._thread = threading.Thread(
            target=self._serve,
            name="proto-diff-broker",
            daemon=True,
        )
        self._thread.start()

    def wait(self, timeout_s: float | None = None) -> None:
        """阻塞到 Broker 线程结束或超时; 由线程 join 在内核中等待."""
        if self._thread is not None:
            self._thread.join(timeout_s)

    def stop(self) -> None:
        # 分步收尾: Ctrl+C 打断某一步时仍继续释放其余资源, 最后再抛出第一个异常.
        errors: list[BaseException] = []
        self._attempt(self._connections.signal_stop, errors)
        self._attempt(
            lambda: self._connections.close_links(
                self.config.link_close_timeout_s
            ),
            errors,
        )
        self._attempt(self._join_threads, errors)
        self._attempt(self._connections.close_resources, errors)
        if errors:
            raise errors[0]

    def _join_threads(self) -> None:
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        self._connections.join_readers()

    @staticmethod
    def _attempt(
        action,
        errors: list[BaseException],
    ) -> None:
        try:
            action()
        except BaseException as exc:
            errors.append(exc)

    def pending_state(self) -> dict:
        """返回 Broker 队列与待投递帧的快照."""
        return self._state.pending_state()

    def metrics(self) -> dict:
        """运行期统计: 帧数、字节数、动作分布与延迟分位数."""
        return self._state.metrics()

    def summary(self) -> str:
        return self._state.summary()

    def semantic_feedback(self) -> SemanticFeedbacks:
        """已收集的语义反馈轨迹."""
        return self._state.semantic_feedback()

    def activity_count(self) -> int:
        """返回已处理的入站与出站帧计数."""
        return self._state.activity_count()

    def coverage_set(self) -> CoverageSet:
        """返回 Broker 已观察到的结构化覆盖副本."""
        return self._state.coverage_set()

    def coverage_count(self) -> int:
        """返回 Broker 已观察到的覆盖项数."""
        return self._state.coverage_count()

    def mutation_records(self) -> MutationRecords:
        """返回 Broker 已观察到的变异记录."""
        return self._state.mutation_records()

    def captured_sequence(self) -> tuple:
        """返回本次运行按到达顺序捕获的协议流程报文序列."""
        return self._state.captured_sequence()

    def connected(self) -> StrValues:
        """已接受连接的端点名."""
        return self._connections.connected()

    def wait_for_feedback_count(self, count: int, timeout_s: float) -> bool:
        """等待语义反馈数量达到 count."""
        return self._state.wait_for_feedback_count(count, timeout_s)

    def wait_for_captured_count(self, count: int, timeout_s: float) -> bool:
        """等待捕获的种子帧数量达到 count."""
        return self._state.wait_for_captured_count(count, timeout_s)

    def wait_for_in_flight(self, timeout_s: float) -> bool:
        """等待在途帧数量大于零."""
        return self._state.wait_for_in_flight(timeout_s)

    def wait_for_drained(self, timeout_s: float) -> bool:
        """等待队列与在途帧全部排空."""
        return self._state.wait_for_drained(timeout_s)

    def wait_connected(
        self,
        names: StrValues,
        timeout_s: float,
    ) -> bool:
        """阻塞等待给定的端点全部连接.

        条件变量在内核中等待, 不轮询; 超时返回 False.
        """
        return self._connections.wait_connected(names, timeout_s)

    def _serve(self) -> None:
        links = self._connections.open()
        if links is None:
            return
        try:
            self._run(links)
        except OSError:
            pass
        finally:
            for link in links.values():
                link.close()

    def _run(self, links: dict[str, NetLink]) -> None:
        config = self.config
        names = tuple(links)
        link = FrameLink(
            FrameLinkConfig(
                schedule=config.schedule,
                frame_parser=config.frame_parser,
                names=names,
                base_latency_ms=config.base_latency_ms,
                capture=config.capture,
                semantic_model=config.semantic_model,
                reorder_window=config.reorder_window,
            )
        )
        writer = self._open_log(names)
        try:
            self._pump(link, links, writer, len(names))
        finally:
            self._finish(link, writer)

    def _open_log(
        self,
        names: StrValues,
    ) -> EventLogWriter | None:
        config = self.config
        if config.log_path is None:
            return None
        endpoints: dict[str, dict] = {}
        for name in names:
            entry: dict = {"name": name}
            os_name = config.endpoint_os.get(name, "")
            if os_name:
                entry["os"] = os_name
            endpoints[name] = entry
        return EventLogWriter(
            config.log_path,
            run_id=config.run_id or f"run-{int(time.time())}",
            policy_seed=config.policy_seed,
            variant=config.variant,
            profile=config.profile,
            capture=config.capture,
            endpoints=endpoints,
        )

    def _update_queue_state(
        self,
        link: FrameLink,
        links: dict[str, NetLink],
    ) -> None:
        stats = link.view()
        self._state.update_queue_state(
            self._connections.incoming.qsize(),
            stats.in_flight,
            sum(getattr(item, "queued_bytes", 0) for item in links.values()),
            link.next_wake_ms(),
        )

    def _pump(
        self,
        link: FrameLink,
        links: dict[str, NetLink],
        writer: EventLogWriter | None,
        reader_count: int,
    ) -> None:
        while not self._connections.stop.is_set():
            self._drain_incoming(link, writer)
            self._forward(link, links, writer)
            self._update_queue_state(link, links)
            if self._is_finished(reader_count):
                return
            item = self._next_item(link)
            if item is not None:
                self._process_incoming(item, link, writer)

    def _next_item(self, link: FrameLink) -> tuple | None:
        with suppress(queue.Empty):
            return self._connections.incoming.get(
                timeout=self._wait_seconds(link)
            )
        return None

    def _finish(
        self,
        link: FrameLink,
        writer: EventLogWriter | None,
    ) -> None:
        if writer is not None:
            writer.close(
                stop_reason="done",
                unfired=link.unfired(),
            )
        stats = link.view()
        self._state.finish(stats.delivered, stats.dropped, stats.in_flight)

    def _drain_incoming(
        self,
        link: FrameLink,
        writer: EventLogWriter | None,
    ) -> None:
        while True:
            try:
                item = self._connections.incoming.get_nowait()
            except queue.Empty:
                return
            if item is not None:
                self._process_incoming(item, link, writer)

    def _process_incoming(
        self,
        item: IncomingItem,
        link: FrameLink,
        writer: EventLogWriter | None,
    ) -> None:
        source, frame, now = item
        self._state.observe_incoming(source, frame)
        self._emit_records(link.receive(source, frame, now), writer)
        self._collect_feedback(link, writer)

    def _emit_records(
        self,
        records: tuple,
        writer: EventLogWriter | None,
    ) -> None:
        for record in records:
            self._state.emit_record(record)
            if writer is not None:
                writer.write(record)

    def _wait_seconds(self, link: FrameLink) -> float | None:
        due = link.next_wake_ms()
        if due is None:
            return None
        return max(0.0, (due - monotonic_ms()) / 1000.0)

    def _forward(
        self,
        link: FrameLink,
        links: dict[str, NetLink],
        writer: EventLogWriter | None,
    ) -> None:
        deliveries = link.advance(monotonic_ms())
        self._emit_records(link.take_records(), writer)
        for destination, frame in deliveries:
            target = links.get(destination)
            if target is None:
                continue
            try:
                target.send(frame)
                self._state.observe_forwarded(len(frame))
            except NetLinkError, OSError, ValueError:
                # 端点退出后其链路关闭, 仍在飞行的帧直接丢弃; 另一个端点
                # 仍需继续接收, 不能因此结束 Broker.
                continue
        self._collect_feedback(link, writer)

    def _collect_feedback(
        self,
        link: FrameLink,
        writer: EventLogWriter | None,
    ) -> None:
        for feedback in link.take_feedback():
            self._state.observe_feedback(feedback)
            if writer is not None:
                writer.write_feedback(feedback.to_record())

    def _is_finished(self, reader_count: int) -> bool:
        if not self._connections.all_readers_done(reader_count):
            return False
        state = self._state.pending_state()
        return (
            state["pending_incoming"] == 0
            and state["in_flight"] == 0
            and state["queued_bytes"] == 0
        )
