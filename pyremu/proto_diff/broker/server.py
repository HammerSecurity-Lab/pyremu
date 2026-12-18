#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
"""Broker 服务端: 接受端点连接并按动作表转发帧."""

from __future__ import annotations

from contextlib import suppress
import os
import queue
import selectors
import threading
import time

from pyremu.proto_diff.broker.config import BrokerConfig
from pyremu.proto_diff.broker.metrics import BrokerMetrics
from pyremu.proto_diff.event_log import EventLogWriter
from pyremu.proto_diff.frame_link import FrameLink, FrameLinkConfig
from pyremu.proto_diff.frame_link.semantics import SemanticFeedback
from pyremu.proto_diff.fuzz.automaton import (
    START_STATE,
    TraceAutomaton,
)
from pyremu.proto_diff.fuzz.corpus import CoverageTracker
from pyremu.proto_diff.fuzz.seed_sequence import (
    MAX_SEED_BYTES,
    MAX_SEED_FRAMES,
    SeedFrame,
)
from pyremu.sock.errors import NetLinkError
from pyremu.sock.net_link import listen_unix, NetLink, SocketNetLink
from pyremu.utils.tick import monotonic_ms


class BrokerServer:
    """接受收发端并按动作表转发帧."""

    def __init__(
        self,
        config: BrokerConfig,
        links: dict[str, NetLink] | None = None,
    ) -> None:
        self.config = config
        self._provided_links = links
        self._stop = threading.Event()
        self._incoming: queue.Queue = queue.Queue()
        self._links: dict[str, NetLink] = {}
        self._readers_done = 0
        self._reader_lock = threading.Lock()
        self._reader_threads: list[threading.Thread] = []
        self._connection_cond = threading.Condition()
        self._listener = None
        self._selector: selectors.DefaultSelector | None = None
        self._wake_r = -1
        self._wake_w = -1
        self._thread: threading.Thread | None = None
        self._statistics = (0, 0, 0)
        self._metrics = BrokerMetrics()
        self._semantic_feedback: list[SemanticFeedback] = []
        self._activity = 0
        self._coverage = CoverageTracker()
        self._trace_automaton = TraceAutomaton()
        self._trace_state = START_STATE
        self._seed_frames: list[SeedFrame] = []
        self._seed_bytes = 0

    def start(self) -> None:
        if self._provided_links is None:
            self._listen()
        self._thread = threading.Thread(
            target=self._serve,
            name="proto-diff-broker",
            daemon=True,
        )
        self._thread.start()

    def _listen(self) -> None:
        if self.config.socket_path is None:
            raise ValueError("未提供链路时须给出 broker 套接字路径")
        listener = listen_unix(self.config.socket_path)
        self._wake_r, self._wake_w = os.pipe()
        selector = selectors.DefaultSelector()
        selector.register(listener, selectors.EVENT_READ)
        selector.register(self._wake_r, selectors.EVENT_READ)
        self._selector = selector
        self._listener = listener

    def wait(self, timeout_s: float | None = None) -> None:
        """阻塞到 Broker 线程结束或超时; 由线程 join 在内核中等待."""
        if self._thread is not None:
            self._thread.join(timeout_s)

    def stop(self) -> None:
        # 分步收尾: Ctrl+C 打断某一步时仍继续释放其余资源, 最后再抛出第一个异常.
        errors: list[BaseException] = []
        self._attempt(self._signal_stop, errors)
        self._attempt(self._close_links, errors)
        self._attempt(self._join_threads, errors)
        self._attempt(self._close_resources, errors)
        if errors:
            raise errors[0]

    def _signal_stop(self) -> None:
        self._stop.set()
        self._incoming.put(None)
        with self._connection_cond:
            self._connection_cond.notify_all()
        if self._wake_w >= 0:
            with suppress(OSError):
                os.write(self._wake_w, b"x")
        if self._listener is not None:
            self._listener.close()

    def _close_links(self) -> None:
        errors: list[BaseException] = []
        for link in list(self._links.values()):
            try:
                link.close(self.config.link_close_timeout_s)
            except BaseException as exc:
                errors.append(exc)
        if errors:
            raise errors[0]

    def _join_threads(self) -> None:
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        for reader in self._reader_threads:
            reader.join(timeout=2.0)

    def _close_resources(self) -> None:
        if self._selector is not None:
            self._selector.close()
            self._selector = None
        for fd in (self._wake_r, self._wake_w):
            if fd >= 0:
                with suppress(OSError):
                    os.close(fd)
        self._wake_r = self._wake_w = -1

    @staticmethod
    def _attempt(
        action,
        errors: list[BaseException],
    ) -> None:
        try:
            action()
        except BaseException as exc:
            errors.append(exc)

    def metrics(self) -> dict:
        """运行期统计: 帧数、字节数、动作分布与延迟分位数."""
        data = self._metrics.to_json()
        delivered, dropped, in_flight = self._statistics
        data.update(
            {
                "delivered": delivered,
                "dropped": dropped,
                "in_flight": in_flight,
            }
        )
        return data

    def summary(self) -> str:
        delivered, dropped, in_flight = self._statistics
        return (
            f"broker: delivered={delivered} dropped={dropped} "
            f"in_flight={in_flight}"
        )

    def semantic_feedback(self) -> tuple[SemanticFeedback, ...]:
        """已收集的语义反馈轨迹."""
        return tuple(self._semantic_feedback)

    def activity_count(self) -> int:
        """返回已处理的入站与出站帧计数."""
        return self._activity

    def coverage_tokens(self) -> frozenset[str]:
        """返回 Broker 已观察到的协议状态覆盖 token."""
        return self._coverage.tokens

    def captured_sequence(self) -> tuple[SeedFrame, ...]:
        """返回本次运行按到达顺序捕获的协议流程报文序列."""
        return tuple(self._seed_frames)

    def connected(self) -> tuple[str, ...]:
        """已接受连接的端点名."""
        return tuple(self._links)

    def wait_connected(
        self,
        names: tuple[str, ...],
        timeout_s: float,
    ) -> bool:
        """阻塞等待给定的端点全部连接.

        条件变量在内核中等待, 不轮询; 超时返回 False.
        """
        deadline = time.monotonic() + timeout_s
        with self._connection_cond:
            while not set(names) <= set(self._links):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._connection_cond.wait(remaining)
        return True

    def _serve(self) -> None:
        if self._provided_links is not None:
            links = self._provided_links
            self._install_links(links)
        else:
            links = self._accept_links()
            if links is None:
                return
        try:
            self._run(links)
        except OSError:
            pass
        finally:
            for link in links.values():
                link.close()

    def _install_links(self, links: dict[str, NetLink]) -> None:
        for name, link in links.items():
            self._register_link(name, link)

    def _register_link(self, name: str, link: NetLink) -> None:
        with self._connection_cond:
            self._links[name] = link
            self._connection_cond.notify_all()
        reader = threading.Thread(
            target=self._read_loop,
            args=(name, link),
            name=f"proto-diff-{name}",
            daemon=True,
        )
        self._reader_threads.append(reader)
        reader.start()

    def _accept_links(self) -> dict[str, NetLink] | None:
        links: dict[str, NetLink] = {}
        for name in self.config.names:
            connection = self._accept()
            if connection is None:
                for link in links.values():
                    link.close()
                return None
            link = SocketNetLink(sock=connection)
            links[name] = link
            self._register_link(name, link)
        return links

    def _accept(self):
        while not self._stop.is_set():
            selector = self._selector
            if selector is None:
                return None
            for key, _ in selector.select():
                if key.fileobj == self._wake_r:
                    return None
                if key.fileobj is not self._listener:
                    continue
                with suppress(OSError):
                    connection, _ = self._listener.accept()
                    return connection
                return None
        return None

    def _read_loop(self, name: str, link: NetLink) -> None:
        while not self._stop.is_set():
            try:
                frame = link.receive(None)
            except ConnectionError, OSError, NetLinkError, ValueError:
                break
            if frame is not None:
                self._incoming.put((name, frame, monotonic_ms()))
        with self._reader_lock:
            self._readers_done += 1
        self._incoming.put(None)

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
        names: tuple[str, ...],
    ) -> EventLogWriter | None:
        config = self.config
        if config.log_path is None:
            return None
        return EventLogWriter(
            config.log_path,
            run_id=config.run_id or f"run-{int(time.time())}",
            policy_seed=config.policy_seed,
            variant=config.variant,
            profile=config.profile,
            capture=config.capture,
            endpoints={
                names[0]: {"name": names[0]},
                names[1]: {"name": names[1]},
            },
        )

    def _pump(
        self,
        link: FrameLink,
        links: dict[str, NetLink],
        writer: EventLogWriter | None,
        reader_count: int,
    ) -> None:
        while not self._stop.is_set():
            self._drain_incoming(link, writer)
            self._forward(link, links, writer)
            if self._is_finished(link, reader_count):
                return
            item = self._next_item(link)
            if item is not None:
                self._process_incoming(item, link, writer)

    def _next_item(self, link: FrameLink) -> tuple | None:
        with suppress(queue.Empty):
            return self._incoming.get(timeout=self._wait_seconds(link))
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
        self._statistics = (stats.delivered, stats.dropped, stats.in_flight)

    def _drain_incoming(
        self,
        link: FrameLink,
        writer: EventLogWriter | None,
    ) -> None:
        while True:
            try:
                item = self._incoming.get_nowait()
            except queue.Empty:
                return
            if item is not None:
                self._process_incoming(item, link, writer)

    def _process_incoming(
        self,
        item: tuple[str, bytes, int],
        link: FrameLink,
        writer: EventLogWriter | None,
    ) -> None:
        source, frame, now = item
        self._capture_seed(source, frame)
        self._activity += 1
        self._metrics.add_incoming(source, len(frame))
        self._emit_records(link.receive(source, frame, now), writer)
        self._collect_feedback(link, writer)

    def _emit_records(
        self,
        records: tuple,
        writer: EventLogWriter | None,
    ) -> None:
        for record in records:
            self._metrics.add_record(record)
            self._coverage.add_record(record)
            if writer is not None:
                writer.write(record)

    def _capture_seed(self, source: str, frame: bytes) -> None:
        if len(self._seed_frames) >= MAX_SEED_FRAMES:
            return
        if self._seed_bytes + len(frame) > MAX_SEED_BYTES:
            return
        self._seed_frames.append(SeedFrame(source, bytes(frame)))
        self._seed_bytes += len(frame)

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
                self._activity += 1
                self._metrics.add_forwarded(len(frame))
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
            self._semantic_feedback.append(feedback)
            self._metrics.add_feedback(feedback)
            self._coverage.add_feedback(feedback)
            self._record_transition(feedback)
            if writer is not None:
                writer.write_feedback(feedback.to_record())

    def _record_transition(self, feedback: SemanticFeedback) -> None:
        source = self._trace_state
        transition = self._trace_automaton.extend(
            source,
            feedback.to_trace_event(),
        )
        self._trace_state = transition.destination
        signature = f"{feedback.protocol}:{feedback.kind.value}:{feedback.rule}"
        self._coverage.add(f"state:{signature}")
        self._coverage.add(f"transition:{signature}")

    def _is_finished(self, link: FrameLink, reader_count: int) -> bool:
        with self._reader_lock:
            readers = self._readers_done
        return (
            readers == reader_count
            and self._incoming.empty()
            and link.view().in_flight == 0
        )
