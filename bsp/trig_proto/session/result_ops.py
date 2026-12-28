# SPDX-LICENSE-IDENTIFIER: MIT
"""RunSession 的结果汇总、覆盖率读取与语料登记操作."""

from __future__ import annotations

import time

from bsp.trig_proto.session.corpus import record_corpus, record_crash
from bsp.trig_proto.types import (
    BlockCoverage,
    BrokerResult,
    CoverageResult,
    EndpointResult,
    RunResult,
)


class SessionResultOps:
    """结果汇总与语料登记的混入类."""

    def _record_corpus(self, result: RunResult) -> None:
        record_corpus(self.config, self.broker, result)

    def _record_crash(self, result: RunResult) -> None:
        record_crash(self.config, self.broker, result)

    def _read_timings(self, role: str) -> dict[str, float]:
        process = self.processes.get(role)
        if process is None:
            return {}
        return dict(process.timings)

    def _endpoint_result(self, role: str) -> EndpointResult:
        process = self.processes[role]
        return EndpointResult(
            role=role,
            os=self.config.endpoint_image(role).os,
            log_path=process.log_path,
            returncode=process.returncode,
            is_ready=process.is_ready,
            is_complete=process.is_complete,
            crash=process.crash_info,
            timings=self._read_timings(role),
        )

    def _result(self) -> RunResult:
        if self.config.fuzz.is_coverage_enabled:
            coverage, kernel_coverage = self.config.read_coverage_reports()
        else:
            coverage = BlockCoverage()
            kernel_coverage = {}
        timings = {
            "session": self._timings,
            "tx": self._read_timings("tx"),
            "rx": self._read_timings("rx"),
        }
        return RunResult(
            sender=self._endpoint_result("tx"),
            receiver=self._endpoint_result("rx"),
            broker=BrokerResult(
                log_path=self.broker_log,
                summary=self.broker.summary(),
                metrics=self.broker.metrics(),
                query_ports=dict(self._query_ports),
                mutations=self.broker.mutation_records(),
            ),
            payload_bytes=self.config.transport.payload_bytes,
            chunk_size=self.config.transport.chunk_size,
            capture=self.config.transport.capture,
            mode=self.config.transport.mode,
            protocol=self.config.transport.protocol,
            duration_ms=int((time.monotonic() - self.started) * 1000),
            timed_out=self.timed_out,
            timeout_layer=self._timeout_layer,
            coverage=CoverageResult(
                count=self.broker.coverage_count(),
                sender=coverage.sender,
                receiver=coverage.receiver,
                sender_kernel=kernel_coverage.get("tx"),
                receiver_kernel=kernel_coverage.get("rx"),
            ),
            timings=timings,
        )


__all__ = ["SessionResultOps"]
