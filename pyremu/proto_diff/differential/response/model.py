# SPDX-LICENSE-IDENTIFIER: MIT
"""响应流程及比较结果的数据结构."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from pyremu.basic_types import FieldPairs, StrPair
from pyremu.proto_diff.event_log import EventLog, FeedbackRecord
from pyremu.proto_diff.ops import DIRECTION_SEPARATOR, reverse_direction

EndpointPair = StrPair
EndpointPairs = tuple[EndpointPair, ...]
ResponseKey = tuple[str, str, str]
ResponseSignature = tuple[str, FieldPairs]
ResponseFlowDifferences = tuple["ResponseFlowDifference", ...]
FLOW_RULE = "response.flow"
ORDER_RULE = "response.order"
RESULT_RULE = "response.result"


@dataclass(frozen=True, slots=True)
class ResponseStep:
    """一次请求应答的语义判定结果."""

    protocol: str
    rule: str
    kind: str
    request_direction: str
    response_direction: str
    fields: FieldPairs = ()

    def signature(self) -> ResponseSignature:
        """不含帧序号与记录序号的结果键."""
        return (self.kind, self.fields)

    @staticmethod
    def _request_direction(record: FeedbackRecord) -> str:
        if record.request_direction is not None:
            return record.request_direction
        reverse = reverse_direction(record.direction)
        return reverse if reverse is not None else record.direction

    @staticmethod
    def _response_direction(request_direction: str) -> str:
        reverse = reverse_direction(request_direction)
        return reverse if reverse is not None else request_direction

    @classmethod
    def from_feedback(cls, record: FeedbackRecord) -> ResponseStep:
        """由一次语义反馈构造响应步骤."""
        request_direction = cls._request_direction(record)
        fields = tuple(sorted(record.fields.items(), key=lambda item: item[0]))
        return cls(
            protocol=record.protocol,
            rule=record.rule,
            kind=record.kind,
            request_direction=request_direction,
            response_direction=cls._response_direction(request_direction),
            fields=fields,
        )

    def to_json(self) -> dict:
        return {
            "rule": self.rule,
            "kind": self.kind,
            "request_direction": self.request_direction,
            "response_direction": self.response_direction,
            "fields": {key: value for key, value in self.fields},
        }


ResponseSteps = tuple[ResponseStep, ...]
ResponseGroups = dict[ResponseKey, ResponseSteps]
ResponseResultCounts = dict[str, int]
ResponseResults = dict[str, ResponseResultCounts]


@dataclass(frozen=True, slots=True)
class ResponseFlow:
    """一份事件日志中的响应流程与语义结果统计."""

    variant: str
    endpoints: EndpointPairs
    steps: ResponseSteps

    @classmethod
    def from_log(cls, log: EventLog) -> ResponseFlow:
        """从事件日志的语义反馈提取响应流程."""
        steps = tuple(
            ResponseStep.from_feedback(record)
            for record in sorted(log.feedback, key=lambda item: item.seq)
        )
        return cls(
            variant=str(log.header.get("variant", "")),
            endpoints=cls._endpoint_os(log),
            steps=steps,
        )

    @staticmethod
    def _endpoint_os(log: EventLog) -> EndpointPairs:
        endpoints = log.header.get("endpoints")
        if not isinstance(endpoints, dict):
            return ()
        result: list[EndpointPair] = []
        for name, info in sorted(endpoints.items()):
            if not isinstance(info, dict):
                continue
            os_name = info.get("os")
            if isinstance(os_name, str) and os_name:
                result.append((str(name), os_name))
        return tuple(result)

    def to_label(self) -> str:
        variant = self.variant or "未命名"
        if not self.endpoints:
            return variant
        endpoints = ", ".join(
            f"{role}={os_name}" for role, os_name in self.endpoints
        )
        return f"{variant} [{endpoints}]"

    def groups(
        self,
    ) -> ResponseGroups:
        """按协议、规则与请求方向分组响应步骤."""
        grouped: dict[ResponseKey, list[ResponseStep]] = {}
        for step in self.steps:
            key = (step.protocol, step.rule, step.request_direction)
            grouped.setdefault(key, []).append(step)
        return {key: tuple(items) for key, items in grouped.items()}

    def result_counts(self) -> ResponseResults:
        """按协议统计各语义结果的数量."""
        counts: dict[str, Counter[str]] = {}
        for step in self.steps:
            counts.setdefault(step.protocol, Counter())[step.kind] += 1
        return {
            protocol: dict(sorted(counter.items()))
            for protocol, counter in sorted(counts.items())
        }

    def to_json(self) -> dict:
        os_by_role = dict(self.endpoints)
        groups = self.groups()
        flows = [
            self._flow_json(key, groups[key], os_by_role)
            for key in sorted(groups)
        ]
        return {
            "variant": self.variant,
            "endpoints": os_by_role,
            "flows": flows,
            "results": self.result_counts(),
        }

    @staticmethod
    def _flow_json(
        key: ResponseKey,
        steps: ResponseSteps,
        os_by_role: dict[str, str],
    ) -> dict:
        protocol, rule, request_direction = key
        response_direction = steps[0].response_direction if steps else ""
        responder = response_direction.split(DIRECTION_SEPARATOR)[0]
        return {
            "protocol": protocol,
            "rule": rule,
            "request_direction": request_direction,
            "response_direction": response_direction,
            "responder": responder,
            "responder_os": os_by_role.get(responder, ""),
            "steps": [step.to_json() for step in steps],
        }


@dataclass(frozen=True, slots=True)
class ResponseFlowDifference:
    """两侧响应流程或结果的一处差异."""

    rule: str
    protocol: str
    request_direction: str
    left: object
    right: object

    def to_json(self) -> dict:
        return {
            "rule": self.rule,
            "protocol": self.protocol,
            "request_direction": self.request_direction,
            "left": self.left,
            "right": self.right,
        }


@dataclass(frozen=True, slots=True)
class ResponseFlowReport:
    """两份日志的响应流程及结果比较."""

    left: ResponseFlow
    right: ResponseFlow
    differences: ResponseFlowDifferences

    @property
    def is_match(self) -> bool:
        return not self.differences

    def as_dict(self) -> dict:
        return {
            "result": "match" if self.is_match else "mismatch",
            "left": self.left.to_json(),
            "right": self.right.to_json(),
            "mismatches": [item.to_json() for item in self.differences],
        }

    @classmethod
    def from_logs(
        cls,
        left_log: EventLog,
        right_log: EventLog,
    ) -> ResponseFlowReport:
        """比较两份事件日志的响应流程与语义结果."""
        left = ResponseFlow.from_log(left_log)
        right = ResponseFlow.from_log(right_log)
        differences = cls._compare_flows(left.groups(), right.groups())
        if not differences:
            differences.extend(cls._compare_orders(left, right))
        differences.extend(
            cls._compare_results(
                left.result_counts(),
                right.result_counts(),
            )
        )
        return cls(
            left=left,
            right=right,
            differences=tuple(differences),
        )

    @staticmethod
    def _step_outcomes(steps: ResponseSteps) -> list[dict]:
        return [
            {
                "kind": step.kind,
                "fields": {key: value for key, value in step.fields},
            }
            for step in steps
        ]

    @classmethod
    def _compare_flows(
        cls,
        left_groups: ResponseGroups,
        right_groups: ResponseGroups,
    ) -> list[ResponseFlowDifference]:
        differences: list[ResponseFlowDifference] = []
        for key in sorted(set(left_groups) | set(right_groups)):
            protocol, rule, request_direction = key
            left_steps = left_groups.get(key, ())
            right_steps = right_groups.get(key, ())
            left_signature = [step.signature() for step in left_steps]
            right_signature = [step.signature() for step in right_steps]
            if left_signature == right_signature:
                continue
            differences.append(
                ResponseFlowDifference(
                    rule=FLOW_RULE,
                    protocol=protocol,
                    request_direction=request_direction,
                    left=cls._step_outcomes(left_steps),
                    right=cls._step_outcomes(right_steps),
                )
            )
        return differences

    @staticmethod
    def _step_label(step: ResponseStep) -> str:
        return f"{step.protocol}/{step.rule}/{step.request_direction}"

    @classmethod
    def _compare_orders(
        cls,
        left: ResponseFlow,
        right: ResponseFlow,
    ) -> list[ResponseFlowDifference]:
        left_order = [cls._step_label(step) for step in left.steps]
        right_order = [cls._step_label(step) for step in right.steps]
        if left_order == right_order:
            return []
        return [
            ResponseFlowDifference(
                rule=ORDER_RULE,
                protocol="",
                request_direction="",
                left=left_order,
                right=right_order,
            )
        ]

    @staticmethod
    def _compare_results(
        left_counts: ResponseResults,
        right_counts: ResponseResults,
    ) -> list[ResponseFlowDifference]:
        differences: list[ResponseFlowDifference] = []
        for protocol in sorted(set(left_counts) | set(right_counts)):
            left = left_counts.get(protocol, {})
            right = right_counts.get(protocol, {})
            if left == right:
                continue
            differences.append(
                ResponseFlowDifference(
                    rule=RESULT_RULE,
                    protocol=protocol,
                    request_direction="",
                    left=left,
                    right=right,
                )
            )
        return differences


__all__ = [
    "ResponseFlow",
    "ResponseFlowDifference",
    "ResponseFlowReport",
    "ResponseStep",
]
