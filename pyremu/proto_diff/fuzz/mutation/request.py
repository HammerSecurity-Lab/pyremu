"""按协议字段修改帧内容.

字段路径到字节区间的映射由各协议包登记; 修改结果以 Patch 表示, 由
FrameLink 统一应用.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
import random

from pyremu.basic_types import BytesStrPair, IntPair
from pyremu.proto_diff.fuzz.fields import (
    field_locator,
    PROTOCOL_FIELD_PREFIXES,
)
from pyremu.proto_diff.fuzz.mutation.repair import repair_dependencies
from pyremu.proto_diff.fuzz.mutation.values import (
    heuristic_value,
    make_value,
    MutationStrategy,
)
from pyremu.proto_diff.ops import (
    Patch,
    Patches,
)
from pyremu.utils.cast import cast_hex_bytes, cast_str


@dataclass(frozen=True, slots=True)
class MutationRequest:
    """一次字段变异请求."""

    field: str
    strategy: MutationStrategy = MutationStrategy.HEURISTIC
    value: int | bytes | None = None
    # 跨字段破坏的终点字段; 给出时区间自 field 的起始字节延伸到其末尾字节.
    end_field: str | None = None

    @property
    def field_span_label(self) -> str:
        """字段选择的文本标识, 跨字段时为 ``起点..终点``."""
        if self.end_field is None:
            return self.field
        return f"{self.field}..{self.end_field}"

    def to_spec(self) -> str:
        """返回紧凑的 ``field[:strategy]`` 描述."""
        spec = f"{self.field_span_label}:{self.strategy.value}"
        if self.value is None:
            return spec
        raw = (
            self.value.hex()
            if isinstance(self.value, bytes)
            else str(self.value)
        )
        return f"{spec}={raw}"

    def to_json(self) -> dict:
        fields: dict = {
            "field": self.field,
            "strategy": self.strategy.value,
        }
        if self.end_field is not None:
            fields["end_field"] = self.end_field
        if self.value is not None:
            fields["value"] = (
                self.value.hex()
                if isinstance(self.value, bytes)
                else self.value
            )
        return fields

    @classmethod
    def from_json(cls, data: dict) -> MutationRequest:
        if not isinstance(data, dict):
            raise ValueError("变异请求必须是 JSON 对象")
        raw_value = data.get("value")
        value: int | bytes | None
        if raw_value is None:
            value = None
        elif isinstance(raw_value, str):
            value = cast_hex_bytes(raw_value)
        elif isinstance(raw_value, int) and not isinstance(raw_value, bool):
            value = raw_value
        else:
            raise ValueError("value 必须是整数或十六进制字符串")
        end_field = data.get("end_field")
        if end_field is not None:
            end_field = cast_str(end_field)
        strategy_raw = cast_str(
            data.get("strategy", MutationStrategy.HEURISTIC.value)
        )
        try:
            strategy = MutationStrategy(strategy_raw)
        except ValueError as exc:
            raise ValueError(f"未知变异策略: {strategy_raw}") from exc
        return cls(
            field=cls._required_str(data, "field"),
            strategy=strategy,
            value=value,
            end_field=end_field or None,
        )

    @classmethod
    def from_spec(
        cls,
        spec: str,
        default_strategy: MutationStrategy = MutationStrategy.HEURISTIC,
    ) -> MutationRequest:
        """解析 ``field[:strategy]`` 或 ``start..end[:strategy]`` 文本."""
        field_spec, separator, strategy_spec = spec.partition(":")
        strategy = (
            MutationStrategy(strategy_spec) if separator else default_strategy
        )
        if ".." not in field_spec:
            return cls(field=field_spec, strategy=strategy)
        field, range_sep, end_field = field_spec.partition("..")
        if not range_sep or not field or not end_field:
            raise ValueError(f"无效字段区间: {spec}")
        return cls(
            field=field,
            strategy=strategy,
            end_field=end_field,
        )

    def resolve_span(self, frame: bytes) -> IntPair | None:
        """解析变异请求覆盖的字节区间 ``(offset, size)``."""
        locator = field_locator(self.field)
        if locator is None:
            raise ValueError(f"未知字段: {self.field}")
        end_locator = None
        if self.end_field is not None:
            end_locator = field_locator(self.end_field)
            if end_locator is None:
                raise ValueError(f"未知字段: {self.end_field}")
        span = locator(frame)
        if span is None:
            return None
        if end_locator is None:
            return span
        end_span = end_locator(frame)
        if end_span is None:
            return None
        offset = span[0]
        stop = end_span[0] + end_span[1]
        if stop <= offset:
            raise ValueError(
                f"跨字段区间终点不在起点之后: {self.field_span_label}"
            )
        return offset, stop - offset

    def mutate(
        self,
        frame: bytes,
        rng: random.Random,
    ) -> Patch | None:
        """按请求修改一个字段或跨字段区间; 字段不存在或越界时返回 None."""
        if self.strategy is MutationStrategy.DEPENDENT:
            result = self._dependent_result(frame, rng)
            if result is None:
                return None
            repaired, operation = result
            return self._combined_patch(frame, repaired, operation)
        span = self.resolve_span(frame)
        if span is None:
            return None
        offset, size = span
        old = frame[offset : offset + size]
        if len(old) != size:
            return None
        new, operation = make_value(self.strategy, self.value, old, rng)
        if new == old:
            return None
        return Patch(
            offset=offset,
            delete=size,
            insert=new,
            expect=old,
            operation=operation,
            field=self.field_span_label,
        )

    def mutate_all(
        self,
        frame: bytes,
        rng: random.Random,
    ) -> Patches:
        """返回本次变异实际产生的全部互不重叠的字节编辑."""
        if self.strategy is not MutationStrategy.DEPENDENT:
            patch = self.mutate(frame, rng)
            return () if patch is None else (patch,)
        result = self._dependent_result(frame, rng)
        if result is None:
            return ()
        repaired, operation = result
        patches: list[Patch] = []
        index = 0
        while index < len(frame):
            if frame[index] == repaired[index]:
                index += 1
                continue
            start = index
            while index < len(frame) and frame[index] != repaired[index]:
                index += 1
            patches.append(
                Patch(
                    offset=start,
                    delete=index - start,
                    insert=repaired[start:index],
                    expect=frame[start:index],
                    operation=operation,
                    field=self.field_span_label,
                )
            )
        return tuple(patches)

    def _dependent_result(
        self,
        frame: bytes,
        rng: random.Random,
    ) -> BytesStrPair | None:
        span = self.resolve_span(frame)
        if span is None:
            return None
        offset, size = span
        old = frame[offset : offset + size]
        if len(old) != size:
            return None
        new, operation = heuristic_value(old, rng)
        if new == old:
            return None
        mutated = frame[:offset] + new + frame[offset + size :]
        repaired = repair_dependencies(self.field, frame, mutated)
        if repaired == frame:
            return None
        return repaired, operation

    def _combined_patch(
        self,
        frame: bytes,
        repaired: bytes,
        operation: str,
    ) -> Patch | None:
        start = 0
        while start < len(frame) and frame[start] == repaired[start]:
            start += 1
        if start == len(frame):
            return None
        end = len(frame)
        while end > start and frame[end - 1] == repaired[end - 1]:
            end -= 1
        return Patch(
            offset=start,
            delete=end - start,
            insert=repaired[start:end],
            expect=frame[start:end],
            operation=operation,
            field=self.field_span_label,
        )

    @staticmethod
    def _required_str(data: dict, key: str) -> str:
        value = cast_str(data.get(key))
        if not value:
            raise ValueError(f"{key} 必须是非空字符串")
        return value


def validate_target_mutations(
    requests: Iterable[MutationRequest],
    target: str,
) -> None:
    """校验全部请求字段都属于目标协议."""
    allowed = set(PROTOCOL_FIELD_PREFIXES[target])
    for request in requests:
        for path in (request.field, request.end_field):
            if path is None:
                continue
            prefix = path.partition(".")[0]
            if prefix not in allowed:
                raise ValueError(f"字段 {path} 不属于目标协议 {target}")


MutationRequests = tuple[MutationRequest, ...]
