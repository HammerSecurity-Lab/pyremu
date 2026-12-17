# SPDX-LICENSE-IDENTIFIER: MIT
"""从驱动源码中解析常量定义, 供外设模型与驱动源码比对.

对应 FlexEmu 前端对模型参数执行代码分析求解的部分: 对驱动源码中的对象式宏
做常量表达式求值, 无法解析的宏留在结果之外.
"""

from __future__ import annotations

import ast
from contextlib import suppress
import re

_BINARY_OPS = {
    ast.Add: lambda left, right: left + right,
    ast.Sub: lambda left, right: left - right,
    ast.Mult: lambda left, right: left * right,
    ast.FloorDiv: lambda left, right: left // right,
    ast.Mod: lambda left, right: left % right,
    ast.BitAnd: lambda left, right: left & right,
    ast.BitOr: lambda left, right: left | right,
    ast.BitXor: lambda left, right: left ^ right,
    ast.LShift: lambda left, right: left << right,
    ast.RShift: lambda left, right: left >> right,
}


class CDefineResolver:
    """解析 C 源文本中的对象式宏并计算其中的整数常量表达式."""

    _DEFINE = re.compile(r"^\s*#\s*define\s+([A-Za-z_]\w*)\s+(.+?)\s*$")
    _BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
    _LINE_COMMENT = re.compile(r"//[^\n]*")
    _INT_SUFFIX = re.compile(r"(?<=\d)[uUlL]+")

    def __init__(
        self,
        source: str,
    ) -> None:
        self._source = source

    def resolve(self) -> dict[str, int]:
        """返回能够解析的全部整数宏取值."""
        definitions = self._collect()
        values: dict[str, int] = {}
        while True:
            progressed = False
            for name, expression in definitions.items():
                if name in values:
                    continue
                value = self._evaluate(expression, values)
                if value is None:
                    continue
                values[name] = value
                progressed = True
            if not progressed:
                return values

    def _collect(self) -> dict[str, str]:
        text = self._BLOCK_COMMENT.sub(" ", self._source)
        text = self._LINE_COMMENT.sub("", text)
        text = text.replace("\\\n", " ")
        result: dict[str, str] = {}
        for line in text.splitlines():
            match = self._DEFINE.match(line)
            if match is None:
                continue
            expression = self._INT_SUFFIX.sub("", match.group(2))
            result[match.group(1)] = expression
        return result

    def _evaluate(
        self,
        expression: str,
        values: dict[str, int],
    ) -> int | None:
        with suppress(SyntaxError):
            tree = ast.parse(expression, mode="eval")
            return self._eval_node(tree.body, values)
        return None

    def _eval_node(
        self,
        node: ast.AST,
        values: dict[str, int],
    ) -> int | None:
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, int) else None
        if isinstance(node, ast.Name):
            return values.get(node.id)
        if isinstance(node, ast.UnaryOp):
            return self._eval_unary(node, values)
        if isinstance(node, ast.BinOp):
            return self._eval_binary(node, values)
        return None

    def _eval_unary(
        self,
        node: ast.UnaryOp,
        values: dict[str, int],
    ) -> int | None:
        operand = self._eval_node(node.operand, values)
        if operand is None:
            return None
        if isinstance(node.op, ast.USub):
            return -operand
        if isinstance(node.op, ast.UAdd):
            return operand
        if isinstance(node.op, ast.Invert):
            return ~operand
        return None

    def _eval_binary(
        self,
        node: ast.BinOp,
        values: dict[str, int],
    ) -> int | None:
        left = self._eval_node(node.left, values)
        right = self._eval_node(node.right, values)
        if left is None or right is None:
            return None
        if isinstance(node.op, ast.Div):
            return None if right == 0 else int(left / right)
        operation = _BINARY_OPS.get(type(node.op))
        if operation is None:
            return None
        if isinstance(node.op, (ast.LShift, ast.RShift)) and right < 0:
            return None
        if isinstance(node.op, (ast.FloorDiv, ast.Mod)) and right == 0:
            return None
        return operation(left, right)
