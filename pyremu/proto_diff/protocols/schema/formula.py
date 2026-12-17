# SPDX-LICENSE-IDENTIFIER: MIT
"""协议定义中的受限表达式求值."""

from __future__ import annotations

import ast
from typing import Any

from pyremu.proto_diff.protocols.schema.specs import SchemaError
from pyremu.utils.wrapper import raise_as

_BINARY_OPS = {
    ast.Add: lambda a, b: a + b,
    ast.Sub: lambda a, b: a - b,
    ast.Mult: lambda a, b: a * b,
    ast.FloorDiv: lambda a, b: a // b,
    ast.Mod: lambda a, b: a % b,
    ast.BitAnd: lambda a, b: a & b,
    ast.BitOr: lambda a, b: a | b,
    ast.BitXor: lambda a, b: a ^ b,
    ast.LShift: lambda a, b: a << b,
    ast.RShift: lambda a, b: a >> b,
}

_COMPARE_OPS = {
    ast.Eq: lambda a, b: a == b,
    ast.In: lambda a, b: a in b,
    ast.NotIn: lambda a, b: a not in b,
    ast.NotEq: lambda a, b: a != b,
    ast.Lt: lambda a, b: a < b,
    ast.LtE: lambda a, b: a <= b,
    ast.Gt: lambda a, b: a > b,
    ast.GtE: lambda a, b: a >= b,
}

_FUNCTIONS = {"min": min, "max": max}


def _eval_constant(node: ast.Constant, _env: dict[str, Any]) -> Any:
    return node.value


def _eval_name(node: ast.Name, env: dict[str, Any]) -> Any:
    if node.id in env:
        return env[node.id]
    if node.id in _FUNCTIONS:
        return _FUNCTIONS[node.id]
    raise SchemaError(f"表达式引用未知名称: {node.id}")


def _eval_binop(node: ast.BinOp, env: dict[str, Any]) -> Any:
    operation = _BINARY_OPS.get(type(node.op))
    if operation is None:
        raise SchemaError("表达式使用了不支持的运算符")
    return operation(
        _eval_node(node.left, env),
        _eval_node(node.right, env),
    )


def _eval_unary(node: ast.UnaryOp, env: dict[str, Any]) -> Any:
    value = _eval_node(node.operand, env)
    if isinstance(node.op, ast.USub):
        return -value
    if isinstance(node.op, ast.UAdd):
        return value
    if isinstance(node.op, ast.Not):
        return not value
    raise SchemaError("表达式使用了不支持的一元运算")


def _eval_bool(node: ast.BoolOp, env: dict[str, Any]) -> Any:
    if isinstance(node.op, ast.And):
        for item in node.values:
            result = _eval_node(item, env)
            if not result:
                return result
        return result
    for item in node.values:
        result = _eval_node(item, env)
        if result:
            return result
    return result


def _compare(left: Any, op: ast.cmpop, right: Any) -> bool:
    operation = _COMPARE_OPS.get(type(op))
    if operation is None:
        raise SchemaError("表达式使用了不支持的比较运算")
    return operation(left, right)


def _eval_compare(node: ast.Compare, env: dict[str, Any]) -> bool:
    left = _eval_node(node.left, env)
    for op, comparator in zip(node.ops, node.comparators):
        right = _eval_node(comparator, env)
        if not _compare(left, op, right):
            return False
        left = right
    return True


def _eval_ifexp(node: ast.IfExp, env: dict[str, Any]) -> Any:
    branch = node.body if _eval_node(node.test, env) else node.orelse
    return _eval_node(branch, env)


def _eval_call(node: ast.Call, env: dict[str, Any]) -> Any:
    if not isinstance(node.func, ast.Name) or node.keywords:
        raise SchemaError("表达式只支持 min/max 调用")
    function = _FUNCTIONS.get(node.func.id)
    if function is None:
        raise SchemaError(f"表达式调用了未知函数: {node.func.id}")
    return function(*(_eval_node(arg, env) for arg in node.args))


_EVALUATORS = {
    ast.Constant: _eval_constant,
    ast.Name: _eval_name,
    ast.BinOp: _eval_binop,
    ast.UnaryOp: _eval_unary,
    ast.BoolOp: _eval_bool,
    ast.Compare: _eval_compare,
    ast.IfExp: _eval_ifexp,
    ast.Call: _eval_call,
}


def _eval_node(node: ast.AST, env: dict[str, Any]) -> Any:
    evaluator = _EVALUATORS.get(type(node))
    if evaluator is None:
        raise SchemaError(f"表达式节点不受支持: {type(node).__name__}")
    return evaluator(node, env)


def eval_formula(expression: str, env: dict[str, Any]) -> Any:
    """在受限表达式中按当前解析环境求值."""
    with raise_as(SyntaxError, SchemaError(f"表达式语法非法: {expression}")):
        tree = ast.parse(expression, mode="eval")
    with raise_as(
        (SchemaError, TypeError, ZeroDivisionError),
        SchemaError(f"表达式求值失败: {expression}"),
    ):
        return _eval_node(tree.body, env)
