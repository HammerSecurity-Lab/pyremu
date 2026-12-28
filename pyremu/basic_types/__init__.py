#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from typing import Any

from pyremu.basic_types.addr_range import AddrRange, AddrRangeSet
from pyremu.basic_types.automaton import (
    Automaton,
    AutomatonEdge,
    DFA,
    NFA,
    TransitionResult,
)
from pyremu.basic_types.counter import Counter
from pyremu.basic_types.shared_queue import (
    BYTES_CODEC,
    PICKLE_CODEC,
    SharedQueue,
    SharedQueueCodec,
)
from pyremu.basic_types.trie import Trie

AnyValues = tuple[Any, ...]
BoolIntPair = tuple[bool, int]
BoolStrPair = tuple[bool, str]
BytesStrPair = tuple[bytes, str]
BytesValues = tuple[bytes, ...]
DictValues = tuple[dict, ...]
FieldPair = tuple[str, object]
FieldPairs = tuple[FieldPair, ...]
FlagEntry = tuple[int, str]
IntStrPair = tuple[int, str]
FlagTable = tuple[FlagEntry, ...]
FloatValues = tuple[float, ...]
IntPair = tuple[int, int]
IntTriple = tuple[int, int, int]
IntQuad = tuple[int, int, int, int]
IntValues = tuple[int, ...]
NamedBytes = tuple[str, bytes]
ObjectPair = tuple[object, object]
ObjectQuad = tuple[object, object, object, object]
ObjectTriple = tuple[object, object, object]
ObjectValues = tuple[object, ...]
OptionalInts = tuple[int | None, ...]
StrIntPair = tuple[str, int]
StrPair = tuple[str, str]
StrTriple = tuple[str, str, str]
StrValues = tuple[str, ...]

__all__ = [
    "AddrRange",
    "AddrRangeSet",
    "AnyValues",
    "Automaton",
    "AutomatonEdge",
    "BoolIntPair",
    "BoolStrPair",
    "BytesStrPair",
    "BytesValues",
    "DFA",
    "DictValues",
    "FieldPair",
    "FieldPairs",
    "FlagEntry",
    "FlagTable",
    "FloatValues",
    "IntPair",
    "IntQuad",
    "IntStrPair",
    "IntTriple",
    "IntValues",
    "NFA",
    "NamedBytes",
    "ObjectPair",
    "ObjectQuad",
    "ObjectTriple",
    "ObjectValues",
    "OptionalInts",
    "StrIntPair",
    "StrPair",
    "StrTriple",
    "StrValues",
    "TransitionResult",
    "BYTES_CODEC",
    "Counter",
    "PICKLE_CODEC",
    "SharedQueue",
    "SharedQueueCodec",
    "Trie",
]
