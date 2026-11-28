"""Firewall Decision Diagram (Gouda and Liu), reduced by hash-consing.

Nodes test one field and carry edges labelled with disjoint interval sets that partition the
field's domain; leaves hold a decision. Field order is fixed (protocol and destination port first)
and nodes are built only through `Store.node`, which merges edges with equal children, drops
nodes whose edges all agree, and shares structurally equal nodes. Because of that, two rulesets
make the same decisions exactly when their diagrams are the same object.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from rulefold.flatten import FlatRule, flatten_chain
from rulefold.intervals import IntervalSet
from rulefold.model import BUILTIN_ORDER, NFIELDS, Box, Schema
from rulefold.parse import Ruleset


class Leaf:
    __slots__ = ("action", "uid")

    def __init__(self, action: str | None, uid: int) -> None:
        self.action = action  # None marks packets no rule has decided yet
        self.uid = uid


class Node:
    __slots__ = ("edges", "field", "uid")

    def __init__(self, field: int, edges: tuple[tuple[IntervalSet, Leaf | Node], ...], uid: int):
        self.field = field
        self.edges = edges
        self.uid = uid


Vertex = Leaf | Node


class Store:
    """Unique table for one schema; diagrams from the same store compare by identity."""

    def __init__(self, schema: Schema) -> None:
        self.schema = schema
        self._leaves: dict[str | None, Leaf] = {}
        self._nodes: dict[tuple, Node] = {}
        self._uid = 0

    def leaf(self, action: str | None) -> Leaf:
        leaf = self._leaves.get(action)
        if leaf is None:
            self._uid += 1
            leaf = self._leaves[action] = Leaf(action, self._uid)
        return leaf

    def node(self, field: int, edges: Sequence[tuple[IntervalSet, Vertex]]) -> Vertex:
        merged: dict[int, tuple[Vertex, IntervalSet]] = {}
        for iv, child in edges:
            if iv.is_empty():
                continue
            prev = merged.get(child.uid)
            merged[child.uid] = (child, iv if prev is None else prev[1] | iv)
        if len(merged) == 1:
            return next(iter(merged.values()))[0]
        items = sorted(merged.values(), key=lambda p: p[1].iv[0][0])
        key = (field, tuple((iv.iv, child.uid) for child, iv in items))
        node = self._nodes.get(key)
        if node is None:
            self._uid += 1
            node = self._nodes[key] = Node(
                field, tuple((iv, child) for child, iv in items), self._uid
            )
        return node


def _edges(store: Store, node: Vertex, level: int) -> tuple[tuple[IntervalSet, Vertex], ...]:
    if isinstance(node, Node) and node.field == level:
        return node.edges
    return ((store.schema.domains[level], node),)


def _apply(
    store: Store,
    node: Vertex,
    level: int,
    box: Box,
    action: str,
    only_undecided: bool,
    memo: dict[tuple[int, int], Vertex],
) -> Vertex:
    if only_undecided and isinstance(node, Leaf) and node.action is not None:
        return node
    if level == NFIELDS:
        return store.leaf(action)
    key = (node.uid, level)
    hit = memo.get(key)
    if hit is not None:
        return hit
    cons = box[level]
    out: list[tuple[IntervalSet, Vertex]] = []
    for iv, child in _edges(store, node, level):
        inside = iv & cons
        if not inside.is_empty():
            out.append((inside, _apply(store, child, level + 1, box, action, only_undecided, memo)))
        outside = iv - cons
        if not outside.is_empty():
            out.append((outside, child))
    result = store.node(level, out)
    memo[key] = result
    return result


def insert_first(store: Store, root: Vertex, box: Box, action: str) -> Vertex:
    """Append a rule: it decides only packets nothing earlier has decided."""
    return _apply(store, root, 0, box, action, True, {})


def override(store: Store, root: Vertex, box: Box, action: str) -> Vertex:
    """Prepend a rule: it decides its packets whatever was decided before."""
    return _apply(store, root, 0, box, action, False, {})


def evaluate(root: Vertex, point: Sequence[int]) -> str | None:
    node = root
    while isinstance(node, Node):
        value = point[node.field]
        for iv, child in node.edges:
            if iv.contains(value):
                node = child
                break
        else:  # pragma: no cover - edges always partition the domain
            raise AssertionError("edges do not cover the domain")
    return node.action


def leaves_in(root: Vertex, box: Box) -> list[tuple[Box, str | None]]:
    """Disjoint sub-boxes of `box` with the decision on each (paths of the diagram)."""
    out: list[tuple[Box, str | None]] = []
    cur = list(box)

    def walk(node: Vertex) -> None:
        if isinstance(node, Leaf):
            out.append((tuple(cur), node.action))
            return
        f = node.field
        saved = cur[f]
        for iv, child in node.edges:
            part = iv & saved
            if not part.is_empty():
                cur[f] = part
                walk(child)
        cur[f] = saved

    walk(root)
    return out


def undecided_boxes(root: Vertex, box: Box) -> list[Box]:
    return [b for b, action in leaves_in(root, box) if action is None]


def all_equal(root: Vertex, box: Box, action: str) -> bool:
    """True when every packet in `box` gets `action`."""

    def walk(node: Vertex, cur: list[IntervalSet]) -> bool:
        if isinstance(node, Leaf):
            return node.action == action
        f = node.field
        for iv, child in node.edges:
            part = iv & cur[f]
            if part.is_empty():
                continue
            nxt = list(cur)
            nxt[f] = part
            if not walk(child, nxt):
                return False
        return True

    return walk(root, list(box))


def diff_diagrams(store: Store, a: Vertex, b: Vertex) -> Vertex:
    """Product diagram: leaf '=' where the decisions agree, 'OLD>NEW' where they differ."""
    memo: dict[tuple[int, int], Vertex] = {}

    def rec(x: Vertex, y: Vertex) -> Vertex:
        if x is y:
            return store.leaf("=")
        key = (x.uid, y.uid)
        hit = memo.get(key)
        if hit is not None:
            return hit
        fx = x.field if isinstance(x, Node) else NFIELDS
        fy = y.field if isinstance(y, Node) else NFIELDS
        level = min(fx, fy)
        if level == NFIELDS:
            assert isinstance(x, Leaf) and isinstance(y, Leaf)
            result: Vertex = store.leaf("=" if x.action == y.action else f"{x.action}>{y.action}")
        else:
            out = []
            for ix, cx in _edges(store, x, level):
                for iy, cy in _edges(store, y, level):
                    inter = ix & iy
                    if not inter.is_empty():
                        out.append((inter, rec(cx, cy)))
            result = store.node(level, out)
        memo[key] = result
        return result

    return rec(a, b)


# ------------------------------------------------------------------ compilation


@dataclass
class CompiledChain:
    chain: str
    default: str
    flat: list[FlatRule]
    root: Vertex
    schema: Schema
    store: Store


def build_chain(store: Store, flat: list[FlatRule], default: str) -> Vertex:
    """Reduced diagram of a flattened chain; opaque rules are excluded."""
    root: Vertex = store.leaf(None)
    for fr in flat:
        if fr.opaque:
            continue
        for box in fr.regions:
            root = insert_first(store, root, box, fr.action)
    return insert_first(store, root, store.schema.full_box(), default)


def compile_ruleset(
    ruleset: Ruleset, schema: Schema | None = None, store: Store | None = None
) -> dict[str, CompiledChain]:
    schema = schema or Schema(ruleset.interfaces())
    store = store or Store(schema)
    out: dict[str, CompiledChain] = {}
    for chain in BUILTIN_ORDER:
        flat = flatten_chain(ruleset, chain, schema)
        default = ruleset.policy(chain)
        out[chain] = CompiledChain(
            chain, default, flat, build_chain(store, flat, default), schema, store
        )
    return out
