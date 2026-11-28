"""Brute-force first-match evaluator and the elementary-interval grid.

The decision of a first-match policy is constant inside every cell of the grid formed by all rule
interval endpoints, so evaluating one packet per cell is an exact equivalence check. The oracle
walks the parsed rules directly (jumps and RETURN included) and never touches boxes, flattening
or diagrams, so it checks all of them.
"""

from __future__ import annotations

import itertools
import random
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, replace

from rulefold.model import NFIELDS, Packet, Schema
from rulefold.parse import JUMP, Rule, Ruleset


@dataclass(frozen=True)
class Verdict:
    action: str
    rule: Rule | None  # None: the chain policy decided
    path: str
    # opaque rules whose modelled match covers the packet and that sit before the decider: the
    # real device may have decided differently, because rulefold cannot evaluate them
    unmodelled: tuple[Rule, ...] = ()


def _walk(rs: Ruleset, name: str, packet: Packet, prefix: str, maybe: list[Rule]) -> Verdict | None:
    tainted = False  # after an opaque RETURN the rest of the chain is only partly reachable
    for rule in rs.chains[name]:
        if not rule.matches(packet):
            continue
        if rule.is_opaque:
            maybe.append(rule)
            tainted = tainted or rule.action == "RETURN"
            continue
        if tainted:
            continue
        path = f"{prefix}{name}:{rule.index}"
        if rule.action == JUMP and rule.jump is not None:
            inner = _walk(rs, rule.jump, packet, path + " -> ", maybe)
            if inner is not None:
                return inner
        elif rule.action == "RETURN":
            return None
        else:
            return Verdict(rule.action, rule, path)
    return None


def evaluate(rs: Ruleset, chain: str, packet: Packet) -> Verdict:
    maybe: list[Rule] = []
    hit = _walk(rs, chain, packet, "", maybe)
    if hit is None:
        hit = Verdict(rs.policy(chain), None, f"{chain} policy")
    return replace(hit, unmodelled=tuple(maybe))


Axes = list[list[int]]


def grid_axes(rs: Ruleset, schema: Schema) -> Axes:
    """One representative value per elementary interval, per field."""
    cuts: list[set[int]] = [{0, int(d.iv[-1][1]) + 1} for d in schema.domains]
    for rule in rs.all_rules():
        if rule.is_opaque:
            continue
        box = rule.box(schema)
        if box is None:
            continue
        for k in range(NFIELDS):
            for lo, hi in box[k]:
                cuts[k].add(lo)
                cuts[k].add(hi + 1)
    return [sorted(c)[:-1] for c in cuts]


def grid_size(axes: Axes) -> int:
    size = 1
    for a in axes:
        size *= len(a)
    return size


def iter_grid(axes: Axes) -> Iterator[tuple[int, ...]]:
    return itertools.product(*axes)


def sample_grid(axes: Axes, count: int, seed: int) -> list[tuple[int, ...]]:
    rng = random.Random(seed)
    return [tuple(rng.choice(a) for a in axes) for _ in range(count)]


def oracle_decision(rs: Ruleset, chain: str, schema: Schema, point: Sequence[int]) -> str:
    return evaluate(rs, chain, schema.packet(point)).action
