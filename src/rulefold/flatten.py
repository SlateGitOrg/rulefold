"""Chain flattening: inline user-chain jumps into one first-match list per built-in chain."""

from __future__ import annotations

from dataclasses import dataclass

from rulefold.model import Box, Region, Schema, box_intersect, region_subtract
from rulefold.parse import JUMP, ChainLoopError, Rule, Ruleset


@dataclass(frozen=True)
class FlatRule:
    chain: str  # the built-in chain this list belongs to
    pos: int  # position in the flattened list
    rule: Rule
    path: str  # origin path, e.g. "FORWARD:12 -> MGMT:3"
    regions: tuple[Box, ...]  # disjoint boxes: the packets that reach and match this instance
    opaque: bool  # opaque rules (or rules behind an opaque jump) never enter the diagram

    @property
    def action(self) -> str:
        return self.rule.action

    @property
    def line(self) -> int:
        return self.rule.line


def check_jump_loops(ruleset: Ruleset, start: str) -> None:
    """Raise ChainLoopError if any jump cycle is reachable from `start` (regardless of matches)."""
    stack: list[str] = []

    def visit(chain: str) -> None:
        if chain in stack:
            raise ChainLoopError([*stack[stack.index(chain) :], chain])
        stack.append(chain)
        for rule in ruleset.chains.get(chain, []):
            if rule.action == JUMP and rule.jump is not None:
                visit(rule.jump)
        stack.pop()

    visit(start)


def flatten_chain(ruleset: Ruleset, chain: str, schema: Schema) -> list[FlatRule]:
    """Flatten built-in `chain`.

    A jump inlines the target chain's rules with the jump's match intersected into each. RETURN
    removes its packets from the rest of the chain it sits in (they continue after the jump, which
    first-match order already gives). Instances that can match no packet are dropped.

    An opaque RETURN removes an unknown set of packets from the rest of its chain, so every later
    rule in that chain matches less than modelled. Those rules are marked opaque too: they stay in
    the list but never enter the diagram, so they can neither be claimed shadowed nor cover others.
    """
    check_jump_loops(ruleset, chain)
    out: list[FlatRule] = []

    def walk(name: str, entering: Region, prefix: str, opaque: bool) -> None:
        returned: list[Box] = []
        tainted = False  # an opaque RETURN above: the rest of this chain is only partly reachable
        for rule in ruleset.chains[name]:
            own = rule.box(schema)
            if own is None:
                continue
            region: Region = []
            for b in entering:
                c = box_intersect(b, own)
                if c is not None:
                    region.append(c)
            region = region_subtract(region, returned)
            if not region:
                continue
            path = f"{prefix}{name}:{rule.index}"
            rule_opaque = opaque or rule.is_opaque or tainted
            if rule.action == JUMP and rule.jump is not None:
                walk(rule.jump, region, path + " -> ", rule_opaque)
            elif rule.action == "RETURN":
                if rule_opaque:
                    tainted = True
                else:
                    returned.extend(region)
            else:
                out.append(FlatRule(chain, len(out), rule, path, tuple(region), rule_opaque))

    walk(chain, [schema.full_box()], "", False)
    return out
