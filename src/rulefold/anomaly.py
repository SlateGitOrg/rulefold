"""Rule anomalies on a flattened chain.

Shadowed and redundant rules are defined semantically, from effective regions (the packets for
which a rule is the first match) and the diagram of the rules below it. The Al-Shaer and Hamed
pairwise warnings (correlation, generalization) are reported for rules that are neither shadowed
nor redundant. `pairwise_shadowed` is the textbook pairwise baseline, kept to show what it misses.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from rulefold.fdd import (
    CompiledChain,
    Store,
    Vertex,
    all_equal,
    compile_ruleset,
    insert_first,
    override,
    undecided_boxes,
)
from rulefold.flatten import FlatRule
from rulefold.model import (
    Region,
    Schema,
    region_intersects,
    region_subset,
    region_subtract,
)
from rulefold.parse import Ruleset

SHADOWED = "shadowed"
REDUNDANT = "redundant"
CORRELATION = "correlation"
GENERALIZATION = "generalization"


@dataclass(frozen=True)
class Finding:
    chain: str
    line: int
    path: str
    kind: str  # SHADOWED | REDUNDANT
    basis: str  # "earlier": covered by earlier rules; "below": rules below decide the same;
    # "default": the chain policy decides the same
    covering: tuple[int, ...]  # lines of the rules responsible


@dataclass(frozen=True)
class PairWarning:
    chain: str
    kind: str  # CORRELATION | GENERALIZATION
    first_line: int
    second_line: int
    first_path: str
    second_path: str


@dataclass
class ChainAnalysis:
    chain: str
    default: str
    rule_count: int
    opaque_count: int
    findings: list[Finding] = field(default_factory=list)
    pairs: list[PairWarning] = field(default_factory=list)
    effective: list[Region | None] = field(default_factory=list)


@dataclass
class Analysis:
    chains: dict[str, ChainAnalysis]
    compiled: dict[str, CompiledChain]
    ruleset: Ruleset

    def lines(self, kind: str) -> set[int]:
        return {f.line for c in self.chains.values() for f in c.findings if f.kind == kind}

    def shadowed(self) -> dict[int, tuple[int, ...]]:
        return {
            f.line: f.covering
            for c in self.chains.values()
            for f in c.findings
            if f.kind == SHADOWED
        }

    def pair_set(self, kind: str) -> set[tuple[int, int]]:
        return {
            (p.first_line, p.second_line)
            for c in self.chains.values()
            for p in c.pairs
            if p.kind == kind
        }


def analyze_chain(c: CompiledChain, *, pairs: bool = True) -> ChainAnalysis:
    flat, store = c.flat, c.store
    n = len(flat)
    result = ChainAnalysis(c.chain, c.default, n, sum(1 for f in flat if f.opaque))

    # Forward pass: effective region of each rule = its boxes minus everything decided above.
    effective: list[Region | None] = [None] * n
    root: Vertex = store.leaf(None)
    for i, fr in enumerate(flat):
        if fr.opaque:
            continue
        region: Region = []
        for box in fr.regions:
            region.extend(undecided_boxes(root, box))
        effective[i] = region
        for box in fr.regions:
            root = insert_first(store, root, box, fr.action)
    result.effective = effective

    # Backward pass: diagram of the rules below each rule (plus the default), built incrementally.
    suffix: Vertex = store.leaf(c.default)
    below_same = [False] * n
    opaque_below_differs = [False] * n
    opaque_actions: set[str] = set()
    for i in range(n - 1, -1, -1):
        fr = flat[i]
        if fr.opaque:
            if not fr.rule.passthrough:  # a LOG-style rule never decides, so it hides nothing
                opaque_actions.add(fr.action)
            continue
        opaque_below_differs[i] = any(a != fr.action for a in opaque_actions)
        eff = effective[i]
        if eff:
            below_same[i] = all(all_equal(suffix, box, fr.action) for box in eff)
        for box in fr.regions:
            suffix = override(store, suffix, box, fr.action)

    for i, fr in enumerate(flat):
        eff = effective[i]
        if fr.opaque or eff is None:
            continue
        if not eff:
            covering = [
                j
                for j in range(i)
                if effective[j] and region_intersects(effective[j], fr.regions)  # type: ignore[arg-type]
            ]
            differs = any(flat[j].action != fr.action for j in covering)
            result.findings.append(
                Finding(
                    c.chain,
                    fr.line,
                    fr.path,
                    SHADOWED if differs else REDUNDANT,
                    "earlier",
                    tuple(sorted({flat[j].line for j in covering})),
                )
            )
        elif below_same[i] and not opaque_below_differs[i]:
            lines = _takers_below(flat, effective, i)
            result.findings.append(
                Finding(
                    c.chain,
                    fr.line,
                    fr.path,
                    REDUNDANT,
                    "below" if lines else "default",
                    lines,
                )
            )
    result.findings.sort(key=lambda f: (f.line, f.path))

    if pairs:
        flagged = {f.path for f in result.findings}
        live = [i for i, fr in enumerate(flat) if not fr.opaque and fr.path not in flagged]
        result.pairs = _pair_warnings(c.chain, flat, live)
    return result


def _takers_below(flat: list[FlatRule], effective: list[Region | None], i: int) -> tuple[int, ...]:
    """Lines of the rules below `i` that would take over its effective region."""
    remaining: Region = list(effective[i] or [])
    lines: list[int] = []
    for k in range(i + 1, len(flat)):
        if not remaining:
            break
        if flat[k].opaque:
            continue
        if region_intersects(remaining, flat[k].regions):
            lines.append(flat[k].line)
            remaining = region_subtract(remaining, flat[k].regions)
    return tuple(sorted(set(lines)))


def _pair_warnings(chain: str, flat: list[FlatRule], live: list[int]) -> list[PairWarning]:
    out: list[PairWarning] = []
    for x, a in enumerate(live):
        ra = flat[a]
        for b in live[x + 1 :]:
            rb = flat[b]
            if ra.action == rb.action:
                continue
            if not region_intersects(list(ra.regions), rb.regions):
                continue
            kind = GENERALIZATION if region_subset(list(ra.regions), rb.regions) else CORRELATION
            out.append(PairWarning(chain, kind, ra.line, rb.line, ra.path, rb.path))
    out.sort(key=lambda p: (p.first_line, p.second_line, p.kind))
    return out


def pairwise_shadowed(flat: list[FlatRule]) -> set[int]:
    """Textbook baseline: j is shadowed only if ONE earlier rule with another action covers it."""
    out: set[int] = set()
    for j, rj in enumerate(flat):
        if rj.opaque:
            continue
        for i in range(j):
            ri = flat[i]
            if ri.opaque or ri.action == rj.action:
                continue
            if region_subset(list(rj.regions), ri.regions):
                out.add(j)
                break
    return out


def analyze_ruleset(
    ruleset: Ruleset,
    schema: Schema | None = None,
    store: Store | None = None,
    *,
    pairs: bool = True,
) -> Analysis:
    compiled = compile_ruleset(ruleset, schema, store)
    return Analysis(
        {name: analyze_chain(c, pairs=pairs) for name, c in compiled.items()}, compiled, ruleset
    )


__all__ = [
    "CORRELATION",
    "GENERALIZATION",
    "REDUNDANT",
    "SHADOWED",
    "Analysis",
    "ChainAnalysis",
    "Finding",
    "PairWarning",
    "analyze_chain",
    "analyze_ruleset",
    "pairwise_shadowed",
]
