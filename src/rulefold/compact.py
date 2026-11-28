"""Compaction: remove rules whose removal changes no decision, then prove equivalence.

Candidates are shadowed or redundant rules. They are removed one at a time, bottom of the file
first, and the whole ruleset is re-analysed after each removal (taking out a rule can make an
earlier-redundant rule necessary). Every removal is checked by comparing reduced diagrams, which
are equal exactly when the decisions are; a removal that fails the check is undone and pinned.
"""

from __future__ import annotations

from dataclasses import dataclass

from rulefold.anomaly import analyze_ruleset
from rulefold.fdd import Store, compile_ruleset
from rulefold.model import Schema
from rulefold.parse import Rule, Ruleset, serialize_ruleset


class EquivalenceError(RuntimeError):
    """The compacted ruleset does not make the same decisions as the original."""


@dataclass
class CompactResult:
    ruleset: Ruleset
    removed: list[Rule]
    text: str
    equivalent: bool


def equivalent(a: Ruleset, b: Ruleset) -> bool:
    """True when both rulesets decide every packet identically on every built-in chain."""
    schema = Schema((*a.interfaces(), *b.interfaces()))
    store = Store(schema)
    ca = compile_ruleset(a, schema, store)
    cb = compile_ruleset(b, schema, store)
    return all(ca[name].root is cb[name].root for name in ca)


def _removable_rules(rs: Ruleset, schema: Schema, store: Store) -> list[Rule]:
    """Original rules every flattened instance of which is shadowed or redundant."""
    analysis = analyze_ruleset(rs, schema, store, pairs=False)
    flagged: dict[int, int] = {}
    for chain in analysis.chains.values():
        for f in chain.findings:
            flagged[f.line] = flagged.get(f.line, 0) + 1
    instances: dict[int, int] = {}
    for compiled in analysis.compiled.values():
        for fr in compiled.flat:
            instances[fr.line] = instances.get(fr.line, 0) + 1
    by_line = {r.line: r for r in rs.all_rules()}
    return [
        by_line[line]
        for line, count in flagged.items()
        if count == instances.get(line, 0) and not by_line[line].is_opaque
    ]


def compact(ruleset: Ruleset) -> CompactResult:
    schema = Schema(ruleset.interfaces())
    store = Store(schema)
    original = compile_ruleset(ruleset, schema, store)
    current = ruleset
    removed: list[Rule] = []
    pinned: set[int] = set()
    while True:
        candidates = [r for r in _removable_rules(current, schema, store) if r.line not in pinned]
        if not candidates:
            break
        victim = max(candidates, key=lambda r: r.line)
        trial = current.subset({r.line for r in current.all_rules()} - {victim.line})
        compiled = compile_ruleset(trial, schema, store)
        if all(compiled[name].root is original[name].root for name in original):
            current = trial
            removed.append(victim)
        else:
            pinned.add(victim.line)
    text = serialize_ruleset(current, original_text=True)
    ok = equivalent(ruleset, current)
    if not ok:
        raise EquivalenceError("compacted ruleset is not equivalent to the input")
    return CompactResult(current, removed, text, ok)
