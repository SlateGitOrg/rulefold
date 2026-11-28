"""Semantic diff of two rulesets, packet-exact.

Both rulesets are compiled into one shared diagram store; a product walk over the two diagrams
yields disjoint boxes where the decisions differ, each with the old and new verdict.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from rulefold.fdd import Store, compile_ruleset, diff_diagrams, evaluate, leaves_in
from rulefold.intervals import IntervalSet, ip_to_int
from rulefold.model import (
    BUILTIN_ORDER,
    CTSTATE,
    DPORT,
    DST,
    IFACE,
    PROTO,
    PROTOCOLS,
    SPORT,
    SRC,
    Box,
    Packet,
    Schema,
)
from rulefold.parse import Ruleset

# Source addresses that are not routable on the public Internet.
_RESERVED = IntervalSet.of(
    (lo, hi)
    for lo, hi in (
        (ip_to_int(a), ip_to_int(b))
        for a, b in (
            ("0.0.0.0", "0.255.255.255"),
            ("10.0.0.0", "10.255.255.255"),
            ("100.64.0.0", "100.127.255.255"),
            ("127.0.0.0", "127.255.255.255"),
            ("169.254.0.0", "169.254.255.255"),
            ("172.16.0.0", "172.31.255.255"),
            ("192.168.0.0", "192.168.255.255"),
            ("224.0.0.0", "255.255.255.255"),
        )
    )
)
_PUBLIC = IntervalSet.span(0, 2**32 - 1) - _RESERVED
_SAMPLE_SOURCES = ("203.0.113.9", "198.51.100.9", "192.0.2.9", "8.8.8.8")


@dataclass(frozen=True)
class DiffRegion:
    chain: str
    old: str
    new: str
    box: Box
    exposure: bool  # DROP/REJECT -> ACCEPT for a source set that includes public addresses
    sample: Packet  # one packet inside the box; old and new verdicts hold for it


@dataclass
class DiffResult:
    schema: Schema
    regions: list[DiffRegion] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def exposures(self) -> list[DiffRegion]:
        return [r for r in self.regions if r.exposure]


def pick_source(srcs: IntervalSet) -> int:
    """A representative source: a documentation address if the set holds one, else a public one."""
    for text in _SAMPLE_SOURCES:
        if srcs.contains(ip_to_int(text)):
            return ip_to_int(text)
    public = srcs & _PUBLIC
    return pick_address(public if public else srcs)


def pick_address(addrs: IntervalSet) -> int:
    if addrs.contains(ip_to_int("192.0.2.1")):
        return ip_to_int("192.0.2.1")
    lo, hi = addrs.iv[0]
    return lo + 1 if hi > lo else lo


def sample_packet(box: Box, schema: Schema) -> Packet:
    proto_set = box[PROTO]
    proto = next(
        (PROTOCOLS[p] for p in ("tcp", "udp") if proto_set.contains(PROTOCOLS[p])),
        proto_set.first(),
    )
    sport_set = box[SPORT] & IntervalSet.span(1024, 65535)
    return Packet(
        proto=proto,
        src=pick_source(box[SRC]),
        dst=pick_address(box[DST]),
        sport=(sport_set if sport_set else box[SPORT]).first(),
        dport=box[DPORT].first(),
        iface=None
        if box[IFACE].first() >= len(schema.ifaces)
        else schema.ifaces[box[IFACE].first()],
        ctstate=box[CTSTATE].first(),
    )


def diff_rulesets(old: Ruleset, new: Ruleset) -> DiffResult:
    schema = Schema((*old.interfaces(), *new.interfaces()))
    store = Store(schema)
    a = compile_ruleset(old, schema, store)
    b = compile_ruleset(new, schema, store)
    result = DiffResult(schema)
    for label, rs in (("old", old), ("new", new)):
        for rule in rs.opaque_rules():
            result.notes.append(
                f"{label} line {rule.line}: opaque rule ignored by the diff ({rule.opaque[0]})"
            )
    for chain in BUILTIN_ORDER:
        root = diff_diagrams(store, a[chain].root, b[chain].root)
        found: list[DiffRegion] = []
        for box, verdict in leaves_in(root, schema.full_box()):
            if verdict is None or verdict == "=":
                continue
            was, now = verdict.split(">")
            sample = sample_packet(box, schema)
            point = schema.point(sample)
            if evaluate(a[chain].root, point) != was or evaluate(b[chain].root, point) != now:
                raise RuntimeError(f"diff sample disagrees with its region on {chain}")
            exposure = was in ("DROP", "REJECT") and now == "ACCEPT" and bool(box[SRC] & _PUBLIC)
            found.append(DiffRegion(chain, was, now, box, exposure, sample))
        found.sort(key=lambda r: (r.old, r.new, tuple(s.iv for s in r.box)))
        result.regions.extend(found)
    return result


__all__ = ["DiffRegion", "DiffResult", "diff_rulesets", "pick_source", "sample_packet"]
