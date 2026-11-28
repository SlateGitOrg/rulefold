"""Packet space: fields, schema, packets, boxes and regions.

A *box* holds one `IntervalSet` per field and matches the packets whose fields all fall inside
it. A *region* is a list of pairwise disjoint boxes. Fields appear in the diagram order, with
protocol and destination port first.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from rulefold.intervals import IPV4_MAX, IntervalSet, int_to_ip

FIELDS = ("proto", "dport", "src", "dst", "sport", "iface", "ctstate")
NFIELDS = len(FIELDS)
PROTO, DPORT, SRC, DST, SPORT, IFACE, CTSTATE = range(NFIELDS)

PROTOCOLS = {"icmp": 1, "tcp": 6, "udp": 17}
PROTO_NAMES = {v: k for k, v in PROTOCOLS.items()}
CT_STATES = ("NEW", "ESTABLISHED", "RELATED", "INVALID")
OTHER_IFACE = "other"
BUILTIN_ORDER = ("INPUT", "FORWARD", "OUTPUT")

Box = tuple[IntervalSet, ...]
Region = list[Box]


@dataclass(frozen=True)
class Packet:
    """One concrete packet. `iface` is None for an interface the ruleset never names."""

    proto: int
    src: int
    dst: int
    sport: int
    dport: int
    iface: str | None
    ctstate: int

    def describe(self) -> str:
        name = PROTO_NAMES.get(self.proto, str(self.proto))
        if self.proto in (PROTOCOLS["tcp"], PROTOCOLS["udp"]):
            left = f"{int_to_ip(self.src)}:{self.sport}"
            right = f"{int_to_ip(self.dst)}:{self.dport}"
        else:
            left, right = int_to_ip(self.src), int_to_ip(self.dst)
        iface = f" in={self.iface}" if self.iface else ""
        return f"{name} {left} -> {right} {CT_STATES[self.ctstate]}{iface}"


class Schema:
    """Field domains. Interface names found in the rulesets get indices; one more means 'other'."""

    def __init__(self, ifaces: Iterable[str] = ()) -> None:
        self.ifaces: tuple[str, ...] = tuple(sorted(set(ifaces)))
        highs = (255, 65535, IPV4_MAX, IPV4_MAX, 65535, len(self.ifaces), len(CT_STATES) - 1)
        self.domains: tuple[IntervalSet, ...] = tuple(IntervalSet(((0, h),)) for h in highs)

    def full_box(self) -> Box:
        return self.domains

    def iface_index(self, name: str | None) -> int:
        if name is None:
            return len(self.ifaces)
        return self.ifaces.index(name) if name in self.ifaces else len(self.ifaces)

    def iface_name(self, index: int) -> str:
        return self.ifaces[index] if index < len(self.ifaces) else OTHER_IFACE

    def point(self, p: Packet) -> tuple[int, ...]:
        return (p.proto, p.dport, p.src, p.dst, p.sport, self.iface_index(p.iface), p.ctstate)

    def packet(self, point: Sequence[int]) -> Packet:
        iface = point[IFACE]
        return Packet(
            proto=point[PROTO],
            src=point[SRC],
            dst=point[DST],
            sport=point[SPORT],
            dport=point[DPORT],
            iface=self.ifaces[iface] if iface < len(self.ifaces) else None,
            ctstate=point[CTSTATE],
        )


# ------------------------------------------------------------------ box algebra


def box_intersect(a: Box, b: Box) -> Box | None:
    out = []
    for x, y in zip(a, b, strict=True):
        z = x & y
        if z.is_empty():
            return None
        out.append(z)
    return tuple(out)


def box_subtract(a: Box, b: Box) -> list[Box]:
    """`a` minus `b` as disjoint boxes."""
    if box_intersect(a, b) is None:
        return [a]
    pieces: list[Box] = []
    cur = list(a)
    for k in range(NFIELDS):
        rest = cur[k] - b[k]
        if not rest.is_empty():
            piece = list(cur)
            piece[k] = rest
            pieces.append(tuple(piece))
        cur[k] = cur[k] & b[k]
    return pieces


def region_intersect(region: Region, other: Iterable[Box]) -> Region:
    other = list(other)
    out: Region = []
    for a in region:
        for b in other:
            c = box_intersect(a, b)
            if c is not None:
                out.append(c)
    return out


def region_subtract(region: Region, other: Iterable[Box]) -> Region:
    for b in other:
        nxt: Region = []
        for a in region:
            nxt.extend(box_subtract(a, b))
        region = nxt
        if not region:
            break
    return region


def region_intersects(region: Region, other: Iterable[Box]) -> bool:
    other = list(other)
    return any(box_intersect(a, b) is not None for a in region for b in other)


def region_subset(region: Region, other: Iterable[Box]) -> bool:
    return not region_subtract(list(region), other)
