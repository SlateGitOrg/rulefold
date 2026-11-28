"""Integer interval sets and IPv4 helpers.

An `IntervalSet` is an immutable, normalised union of closed integer ranges. Every packet field
(address, port, protocol number, enumerations) is modelled as one of these.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Iterator

Range = tuple[int, int]


def _normalise(ranges: Iterable[Range]) -> tuple[Range, ...]:
    out: list[Range] = []
    for lo, hi in sorted(r for r in ranges if r[0] <= r[1]):
        if out and lo <= out[-1][1] + 1:
            if hi > out[-1][1]:
                out[-1] = (out[-1][0], hi)
        else:
            out.append((lo, hi))
    return tuple(out)


class IntervalSet:
    __slots__ = ("iv",)

    def __init__(self, iv: tuple[Range, ...] = ()) -> None:
        # `iv` must already be normalised: use `of` for arbitrary input.
        self.iv = iv

    @classmethod
    def of(cls, ranges: Iterable[Range]) -> IntervalSet:
        return cls(_normalise(ranges))

    @classmethod
    def single(cls, value: int) -> IntervalSet:
        return cls(((value, value),))

    @classmethod
    def span(cls, lo: int, hi: int) -> IntervalSet:
        return cls(((lo, hi),)) if lo <= hi else cls()

    def is_empty(self) -> bool:
        return not self.iv

    def __bool__(self) -> bool:
        return bool(self.iv)

    def __iter__(self) -> Iterator[Range]:
        return iter(self.iv)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, IntervalSet) and self.iv == other.iv

    def __hash__(self) -> int:
        return hash(self.iv)

    def __repr__(self) -> str:
        return f"IntervalSet({list(self.iv)})"

    def __and__(self, other: IntervalSet) -> IntervalSet:
        a, b = self.iv, other.iv
        i = j = 0
        out: list[Range] = []
        while i < len(a) and j < len(b):
            lo = max(a[i][0], b[j][0])
            hi = min(a[i][1], b[j][1])
            if lo <= hi:
                out.append((lo, hi))
            if a[i][1] < b[j][1]:
                i += 1
            else:
                j += 1
        return IntervalSet(tuple(out))

    def __sub__(self, other: IntervalSet) -> IntervalSet:
        b = other.iv
        out: list[Range] = []
        j = 0
        for lo, hi in self.iv:
            cur = lo
            while j < len(b) and b[j][1] < cur:
                j += 1
            k = j
            while k < len(b) and b[k][0] <= hi:
                if b[k][0] > cur:
                    out.append((cur, b[k][0] - 1))
                cur = max(cur, b[k][1] + 1)
                if cur > hi:
                    break
                k += 1
            if cur <= hi:
                out.append((cur, hi))
        return IntervalSet(tuple(out))

    def __or__(self, other: IntervalSet) -> IntervalSet:
        return IntervalSet(_normalise(self.iv + other.iv))

    def intersects(self, other: IntervalSet) -> bool:
        return not (self & other).is_empty()

    def contains(self, value: int) -> bool:
        return any(lo <= value <= hi for lo, hi in self.iv)

    def count(self) -> int:
        return sum(hi - lo + 1 for lo, hi in self.iv)

    def first(self) -> int:
        return self.iv[0][0]


# ---------------------------------------------------------------- IPv4 helpers

IPV4_MAX = 2**32 - 1


def ip_to_int(text: str) -> int:
    return int(ipaddress.IPv4Address(text))


def int_to_ip(value: int) -> str:
    return str(ipaddress.IPv4Address(value))


def parse_cidr(text: str) -> tuple[int, int]:
    """Parse `a.b.c.d[/len]` into (network address, prefix length); host bits are cleared."""
    net = ipaddress.IPv4Network(text, strict=False)
    return int(net.network_address), net.prefixlen


def cidr_range(addr: int, plen: int) -> Range:
    size = 1 << (32 - plen)
    return addr, addr + size - 1


def format_cidr(addr: int, plen: int) -> str:
    return f"{int_to_ip(addr)}/{plen}"


def ranges_to_cidrs(ivs: IntervalSet) -> list[str]:
    """Minimal list of CIDR blocks whose union is exactly `ivs`."""
    out: list[str] = []
    for lo, hi in ivs:
        while lo <= hi:
            size = (lo & -lo) if lo else 1 << 32
            while size > hi - lo + 1:
                size >>= 1
            plen = 32 - (size.bit_length() - 1)
            out.append(f"{int_to_ip(lo)}/{plen}")
            lo += size
    return out


def format_ranges(ivs: IntervalSet) -> list[str]:
    """Port-style ranges: `22`, `1024-65535`."""
    return [str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in ivs]
