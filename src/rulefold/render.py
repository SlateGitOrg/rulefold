"""Plain-text rendering of boxes, analysis results and diff regions."""

from __future__ import annotations

from dataclasses import dataclass

from rulefold.anomaly import (
    CORRELATION,
    GENERALIZATION,
    REDUNDANT,
    SHADOWED,
    Analysis,
    Finding,
)
from rulefold.diff import DiffRegion, DiffResult
from rulefold.intervals import IntervalSet, format_ranges, ip_to_int, ranges_to_cidrs
from rulefold.model import (
    CT_STATES,
    CTSTATE,
    DPORT,
    DST,
    IFACE,
    PROTO,
    PROTO_NAMES,
    PROTOCOLS,
    SPORT,
    SRC,
    Box,
    Packet,
    Schema,
)


@dataclass(frozen=True)
class BoxText:
    """A box as readable lists; an empty list means the field is unconstrained."""

    proto: list[str]
    dport: list[str]
    src: list[str]
    dst: list[str]
    sport: list[str]
    iface: list[str]
    ctstate: list[str]


def describe_box(box: Box, schema: Schema) -> BoxText:
    def unless_full(idx: int, items: list[str]) -> list[str]:
        return [] if box[idx] == schema.domains[idx] else items

    proto = [PROTO_NAMES.get(lo, str(lo)) if lo == hi else f"{lo}-{hi}" for lo, hi in box[PROTO]]
    ifaces = [schema.iface_name(i) for lo, hi in box[IFACE] for i in range(lo, hi + 1)]
    states = [CT_STATES[i] for lo, hi in box[CTSTATE] for i in range(lo, hi + 1)]
    return BoxText(
        proto=unless_full(PROTO, proto),
        dport=unless_full(DPORT, format_ranges(box[DPORT])),
        src=unless_full(SRC, ranges_to_cidrs(box[SRC])),
        dst=unless_full(DST, ranges_to_cidrs(box[DST])),
        sport=unless_full(SPORT, format_ranges(box[SPORT])),
        iface=unless_full(IFACE, ifaces),
        ctstate=unless_full(CTSTATE, states),
    )


def _addresses(ivs: IntervalSet, schema: Schema, idx: int) -> str:
    """CIDR list, or 'any except ...' when the complement is much shorter."""
    cidrs = ranges_to_cidrs(ivs)
    if len(cidrs) > 3:
        rest = ranges_to_cidrs(schema.domains[idx] - ivs)
        if len(rest) < len(cidrs):
            return "any except " + ", ".join(rest)
    return ", ".join(cidrs)


def region_lines(region: DiffRegion, schema: Schema) -> list[str]:
    box, text = region.box, describe_box(region.box, schema)
    tag = "EXPOSURE" if region.exposure else "changed"
    lines = [f"[{tag}] {region.chain}: {region.old} -> {region.new}"]

    def add(label: str, items: list[str], joined: str | None = None) -> None:
        lines.append(
            f"    {label:<7}{joined if joined is not None else (', '.join(items) or 'any')}"
        )

    add("proto", text.proto)
    ports_matter = box[PROTO].contains(PROTOCOLS["tcp"]) or box[PROTO].contains(PROTOCOLS["udp"])
    if ports_matter:
        add("dport", text.dport)
        add("sport", text.sport)
    add("src", text.src, _addresses(box[SRC], schema, SRC) if text.src else "any")
    add("dst", text.dst, _addresses(box[DST], schema, DST) if text.dst else "any")
    add("iface", text.iface)
    add("state", text.ctstate)
    lines.append(f"    sample {region.sample.describe()}")
    return lines


def diff_lines(result: DiffResult) -> list[str]:
    out: list[str] = []
    for region in result.regions:
        out.extend(region_lines(region, result.schema))
    return out


# -------------------------------------------------------------------- analysis


def _covering(f: Finding) -> str:
    if f.basis == "earlier":
        return "covered by line " + ", ".join(map(str, f.covering))
    if f.basis == "below":
        return "rules below decide the same: line " + ", ".join(map(str, f.covering))
    return "chain policy decides the same"


def analysis_lines(analysis: Analysis) -> list[str]:
    out: list[str] = []
    for name, c in analysis.chains.items():
        out.append(f"{name:<8} policy {c.default:<7} {c.rule_count:>4} flattened rules")
    findings = [f for c in analysis.chains.values() for f in c.findings]
    if findings:
        findings.sort(key=lambda f: (f.line, f.path))
        width = max(len(f.path) for f in findings)
        out += [
            "",
            "Rule findings",
            f"  {'LINE':>5}  {'CHAIN PATH':<{width}}  {'CLASS':<10}  COVERING",
        ]
        for f in findings:
            out.append(f"  {f.line:>5}  {f.path:<{width}}  {f.kind:<10}  {_covering(f)}")
    pairs = [p for c in analysis.chains.values() for p in c.pairs]
    if pairs:
        pairs.sort(key=lambda p: (p.chain, p.first_line, p.second_line))
        out += ["", "Pairwise warnings", f"  {'KIND':<14}  FIRST -> SECOND (earlier rule first)"]
        for p in pairs:
            out.append(
                f"  {p.kind:<14}  line {p.first_line} ({p.first_path})"
                f" / line {p.second_line} ({p.second_path})"
            )
    out += ["", summary_line(analysis)]
    return out


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


def summary_line(analysis: Analysis) -> str:
    return (
        f"Summary: {len(analysis.lines(SHADOWED))} shadowed, {len(analysis.lines(REDUNDANT))} "
        f"redundant, {len(analysis.pair_set(CORRELATION))} correlated pairs, "
        f"{_plural(len(analysis.pair_set(GENERALIZATION)), 'generalization')}"
    )


# --------------------------------------------------------------------- packets


def parse_packet(text: str) -> Packet:
    """Parse `tcp 203.0.113.9:51515 -> 10.20.8.15:3389 NEW in=eth0` (state and in= optional)."""
    tokens = text.split()
    if len(tokens) < 4 or tokens[2] != "->":
        raise ValueError("expected '<proto> <src>[:port] -> <dst>[:port] [STATE] [in=<iface>]'")
    name = tokens[0].lower()
    proto = PROTOCOLS.get(name)
    if proto is None:
        if not name.isdigit():
            raise ValueError(f"unknown protocol '{tokens[0]}'")
        proto = int(name)
    has_ports = proto in (PROTOCOLS["tcp"], PROTOCOLS["udp"])

    def endpoint(token: str) -> tuple[int, int]:
        addr, sep, port = token.partition(":")
        if has_ports and not sep:
            raise ValueError(f"'{token}' needs a port for {name}")
        return ip_to_int(addr), int(port) if sep else 0

    src, sport = endpoint(tokens[1])
    dst, dport = endpoint(tokens[3])
    ctstate, iface = 0, None
    for extra in tokens[4:]:
        if extra.upper() in CT_STATES:
            ctstate = CT_STATES.index(extra.upper())
        elif extra.startswith("in="):
            iface = extra[3:]
        else:
            raise ValueError(f"unexpected '{extra}'")
    return Packet(proto, src, dst, sport, dport, iface, ctstate)
