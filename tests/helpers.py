"""Shared test helpers: ruleset builders and a brute-force reference on the grid."""

from __future__ import annotations

from hypothesis import strategies as st

from rulefold.model import Schema
from rulefold.oracle import grid_axes, iter_grid
from rulefold.parse import Ruleset, parse_ruleset

HEADER = "*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n"


def fw(*rules: str, extra_decl: str = "", policy: str = "DROP", chain: str = "FORWARD") -> str:
    """Wrap rule bodies (everything after `-A <chain> `) into a full iptables-save text."""
    body = "\n".join(f"-A {chain} {r}" for r in rules)
    return HEADER.replace(f":{chain} DROP", f":{chain} {policy}") + extra_decl + body + "\nCOMMIT\n"


def brute(rs: Ruleset, chain: str = "FORWARD") -> dict:
    """Per-rule truth over the whole grid, computed only with `Rule.matches`.

    Returns {line: {"needed": bool, "firsts": set of lines deciding cells inside the rule's box}}.
    """
    schema = Schema(rs.interfaces())
    rules = [r for r in rs.chains[chain] if not r.is_opaque]
    policy = rs.policy(chain)
    info = {r.line: {"needed": False, "firsts": set(), "first_somewhere": False} for r in rules}
    for point in iter_grid(grid_axes(rs, schema)):
        packet = schema.packet(point)
        hits = [r for r in rules if r.matches(packet)]
        if not hits:
            continue
        first = hits[0]
        info[first.line]["first_somewhere"] = True
        nxt = hits[1].action if len(hits) > 1 else policy
        if nxt != first.action:
            info[first.line]["needed"] = True
        for r in hits[1:]:
            info[r.line]["firsts"].add(first.line)
    return info


# ---------------------------------------------------------------- hypothesis

PREFIXES = [None, "10.0.0.0/8", "10.1.0.0/16", "10.2.0.0/16", "10.1.1.0/24", "192.168.0.0/16"]
PORTS = [None, "22", "80", "22:80", "1000:2000"]
ACTIONS = ["ACCEPT", "DROP", "REJECT"]


def rule_body(src: str | None, dst: str | None, port: str | None, action: str) -> str:
    parts = []
    if src:
        parts.append(f"-s {src}")
    if dst:
        parts.append(f"-d {dst}")
    if port:
        parts.append(f"-p tcp --dport {port}")
    parts.append(f"-j {action}")
    return " ".join(parts)


rulesets = st.tuples(
    st.lists(
        st.tuples(
            st.sampled_from(PREFIXES),
            st.sampled_from(PREFIXES),
            st.sampled_from(PORTS),
            st.sampled_from(ACTIONS),
        ),
        min_size=1,
        max_size=8,
    ),
    st.sampled_from(["ACCEPT", "DROP"]),
).map(lambda t: parse_ruleset(fw(*(rule_body(*r) for r in t[0]), policy=t[1])))


# Rules over every modelled field, including negation, interface, ctstate, sport and multiport.
ADDRS = ["10.1.1.1", "10.1.2.3", "10.9.9.9", "192.168.0.7", "11.0.0.1"]
_NETS = [None, "10.0.0.0/8", "10.1.0.0/16", "10.1.1.0/24", "192.168.0.0/16"]
_PORT_SPECS = [None, "22", "80", "22:80", "1000:2000"]
_MULTI = [None, "22,80", "53,67:68", "1000:2000,22"]
_IFACES = [None, "eth0", "eth1"]
_STATES = [None, "NEW", "ESTABLISHED,RELATED", "NEW,INVALID"]

full_rule_bodies = st.builds(
    lambda neg_s, src, neg_d, dst, proto, sport, dport, multi, iface, neg_i, state, action: (
        " ".join(
            p
            for p in [
                f"{'! ' if neg_s else ''}-s {src}" if src else "",
                f"{'! ' if neg_d else ''}-d {dst}" if dst else "",
                f"-p {proto}" if proto else "",
                f"--sport {sport}" if sport and proto in ("tcp", "udp") else "",
                f"--dport {dport}" if dport and proto in ("tcp", "udp") and not multi else "",
                f"-m multiport --dports {multi}" if multi and proto in ("tcp", "udp") else "",
                f"{'! ' if neg_i else ''}-i {iface}" if iface else "",
                f"-m conntrack --ctstate {state}" if state else "",
                f"-j {action}",
            ]
            if p
        )
    ),
    st.booleans(),
    st.sampled_from(_NETS),
    st.booleans(),
    st.sampled_from(_NETS),
    st.sampled_from([None, "tcp", "udp", "icmp"]),
    st.sampled_from(_PORT_SPECS),
    st.sampled_from(_PORT_SPECS),
    st.sampled_from(_MULTI),
    st.sampled_from(_IFACES),
    st.booleans(),
    st.sampled_from(_STATES),
    st.sampled_from(ACTIONS),
)
