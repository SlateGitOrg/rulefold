"""Seeded generator for a legacy ruleset with known anomalies, and a change request against it.

The legacy ruleset has about 180 rules across INPUT and FORWARD with three user chains (WEB_IN,
MGMT, PARTNERS). The bulk rules are pairwise disjoint (each claims its own destination host and
port), so every anomaly in the file is one that was planted on purpose and recorded in the truth
document: 6 shadowed rules (2 shadowed only by a union of earlier rules), 8 redundant rules,
3 correlated pairs and 1 generalization. `change_request` then adds 4 rules, one of which opens
RDP to the Internet in front of the management subnet.

Network plan: 10.20.0.0/16 = web servers 10.20.1.0/24, users 10.20.2.0/24, database 10.20.4.0/24,
legacy app tier 10.20.5.0/24, shared services 10.20.7.0/24, management 10.20.8.0/24. Partners:
198.51.100.0/24 and 203.0.113.0/24. Everything is synthetic.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

MASK64 = (1 << 64) - 1
DEFAULT_SEED = 1042
SERVICE_PORTS = [22, 25, 53, 80, 443, 1433, 3306, 5432, 8080, 8443]
WEB_PORTS = [80, 443, 8080, 8443]
TARGET_RULES = 180


class Rng:
    """splitmix64: small and stable across Python versions (committed data depends on it)."""

    def __init__(self, seed: int) -> None:
        self.state = seed & MASK64

    def next(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & MASK64
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
        return z ^ (z >> 31)

    def below(self, n: int) -> int:
        return self.next() % n

    def choice(self, items):
        return items[self.below(len(items))]

    def shuffle(self, items: list) -> None:
        for i in range(len(items) - 1, 0, -1):
            j = self.below(i + 1)
            items[i], items[j] = items[j], items[i]

    def sample(self, items, k: int) -> list:
        pool = list(items)
        self.shuffle(pool)
        return pool[:k]


def rule_text(
    chain: str,
    *,
    src: str | None = None,
    dst: str | None = None,
    iface: str | None = None,
    proto: str | None = None,
    sport: str | None = None,
    dport: int | str | None = None,
    dports: str | None = None,
    state: str | None = "NEW",
    action: str = "ACCEPT",
    comment: str | None = None,
) -> str:
    def net(value: str) -> str:
        return value if "/" in value else value + "/32"

    parts = [f"-A {chain}"]
    if src:
        parts.append(f"-s {net(src)}")
    if dst:
        parts.append(f"-d {net(dst)}")
    if iface:
        parts.append(f"-i {iface}")
    if proto:
        parts.append(f"-p {proto}")
    if dports and proto in ("tcp", "udp"):
        parts.append(f"-m multiport --dports {dports}")
    elif (sport or dport is not None) and proto in ("tcp", "udp"):
        parts.append(f"-m {proto}")
        if sport:
            parts.append(f"--sport {sport}")
        if dport is not None:
            parts.append(f"--dport {dport}")
    if state:
        parts.append(f"-m conntrack --ctstate {state}")
    if comment:
        parts.append(f'-m comment --comment "{comment}"')
    parts.append(f"-j {action}")
    if action == "REJECT":
        parts.append(
            "--reject-with tcp-reset" if proto == "tcp" else "--reject-with icmp-port-unreachable"
        )
    return " ".join(parts)


@dataclass
class Entry:
    text: str
    tag: str | None = None  # e.g. "SH1.guard": identifies a planted rule for the truth document


@dataclass
class Structure:
    name: str
    entries: list[Entry]


def interleave(rng: Rng, bulk: list[Entry], structures: list[Structure]) -> list[Entry]:
    """Scatter planted structures through the bulk list, keeping each structure's own order."""
    total = len(bulk) + sum(len(s.entries) for s in structures)
    slots = set(range(total))
    placed: dict[int, Entry] = {}
    order = list(structures)
    rng.shuffle(order)
    free = sorted(slots)
    rng.shuffle(free)
    cursor = 0
    for s in order:
        mine = sorted(free[cursor : cursor + len(s.entries)])
        cursor += len(s.entries)
        for pos, entry in zip(mine, s.entries, strict=True):
            placed[pos] = entry
    bulk_iter = iter(bulk)
    return [placed[i] if i in placed else next(bulk_iter) for i in range(total)]


@dataclass
class Generated:
    text: str
    truth: dict
    lines: dict[str, int] = field(default_factory=dict)


def generate(seed: int = DEFAULT_SEED) -> Generated:
    rng = Rng(seed)
    F = "FORWARD"

    def comment() -> str | None:
        return rng.choice([f"ticket-{1000 + rng.below(9000)}", None, None, None, None, None])

    # ------------------------------------------------------------------ INPUT
    input_candidates = [
        ("eth1", "tcp", 22, "10.20.8.0/24"),
        ("eth1", "tcp", 443, "10.20.0.0/16"),
        ("eth1", "tcp", 8443, "10.20.8.0/24"),
        ("eth1", "udp", 123, "10.20.0.0/16"),
        ("eth1", "tcp", 179, "10.20.7.0/24"),
        ("eth1", "udp", 514, "10.20.7.0/24"),
        ("eth1", "tcp", 5432, "10.20.8.0/24"),
        ("eth1", "tcp", 9100, "10.20.8.0/24"),
        ("eth0", "tcp", 80, None),
        ("eth0", "tcp", 443, None),
        ("eth0", "udp", 53, "10.20.0.0/16"),
        ("eth0", "tcp", 25, "198.51.100.0/24"),
        ("eth0", "tcp", 8080, "203.0.113.0/24"),
        ("eth0", "tcp", 111, None),
        ("eth0", "udp", 111, None),
        ("eth0", "tcp", 179, "198.51.100.0/24"),
    ]
    input_bulk: list[Entry] = []
    for iface, proto, port, src in rng.sample(input_candidates, 14):
        action = "REJECT" if port == 111 else "ACCEPT"
        input_bulk.append(
            Entry(
                rule_text(
                    "INPUT",
                    src=src,
                    iface=iface,
                    proto=proto,
                    dport=port,
                    action=action,
                    comment=comment(),
                )
            )
        )
    input_rules = [
        Entry(rule_text("INPUT", iface="lo", state=None)),
        Entry(rule_text("INPUT", state="ESTABLISHED,RELATED")),
        Entry(rule_text("INPUT", proto="icmp", state="NEW")),
        *input_bulk,
    ]
    input_planted = Structure(
        "RD1",
        [Entry(rule_text("INPUT", iface="eth0", proto="tcp", dport=23, action="DROP"), "RD1")],
    )
    input_final = interleave(rng, input_rules[3:], [input_planted])
    input_all = input_rules[:3] + input_final

    # ------------------------------------------------------- planted structures
    blocks = [f"10.20.5.{16 * k}/28" for k in range(14)]
    hosts = [f"10.20.5.{16 * k + 5}" for k in range(14)]
    ports = [rng.choice(SERVICE_PORTS) for _ in range(14)]
    users = "10.20.2.0/24"

    def r(dst: str, port: int, src: str | None = None, action: str = "ACCEPT", **kw) -> str:
        return rule_text(F, src=src, dst=dst, proto="tcp", dport=port, action=action, **kw)

    direct: list[Structure] = []
    for k, (guard, shadowed) in enumerate(
        [("REJECT", "ACCEPT"), ("REJECT", "ACCEPT"), ("ACCEPT", "REJECT"), ("ACCEPT", "REJECT")]
    ):
        name = f"SH{k + 1}"
        direct.append(
            Structure(
                name,
                [
                    Entry(r(hosts[k], ports[k], action=guard), f"{name}.guard"),
                    Entry(r(hosts[k], ports[k], src=users, action=shadowed), f"{name}.shadowed"),
                ],
            )
        )
    # Union shadow in FORWARD: two halves of the user /24 reject, the whole /24 accept comes later.
    direct.append(
        Structure(
            "SU2",
            [
                Entry(r(hosts[4], ports[4], src="10.20.2.0/25", action="REJECT"), "SU2.r1"),
                Entry(r(hosts[4], ports[4], src="10.20.2.128/25", action="REJECT"), "SU2.r2"),
                Entry(r(hosts[4], ports[4], src=users), "SU2.shadowed"),
            ],
        )
    )
    for k in (5, 6):  # earlier general rule covers a later narrower one with the same action
        name = f"RU{k - 3}"
        direct.append(
            Structure(
                name,
                [
                    Entry(r(blocks[k], ports[k], src=users), f"{name}.general"),
                    Entry(r(hosts[k], ports[k], src="10.20.2.64/26"), f"{name}.redundant"),
                ],
            )
        )
    direct.append(  # redundant only because of the UNION of two earlier rules
        Structure(
            "RU4",
            [
                Entry(r(blocks[7], ports[7], src="10.20.2.0/25"), "RU4.e1"),
                Entry(r(blocks[7], ports[7], src="10.20.2.128/25"), "RU4.e2"),
                Entry(r(hosts[7], ports[7], src=users, sport="1024:65535"), "RU4.redundant"),
            ],
        )
    )
    direct.append(  # specific rule above a general one with the same action
        Structure(
            "RB1",
            [
                Entry(r(hosts[8], ports[8], src="10.20.2.0/26"), "RB1.redundant"),
                Entry(r(hosts[8], ports[8], src=users), "RB1.general"),
            ],
        )
    )
    direct.append(  # redundant because the two rules below it together cover it
        Structure(
            "RB2",
            [
                Entry(r(hosts[9], ports[9], src=users, sport="1024:65535"), "RB2.redundant"),
                Entry(r(hosts[9], ports[9], src="10.20.2.0/25"), "RB2.b1"),
                Entry(r(hosts[9], ports[9], src="10.20.2.128/25"), "RB2.b2"),
            ],
        )
    )
    for j, (first, second) in enumerate([("ACCEPT", "REJECT"), ("REJECT", "ACCEPT")]):
        k = 10 + j  # correlated: neither rule contains the other, actions differ
        name = f"C{j + 1}"
        base = 16 * k
        direct.append(
            Structure(
                name,
                [
                    Entry(
                        r(f"10.20.5.{base}/29", ports[k], src=users, action=first), f"{name}.first"
                    ),
                    Entry(
                        r(blocks[k], ports[k], src="10.20.2.0/25", action=second), f"{name}.second"
                    ),
                ],
            )
        )
    direct.append(  # redundant: the chain policy already drops it
        Structure(
            "RD2",
            [Entry(rule_text(F, proto="tcp", dport=445, action="DROP"), "RD2")],
        )
    )
    direct.append(  # an ordinary live rule the change request will override
        Structure(
            "L9090",
            [
                Entry(
                    r("10.20.1.250", 9090, src="10.20.3.0/24"),
                    "L9090",
                )
            ],
        )
    )
    # The generalization / correlation pair built around the management subnet.
    direct.append(
        Structure(
            "VENDOR",
            [Entry(r("10.20.0.0/16", 3389, src="192.0.2.0/24"), "VENDOR")],
        )
    )

    # ---------------------------------------------------------- user chains
    web_slots = [(h, p) for h in range(1, 61) for p in WEB_PORTS]
    rng.shuffle(web_slots)
    db_slots = [(h, p) for h in range(100, 141) for p in (1433, 3306, 5432)]
    rng.shuffle(db_slots)
    partner_slots = [(h, p) for h in range(1, 21) for p in (443, 5432)]
    rng.shuffle(partner_slots)

    partners_rules = [Entry(r(f"10.20.4.{h}", p, comment=comment())) for h, p in partner_slots[:18]]
    direct_bulk: list[Entry] = []
    for h, p in db_slots[:22]:
        direct_bulk.append(Entry(r(f"10.20.4.{h}", p, src=users, comment=comment())))
    for h in range(10, 14):
        direct_bulk.append(
            Entry(rule_text(F, src="10.20.0.0/16", dst=f"10.20.7.{h}", proto="udp", dport=53))
        )
    direct_bulk.append(Entry(r("10.20.7.25", 25, src="10.20.0.0/16")))
    direct_bulk.append(Entry(r("10.20.7.30", 123, src="10.20.0.0/16").replace("tcp", "udp")))

    web_structs = [
        Structure(
            "SU1",
            [
                Entry(r("10.20.1.209", 443, src="10.20.2.0/25", action="REJECT"), "SU1.r1"),
                Entry(r("10.20.1.209", 443, src="10.20.2.128/25", action="REJECT"), "SU1.r2"),
                Entry(r("10.20.1.209", 443, src=users), "SU1.shadowed"),
            ],
        ),
        Structure(
            "RU1",
            [
                Entry(r("10.20.1.224/28", 8080, src=users), "RU1.general"),
                Entry(r("10.20.1.230", 8080, src="10.20.2.64/26"), "RU1.redundant"),
            ],
        ),
    ]
    planted_direct = sum(len(s.entries) for s in direct)
    planted_web = sum(len(s.entries) for s in web_structs)
    fixed_forward = 2 + 1 + 4  # ESTABLISHED, ICMP, management exception, four jumps
    other = len(input_all) + fixed_forward + len(direct_bulk) + planted_direct + len(partners_rules)
    other += 2 + planted_web  # MGMT rules
    web_bulk_count = max(0, TARGET_RULES - other)

    web_bulk: list[Entry] = []
    used: set[tuple[int, int]] = set()
    taken = 0
    for h, p in web_slots:
        if taken >= web_bulk_count:
            break
        if (h, p) in used:
            continue
        used.add((h, p))
        internal = p in (8080, 8443)
        src = "10.20.0.0/16" if internal else None
        host = f"10.20.1.{h}"
        if p == 80 and (h % 7 == 0) and (h, 443) not in used:
            used.add((h, 443))
            web_bulk.append(Entry(rule_text("WEB_IN", dst=host, proto="tcp", dports="80,443")))
        elif h % 11 == 0 and p == 8080:
            web_bulk.append(
                Entry(rule_text("WEB_IN", src=src, dst=host, proto="tcp", dport=p, action="REJECT"))
            )
        else:
            web_bulk.append(
                Entry(
                    rule_text("WEB_IN", src=src, dst=host, proto="tcp", dport=p, comment=comment())
                )
            )
        taken += 1
    web_all = interleave(rng, web_bulk, web_structs)
    # The web structures were written with chain FORWARD; move them into WEB_IN.
    web_all = [Entry(e.text.replace("-A FORWARD", "-A WEB_IN", 1), e.tag) for e in web_all]

    forward_direct = interleave(rng, direct_bulk, direct)

    jump_web = "-A FORWARD -d 10.20.1.0/24 -p tcp -m multiport --dports 80,443,8080,8443 -j WEB_IN"
    forward = [
        Entry(rule_text(F, state="ESTABLISHED,RELATED")),
        Entry(rule_text(F, proto="icmp", state="NEW")),
        Entry(r("10.20.8.0/24", 3389, src="10.20.0.0/16"), "X"),
        Entry(jump_web),
        Entry("-A FORWARD -d 10.20.8.0/24 -j MGMT"),
        Entry("-A FORWARD -s 198.51.100.0/24 -j PARTNERS"),
        Entry("-A FORWARD -s 203.0.113.0/24 -j PARTNERS"),
        *forward_direct,
    ]
    mgmt = [
        Entry(rule_text("MGMT", proto="tcp", dport=3389, action="DROP"), "M1"),
        Entry(rule_text("MGMT", src="10.20.8.0/28", proto="tcp", dports="22,5985,5986"), "M2"),
    ]

    # ------------------------------------------------------------- assemble
    out = [
        f"# rulefold.synth legacy ruleset, seed {seed}",
        "*filter",
        ":INPUT DROP [0:0]",
        ":FORWARD DROP [0:0]",
        ":OUTPUT ACCEPT [0:0]",
        ":MGMT - [0:0]",
        ":PARTNERS - [0:0]",
        ":WEB_IN - [0:0]",
    ]
    lines: dict[str, int] = {}
    for section in (
        input_all,
        forward,
        [*mgmt],
        [Entry(e.text.replace("-A FORWARD", "-A PARTNERS", 1)) for e in partners_rules],
        web_all,
    ):
        for e in section:
            out.append(e.text)
            if e.tag:
                lines[e.tag] = len(out)
    out.append("COMMIT")
    text = "\n".join(out) + "\n"
    return Generated(text, _truth(seed, lines, len([x for x in out if x.startswith("-A")])), lines)


def _truth(seed: int, ln: dict[str, int], rule_count: int) -> dict:
    shadowed = [
        {"line": ln[f"SH{k}.shadowed"], "by": [ln[f"SH{k}.guard"]]} for k in range(1, 5)
    ] + [
        {"line": ln[f"{n}.shadowed"], "by": sorted([ln[f"{n}.r1"], ln[f"{n}.r2"]])}
        for n in ("SU1", "SU2")
    ]
    redundant = [
        ln["RU1.redundant"],
        ln["RU2.redundant"],
        ln["RU3.redundant"],
        ln["RU4.redundant"],
        ln["RB1.redundant"],
        ln["RB2.redundant"],
        ln["RD1"],
        ln["RD2"],
    ]
    return {
        "seed": seed,
        "rules": rule_count,
        "shadowed": sorted(shadowed, key=lambda d: d["line"]),
        "redundant": sorted(redundant),
        "correlated": sorted(
            [
                [ln["C1.first"], ln["C1.second"]],
                [ln["C2.first"], ln["C2.second"]],
                [ln["M1"], ln["VENDOR"]],
            ]
        ),
        "generalization": [[ln["X"], ln["M1"]]],
        "change_1042": CHANGE_TRUTH,
    }


# --------------------------------------------------------------- change request

CHANGE_RULES = {
    "tighten": "-A FORWARD -s 10.20.3.64/26 -d 10.20.1.250/32 -p tcp -m tcp --dport 9090 "
    "-m conntrack --ctstate NEW -j DROP",
    "users-9443": "-A FORWARD -s 10.20.2.0/24 -d 10.20.1.251/32 -p tcp -m tcp --dport 9443 "
    "-m conntrack --ctstate NEW -j ACCEPT",
    "snmp": "-A INPUT -i eth1 -s 10.20.8.0/24 -p udp -m udp --dport 161 "
    "-m conntrack --ctstate NEW -j ACCEPT",
    "rdp": "-A MGMT -p tcp -m tcp --dport 3389 -m conntrack --ctstate NEW -j ACCEPT",
}

CHANGE_TRUTH = {
    "regions": [
        {
            "name": "rdp",
            "exposure": True,
            "chain": "FORWARD",
            "old": "DROP",
            "new": "ACCEPT",
            "proto": ["tcp"],
            "dport": [3389],
            "src_not": "10.20.0.0/16",
            "dst": "10.20.8.0/24",
            "ctstate": ["NEW"],
        },
        {
            "name": "tighten",
            "exposure": False,
            "chain": "FORWARD",
            "old": "ACCEPT",
            "new": "DROP",
            "proto": ["tcp"],
            "dport": [9090],
            "src": "10.20.3.64/26",
            "dst": "10.20.1.250/32",
            "ctstate": ["NEW"],
        },
        {
            "name": "users-9443",
            "exposure": False,
            "chain": "FORWARD",
            "old": "DROP",
            "new": "ACCEPT",
            "proto": ["tcp"],
            "dport": [9443],
            "src": "10.20.2.0/24",
            "dst": "10.20.1.251/32",
            "ctstate": ["NEW"],
        },
        {
            "name": "snmp",
            "exposure": False,
            "chain": "INPUT",
            "old": "DROP",
            "new": "ACCEPT",
            "proto": ["udp"],
            "dport": [161],
            "src": "10.20.8.0/24",
            "iface": ["eth1"],
            "ctstate": ["NEW"],
        },
    ]
}


def change_request(legacy: str) -> str:
    """Insert the four change-request rules into the legacy text at their anchors."""
    lines = legacy.splitlines()

    def before(anchor_part: str, new: str) -> None:
        idx = next(i for i, ln in enumerate(lines) if anchor_part in ln)
        lines.insert(idx, new)

    before("-A FORWARD -s 10.20.3.0/24 -d 10.20.1.250/32", CHANGE_RULES["tighten"])
    before("-A FORWARD -s 10.20.3.0/24 -d 10.20.1.250/32", CHANGE_RULES["users-9443"])
    before("-A MGMT -p tcp -m tcp --dport 3389", CHANGE_RULES["rdp"])
    before("-A INPUT -i eth0 -p tcp -m tcp --dport 23", CHANGE_RULES["snmp"])
    lines[0] = "# rulefold.synth change request 1042 (4 rules added)"
    return "\n".join(lines) + "\n"


def write_examples(out_dir: Path, seed: int = DEFAULT_SEED) -> None:
    gen = generate(seed)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "legacy.v4").write_text(gen.text, encoding="utf-8")
    (out_dir / "change-1042.v4").write_text(change_request(gen.text), encoding="utf-8")
    (out_dir / "truth.json").write_text(json.dumps(gen.truth, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    write_examples(Path(sys.argv[1]) if len(sys.argv) > 1 else Path("examples"))
