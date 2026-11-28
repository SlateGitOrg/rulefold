"""Parser and serialiser for an `iptables-save` subset (the `*filter` table).

Matches the model understands: `-s`, `-d` (CIDR, `!` negation), `-p`, `--sport`, `--dport`,
`-m multiport`, `-i` (with `!`), `-m conntrack --ctstate` / `-m state --state`. Anything else on
a rule (`-m string`, `-o`, interface wildcards, unsupported targets...) is reported with its line
number and the rule is marked opaque: it is kept in the ruleset, but excluded from every claim.
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass, field, replace

from rulefold.intervals import IntervalSet, cidr_range, format_cidr, parse_cidr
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

BUILTIN_CHAINS = ("INPUT", "FORWARD", "OUTPUT")
TERMINAL_ACTIONS = ("ACCEPT", "DROP", "REJECT")
JUMP = "JUMP"
UNKNOWN_ACTION = "?"
# Targets that record or mark a packet and let it carry on to the next rule. An opaque rule that
# uses one never decides a packet, so it cannot make a rule above it necessary.
NON_TERMINATING_TARGETS = frozenset(
    {"LOG", "NFLOG", "ULOG", "MARK", "CONNMARK", "TRACE", "AUDIT", "CLASSIFY", "TOS", "DSCP", "TTL"}
)


class ParseError(ValueError):
    def __init__(self, line: int, message: str) -> None:
        super().__init__(f"line {line}: {message}")
        self.line = line
        self.message = message


class ChainLoopError(ValueError):
    """User chains jump to each other in a cycle."""

    def __init__(self, chains: list[str]) -> None:
        super().__init__("jump loop: " + " -> ".join(chains))
        self.chains = chains


@dataclass(frozen=True)
class Issue:
    line: int
    message: str


Prefix = tuple[int, int]
PortRanges = tuple[tuple[int, int], ...]


@dataclass(frozen=True)
class Rule:
    chain: str
    index: int  # 1-based position inside its chain
    action: str  # ACCEPT, DROP, REJECT, RETURN, JUMP or "?" (unsupported target)
    jump: str | None = None
    proto: int | None = None
    src: Prefix | None = None
    src_neg: bool = False
    dst: Prefix | None = None
    dst_neg: bool = False
    sports: PortRanges | None = None
    dports: PortRanges | None = None
    ifin: str | None = None
    ifin_neg: bool = False
    ctstates: frozenset[str] | None = None
    reject_with: str | None = None
    opaque: tuple[str, ...] = ()
    passthrough: bool = field(default=False, compare=False)  # unknown target that never decides
    line: int = field(default=0, compare=False)
    text: str = field(default="", compare=False)

    @property
    def is_opaque(self) -> bool:
        return bool(self.opaque)

    # ------------------------------------------------------------------ semantics

    def box(self, schema: Schema) -> Box | None:
        """The modelled match as a box, or None when it can match no packet."""
        box = list(schema.full_box())
        if self.proto is not None:
            box[PROTO] = IntervalSet.single(self.proto)
        for idx, prefix, neg in ((SRC, self.src, self.src_neg), (DST, self.dst, self.dst_neg)):
            if prefix is not None:
                s = IntervalSet.span(*cidr_range(*prefix))
                box[idx] = schema.domains[idx] - s if neg else s
        if self.sports is not None:
            box[SPORT] = IntervalSet.of(self.sports)
        if self.dports is not None:
            box[DPORT] = IntervalSet.of(self.dports)
        if self.ifin is not None:
            s = IntervalSet.single(schema.iface_index(self.ifin))
            box[IFACE] = schema.domains[IFACE] - s if self.ifin_neg else s
        if self.ctstates is not None:
            box[CTSTATE] = IntervalSet.of((CT_STATES.index(c),) * 2 for c in self.ctstates)
        if any(s.is_empty() for s in box):
            return None
        return tuple(box)

    def matches(self, p: Packet) -> bool:
        """Direct per-packet test, written independently of `box` (used by the oracle)."""
        if self.proto is not None and p.proto != self.proto:
            return False
        for prefix, neg, value in (
            (self.src, self.src_neg, p.src),
            (self.dst, self.dst_neg, p.dst),
        ):
            if prefix is not None:
                lo, hi = cidr_range(*prefix)
                if (lo <= value <= hi) == neg:
                    return False
        for ranges, value in ((self.sports, p.sport), (self.dports, p.dport)):
            if ranges is not None and not any(lo <= value <= hi for lo, hi in ranges):
                return False
        if self.ifin is not None and (p.iface == self.ifin) == self.ifin_neg:
            return False
        return not (self.ctstates is not None and CT_STATES[p.ctstate] not in self.ctstates)

    # ---------------------------------------------------------------- serialising

    def to_text(self) -> str:
        """Canonical `iptables-save` text for this rule (opaque rules keep their original text)."""
        if self.opaque and self.text:
            return self.text
        parts = [f"-A {self.chain}"]
        if self.src is not None:
            parts.append(("! " if self.src_neg else "") + f"-s {format_cidr(*self.src)}")
        if self.dst is not None:
            parts.append(("! " if self.dst_neg else "") + f"-d {format_cidr(*self.dst)}")
        if self.ifin is not None:
            parts.append(("! " if self.ifin_neg else "") + f"-i {self.ifin}")
        if self.proto is not None:
            parts.append(f"-p {PROTO_NAMES.get(self.proto, self.proto)}")
        for opt, ranges in (("sport", self.sports), ("dport", self.dports)):
            if ranges is None:
                continue
            if len(ranges) == 1:
                parts.append(f"--{opt} {_fmt_range(ranges[0])}")
            else:
                parts.append(f"-m multiport --{opt}s " + ",".join(_fmt_range(r) for r in ranges))
        if self.ctstates is not None:
            states = ",".join(s for s in CT_STATES if s in self.ctstates)
            parts.append(f"-m conntrack --ctstate {states}")
        parts.append(f"-j {self.jump if self.action == JUMP else self.action}")
        if self.reject_with:
            parts.append(f"--reject-with {self.reject_with}")
        return " ".join(parts)


def _fmt_range(r: tuple[int, int]) -> str:
    return str(r[0]) if r[0] == r[1] else f"{r[0]}:{r[1]}"


# --------------------------------------------------------------------- ruleset


@dataclass
class Ruleset:
    policies: dict[str, str]  # built-in chain -> ACCEPT | DROP
    chains: dict[str, list[Rule]]  # every chain, rules in order
    user_chains: tuple[str, ...] = ()
    issues: list[Issue] = field(default_factory=list)
    declarations: tuple[str, ...] = ()  # raw `:CHAIN POLICY [p:b]` lines

    def policy(self, chain: str) -> str:
        return self.policies.get(chain, "ACCEPT")

    def all_rules(self) -> list[Rule]:
        return sorted((r for rs in self.chains.values() for r in rs), key=lambda r: r.line)

    def interfaces(self) -> tuple[str, ...]:
        return tuple(sorted({r.ifin for r in self.all_rules() if r.ifin is not None}))

    def opaque_rules(self) -> list[Rule]:
        return [r for r in self.all_rules() if r.is_opaque]

    def subset(self, keep_lines: set[int]) -> Ruleset:
        """A copy holding only the rules whose original line is in `keep_lines`."""
        chains: dict[str, list[Rule]] = {}
        for name, rules in self.chains.items():
            kept = [r for r in rules if r.line in keep_lines]
            chains[name] = [replace(r, index=i) for i, r in enumerate(kept, 1)]
        return Ruleset(
            dict(self.policies), chains, self.user_chains, list(self.issues), self.declarations
        )


def parse_ruleset(text: str) -> Ruleset:
    policies: dict[str, str] = {}
    declarations: list[str] = []
    user_chains: list[str] = []
    issues: list[Issue] = []
    pending: list[tuple[int, str]] = []
    table: str | None = None
    saw_filter = False

    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("*"):
            table = line[1:].strip()
            if table == "filter":
                saw_filter = True
            else:
                issues.append(Issue(no, f"table '{table}' is ignored (only *filter is analysed)"))
            continue
        if line == "COMMIT":
            table = None
            continue
        if table != "filter":
            if table is None:
                raise ParseError(no, "statement outside a table")
            continue
        if line.startswith(":"):
            parts = line[1:].split()
            if len(parts) < 2:
                raise ParseError(no, f"malformed chain declaration: {line}")
            name, policy = parts[0], parts[1]
            declarations.append(line)
            if name in BUILTIN_CHAINS:
                if policy not in ("ACCEPT", "DROP"):
                    raise ParseError(no, f"unsupported policy {policy} on {name}")
                policies[name] = policy
            else:
                user_chains.append(name)
            continue
        if line.startswith("["):
            end = line.find("]")
            if end < 0:
                raise ParseError(no, "unterminated packet counter")
            line = line[end + 1 :].strip()
        if line.startswith("-A "):
            pending.append((no, line))
            continue
        raise ParseError(no, f"unrecognised statement: {line}")

    if not saw_filter:
        raise ParseError(1, "no *filter table found")

    chains: dict[str, list[Rule]] = {c: [] for c in (*BUILTIN_CHAINS, *user_chains)}
    for no, line in pending:
        rule = _parse_rule(no, line, set(user_chains))
        if rule.chain not in chains:
            raise ParseError(no, f"rule appended to undeclared chain {rule.chain}")
        chains[rule.chain].append(replace(rule, index=len(chains[rule.chain]) + 1))
        for reason in rule.opaque:
            issues.append(Issue(no, f"opaque rule: {reason}"))
    issues.sort(key=lambda i: (i.line, i.message))
    return Ruleset(policies, chains, tuple(user_chains), issues, tuple(declarations))


# ------------------------------------------------------------------ rule parsing


def _parse_ports(no: int, spec: str) -> PortRanges:
    ranges: list[tuple[int, int]] = []
    for part in spec.split(","):
        lo_s, sep, hi_s = part.partition(":")
        try:
            lo = int(lo_s) if lo_s else 0
            hi = (int(hi_s) if hi_s else 65535) if sep else lo
        except ValueError:
            raise ParseError(no, f"bad port specification '{spec}'") from None
        if not (0 <= lo <= hi <= 65535):
            raise ParseError(no, f"port range out of bounds in '{spec}'")
        ranges.append((lo, hi))
    return tuple(IntervalSet.of(ranges).iv)


def _intersect_ports(old: PortRanges | None, new: PortRanges) -> PortRanges:
    if old is None:
        return new
    return tuple((IntervalSet(old) & IntervalSet(new)).iv)


def _parse_rule(no: int, line: str, user_chains: set[str]) -> Rule:
    try:
        tokens = shlex.split(line)
    except ValueError as exc:
        raise ParseError(no, f"cannot tokenise rule: {exc}") from None
    if len(tokens) < 2 or tokens[0] != "-A":
        raise ParseError(no, "expected '-A <chain>'")
    chain = tokens[1]

    opaque: list[str] = []
    passthrough = False
    f: dict[str, object] = {}
    action: str | None = None
    jump: str | None = None
    reject_with: str | None = None
    neg = False
    i, n = 2, len(tokens)

    def arg(offset: int = 1) -> str:
        if i + offset >= n:
            raise ParseError(no, f"option {tokens[i]} needs an argument")
        return tokens[i + offset]

    while i < n:
        t = tokens[i]
        if t == "!":
            neg = True
            i += 1
            continue
        step = 2
        if t in ("-s", "--source", "-d", "--destination"):
            value = arg()
            if value == "!":
                neg, value, step = True, arg(2), 3
            key = "src" if t in ("-s", "--source") else "dst"
            try:
                prefix = parse_cidr(value)
            except ValueError:
                raise ParseError(no, f"bad address '{value}'") from None
            if key in f:
                opaque.append(f"repeated {t}")
            else:
                f[key], f[key + "_neg"] = prefix, neg
        elif t in ("-p", "--protocol"):
            value = arg().lower()
            if value == "!":
                neg, value, step = True, arg(2).lower(), 3
            if neg:
                opaque.append("negated protocol")
            elif value in ("all", "0"):
                pass
            elif value in PROTOCOLS:
                f["proto"] = PROTOCOLS[value]
            elif value.isdigit() and 0 < int(value) < 256:
                f["proto"] = int(value)
            else:
                opaque.append(f"unsupported protocol '{value}'")
        elif t in ("-i", "--in-interface"):
            value = arg()
            if value == "!":
                neg, value, step = True, arg(2), 3
            if "+" in value:
                opaque.append(f"interface wildcard '{value}' is not modelled")
            else:
                f["ifin"], f["ifin_neg"] = value, neg
        elif t in ("-o", "--out-interface"):
            opaque.append(f"out-interface '{arg()}' is not modelled")
        elif t in ("--sport", "--source-port", "--dport", "--destination-port"):
            if neg:
                opaque.append(f"negated {t}")
            else:
                key = "sports" if t in ("--sport", "--source-port") else "dports"
                f[key] = _intersect_ports(f.get(key), _parse_ports(no, arg()))  # type: ignore[arg-type]
        elif t in ("--sports", "--source-ports", "--dports", "--destination-ports"):
            if neg:
                opaque.append(f"negated {t}")
            else:
                key = "sports" if t in ("--sports", "--source-ports") else "dports"
                f[key] = _intersect_ports(f.get(key), _parse_ports(no, arg()))  # type: ignore[arg-type]
        elif t == "-m" or t == "--match":
            module = arg()
            if module in ("tcp", "udp", "multiport", "conntrack", "state", "comment"):
                pass
            else:
                opaque.append(f"unsupported match '-m {module}'")
                i += 2
                while i < n and tokens[i] not in ("-m", "--match", "-j", "--jump", "-g", "--goto"):
                    i += 1
                step = 0
        elif t in ("--ctstate", "--state"):
            states = arg().split(",")
            bad = [s for s in states if s not in CT_STATES]
            if bad:
                opaque.append(f"unsupported conntrack state '{bad[0]}'")
            else:
                chosen = frozenset(CT_STATES) - frozenset(states) if neg else frozenset(states)
                old = f.get("ctstates")
                f["ctstates"] = chosen if old is None else (old & chosen)  # type: ignore[operator]
        elif t == "--comment":
            pass
        elif t == "-c":
            step = 3
        elif t in ("-j", "--jump"):
            target = arg()
            if target in TERMINAL_ACTIONS or target == "RETURN":
                action = target
            elif target in user_chains:
                action, jump = JUMP, target
            else:
                action = UNKNOWN_ACTION
                passthrough = target in NON_TERMINATING_TARGETS
                opaque.append(f"unsupported target '{target}'")
            if target == "REJECT" and i + 2 < n and tokens[i + 2] == "--reject-with":
                reject_with = arg(3)
            i = n
            step = 0
        elif t in ("-g", "--goto"):
            opaque.append(f"unsupported goto '{arg()}'")
            action = UNKNOWN_ACTION
            i = n
            step = 0
        else:
            opaque.append(f"unsupported option '{t}'")
            step = 1
            while i + step < n and not tokens[i + step].startswith("-") and tokens[i + step] != "!":
                step += 1
        neg = False
        i += step

    if action is None:
        action = UNKNOWN_ACTION
        opaque.append("rule has no target")
    if (f.get("sports") is not None or f.get("dports") is not None) and f.get("proto") not in (
        PROTOCOLS["tcp"],
        PROTOCOLS["udp"],
    ):
        raise ParseError(no, "port match requires -p tcp or -p udp")

    return Rule(
        chain=chain,
        index=0,
        action=action,
        jump=jump,
        reject_with=reject_with,
        opaque=tuple(dict.fromkeys(opaque)),
        passthrough=passthrough,
        line=no,
        text=line,
        **f,  # type: ignore[arg-type]
    )


# ------------------------------------------------------------------- serialising


def serialize_ruleset(rs: Ruleset, *, original_text: bool = False) -> str:
    """Text form of a ruleset.

    Canonical mode regenerates every rule from its fields (so parse/serialise/parse is a fixed
    point). `original_text=True` writes each kept rule's own line, in file order (used by compact).
    """
    out = ["*filter", *rs.declarations]
    if original_text:
        out.extend(r.text for r in rs.all_rules())
    else:
        for rules in rs.chains.values():
            out.extend(r.to_text() for r in rules)
    out.append("COMMIT")
    return "\n".join(out) + "\n"


__all__ = [
    "BUILTIN_CHAINS",
    "ChainLoopError",
    "Issue",
    "ParseError",
    "Rule",
    "Ruleset",
    "parse_ruleset",
    "serialize_ruleset",
]
