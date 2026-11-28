# rulefold

[![CI](https://github.com/SlateGitOrg/rulefold/actions/workflows/ci.yml/badge.svg)](https://github.com/SlateGitOrg/rulefold/actions/workflows/ci.yml)

![rulefold](assets/hero.png)

rulefold analyses a single firewall's first-match ruleset. It parses an `iptables-save` file, flattens
user chains into one ordered rule list per built-in chain, compiles that list into a reduced firewall
decision diagram (Gouda and Liu) and uses the diagram to find shadowed and redundant rules, to diff two
versions of a ruleset packet by packet, and to write a smaller ruleset that provably decides every packet
the same way. The tests check the diagram, the anomaly labels, compaction and the diff boxes against a
brute-force evaluator that tries one packet per cell of the grid formed by all rule interval endpoints;
at run time `analyze --verify` and `explain` use that evaluator too, while `diff` checks a sample of
packets against the diagrams and `compact` proves equality by diagram identity. The rulesets in
`examples/` are synthetic.

## The problem

A bank's network team is consolidating two data-centre firewalls before a platform migration, and the
ruleset holds 15 years of rules nobody can explain. Removing "unused" rules by hit counter is guesswork,
and change requests are reviewed as text diffs, so a new ACCEPT placed above an old DROP can open RDP to
the internet without anyone seeing it. The team needs to know which rules can never fire, which can go
without changing behaviour, and exactly which packets a change request affects.

This is single-device first-match ruleset hygiene. Multi-layer cloud reachability, NAT and `-o`
(out-interface) matching are out of scope; rules using matches rulefold does not model are reported with
their line number and kept out of every claim.

## How it works

```mermaid
flowchart LR
    A["iptables-save text"] --> B["Parser<br/>(rulefold.parse)"]
    B --> C["Chain flattening<br/>jumps inlined, RETURN applied"]
    C --> D["FDD construction<br/>and reduction<br/>(rulefold.fdd)"]
    D --> E["Anomaly analysis<br/>(rulefold.anomaly)"]
    D --> F["Semantic diff<br/>(rulefold.diff)"]
    D --> G["Compaction<br/>(rulefold.compact)"]
    E --> I["Report printed"]
    F --> I
    G --> I
    H["Grid oracle<br/>(rulefold.oracle)"] -. "tests, analyze --verify, explain" .-> D
```

- **Fields.** In-interface, source, destination, protocol, source port, destination port and conntrack
  state. Each is an integer interval set; interfaces and states are small enumerations and every ruleset
  gets one extra "other" interface value. The diagram tests protocol first, then destination port, then
  source, destination, source port, interface and state.
- **Flattening.** A jump inlines the target chain with the jump's match intersected into every rule; a
  `RETURN` removes its packets from the rest of its chain. Each flattened rule keeps its origin path, for
  example `FORWARD:5 -> MGMT:1`. A jump cycle raises `ChainLoopError` naming the chains.
- **Reduced FDD.** Rules are appended in order, each deciding only packets nothing above has decided. Nodes
  are hash-consed, so isomorphic subgraphs are shared and two rulesets make identical decisions exactly
  when their diagrams are the same object.
- **Effective region.** The packets for which a rule is the first match, read off the diagram of the rules
  above it. A rule with an empty effective region is shadowed (some covering rule has another action) or
  redundant (all covering rules agree with it).
- **Redundancy.** A rule is redundant when, on its effective region, the rules below it (or the chain
  policy) give the same action. rulefold builds the diagram of the rules below by prepending rules from the
  bottom up, so each rule costs one insertion and one query, not a rebuild.
- **Pairwise warnings.** Al-Shaer and Hamed correlation and generalization are reported for rules that are
  neither shadowed nor redundant.
- **Diff.** Both versions are compiled into one store and walked as a product; the result is a list of
  disjoint boxes with old and new verdict, rendered as minimal CIDR lists and port ranges with one sample
  packet. A change from DROP or REJECT to ACCEPT whose source set contains a public address is an exposure.
- **Compaction.** Shadowed and redundant rules are removed one at a time, bottom of the file first, with a
  full re-analysis after each removal. Each removal is checked by diagram identity; the output keeps the
  original text and order of every kept rule.

## Quick start

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

rulefold analyze examples/legacy.v4 --verify
rulefold diff examples/legacy.v4 examples/change-1042.v4 --fail-on-exposure   # exits 1
rulefold compact examples/legacy.v4 -o clean.v4   # clean.v4 is git-ignored
rulefold explain examples/legacy.v4 --packet "tcp 203.0.113.9:51515 -> 10.20.8.15:3389 NEW in=eth0"

python -m rulefold.synth out/        # regenerate legacy.v4, change-1042.v4 and truth.json
pytest -q
```

`explain` evaluates `--chain` (default `FORWARD`); it prints the verdict, the deciding rule's line number
and origin path, or the chain default policy when no rule matches.

## Example output

`rulefold analyze examples/legacy.v4 --verify` (the file has 180 rules; the flattened FORWARD list has
more because the PARTNERS chain is inlined twice):

```text
INPUT    policy DROP      18 flattened rules
FORWARD  policy DROP     176 flattened rules
OUTPUT   policy ACCEPT     0 flattened rules

Rule findings
   LINE  CHAIN PATH              CLASS       COVERING
     24  INPUT:16                redundant   chain policy decides the same
     37  FORWARD:11              shadowed    covered by line 34
     39  FORWARD:13              redundant   chain policy decides the same
     51  FORWARD:25              redundant   rules below decide the same: line 70, 71
     52  FORWARD:26              redundant   rules below decide the same: line 63
     61  FORWARD:35              redundant   covered by line 54, 59
     62  FORWARD:36              shadowed    covered by line 58
     66  FORWARD:40              shadowed    covered by line 42
     68  FORWARD:42              redundant   covered by line 65
     84  FORWARD:58              shadowed    covered by line 55
     85  FORWARD:59              shadowed    covered by line 35, 53
     86  FORWARD:60              redundant   covered by line 56
    147  FORWARD:4 -> WEB_IN:36  redundant   covered by line 143
    155  FORWARD:4 -> WEB_IN:44  shadowed    covered by line 125, 148

Pairwise warnings
  KIND            FIRST -> SECOND (earlier rule first)
  generalization  line 29 (FORWARD:3) / line 92 (FORWARD:5 -> MGMT:1)
  correlation     line 40 (FORWARD:14) / line 49 (FORWARD:23)
  correlation     line 45 (FORWARD:19) / line 47 (FORWARD:21)
  correlation     line 92 (FORWARD:5 -> MGMT:1) / line 75 (FORWARD:49)

Summary: 6 shadowed, 8 redundant, 3 correlated pairs, 1 generalization
Verified: 2000 sampled cells per chain of a 19,595,520-cell grid match the brute-force oracle; no cell is decided by a shadowed rule
```

`rulefold diff examples/legacy.v4 examples/change-1042.v4` (the change request adds four rules; one of
them, an `ACCEPT tcp dport 3389` above the MGMT drop, is the exposure):

```text
[changed] INPUT: DROP -> ACCEPT
    proto  udp
    dport  161
    sport  any
    src    10.20.8.0/24
    dst    any
    iface  eth1
    state  NEW
    sample udp 10.20.8.1:1024 -> 192.0.2.1:161 NEW in=eth1
[changed] FORWARD: ACCEPT -> DROP
    proto  tcp
    dport  9090
    sport  any
    src    10.20.3.64/26
    dst    10.20.1.250/32
    iface  any
    state  NEW
    sample tcp 10.20.3.65:1024 -> 10.20.1.250:9090 NEW in=eth0
[EXPOSURE] FORWARD: DROP -> ACCEPT
    proto  tcp
    dport  3389
    sport  any
    src    any except 10.20.0.0/16
    dst    10.20.8.0/24
    iface  any
    state  NEW
    sample tcp 203.0.113.9:1024 -> 10.20.8.1:3389 NEW in=eth0
[changed] FORWARD: DROP -> ACCEPT
    proto  tcp
    dport  9443
    sport  any
    src    10.20.2.0/24
    dst    10.20.1.251/32
    iface  any
    state  NEW
    sample tcp 10.20.2.1:1024 -> 10.20.1.251:9443 NEW in=eth0
4 changed regions, 1 exposure
```

## Design decisions

1. **Semantic redundancy instead of pairwise subset checks.** Pairwise checks cannot see a rule hidden by
   the union of two earlier rules. `examples/legacy.v4` plants two such rules and
   `tests/test_anomaly.py` shows `pairwise_shadowed` missing both while the diagram finds them. The cost
   is that every rule needs an effective region, which can be a list of boxes rather than one.
2. **Opaque rules are excluded, not guessed.** A rule with an unsupported match (`-m string`, `-o`,
   `-i eth+`, an unknown target) stays in the file and in compaction output but never enters a diagram.
   An opaque rule that stops matching packets (DROP, ACCEPT) only makes later rules match less, so shadow
   claims stay valid. An opaque `RETURN` is different: its packets carry on after the jump, so every later
   rule in the same user chain is reachable by an unknown set of packets. Those rules are excluded from the
   diagram as well and get no findings. A redundancy claim is withheld when an opaque rule with a different
   action sits below the rule, and `explain` prints a warning when an opaque rule whose modelled match covers
   the packet sits above the reported decider. The price is fewer findings on rulesets that use `-m recent`
   or `-m string` heavily. Opaque rules whose target only logs or marks (`LOG`, `NFLOG`, `ULOG`, `MARK`,
   `CONNMARK`, `TRACE`, `AUDIT`, `CLASSIFY`, `TOS`, `DSCP`, `TTL`) never decide a packet and do not withhold
   redundancy claims; any other unknown target is assumed able to decide.
   Because `-o` is opaque, rules that match an out-interface, which is how most OUTPUT-chain rules are
   written, are not analysed (the example output above shows OUTPUT with no flattened rules).
3. **One shared, hash-consed store.** Equality of two rulesets is a pointer comparison and diff cost
   follows only the parts that differ, since unchanged subgraphs are the same object. The price is that
   interface names must be fixed up front: both rulesets of a diff are compiled with the union of their
   interface names.
4. **An oracle that does not share code with the diagram.** `rulefold.oracle` walks the parsed rules
   (jumps, RETURN) with `Rule.matches`, never touching boxes, flattening or the diagram, so a bug in any of
   them shows up as a disagreement. Exhaustive checking is only possible for small test domains; for the
   legacy file `analyze --verify` samples 2,000 cells per chain.
5. **Exposure means a public source.** Every DROP-to-ACCEPT region is reachable from some source, so
   "reachable from 0.0.0.0/0" is read as: the source set contains an address outside RFC 1918, loopback,
   link-local, shared 100.64.0.0/10 and multicast space. Changes that only open internal traffic are
   reported but do not fail `--fail-on-exposure`.
6. **A seeded generator whose bulk rules are disjoint.** Each bulk rule claims its own destination host
   and port, so every anomaly in the file was planted and recorded in `truth.json`; tests assert the
   analyser returns exactly that set for seed 1042 and for another seed.

## Testing

77 tests, all offline: `GITHUB_ACTIONS=true CI=true COLUMNS=80 pytest -q`. Property tests use Hypothesis
(`derandomize=True`):

- 300 random rulesets of up to 8 rules: the diagram's decision equals the grid oracle on every cell.
- 200 random rulesets: the set of rules flagged shadowed or redundant equals the set whose removal changes
  no grid cell, and covering rules equal the rules that decide the shadowed rule's cells.
- 200 random rulesets: compaction is diagram-equal to its input, equal on every grid cell, and no kept rule
  is removable.
- 150 random pairs: the diff boxes cover exactly the grid cells whose decisions differ.
- 300 random single rules over every field (negated source, destination and interface, protocol,
  source port, destination port or multiport, conntrack state): `Rule.matches` and `Rule.box` agree on a
  random packet.

Fixtures cover the hand-computed anomaly example, the union shadow, `RETURN` and jump-loop semantics,
opaque rules, parse errors with line numbers, and `parse, serialise, parse` on both example files.

## Project layout

```text
src/rulefold/
  intervals.py   interval sets, CIDR conversion
  model.py       fields, schema, packets, box and region algebra
  parse.py       iptables-save parser and serialiser, Rule, ChainLoopError
  flatten.py     user-chain inlining with origin paths
  fdd.py         reduced firewall decision diagram, diff product
  anomaly.py     shadowed, redundant, correlation, generalization
  diff.py        semantic diff and exposure detection
  compact.py     bottom-up removal with equivalence proof
  oracle.py      brute-force evaluator and grid
  render.py      text rendering, packet parsing
  synth.py       seeded generator and change request
  cli.py         typer commands
examples/        legacy.v4, change-1042.v4, truth.json
tests/
```

## License

MIT
