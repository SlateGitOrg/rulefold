import json
from pathlib import Path

from hypothesis import HealthCheck, given, settings

from rulefold.anomaly import (
    CORRELATION,
    GENERALIZATION,
    REDUNDANT,
    SHADOWED,
    analyze_ruleset,
    pairwise_shadowed,
)
from rulefold.parse import parse_ruleset
from tests.helpers import brute, fw, rulesets

EXAMPLES = Path(__file__).parent.parent / "examples"
PROFILE = settings(
    max_examples=200, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck)
)


def forward(text: str):
    return analyze_ruleset(parse_ruleset(text)).chains["FORWARD"]


def test_hand_fixture_gives_exactly_the_documented_findings():
    text = fw(
        "-s 10.0.0.0/8 -p tcp --dport 22 -j ACCEPT",
        "-p tcp --dport 22 -j DROP",
        "-s 10.1.0.0/16 -p tcp --dport 22 -j DROP",
        "-s 10.2.0.0/16 -p tcp --dport 22 -j ACCEPT",
        "-d 10.9.0.0/16 -p tcp -j ACCEPT",
    )
    chain = forward(text)
    found = {(f.line, f.kind, f.basis, f.covering) for f in chain.findings}
    # file lines are rule number + 4 (header)
    assert found == {(7, SHADOWED, "earlier", (5,)), (8, REDUNDANT, "earlier", (5,))}
    pairs = {(p.kind, p.first_line, p.second_line) for p in chain.pairs}
    assert pairs == {(GENERALIZATION, 5, 6), (CORRELATION, 6, 9)}


def test_union_shadow_is_found_and_the_pairwise_baseline_misses_it():
    text = fw(
        "-s 10.0.0.0/9 -p tcp --dport 443 -j DROP",
        "-s 10.128.0.0/9 -p tcp --dport 443 -j DROP",
        "-s 10.0.0.0/8 -p tcp --dport 443 -j ACCEPT",
    )
    rs = parse_ruleset(text)
    analysis = analyze_ruleset(rs)
    assert analysis.shadowed() == {7: (5, 6)}
    assert pairwise_shadowed(analysis.compiled["FORWARD"].flat) == set()


def test_redundancy_is_semantic_the_rule_below_may_decide_the_same():
    text = fw("-s 10.1.0.0/16 -j ACCEPT", "-s 10.0.0.0/8 -j ACCEPT")
    chain = forward(text)
    assert [(f.line, f.basis, f.covering) for f in chain.findings] == [(5, "below", (6,))]


def test_rule_matching_the_default_policy_is_redundant_by_default():
    chain = forward(fw("-p tcp --dport 23 -j DROP", "-p tcp --dport 22 -j ACCEPT"))
    assert [(f.line, f.basis) for f in chain.findings] == [(5, "default")]


def test_drop_and_reject_are_different_decisions():
    chain = forward(fw("-p tcp --dport 23 -j REJECT"))
    assert chain.findings == []


def test_opaque_rule_below_blocks_a_redundancy_claim_but_not_a_shadow_claim():
    text = fw(
        "-p tcp --dport 23 -j DROP",
        '-p tcp --dport 23 -m string --string "x" --algo bm -j ACCEPT',
    )
    assert forward(text).findings == []  # the DROP may not be redundant: the opaque ACCEPT may fire
    text = fw(
        "-p tcp --dport 23 -j DROP",
        '-p tcp --dport 23 -m string --string "x" --algo bm -j DROP',
    )
    assert [f.line for f in forward(text).findings] == [5]  # same action: still redundant
    text = fw("-p tcp -j ACCEPT", '-p tcp --dport 23 -m string --string "x" --algo bm -j DROP')
    assert forward(text).findings == []  # opaque rules never receive findings
    assert forward(text).opaque_count == 1


def test_a_log_rule_below_does_not_withhold_a_redundancy_claim():
    text = fw("-p tcp --dport 23 -j DROP", "-p tcp -j LOG --log-prefix x", "-p udp -j ACCEPT")
    # the chain policy DROPs port 23 anyway, and LOG never decides a packet
    assert [f.line for f in forward(text).findings] == [5]
    assert forward(text).opaque_count == 1
    # an unknown target that may terminate (TARPIT) still withholds the claim
    text = fw("-p tcp --dport 23 -j ACCEPT", "-p tcp -j TARPIT")
    assert forward(text).findings == []


@PROFILE
@given(rulesets)
def test_findings_equal_brute_force_removability_on_random_rulesets(rs):
    truth = brute(rs)
    analysis = analyze_ruleset(rs, pairs=False).chains["FORWARD"]
    flagged = {f.line: f for f in analysis.findings}
    removable = {line for line, info in truth.items() if not info["needed"]}
    assert set(flagged) == removable
    for line, f in flagged.items():
        info = truth[line]
        if info["first_somewhere"]:
            assert f.basis in ("below", "default")
        else:
            assert f.basis == "earlier"
            assert set(f.covering) == info["firsts"]
            actions = {r.action for r in rs.chains["FORWARD"] if r.line in info["firsts"]}
            own = next(r.action for r in rs.chains["FORWARD"] if r.line == line)
            assert (f.kind == SHADOWED) == bool(actions - {own})


def test_seeded_legacy_ruleset_matches_the_truth_file_exactly():
    truth = json.loads((EXAMPLES / "truth.json").read_text(encoding="utf-8"))
    analysis = analyze_ruleset(parse_ruleset((EXAMPLES / "legacy.v4").read_text(encoding="utf-8")))
    assert analysis.shadowed() == {d["line"]: tuple(d["by"]) for d in truth["shadowed"]}
    assert analysis.lines(REDUNDANT) == set(truth["redundant"])
    assert analysis.pair_set(CORRELATION) == {tuple(p) for p in truth["correlated"]}
    assert analysis.pair_set(GENERALIZATION) == {tuple(p) for p in truth["generalization"]}
    assert len(truth["shadowed"]) == 6 and len(truth["redundant"]) == 8
    union_shadowed = [d for d in truth["shadowed"] if len(d["by"]) == 2]
    assert len(union_shadowed) == 2
    flat = analysis.compiled["FORWARD"].flat
    missed = pairwise_shadowed(flat)
    assert {flat[j].line for j in missed}.isdisjoint({d["line"] for d in union_shadowed})
