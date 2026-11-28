from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings

from rulefold import compact as compact_module
from rulefold.anomaly import analyze_ruleset
from rulefold.compact import EquivalenceError, compact, equivalent
from rulefold.fdd import compile_ruleset
from rulefold.model import Schema
from rulefold.oracle import grid_axes, iter_grid, oracle_decision
from rulefold.parse import parse_ruleset
from tests.helpers import brute, fw, rulesets

EXAMPLES = Path(__file__).parent.parent / "examples"
PROFILE = settings(
    max_examples=200, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck)
)


@PROFILE
@given(rulesets)
def test_compaction_is_equivalent_and_leaves_no_removable_rule(rs):
    result = compact(rs)
    schema = Schema(rs.interfaces())
    assert result.equivalent and equivalent(rs, result.ruleset)
    for point in iter_grid(grid_axes(rs, schema)):
        assert oracle_decision(rs, "FORWARD", schema, point) == oracle_decision(
            result.ruleset, "FORWARD", schema, point
        )
    assert all(info["needed"] for info in brute(result.ruleset).values())


def test_removal_can_make_an_earlier_redundant_rule_necessary():
    # Rules 1 and 2 are each redundant while the other exists. Removing one bottom-up and
    # re-checking must keep the other.
    rs = parse_ruleset(
        fw("-s 10.1.0.0/16 -j ACCEPT", "-s 10.1.0.0/16 -j ACCEPT", "-s 10.0.0.0/8 -j REJECT")
    )
    assert {f.line for f in analyze_ruleset(rs).chains["FORWARD"].findings} == {5, 6}
    result = compact(rs)
    assert [r.line for r in result.removed] == [6]
    kept = [r.text for r in result.ruleset.all_rules()]
    assert kept == ["-A FORWARD -s 10.1.0.0/16 -j ACCEPT", "-A FORWARD -s 10.0.0.0/8 -j REJECT"]


def test_compacting_the_legacy_ruleset_removes_exactly_the_flagged_rules():
    rs = parse_ruleset((EXAMPLES / "legacy.v4").read_text(encoding="utf-8"))
    result = compact(rs)
    assert len(result.removed) == 14
    assert equivalent(rs, result.ruleset)
    text_rules = [ln for ln in result.text.splitlines() if ln.startswith("-A")]
    assert len(text_rules) == 166
    reparsed = parse_ruleset(result.text)
    assert equivalent(rs, reparsed)
    assert result.text.splitlines()[0] == "*filter" and result.text.endswith("COMMIT\n")


def test_original_rule_text_and_order_are_kept(tmp_path):
    rs = parse_ruleset((EXAMPLES / "legacy.v4").read_text(encoding="utf-8"))
    result = compact(rs)
    original = [
        ln
        for ln in (EXAMPLES / "legacy.v4").read_text(encoding="utf-8").splitlines()
        if ln.startswith("-A")
    ]
    kept = [ln for ln in result.text.splitlines() if ln.startswith("-A")]
    it = iter(original)
    assert all(any(k == o for o in it) for k in kept)  # kept lines form a subsequence


def test_refuses_to_produce_output_when_equivalence_fails(monkeypatch):
    rs = parse_ruleset(fw("-s 10.0.0.0/8 -j ACCEPT", "-s 10.1.0.0/16 -j ACCEPT"))
    monkeypatch.setattr(compact_module, "equivalent", lambda a, b: False)
    with pytest.raises(EquivalenceError):
        compact(rs)


def test_rules_in_shared_user_chains_are_removed_only_if_every_instance_is_redundant():
    text = fw(
        "-s 10.1.0.0/16 -p tcp -j ACCEPT", "-p tcp -j U", "-p udp -j U", extra_decl=":U - [0:0]\n"
    ).replace("COMMIT\n", "-A U -s 10.1.0.0/16 -j ACCEPT\nCOMMIT\n")
    rs = parse_ruleset(text)
    flat = compile_ruleset(rs)["FORWARD"].flat
    assert [f.path for f in flat] == ["FORWARD:1", "FORWARD:2 -> U:1", "FORWARD:3 -> U:1"]
    flagged = {(f.path) for f in analyze_ruleset(rs).chains["FORWARD"].findings}
    assert flagged == {"FORWARD:1", "FORWARD:2 -> U:1"}  # the udp instance is live
    result = compact(rs)
    assert [r.line for r in result.removed] == [6]  # the first rule goes, the user-chain rule stays
    assert any(r.chain == "U" for r in result.ruleset.all_rules())
