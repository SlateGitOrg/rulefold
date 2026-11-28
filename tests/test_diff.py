import json
from pathlib import Path

from hypothesis import HealthCheck, given, settings

from rulefold.diff import diff_rulesets
from rulefold.fdd import evaluate
from rulefold.intervals import IntervalSet, parse_cidr
from rulefold.model import CTSTATE, DPORT, DST, IFACE, SRC, Schema
from rulefold.oracle import grid_axes, iter_grid, oracle_decision
from rulefold.parse import parse_ruleset
from rulefold.render import describe_box
from tests.helpers import fw, rulesets

EXAMPLES = Path(__file__).parent.parent / "examples"


def cidr_set(text: str) -> IntervalSet:
    addr, plen = parse_cidr(text)
    return IntervalSet.span(addr, addr + (1 << (32 - plen)) - 1)


def load(name: str):
    return parse_ruleset((EXAMPLES / name).read_text(encoding="utf-8"))


def test_change_request_reports_the_rdp_exposure_and_the_three_intended_changes_only():
    truth = json.loads((EXAMPLES / "truth.json").read_text(encoding="utf-8"))["change_1042"][
        "regions"
    ]
    result = diff_rulesets(load("legacy.v4"), load("change-1042.v4"))
    assert len(result.regions) == len(truth) == 4
    for want in truth:
        (region,) = [
            r
            for r in result.regions
            if r.chain == want["chain"]
            and r.old == want["old"]
            and r.new == want["new"]
            and r.box[DPORT] == IntervalSet.of((p, p) for p in want["dport"])
        ]
        box = region.box
        assert region.exposure == want["exposure"], want["name"]
        assert box[CTSTATE].count() == len(want["ctstate"]) == 1
        assert describe_box(box, result.schema).ctstate == want["ctstate"]
        if "src" in want:
            assert box[SRC] == cidr_set(want["src"])
        else:
            assert box[SRC] == Schema().domains[SRC] - cidr_set(want["src_not"])
        assert box[DST] == (cidr_set(want["dst"]) if "dst" in want else Schema().domains[DST])
        if "iface" in want:
            assert describe_box(box, result.schema).iface == want["iface"]
        assert describe_box(box, result.schema).proto == want["proto"]


def test_every_region_sample_is_inside_its_box_and_has_the_stated_verdicts():
    from rulefold.fdd import compile_ruleset

    old, new = load("legacy.v4"), load("change-1042.v4")
    result = diff_rulesets(old, new)
    schema = result.schema
    a = compile_ruleset(old, schema)
    for r in result.regions:
        point = schema.point(r.sample)
        assert all(s.contains(v) for s, v in zip(r.box, point, strict=True))
        assert evaluate(a[r.chain].root, point) == oracle_decision(old, r.chain, schema, point)
        assert oracle_decision(old, r.chain, schema, point) == r.old
        assert oracle_decision(new, r.chain, schema, point) == r.new


def test_only_the_rdp_region_is_an_exposure():
    result = diff_rulesets(load("legacy.v4"), load("change-1042.v4"))
    assert [(r.chain, r.box[DPORT].iv) for r in result.exposures] == [("FORWARD", ((3389, 3389),))]


def test_identical_rulesets_have_an_empty_diff():
    rs = load("legacy.v4")
    assert diff_rulesets(rs, rs).regions == []


def test_swapping_two_non_overlapping_adjacent_rules_changes_nothing():
    a = parse_ruleset(fw("-s 10.0.0.0/8 -j ACCEPT", "-s 192.168.0.0/16 -j DROP", "-j ACCEPT"))
    b = parse_ruleset(fw("-s 192.168.0.0/16 -j DROP", "-s 10.0.0.0/8 -j ACCEPT", "-j ACCEPT"))
    assert diff_rulesets(a, b).regions == []


def test_swapping_two_overlapping_rules_with_different_actions_changes_the_decision():
    a = parse_ruleset(fw("-s 10.0.0.0/8 -j ACCEPT", "-s 10.1.0.0/16 -j DROP"))
    b = parse_ruleset(fw("-s 10.1.0.0/16 -j DROP", "-s 10.0.0.0/8 -j ACCEPT"))
    (region,) = diff_rulesets(a, b).regions
    assert (region.old, region.new) == ("ACCEPT", "DROP")
    assert region.box[SRC] == cidr_set("10.1.0.0/16")


def test_interface_regions_name_interfaces_and_other():
    a = parse_ruleset(fw("-i eth0 -j ACCEPT"))
    b = parse_ruleset(fw("-i eth1 -j ACCEPT"))
    result = diff_rulesets(a, b)
    assert {tuple(describe_box(r.box, result.schema).iface) for r in result.regions} == {
        ("eth0",),
        ("eth1",),
    }
    assert all(r.box[IFACE].count() == 1 for r in result.regions)


def test_policy_change_is_a_diff_and_private_sources_are_not_exposures():
    a = parse_ruleset(fw("-s 10.0.0.0/8 -j DROP", policy="DROP"))
    b = parse_ruleset(fw("-s 10.0.0.0/8 -j ACCEPT", policy="DROP"))
    (region,) = diff_rulesets(a, b).regions
    assert (region.old, region.new, region.exposure) == ("DROP", "ACCEPT", False)
    c = parse_ruleset(fw("-s 8.8.0.0/16 -j ACCEPT", policy="DROP"))
    d = parse_ruleset(fw("-j DROP", policy="DROP"))
    assert diff_rulesets(d, c).exposures[0].box[SRC] == cidr_set("8.8.0.0/16")


@settings(
    max_examples=150, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck)
)
@given(rulesets, rulesets)
def test_diff_boxes_cover_exactly_the_cells_where_the_decisions_differ(old, new):
    result = diff_rulesets(old, new)
    schema = result.schema
    axes = grid_axes(old, schema)
    merged = [sorted(set(x) | set(y)) for x, y in zip(axes, grid_axes(new, schema), strict=True)]
    for point in iter_grid(merged):
        was = oracle_decision(old, "FORWARD", schema, point)
        now = oracle_decision(new, "FORWARD", schema, point)
        hits = [
            r
            for r in result.regions
            if r.chain == "FORWARD"
            and all(s.contains(v) for s, v in zip(r.box, point, strict=True))
        ]
        if was == now:
            assert hits == []
        else:
            assert [(r.old, r.new) for r in hits] == [(was, now)]
