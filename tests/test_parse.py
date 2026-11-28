from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from rulefold.intervals import ip_to_int
from rulefold.model import Packet, Schema
from rulefold.parse import ChainLoopError, ParseError, parse_ruleset, serialize_ruleset
from tests.helpers import ADDRS, full_rule_bodies, fw

EXAMPLES = Path(__file__).parent.parent / "examples"


def only(text: str):
    return parse_ruleset(text).chains["FORWARD"][0]


def test_policies_user_chains_and_counters():
    rs = parse_ruleset(
        "# c\n*filter\n:INPUT DROP [0:0]\n:FORWARD ACCEPT [12:34]\n:OUTPUT ACCEPT [0:0]\n"
        ":MGMT - [0:0]\n[5:6] -A FORWARD -j MGMT\n-A MGMT -j DROP\nCOMMIT\n"
    )
    assert rs.policies == {"INPUT": "DROP", "FORWARD": "ACCEPT", "OUTPUT": "ACCEPT"}
    assert rs.user_chains == ("MGMT",)
    assert rs.chains["FORWARD"][0].jump == "MGMT"
    assert rs.chains["MGMT"][0].action == "DROP"


def test_address_matches_with_negation_and_ports():
    r = only(fw("! -s 10.0.0.0/8 -d 192.0.2.0/24 -p tcp --sport 1024: --dport 22:80 -j ACCEPT"))
    assert r.src == (ip_to_int("10.0.0.0"), 8) and r.src_neg
    assert r.dst == (ip_to_int("192.0.2.0"), 24) and not r.dst_neg
    assert r.sports == ((1024, 65535),)
    assert r.dports == ((22, 80),)
    assert not r.is_opaque


def test_multiport_interface_and_conntrack():
    body = "! -i eth0 -p udp -m multiport --dports 53,67:68,53 -m state --state NEW,RELATED"
    r = only(fw(body + " -j DROP"))
    assert r.dports == ((53, 53), (67, 68))
    assert r.ifin == "eth0" and r.ifin_neg
    assert r.ctstates == {"NEW", "RELATED"}
    assert only(fw("-m conntrack ! --ctstate INVALID -j ACCEPT")).ctstates == {
        "NEW",
        "ESTABLISHED",
        "RELATED",
    }


def test_reject_with_and_comment_are_kept_or_ignored():
    rule = '-p tcp -m tcp --dport 22 -m comment --comment "a b -j DROP" -j REJECT'
    r = only(fw(rule + " --reject-with tcp-reset"))
    assert r.action == "REJECT" and r.reject_with == "tcp-reset" and not r.is_opaque


def test_unsupported_match_is_reported_with_its_line_and_marks_the_rule_opaque():
    rs = parse_ruleset(
        fw("-p tcp --dport 22 -j ACCEPT", '-p tcp -m string --string "x" --algo bm -j DROP')
    )
    rule = rs.chains["FORWARD"][1]
    assert rule.is_opaque and rule.action == "DROP"
    assert [(i.line, i.message) for i in rs.issues] == [
        (6, "opaque rule: unsupported match '-m string'")
    ]
    assert rs.opaque_rules() == [rule]


def test_out_interface_wildcards_and_unknown_targets_are_opaque_never_dropped():
    rs = parse_ruleset(fw("-o eth1 -j ACCEPT", "-i eth+ -j ACCEPT", "-p tcp -j LOG --log-prefix x"))
    rules = rs.chains["FORWARD"]
    assert [r.is_opaque for r in rules] == [True, True, True]
    assert rules[2].action == "?"
    assert len(rs.issues) == 3


def test_other_tables_are_ignored_with_a_note():
    rs = parse_ruleset(
        "*nat\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING -j DNAT\nCOMMIT\n" + fw("-j ACCEPT")
    )
    assert len(rs.chains["FORWARD"]) == 1
    assert "table 'nat' is ignored" in rs.issues[0].message


@pytest.mark.parametrize(
    ("text", "line", "fragment"),
    [
        (
            fw("-j NOPE_CHAIN2", chain="FORWARD").replace(
                "-j NOPE_CHAIN2", "-s 999.1.1.1 -j ACCEPT"
            ),
            5,
            "bad address",
        ),
        (fw("-p icmp --dport 22 -j ACCEPT"), 5, "requires -p tcp or -p udp"),
        (fw("-p tcp --dport 70000 -j ACCEPT"), 5, "out of bounds"),
        ("*filter\n:INPUT DROP [0:0]\n-A NOPE -j DROP\nCOMMIT\n", 3, "undeclared chain"),
        ("*filter\n:INPUT BOGUS [0:0]\nCOMMIT\n", 2, "unsupported policy"),
    ],
)
def test_parse_errors_carry_line_numbers(text, line, fragment):
    with pytest.raises(ParseError) as exc:
        parse_ruleset(text)
    assert exc.value.line == line and fragment in str(exc.value)


@pytest.mark.parametrize("name", ["legacy.v4", "change-1042.v4"])
def test_parse_serialise_parse_gives_identical_rules(name):
    first = parse_ruleset((EXAMPLES / name).read_text(encoding="utf-8"))
    second = parse_ruleset(serialize_ruleset(first))
    assert first.chains == second.chains
    assert first.policies == second.policies
    assert sum(len(v) for v in first.chains.values()) == 180 + (4 if "change" in name else 0)


def test_matches_agrees_with_the_box_on_a_packet():
    r = only(fw("! -s 10.0.0.0/8 -p tcp --dport 22 -m conntrack --ctstate NEW -j ACCEPT"))
    schema = Schema()
    inside = Packet(6, ip_to_int("11.0.0.1"), 1, 1000, 22, None, 0)
    outside = Packet(6, ip_to_int("10.0.0.1"), 1, 1000, 22, None, 0)
    assert r.matches(inside) and not r.matches(outside)
    box = r.box(schema)
    assert all(s.contains(v) for s, v in zip(box, schema.point(inside), strict=True))
    assert not box[2].contains(ip_to_int("10.0.0.1"))


def test_chain_loop_error_is_a_value_error_naming_the_chains():
    assert issubclass(ChainLoopError, ValueError)
    assert "A -> B -> A" in str(ChainLoopError(["A", "B", "A"]))


@settings(
    max_examples=300, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck)
)
@given(
    full_rule_bodies,
    st.tuples(
        st.sampled_from([1, 6, 17]),
        st.sampled_from(ADDRS),
        st.sampled_from(ADDRS),
        st.sampled_from([0, 22, 53, 80, 1500, 5000, 65535]),
        st.sampled_from([0, 22, 53, 67, 80, 1500, 5000, 65535]),
        st.sampled_from([None, "eth0", "eth1", "wlan0"]),
        st.integers(0, 3),
    ),
)
def test_matches_agrees_with_the_box_on_every_field(body, fields):
    proto, src, dst, sport, dport, iface, ctstate = fields
    rs = parse_ruleset(fw(body))
    (r,) = rs.chains["FORWARD"]
    schema = Schema([*rs.interfaces(), "eth0", "eth1"])
    packet = Packet(proto, ip_to_int(src), ip_to_int(dst), sport, dport, iface, ctstate)
    box = r.box(schema)
    in_box = box is not None and all(
        s.contains(v) for s, v in zip(box, schema.point(packet), strict=True)
    )
    assert r.matches(packet) == in_box, body
