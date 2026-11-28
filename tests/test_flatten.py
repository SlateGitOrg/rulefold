import pytest

from rulefold.flatten import flatten_chain
from rulefold.intervals import ip_to_int
from rulefold.model import Schema
from rulefold.parse import ChainLoopError, parse_ruleset
from tests.helpers import fw

DECL = ":MGMT - [0:0]\n:LEAF - [0:0]\n"


def flat(text: str):
    rs = parse_ruleset(text)
    return rs, flatten_chain(rs, "FORWARD", Schema(rs.interfaces()))


def test_jump_is_inlined_with_origin_path_and_intersected_match():
    text = fw("-d 10.20.8.0/24 -j MGMT", "-j DROP", extra_decl=DECL) + ""
    text = text.replace(
        "COMMIT\n",
        "-A MGMT -p tcp --dport 3389 -j DROP\n-A MGMT -s 10.20.0.0/16 -j ACCEPT\nCOMMIT\n",
    )
    rs, rules = flat(text)
    assert [r.path for r in rules] == ["FORWARD:1 -> MGMT:1", "FORWARD:1 -> MGMT:2", "FORWARD:2"]
    first = rules[0].regions[0]
    assert first[3].iv == (
        (ip_to_int("10.20.8.0"), ip_to_int("10.20.8.255")),
    )  # dst restricted to 10.20.8.0/24 by the jump
    assert first[0].iv == ((6, 6),)  # and proto by the inner rule


def test_return_hides_its_packets_from_the_rest_of_the_user_chain():
    text = fw("-j MGMT", extra_decl=DECL).replace(
        "COMMIT\n",
        "-A MGMT -s 10.0.0.0/8 -j RETURN\n-A MGMT -p tcp -j ACCEPT\nCOMMIT\n",
    )
    _, rules = flat(text)
    assert len(rules) == 1 and rules[0].path == "FORWARD:1 -> MGMT:2"
    src = rules[0].regions
    covered = sum(b[2].count() for b in src)
    assert covered == 2**32 - 2**24  # every source except 10.0.0.0/8


def test_returned_packets_continue_after_the_jump():
    text = fw("-j MGMT", "-p udp -j DROP", extra_decl=DECL).replace(
        "COMMIT\n", "-A MGMT -p udp -j RETURN\n-A MGMT -j ACCEPT\nCOMMIT\n"
    )
    _, rules = flat(text)
    assert [r.path for r in rules] == ["FORWARD:1 -> MGMT:2", "FORWARD:2"]
    assert rules[0].regions[0][0].contains(17) is False  # udp never reaches MGMT:2


def test_rule_that_matches_nothing_through_a_jump_is_dropped():
    text = fw("-s 10.0.0.0/8 -j MGMT", extra_decl=DECL).replace(
        "COMMIT\n", "-A MGMT -s 192.168.0.0/16 -j ACCEPT\nCOMMIT\n"
    )
    assert flat(text)[1] == []


def test_opacity_propagates_through_an_opaque_jump():
    text = fw("-m recent --rcheck -j MGMT", extra_decl=DECL).replace(
        "COMMIT\n", "-A MGMT -p tcp -j ACCEPT\nCOMMIT\n"
    )
    _, rules = flat(text)
    assert [r.opaque for r in rules] == [True]


@pytest.mark.parametrize("cycle", [["MGMT", "LEAF"], ["MGMT"]])
def test_jump_loops_raise_and_name_the_chains(cycle):
    body = {
        "MGMT": "-A MGMT -j LEAF\n-A LEAF -j MGMT\n",
        "LEAF": "",
    }
    text = fw("-p tcp -j MGMT", extra_decl=DECL)
    text = text.replace(
        "COMMIT\n", (body["MGMT"] if len(cycle) == 2 else "-A MGMT -j MGMT\n") + "COMMIT\n"
    )
    with pytest.raises(ChainLoopError) as exc:
        flat(text)
    assert exc.value.chains[0] == exc.value.chains[-1] == "MGMT"
    assert set(exc.value.chains) == set(cycle)


OPAQUE_RETURN = (
    "-A M -p tcp -m string --string x --algo bm -j RETURN\n-A M -p tcp -j DROP\nCOMMIT\n"
)


def test_rules_after_an_opaque_return_never_enter_the_diagram():
    text = fw("-j M", "-p tcp -j ACCEPT", extra_decl=":M - [0:0]\n").replace(
        "COMMIT\n", OPAQUE_RETURN
    )
    _, rules = flat(text)
    assert [(r.path, r.opaque) for r in rules] == [("FORWARD:1 -> M:2", True), ("FORWARD:2", False)]


def test_opaque_return_does_not_make_a_reachable_rule_shadowed():
    from rulefold.anomaly import analyze_ruleset

    text = fw("-j M", "-p tcp -j ACCEPT", extra_decl=":M - [0:0]\n").replace(
        "COMMIT\n", OPAQUE_RETURN
    )
    analysis = analyze_ruleset(parse_ruleset(text), pairs=False)
    assert analysis.chains["FORWARD"].findings == []
