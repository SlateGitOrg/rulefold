from hypothesis import HealthCheck, given, settings

from rulefold.fdd import Leaf, Node, Store, compile_ruleset, evaluate
from rulefold.model import Schema
from rulefold.oracle import grid_axes, iter_grid, oracle_decision
from rulefold.parse import parse_ruleset
from tests.helpers import fw, rulesets

PROFILE = settings(
    max_examples=300,
    deadline=None,
    derandomize=True,
    suppress_health_check=list(HealthCheck),
)


@PROFILE
@given(rulesets)
def test_diagram_decisions_equal_the_grid_oracle_on_every_cell(rs):
    schema = Schema(rs.interfaces())
    compiled = compile_ruleset(rs, schema)["FORWARD"]
    for point in iter_grid(grid_axes(rs, schema)):
        assert evaluate(compiled.root, point) == oracle_decision(rs, "FORWARD", schema, point)


def reachable(root):
    seen, stack = set(), [root]
    while stack:
        v = stack.pop()
        if v.uid in seen:
            continue
        seen.add(v.uid)
        if isinstance(v, Node):
            stack.extend(child for _, child in v.edges)
    return seen


def test_equivalent_rulesets_reduce_to_the_same_diagram_object():
    a = parse_ruleset(fw("-s 10.0.0.0/9 -j ACCEPT", "-s 10.128.0.0/9 -j ACCEPT"))
    b = parse_ruleset(fw("-s 10.0.0.0/8 -j ACCEPT", "-s 10.1.0.0/16 -j ACCEPT"))
    c = parse_ruleset(fw("-s 10.0.0.0/8 -j DROP"))
    schema = Schema()
    store = Store(schema)
    ra = compile_ruleset(a, schema, store)["FORWARD"].root
    rb = compile_ruleset(b, schema, store)["FORWARD"].root
    rc = compile_ruleset(c, schema, store)["FORWARD"].root
    assert ra is rb  # same decisions, different rule text
    assert ra is not rc


def test_isomorphic_subgraphs_are_shared():
    # Fifty hosts with the same port policy: the port subdiagram exists once.
    rules = [f"-s 10.0.0.{i}/32 -p tcp --dport 22:80 -j ACCEPT" for i in range(50)]
    root = compile_ruleset(parse_ruleset(fw(*rules)))["FORWARD"].root
    # proto test, dport test, one src test, plus the two decision leaves
    assert len(reachable(root)) == 5


def test_reduction_removes_tests_that_do_not_matter():
    root = compile_ruleset(parse_ruleset(fw("-s 0.0.0.0/0 -j ACCEPT")))["FORWARD"].root
    assert isinstance(root, Leaf) and root.action == "ACCEPT"


def test_field_order_puts_protocol_and_destination_port_first():
    rs = parse_ruleset(fw("-s 10.0.0.0/8 -p tcp --dport 22 -j ACCEPT"))
    root = compile_ruleset(rs)["FORWARD"].root
    assert root.field == 0
    tcp_edge = next(child for iv, child in root.edges if iv.contains(6))
    assert tcp_edge.field == 1
