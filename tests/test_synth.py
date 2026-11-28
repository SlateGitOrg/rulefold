import json
from pathlib import Path

from rulefold.synth import change_request, generate

EXAMPLES = Path(__file__).parent.parent / "examples"


def test_committed_examples_are_exactly_what_the_generator_produces():
    gen = generate(1042)
    assert (EXAMPLES / "legacy.v4").read_text(encoding="utf-8") == gen.text
    assert (EXAMPLES / "change-1042.v4").read_text(encoding="utf-8") == change_request(gen.text)
    assert json.loads((EXAMPLES / "truth.json").read_text(encoding="utf-8")) == gen.truth


def test_generator_is_deterministic_and_seed_dependent():
    assert generate(7).text == generate(7).text
    assert generate(7).text != generate(8).text


def test_legacy_ruleset_has_the_documented_shape():
    text = generate(1042).text
    assert sum(1 for ln in text.splitlines() if ln.startswith("-A")) == 180
    for chain in ("WEB_IN", "MGMT", "PARTNERS"):
        assert f":{chain} - [0:0]" in text and f"-j {chain}" in text
    assert "--ctstate ESTABLISHED,RELATED -j ACCEPT" in text
    assert "-m multiport --dports" in text
    assert change_request(text).count("\n") == text.count("\n") + 4


def test_other_seeds_also_plant_exactly_the_recorded_anomalies():
    from rulefold.anomaly import CORRELATION, GENERALIZATION, REDUNDANT, analyze_ruleset
    from rulefold.parse import parse_ruleset

    gen = generate(2024)
    analysis = analyze_ruleset(parse_ruleset(gen.text))
    assert analysis.shadowed() == {d["line"]: tuple(d["by"]) for d in gen.truth["shadowed"]}
    assert analysis.lines(REDUNDANT) == set(gen.truth["redundant"])
    assert analysis.pair_set(CORRELATION) == {tuple(p) for p in gen.truth["correlated"]}
    assert analysis.pair_set(GENERALIZATION) == {tuple(p) for p in gen.truth["generalization"]}
