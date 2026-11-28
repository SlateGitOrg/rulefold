import re
from pathlib import Path

from typer.testing import CliRunner

from rulefold.cli import app
from rulefold.parse import parse_ruleset
from tests.helpers import fw

EXAMPLES = Path(__file__).parent.parent / "examples"
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
runner = CliRunner()


def run(*args: str):
    result = runner.invoke(app, list(args))
    text = ANSI.sub("", result.output)
    return result.exit_code, re.sub(r"\s+", " ", text)


def test_analyze_prints_the_anomaly_table_and_summary():
    code, out = run("analyze", str(EXAMPLES / "legacy.v4"))
    assert code == 0
    assert "37 FORWARD:11 shadowed covered by line 34" in out
    assert "85 FORWARD:59 shadowed covered by line 35, 53" in out
    assert "155 FORWARD:4 -> WEB_IN:44 shadowed covered by line 125, 148" in out
    assert "24 INPUT:16 redundant chain policy decides the same" in out
    assert "generalization line 29 (FORWARD:3) / line 92 (FORWARD:5 -> MGMT:1)" in out
    assert "Summary: 6 shadowed, 8 redundant, 3 correlated pairs, 1 generalization" in out


def test_analyze_verify_cross_checks_sampled_cells_with_the_oracle():
    code, out = run("analyze", str(EXAMPLES / "legacy.v4"), "--verify")
    assert code == 0
    assert "Verified: 2000 sampled cells per chain" in out
    assert "no cell is decided by a shadowed rule" in out


def test_diff_lists_regions_and_fail_on_exposure_sets_the_exit_code():
    old, new = str(EXAMPLES / "legacy.v4"), str(EXAMPLES / "change-1042.v4")
    code, out = run("diff", old, new)
    assert code == 0
    assert "[EXPOSURE] FORWARD: DROP -> ACCEPT" in out
    assert "src any except 10.20.0.0/16 dst 10.20.8.0/24" in out
    assert "4 changed regions, 1 exposure" in out
    code, _ = run("diff", old, new, "--fail-on-exposure")
    assert code == 1
    code, out = run("diff", old, old, "--fail-on-exposure")
    assert code == 0 and "equivalent" in out


def test_explain_names_the_deciding_rule_with_line_and_origin_path():
    code, out = run(
        "explain",
        str(EXAMPLES / "legacy.v4"),
        "--packet",
        "tcp 203.0.113.9:51515 -> 10.20.8.15:3389 NEW in=eth0",
    )
    assert code == 0
    assert "verdict DROP" in out and "rule line 92 (FORWARD:5 -> MGMT:1)" in out


def test_explain_falls_back_to_the_chain_policy_when_no_rule_matches():
    code, out = run(
        "explain",
        str(EXAMPLES / "legacy.v4"),
        "--packet",
        "udp 203.0.113.9:1000 -> 10.20.8.15:9999 NEW",
    )
    assert code == 0
    assert "verdict DROP" in out and "chain default policy" in out
    code, out = run(
        "explain",
        str(EXAMPLES / "legacy.v4"),
        "--chain",
        "OUTPUT",
        "--packet",
        "icmp 10.0.0.1 -> 10.0.0.2",
    )
    assert "verdict ACCEPT" in out


def test_compact_writes_a_cleaned_ruleset_and_reports_the_proof(tmp_path):
    target = tmp_path / "clean.v4"
    code, out = run("compact", str(EXAMPLES / "legacy.v4"), "-o", str(target))
    assert code == 0
    assert "Removed 14 of 180 rules, kept 166. Equivalence proven" in out
    assert "removed line 24:" in out
    cleaned = parse_ruleset(target.read_text(encoding="utf-8"))
    assert sum(len(v) for v in cleaned.chains.values()) == 166


def test_errors_carry_file_and_line_and_exit_2(tmp_path):
    bad = tmp_path / "bad.v4"
    bad.write_text(fw("-p icmp --dport 22 -j ACCEPT"), encoding="utf-8")
    code, out = run("analyze", str(bad))
    assert code == 2 and "bad.v4: line 5: port match requires -p tcp or -p udp" in out
    code, out = run("analyze", str(tmp_path / "missing.v4"))
    assert code == 2 and "cannot read" in out
    code, out = run("explain", str(EXAMPLES / "legacy.v4"), "--packet", "tcp nonsense")
    assert code == 2 and "bad --packet" in out


def test_jump_loop_is_reported_as_an_error(tmp_path):
    loop = tmp_path / "loop.v4"
    loop.write_text(
        fw("-j A", extra_decl=":A - [0:0]\n:B - [0:0]\n").replace(
            "COMMIT\n", "-A A -j B\n-A B -j A\nCOMMIT\n"
        ),
        encoding="utf-8",
    )
    code, out = run("analyze", str(loop))
    assert code == 2 and "jump loop: A -> B -> A" in out


def test_opaque_rules_are_listed_as_notes_with_their_line_numbers(tmp_path):
    f = tmp_path / "o.v4"
    f.write_text(
        fw("-p tcp -j ACCEPT", '-p tcp -m string --string "x" --algo bm -j DROP'), encoding="utf-8"
    )
    code, out = run("analyze", str(f))
    assert code == 0
    assert "note: line 6: opaque rule: unsupported match '-m string'" in out


def test_explain_warns_when_an_opaque_rule_may_have_decided_the_packet(tmp_path):
    f = tmp_path / "o.v4"
    f.write_text(
        fw("-p tcp -m string --string x --algo bm -j DROP", "-p tcp -j ACCEPT"), encoding="utf-8"
    )
    code, out = run("explain", str(f), "--packet", "tcp 1.2.3.4:5555 -> 10.0.0.5:22 NEW")
    assert code == 0 and "verdict ACCEPT" in out
    assert "warning: line 5 is an opaque rule (unsupported match '-m string')" in out
    f.write_text(
        fw("-p udp -m string --string x --algo bm -j DROP", "-p tcp -j ACCEPT"), encoding="utf-8"
    )
    code, out = run("explain", str(f), "--packet", "tcp 1.2.3.4:5555 -> 10.0.0.5:22 NEW")
    assert "warning" not in out  # the opaque rule's modelled match excludes this packet


def test_non_ascii_comments_survive_compaction_whatever_the_locale(tmp_path):
    src = tmp_path / "in.v4"
    src.write_text(
        fw('-p tcp --dport 22 -m comment --comment "Ünïcode ✓" -j ACCEPT'), encoding="utf-8"
    )
    out = tmp_path / "out.v4"
    code, _ = run("compact", str(src), "-o", str(out))
    assert code == 0
    assert "Ünïcode ✓" in out.read_text(encoding="utf-8")
