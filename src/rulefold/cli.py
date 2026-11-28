"""Command line: analyze, diff, compact, explain."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from rulefold.anomaly import SHADOWED, analyze_ruleset
from rulefold.compact import EquivalenceError, compact
from rulefold.diff import diff_rulesets
from rulefold.fdd import evaluate as fdd_evaluate
from rulefold.model import BUILTIN_ORDER
from rulefold.oracle import evaluate as oracle_evaluate
from rulefold.oracle import grid_axes, grid_size, sample_grid
from rulefold.parse import ChainLoopError, ParseError, Ruleset, parse_ruleset
from rulefold.render import analysis_lines, diff_lines, parse_packet

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Analyse iptables first-match rulesets with a firewall decision diagram.",
)

VERIFY_CELLS = 2000


def _console() -> Console:
    return Console(soft_wrap=True, highlight=False, markup=False, emoji=False)


def _fail(message: str, code: int = 2) -> typer.Exit:
    Console(stderr=True, soft_wrap=True, highlight=False, markup=False).print(f"error: {message}")
    return typer.Exit(code)


def _load(path: Path) -> Ruleset:
    try:
        return parse_ruleset(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise _fail(f"cannot read {path}: {exc.strerror}") from None
    except ParseError as exc:
        raise _fail(f"{path}: {exc}") from None


def _notes(console: Console, rs: Ruleset) -> None:
    for issue in rs.issues:
        console.print(f"note: line {issue.line}: {issue.message}")


@app.command()
def analyze(
    rules: Annotated[Path, typer.Argument(help="iptables-save file")],
    verify: Annotated[
        bool, typer.Option("--verify", help="cross-check sampled cells with the oracle")
    ] = False,
) -> None:
    """Find shadowed rules, redundant rules, correlations and generalizations."""
    console = _console()
    rs = _load(rules)
    try:
        analysis = analyze_ruleset(rs)
    except ChainLoopError as exc:
        raise _fail(f"{rules}: {exc}") from None
    if verify:
        schema = next(iter(analysis.compiled.values())).schema
        axes = grid_axes(rs, schema)
        points = sample_grid(axes, VERIFY_CELLS, seed=0)
        shadowed_paths = {
            f.path for c in analysis.chains.values() for f in c.findings if f.kind == SHADOWED
        }
        for chain in BUILTIN_ORDER:
            root = analysis.compiled[chain].root
            for point in points:
                verdict = oracle_evaluate(rs, chain, schema.packet(point))
                if verdict.action != fdd_evaluate(root, point) or verdict.path in shadowed_paths:
                    raise _fail(f"{chain}: diagram disagrees with the oracle at {point}")
    _notes(console, rs)
    for line in analysis_lines(analysis):
        console.print(line)
    if verify:
        console.print(
            f"Verified: {VERIFY_CELLS} sampled cells per chain of a {grid_size(axes):,}-cell grid "
            "match the brute-force oracle; no cell is decided by a shadowed rule"
        )


@app.command()
def diff(
    old: Annotated[Path, typer.Argument(help="current ruleset")],
    new: Annotated[Path, typer.Argument(help="proposed ruleset")],
    fail_on_exposure: Annotated[
        bool,
        typer.Option(
            "--fail-on-exposure", help="exit 1 if DROP/REJECT becomes ACCEPT for public sources"
        ),
    ] = False,
) -> None:
    """List every packet region whose decision differs between two rulesets."""
    console = _console()
    try:
        result = diff_rulesets(_load(old), _load(new))
    except ChainLoopError as exc:
        raise _fail(str(exc)) from None
    for note in result.notes:
        console.print(f"note: {note}")
    if not result.regions:
        console.print("No decision differs: the two rulesets are equivalent.")
        return
    for line in diff_lines(result):
        console.print(line, style="bold red" if line.startswith("[EXPOSURE]") else None)
    console.print(
        f"{len(result.regions)} changed regions, {len(result.exposures)} exposure"
        f"{'' if len(result.exposures) == 1 else 's'}"
    )
    if fail_on_exposure and result.exposures:
        raise typer.Exit(1)


@app.command(name="compact")
def compact_cmd(
    rules: Annotated[Path, typer.Argument(help="iptables-save file")],
    output: Annotated[
        Path, typer.Option("-o", "--output", help="where to write the cleaned ruleset")
    ],
) -> None:
    """Remove shadowed and redundant rules, proving the result decides every packet the same."""
    console = _console()
    rs = _load(rules)
    try:
        result = compact(rs)
    except EquivalenceError as exc:
        raise _fail(f"refusing to write {output}: {exc}", 1) from None
    except ChainLoopError as exc:
        raise _fail(str(exc)) from None
    output.write_text(result.text, encoding="utf-8")
    for rule in sorted(result.removed, key=lambda r: r.line):
        console.print(f"removed line {rule.line}: {rule.text}")
    kept = len(rs.all_rules()) - len(result.removed)
    console.print(
        f"Removed {len(result.removed)} of {len(rs.all_rules())} rules, kept {kept}. "
        f"Equivalence proven: both rulesets reduce to identical diagrams. Wrote {output}"
    )


@app.command()
def explain(
    rules: Annotated[Path, typer.Argument(help="iptables-save file")],
    packet: Annotated[
        str, typer.Option("--packet", help='e.g. "tcp 1.2.3.4:5555 -> 10.0.0.5:22 NEW"')
    ],
    chain: Annotated[str, typer.Option("--chain", help="built-in chain to evaluate")] = "FORWARD",
) -> None:
    """Show which rule decides one packet."""
    console = _console()
    rs = _load(rules)
    if chain not in BUILTIN_ORDER:
        raise _fail(f"unknown chain '{chain}' (use one of {', '.join(BUILTIN_ORDER)})")
    try:
        pkt = parse_packet(packet)
    except ValueError as exc:
        raise _fail(f"bad --packet: {exc}") from None
    try:
        analysis = analyze_ruleset(rs, pairs=False)
    except ChainLoopError as exc:
        raise _fail(f"{rules}: {exc}") from None
    compiled = analysis.compiled[chain]
    verdict = oracle_evaluate(rs, chain, pkt)
    if fdd_evaluate(compiled.root, compiled.schema.point(pkt)) != verdict.action:
        raise _fail("diagram and oracle disagree; please report this ruleset")
    console.print(f"packet   {pkt.describe()}")
    console.print(f"chain    {chain}")
    console.print(f"verdict  {verdict.action}")
    for rule in verdict.unmodelled:
        console.print(
            f"warning: line {rule.line} is an opaque rule ({rule.opaque[0]}) that may match this "
            "packet; the real decision can differ from the verdict above"
        )
    if verdict.rule is None:
        console.print(f"decided by the {chain} chain default policy (no rule matched)")
    else:
        console.print(f"rule     line {verdict.rule.line} ({verdict.path})")
        console.print(f"         {verdict.rule.text}")
