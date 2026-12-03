"""Audit every rule in the pinned Plum-Antibodies Git tree using the installed library."""

import argparse
from collections.abc import Iterable, Iterator
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import yaml

from plum_transducer import ENGINES, convert

INVENTORY = Path(__file__).parent / "fixtures" / "plum-antibodies" / "inventory.yaml"
TARGETS = tuple(name for name, engine in ENGINES.items() if engine.renderer)
OUTCOMES = ("without_warnings", "with_warnings", "no_artifact")


def pinned_rules(
    repository: Path, revision: str, expected_count: int
) -> Iterator[tuple[str, str]]:
    """Read tags/*.yaml from the recorded Git revision and reject an unexpected rule count."""
    git = ["git", "-C", str(repository)]
    tree = subprocess.check_output(
        [*git, "ls-tree", "-z", "--name-only", f"{revision}:tags"]
    )
    names = sorted(
        name for name in tree.decode("utf-8").split("\0") if name.endswith(".yaml")
    )
    if len(names) != expected_count:
        raise ValueError(
            f"Expected {expected_count} upstream rules, found {len(names)}"
        )
    for name in names:
        data = subprocess.check_output(
            [*git, "cat-file", "blob", f"{revision}:tags/{name}"]
        )
        yield name, data.decode("utf-8")


def audit(rules: Iterable[tuple[str, str]], templates: Path | None = None) -> dict:
    """Count each rule once per engine and each warning reason once per rule and engine.

    Record per-rule outcomes for review. Optionally write native templates to a
    scratch directory for validation. Invalid inputs and missing diagnostics fail the audit.
    """
    summaries = {
        engine: {"counts": dict.fromkeys(OUTCOMES, 0), "warning_reasons": {}}
        for engine in TARGETS
    }
    outcomes = {}
    for number, (name, source) in enumerate(rules):
        if name in outcomes:
            raise ValueError(f"Duplicate corpus path {name}")
        try:
            rule = yaml.safe_load(source)
        except yaml.YAMLError as error:
            raise ValueError(f"{name}: {error}") from error
        outcomes[name] = {}
        for engine, summary in summaries.items():
            try:
                result = convert(rule, engine)
            except ValueError as error:
                raise ValueError(f"{name} ({engine}): {error}") from error
            if result.artifact is None:
                if not result.warnings:
                    raise ValueError(f"{name} ({engine}): no artifact or diagnostic")
                status = "no_artifact"
            else:
                status = "with_warnings" if result.warnings else "without_warnings"
                if templates is not None and engine == "nuclei":
                    (templates / f"{number}.yaml").write_text(
                        result.artifact + "\n", encoding="utf-8"
                    )
            outcomes[name][engine] = status
            summary["counts"][status] += 1
            for reason in {warning.reason for warning in result.warnings}:
                counts = summary["warning_reasons"].setdefault(
                    reason, {"with_warnings": 0, "no_artifact": 0}
                )
                counts[status] += 1
    return {
        "rule_count": len(outcomes),
        "targets": summaries,
        "rule_outcomes": outcomes,
    }


def main(argv: list[str] | None = None) -> int:
    """Write deterministic coverage JSON to stdout and return nonzero if verification fails."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "repository", type=Path, help="Local Plum-Antibodies Git repository"
    )
    parser.add_argument(
        "--validate-nuclei",
        action="store_true",
        help="Validate every generated template with the local Nuclei executable",
    )
    args = parser.parse_args(argv)
    pin = yaml.safe_load(INVENTORY.read_bytes())
    try:
        with tempfile.TemporaryDirectory() as work:
            templates = Path(work) if args.validate_nuclei else None
            rules = pinned_rules(
                args.repository, pin["revision"], pin["upstream_rule_count"]
            )
            report = audit(rules, templates)
            if templates is not None:
                subprocess.run(
                    ["nuclei", "-duc", "-ni", "-nc", "-validate", "-t", str(templates)],
                    stdout=sys.stderr,
                    check=True,
                )
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Coverage audit failed: {error}\n")
    json.dump(
        {"upstream_revision": pin["revision"], **report},
        sys.stdout,
        indent=2,
        sort_keys=True,
    )
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
