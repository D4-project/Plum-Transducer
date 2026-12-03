"""Verify that the full-corpus audit pins its inputs and reports conversion outcomes."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml

from corpus_coverage import INVENTORY, audit, pinned_rules


class CoverageTests(unittest.TestCase):
    """Check counting, traceability and failures independently of the external corpus."""

    def test_inventory_matches_published_report(self):
        """Check that the audit can load its pin in both a checkout and an unpacked sdist."""
        report_path = (
            Path(__file__).resolve().parents[1]
            / "documentation"
            / "corpus-coverage.json"
        )
        report = json.loads(report_path.read_bytes())
        pin = yaml.safe_load(INVENTORY.read_bytes())
        self.assertEqual(pin["revision"], report["upstream_revision"])
        self.assertEqual(pin["upstream_rule_count"], report["rule_count"])

    def test_outcomes_and_reasons(self):
        """Count repeated reasons once per rule while preserving each engine's denominator."""
        inputs = [
            ("exact.yaml", "query: http_favicon_mmhash:603314"),
            ("partial.yaml", "query: http_title.bg:one OR http_title.bg:two"),
            ("missing.yaml", "query: unrecognized_field:sample"),
        ]
        with tempfile.TemporaryDirectory() as work:
            result = audit(inputs, Path(work))
            artifacts = [
                yaml.safe_load(p.read_bytes()) for p in Path(work).glob("*.yaml")
            ]
        self.assertEqual(len(artifacts), 2)
        self.assertTrue(
            all(template["info"]["severity"] == "info" for template in artifacts)
        )
        self.assertEqual(result["rule_count"], 3)
        self.assertEqual(
            set(result["targets"]), {"shodan", "modat", "onyphe", "censys", "nuclei"}
        )
        for summary in result["targets"].values():
            self.assertEqual(sum(summary["counts"].values()), 3)
        shodan = result["targets"]["shodan"]
        self.assertEqual(
            shodan["counts"],
            {"without_warnings": 1, "with_warnings": 1, "no_artifact": 1},
        )
        self.assertEqual(
            result["rule_outcomes"]["missing.yaml"]["shodan"], "no_artifact"
        )
        phrase_reason = next(
            reason for reason in shodan["warning_reasons"] if "as a phrase" in reason
        )
        self.assertEqual(
            shodan["warning_reasons"][phrase_reason],
            {"with_warnings": 1, "no_artifact": 0},
        )

    def test_incomplete_audits_fail(self):
        """A malformed rule or repeated path cannot contribute a misleading outcome."""
        for inputs in (
            [("bad.yaml", "query: [")],
            [("bad.yaml", "query: port:443 AND")],
            [("bad.yaml", "query: port:443")] * 2,
        ):
            with (
                self.subTest(inputs=inputs),
                self.assertRaisesRegex(ValueError, "bad.yaml"),
            ):
                audit(inputs)

    def test_read_pinned_git_tree(self):
        """Read frozen Git objects even when local rules have been removed or added."""
        with tempfile.TemporaryDirectory() as work:
            repo = Path(work)
            git = ["git", "-C", work]
            subprocess.run([*git, "init", "--quiet"], check=True)
            tags = repo / "tags"
            tags.mkdir()
            name = "rule with spaces.yaml"
            source = "query: port:8443\n"
            (tags / name).write_text(source, encoding="utf-8")
            subprocess.run([*git, "add", "tags"], check=True)
            pin = subprocess.check_output([*git, "write-tree"], text=True).strip()
            (tags / name).unlink()
            (tags / "extra.yaml").write_text("query: port:80", encoding="utf-8")
            self.assertEqual(list(pinned_rules(repo, pin, 1)), [(name, source)])
            with self.assertRaisesRegex(
                ValueError, "Expected 2 upstream rules, found 1"
            ):
                list(pinned_rules(repo, pin, 2))
