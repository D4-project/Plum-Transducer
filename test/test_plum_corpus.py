"""Verify the frozen upstream rules, their query vocabulary and five renderer baselines."""

from hashlib import sha1
from pathlib import Path
import shlex
import unittest

import yaml

from plum_transducer import convert
from plum_transducer.query import parse_query
from plum_transducer.rendering import predicates

CORPUS = Path(__file__).parent / "fixtures" / "plum-antibodies"
ENGINES = ("shodan", "censys", "modat", "onyphe", "nuclei")


def _syntax(query):
    """Identify operators outside quoted values, including adjacent terms and groups."""
    lexer = shlex.shlex(query, posix=True, punctuation_chars="()")
    lexer.whitespace_split = True
    lexer.commenters = ""
    found = set()
    previous_ends_term = False
    for token in lexer:
        operator = token.upper()
        if previous_ends_term and operator not in {"AND", "OR", ")"}:
            found.add("implicit AND")
        previous_ends_term = operator not in {"AND", "OR", "NOT", "("}
        if operator in {"AND", "OR", "NOT"}:
            found.add(token)
        if token in {"(", ")"}:
            found.add("parentheses")
    for literal, label in (
        (':"', "double-quoted operand"),
        (":'", "single-quoted operand"),
        ("\\", "backslash"),
    ):
        if literal in query:
            found.add(label)
    return found


def vocabulary(query):
    """Return parsed fields, source selector spellings and syntax used by one real rule."""
    fields, selectors, syntax = set(), set(), _syntax(query)
    for term in predicates(parse_query(query)):
        fields.add(term.field)
        key, _, operand = shlex.split(term.source)[-1].partition(":")
        if term.scope:
            key += ":" + operand.partition(":")[0]
        elif term.field == "http_header":
            key += ":" + term.value.lower()
        if term.negated:
            key = "NOT " + key
        selectors.add(key)
        if term.field == "http_favicon_mmhash":
            syntax.add(
                "negative MMH3" if term.value.startswith("-") else "positive MMH3"
            )
    return fields, selectors, syntax


class FrozenCorpusTests(unittest.TestCase):
    """Detect lost coverage, changed fixture bytes, artifacts and conversion diagnostics."""

    maxDiff = None

    @classmethod
    def setUpClass(cls):
        """Load the inventory captured from the full, pinned upstream tags directory."""
        cls.inventory = yaml.safe_load((CORPUS / "inventory.yaml").read_bytes())

    def test_upstream_blobs(self):
        """Require one unchanged upstream Git blob and one regression baseline per rule."""
        blobs = self.inventory["blobs"]
        for directory in ("tags", "expected"):
            self.assertEqual(
                {p.name for p in (CORPUS / directory).glob("*.yaml")}, set(blobs)
            )
        for name, blob_id in blobs.items():
            with self.subTest(rule=name):
                data = (CORPUS / "tags" / name).read_bytes()
                header = f"blob {len(data)}\0".encode("ascii")
                self.assertEqual(
                    sha1(header + data, usedforsecurity=False).hexdigest(), blob_id
                )

    def test_full_upstream_vocabulary(self):
        """Compare the sample's actual coverage to the independently inventoried corpus."""
        fields, selectors, syntax = set(), set(), set()
        for name in self.inventory["blobs"]:
            rule = yaml.safe_load((CORPUS / "tags" / name).read_bytes())
            rule_fields, rule_selectors, rule_syntax = vocabulary(rule["query"])
            fields.update(rule_fields)
            selectors.update(rule_selectors)
            syntax.update(rule_syntax)
        self.assertEqual(fields, set(self.inventory["fields"]))
        self.assertEqual(selectors, set(self.inventory["selectors"]))
        self.assertEqual(syntax, set(self.inventory["syntax"]))

    def test_conversion_baselines(self):
        """Compare artifacts and predicate-specific warnings, including unusable branches."""
        for name in self.inventory["blobs"]:
            source = (CORPUS / "tags" / name).read_text(encoding="utf-8")
            identity = yaml.safe_load(source)["uuid"]
            expected = yaml.safe_load((CORPUS / "expected" / name).read_bytes())
            self.assertEqual(set(expected), set(ENGINES), name)
            for engine in ENGINES:
                with self.subTest(rule=name, engine=engine):
                    result = convert(source, engine)
                    warnings = {}
                    for warning in result.warnings:
                        self.assertEqual(
                            (warning.rule, warning.target), (identity, engine)
                        )
                        warnings.setdefault(warning.reason, []).append(
                            warning.predicate
                        )
                    artifact = result.artifact
                    if engine == "nuclei" and artifact is not None:
                        artifact = yaml.safe_load(artifact)
                    self.assertEqual(
                        {"artifact": artifact, "warnings": warnings}, expected[engine]
                    )
