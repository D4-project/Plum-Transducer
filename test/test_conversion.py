"""Verify the offline library, the CLI streams and representative Plum predicates."""

import io
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import tempfile
import unittest
from urllib.parse import parse_qs, urlsplit

from plum_transducer import convert
from plum_transducer.cli import main
from plum_transducer.query import Group, Predicate, parse_query

FIXTURE = Path(__file__).parent / "fixtures" / "toto.yaml"
WORDPRESS = FIXTURE.parent / "plum-antibodies" / "tags" / "wordpress.yaml"


class ShodanTests(unittest.TestCase):
    """Cover syntax, scoped approximations, unreachable branches and caller diagnostics."""

    def test_numeric_and_scope(self):
        """Signed integers, same-field OR and bounded exclusions retain exact filters."""
        for source, expected in (
            ("port:443 http_favicon_mmhash:-12", "port:443 http.favicon.hash:-12"),
            ("(port:80 OR port:443) AND NOT port:81", "port:80,443 -port:81"),
            ("net:192.0.2.0/24 port.nt:22", "net:192.0.2.0/24 -port:22"),
            ("ip:2001:db8::1", "ip:2001:db8::1"),
        ):
            with self.subTest(source=source):
                result = convert({"query": source})
                self.assertEqual((result.artifact, result.warnings), (expected, ()))

    def test_groups_and_precedence(self):
        """An AND alternative stays grouped when the Shodan OR operator binds first."""
        result = convert({"query": "port:81 AND http_favicon_mmhash:1 OR port:443"})
        self.assertEqual(result.artifact, "(port:81 http.favicon.hash:1) OR port:443")
        self.assertIn("plan", result.warnings[0].reason)
        self.assertIn("http_favicon_mmhash:1", result.warnings[0].predicate)

    def test_text_evidence(self):
        """Text comparisons keep their source predicate and always surface the approximation."""
        for source, expected in (
            ('http_title.begin:"Site (Preview)"', 'http.title:"Site (Preview)"'),
            ('banner.like:"Example  Product"', '"Example  Product"'),
            ("http_headval:x-app.id.lk:Acme", '"x-app.id: Acme"'),
            ("http_header:X-Example", '"X-Example:"'),
            ("http_cookiename:session", '"Set-Cookie: session="'),
            ('x509_issuer_cn:"Project CA"', 'ssl.cert.issuer.cn:"Project CA"'),
        ):
            with self.subTest(source=source):
                result = convert({"query": source, "uuid": "fixture-id"})
                self.assertEqual(result.artifact, expected)
                (warning,) = result.warnings
                self.assertEqual(
                    (warning.rule, warning.target, warning.predicate),
                    ("fixture-id", "shodan", source),
                )

    def test_unsupported_branches(self):
        """Keep usable OR branches and exclude conjunctions with missing requirements."""
        digest = "http_favicon_md5:76af9e63e845ed38cc673928811e9f15"
        result = convert({"query": f"port:81 AND {digest} OR port:443"})
        self.assertEqual(result.artifact, "port:443")
        self.assertEqual(result.warnings[0].predicate, digest)
        result = convert({"query": f"{digest} AND x509_subject:Example"})
        self.assertIsNone(result.artifact)
        self.assertEqual(len(result.warnings), 2)

    def test_scoped_nse_and_header_modifiers(self):
        """The parser binds the modifier to the scoped value and records negated presence."""
        expr = parse_query('nse.body:sample.lk:"a:b" NOT http_header:X-Test')
        self.assertIsInstance(expr, Group)
        first, second = expr.children
        self.assertIsInstance(first, Predicate)
        self.assertEqual(
            (first.field, first.scope, first.modifier, first.value),
            ("nse.body", "sample", "contains", "a:b"),
        )
        self.assertTrue(second.negated)

    def test_absent_header_exclusion(self):
        """A missing excluded header passes Plum, so an unverified exclusion must warn."""
        result = convert({"query": "(port:80 OR port:443) AND NOT http_header:X-Debug"})
        self.assertIsNone(result.artifact)
        self.assertEqual(result.warnings[0].predicate, "NOT http_header:X-Debug")

    def test_rule_version_is_metadata(self):
        """A newly written rule with a later timestamp converts using the same API."""
        rule = {"version": "20270101T000000Z", "query": "http_favicon_mmhash:-12"}
        self.assertEqual(convert(rule).artifact, "http.favicon.hash:-12")

    def test_unsupported_literals(self):
        """Unsafe filter literals and invalid numerics cannot create extra search filters."""
        for source in (
            "http_title:'a\" OR port:80'",
            "http_title:'a,b'",
            "port:99999",
            "http_favicon_mmhash:2147483648",
            "port.bg:80",
        ):
            with self.subTest(source=source):
                result = convert({"query": source})
                self.assertIsNone(result.artifact)
                self.assertTrue(result.warnings)

    def test_malformed_input(self):
        """Malformed YAML, invalid operands and unbounded alternatives fail explicitly."""
        for rule in (
            "[",
            "[]",
            "query: 12",
            "!!python/object:unknown {}",
            *(
                {"query": source}
                for source in (
                    "",
                    "port:80 AND",
                    "NOT port:1",
                    "port:1 OR NOT port:2",
                    "http_title:'bad",
                    "(port:80",
                    "((port:80))",
                    "port:1)",
                    "http_headval:name",
                    "http_title:phpinfo()",
                    "port:80 AND NOT (port:20)",
                )
            ),
        ):
            with self.subTest(rule=rule), self.assertRaises(ValueError):
                convert(rule)


class CliTests(unittest.TestCase):
    """Verify that stdout can be copied or piped directly into another application."""

    @staticmethod
    def invoke(*args):
        """Run the CLI with the supplied arguments and capture both streams and status."""
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            try:
                status = main([str(arg) for arg in args])
            except SystemExit as error:
                status = error.code
        return status, output.getvalue(), errors.getvalue()

    def test_copyable_fixture(self):
        """The documented command emits exactly one native Shodan query line."""
        for source_flag, target_flag in (
            ("--input", "--target"),
            ("-i", "-t"),
            ("-in", "-type"),
        ):
            with self.subTest(source_flag=source_flag, target_flag=target_flag):
                self.assertEqual(
                    self.invoke(source_flag, FIXTURE, target_flag, "shodan"),
                    (0, "http.favicon.hash:-1255347784\n", ""),
                )

    def test_engine_list(self):
        """Listing requires no input and gives each engine its URL and availability."""
        status, stdout, stderr = self.invoke("--list-targets")
        self.assertEqual((status, stderr), (0, ""))
        self.assertEqual(self.invoke("-typelist"), (status, stdout, stderr))
        self.assertEqual(
            [line.split() for line in stdout.splitlines()],
            [
                ["shodan", "available", "https://www.shodan.io/"],
                ["censys", "available", "https://platform.censys.io/"],
                ["modat", "available", "https://magnify.modat.io/"],
                ["onyphe", "available", "https://search.onyphe.io/"],
                ["nuclei", "available", "https://github.com/projectdiscovery/nuclei"],
            ],
        )

    def test_nuclei_template_output(self):
        """The CLI prints just the YAML, with the same diagnostics as the library."""
        expected = convert(WORDPRESS.read_text(encoding="utf-8"), "nuclei")
        flags = ["-in", WORDPRESS, "-type", "nuclei"]
        status, output, errors = self.invoke(*flags)
        self.assertEqual((status, output), (0, expected.artifact + "\n"))
        for warning in expected.warnings:
            self.assertIn(warning.reason, errors)
        self.assertEqual(self.invoke(*flags, "-nowarn"), (0, output, ""))
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "unresolved.yaml"
            path.write_text("query: http_favicon_path.bg:/custom/\n", encoding="utf-8")
            status, output, errors = self.invoke("-in", path, "-type", "nuclei")
            self.assertEqual((status, output), (1, ""))
            self.assertIn("http_favicon_path", errors)

    def test_wordpress_help_example(self):
        """Both help transcripts match the CLI output for the WordPress predicates."""
        status, help_text, errors = self.invoke("-h")
        self.assertEqual((status, errors), (0, ""))
        command = "--input ../Plum-Antibodies/tags/wordpress.yaml"
        for flags in (
            ["--target", "shodan", "--no-warnings"],
            ["--target", "modat", "--link", "--no-warnings"],
        ):
            with self.subTest(flags=flags):
                status, stdout, errors = self.invoke("--input", WORDPRESS, *flags)
                self.assertEqual((status, errors), (0, ""))
                self.assertTrue(stdout.strip())
                self.assertIn(
                    " ".join([command, *flags]) + "\n" + stdout.rstrip("\n"), help_text
                )

    def test_modat_wordpress_link(self):
        """Both flag spellings encode all WordPress evidence and retain the same diagnostics."""
        args = ["-in", WORDPRESS, "-type", "modat"]
        status, query, errors = self.invoke(*args)
        self.assertEqual(status, 0)
        self.assertTrue(errors.startswith("warning:"))
        for flag in ("-link", "--link"):
            status, url, link_errors = self.invoke(*args, flag)
            self.assertEqual((status, link_errors), (0, errors))
            self.assertTrue(
                url.startswith(
                    "https://magnify.modat.io/search?query=http.headers%3A+%28"
                )
            )
            self.assertTrue(url.endswith("&page=1&page_size=10&level=hosts\n"))
            self.assertEqual(url.count("value+%3D%7E+%22%5Ewordpress%22"), 2)
            self.assertEqual(
                parse_qs(urlsplit(url.strip()).query),
                {
                    "query": [query.strip()],
                    "page": ["1"],
                    "page_size": ["10"],
                    "level": ["hosts"],
                },
            )
            self.assertEqual(self.invoke(*args, flag, "-nowarn"), (0, url, ""))

    def test_modat_link_scope_and_unusable_rule(self):
        """Host links flag surviving conjunctions, encode literals once and omit empty results."""
        rule = {"query": 'port:443 AND http_headval:x-note:"C++ & Café #1"'}
        raw = convert(rule, "modat")
        linked = convert(rule, "modat", link=True)
        self.assertFalse(raw.warnings)
        self.assertEqual(
            parse_qs(urlsplit(linked.artifact).query)["query"], [raw.artifact]
        )
        self.assertEqual(
            {w.predicate for w in linked.warnings},
            {"port:443", 'http_headval:x-note:"C++ & Café #1"'},
        )
        self.assertTrue(all("host" in w.reason for w in linked.warnings))
        unusable = {"query": "http_favicon_path:/logo.ico"}
        self.assertEqual(
            convert(unusable, "modat", link=True), convert(unusable, "modat")
        )

    def test_shodan_search_url(self):
        """The link matches Shodan's encoding and carries warnings separately."""
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "nginx.yaml"
            path.write_text(
                "query: 'http_server.bg:nginx OR http_title.bg:\"welcome to nginx!\"'\n",
                encoding="utf-8",
            )
            args = ["-in", path, "-type", "shodan"]
            status, url, errors = self.invoke(*args, "--link")
            self.assertEqual(status, 0)
            self.assertTrue(errors.startswith("warning:"))
            self.assertEqual(
                url,
                "https://www.shodan.io/search?query=%22Server%3A+nginx%22"
                "+OR+http.title%3A%22welcome+to+nginx%21%22\n",
            )
            self.assertEqual(self.invoke(*args, "--link", "-nowarn"), (0, url, ""))
            path.write_text(
                "query: 'http_title.lk:\"C++ & Café #1\"'\n", encoding="utf-8"
            )
            _, raw, _ = self.invoke(*args)
            _, url, _ = self.invoke(*args, "--link")
            self.assertEqual(
                parse_qs(urlsplit(url.strip()).query), {"query": [raw.strip()]}
            )

    def test_option_errors(self):
        """Invalid modes and the retired selector exit with an error on stderr."""
        for args in (
            [],
            ["-type", "shodan"],
            ["-in", FIXTURE, "-outtype", "shodan"],
            ["-typelist", "-type", "shodan"],
            ["-in", FIXTURE, "-type", "nuclei", "-link"],
            ["-typelist", "--link"],
            ["--list-targets", "--input", FIXTURE],
            ["-in", FIXTURE, "-type", "censys", "-link"],
            ["-in", FIXTURE, "-type", "onyphe", "--link"],
        ):
            with self.subTest(args=args):
                status, stdout, stderr = self.invoke(*args)
                self.assertEqual((status, stdout), (2, ""))
                self.assertIn("error:", stderr)

    def test_warning_and_error_streams(self):
        """Warnings stay on stderr for approximations, omitted branches and empty output."""
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "rule.yaml"
            for source, code, output in (
                ("http_title.bg:Example", 0, 'http.title:"Example"\n'),
                ("http_favicon_path:/logo.ico OR port:80", 0, "port:80\n"),
                ("http_favicon_path:/logo.ico", 1, ""),
                ("NOT port:443", 2, ""),
            ):
                path.write_text(f"query: '{source}'\n", encoding="utf-8")
                with self.subTest(source=source):
                    args = ["-in", path, "-type", "shodan"]
                    status, stdout, stderr = self.invoke(*args)
                    self.assertEqual((status, stdout), (code, output))
                    self.assertTrue(
                        stderr.startswith("error:" if code == 2 else "warning:")
                    )
                    quiet = self.invoke(*args, "-nowarn")
                    self.assertEqual(quiet, (code, output, stderr if code == 2 else ""))
                    if code == 1:
                        self.assertEqual(
                            self.invoke(*args, "-nowarn", "--link"), (1, "", "")
                        )
            missing = self.invoke(
                "-in", path.parent / "missing.yaml", "-type", "shodan", "-nowarn"
            )
            self.assertEqual(missing[:2], (2, ""))
            self.assertIn("error:", missing[2])
