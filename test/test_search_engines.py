"""Verify service correlation, escaping, diagnostics and the offline CLI on three dialects."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
import unittest

from plum_transducer import convert
from plum_transducer.cli import main

ENGINES = ("censys", "modat", "onyphe")
FIXTURE = (
    Path(__file__).parent / "fixtures" / "plum-antibodies" / "tags" / "wordpress.yaml"
)


def run_query(target, query):
    """Convert a named in-memory rule with a stable identity."""
    return convert({"uuid": "fixture-id", "query": query}, target)


class CensysTests(unittest.TestCase):
    """Check that the nested objects quantified by a query reflect the source observation."""

    def test_service_endpoint_and_header_correlation(self):
        """One service and endpoint supply both response headers and the required port."""
        query = 'port:443 http_headval:x-a.bg:"A.+" NOT http_headval:x-b:off'
        result = run_query("censys", query)
        self.assertEqual(
            result.artifact,
            r'host.services:(port=443 and endpoints:(http.headers:(key=~"(?i)^x-a$" '
            r'and value=~"(?i)^A\\.\\+") and not http.headers:(key=~"(?i)^x-b$" '
            r'and value=~"(?i)^off$")))',
        )
        self.assertTrue(
            all(
                w.target == "censys" and w.rule == "fixture-id" for w in result.warnings
            )
        )

    def test_mixed_or_paths(self):
        """A host alternative and a port alternative each retain the required favicon."""
        result = run_query(
            "censys", "(ip:192.0.2.1 OR port:443) AND http_favicon_mmhash:-10"
        )
        self.assertEqual(
            result.artifact,
            '(host.ip="192.0.2.1" and host.services.endpoints.http.favicons.hash_shodan=-10)'
            " or (host.services:(port=443 and endpoints.http.favicons.hash_shodan=-10))",
        )

    def test_absence_without_http_evidence(self):
        """A port can satisfy an exclusion even when it has no HTTP response at all."""
        result = run_query("censys", "port:80 NOT http_header:x-debug")
        self.assertEqual(
            result.artifact,
            'host.services:(port=80 and not endpoints.http.headers:(key=~"(?i)^x-debug$"))',
        )
        self.assertTrue(any("absence" in w.reason for w in result.warnings))

    def test_hash_algorithms_and_cookie_boundaries(self):
        """Preserve digest algorithms and keep cookie matching in the name token."""
        digest = "A" * 32
        result = run_query(
            "censys", f"http_favicon_md5:{digest} AND http_cookiename:session"
        )
        self.assertIn(f'http.favicons.hash_md5="{digest.lower()}"', result.artifact)
        self.assertIn(
            'key=~"(?i)^Set-Cookie$" and value=~"(?i)^session="', result.artifact
        )


class ModatTests(unittest.TestCase):
    """Exercise the actual service-level MQL field/operator combinations."""

    def test_groups_and_negative_header(self):
        """Negation excludes the whole matching entry under an explicitly grouped OR."""
        result = run_query(
            "modat", '(port:80 OR port:443) AND NOT http_headval:x-demo.lk:"Acme"'
        )
        self.assertEqual(
            result.artifact,
            '(port=80 or port=443) and not (http.headers: (key = "x-demo" and value ~ "Acme"))',
        )
        self.assertFalse(result.warnings)

    def test_prefix_and_banner(self):
        """An anchored literal prefix is distinct from an approximate banner substring."""
        result = run_query("modat", "http_headval:x-a.bg:v1.2 OR banner.bg:Ready")
        self.assertEqual(
            result.artifact,
            r'http.headers: (key = "x-a" and value =~ "^v1\.2") or banner ~ "Ready"',
        )
        self.assertEqual(
            {w.predicate for w in result.warnings},
            {"http_headval:x-a.bg:v1.2", "banner.bg:Ready"},
        )
        self.assertIn("entitlement", result.warnings[0].reason)

    def test_md5_has_no_favicon_field(self):
        """An MD5 requirement cannot be replaced with a different digest or resource."""
        result = run_query(
            "modat", "http_favicon_md5:" + "f" * 32 + " AND port:443 OR port:80"
        )
        self.assertEqual(result.artifact, "port=80")
        self.assertIn("http_favicon_md5", result.warnings[0].predicate)


class OnypheTests(unittest.TestCase):
    """Verify OQL grouping, category selection and plan-specific operators."""

    def test_group_scope_and_access(self):
        """Each OQL condition group retains its AND/OR meaning and emits access warnings."""
        result = run_query("onyphe", "(port:80 OR port:443) AND http_header:x-example")
        self.assertEqual(
            result.artifact,
            "category:datascan ( ?port:80 ?port:443 ) app.http.header.name:x-example",
        )
        self.assertTrue(any("OQLv2" in w.reason for w in result.warnings))
        result = run_query("onyphe", "port:80 AND http_favicon_mmhash:-5 OR port:443")
        self.assertEqual(
            result.artifact,
            "category:datascan ( ?port:80 ?port:443 ) ( ?app.favicon.imagemmh3:-5 ?port:443 )",
        )

    def test_category_specific_fields_and_negation(self):
        """Use Ctiscan fields throughout a query requiring SHA-256 and a title prefix."""
        digest = "12" * 32
        result = run_query(
            "onyphe",
            f'http_favicon_sha256:{digest} AND NOT http_title.bg:"Example Site"',
        )
        self.assertEqual(
            result.artifact,
            f"category:ctiscan favicon.data.sha256:{digest} "
            '-notwildcard:html.title.raw,"Example Site*"',
        )
        self.assertTrue(any("Ctiscan access" in w.reason for w in result.warnings))
        self.assertTrue(any("entitlement" in w.reason for w in result.warnings))
        result = run_query("onyphe", "port:443 NOT http_header:x-debug")
        self.assertEqual(
            result.artifact, "category:datascan port:443 !app.http.header.name:x-debug"
        )

    def test_unsupported_header_and_negated_or(self):
        """Reject ambiguous key/value correlation and unverified OQL negated alternatives."""
        result = run_query("onyphe", "http_headval:x-demo:yes AND port:80")
        self.assertIsNone(result.artifact)
        self.assertIn("same-entry", result.warnings[0].reason)
        result = run_query("onyphe", "port:80 AND (NOT http_header:x-debug OR port:81)")
        self.assertIsNone(result.artifact)
        self.assertIn("NOT http_header:x-debug", {w.predicate for w in result.warnings})

    def test_fallback_keeps_the_category_consistent(self):
        """Use Datascan when a required header presence prevents a Ctiscan translation."""
        result = run_query("onyphe", "http_header:x-a http_title:demo")
        self.assertEqual(
            result.artifact,
            "category:datascan app.http.header.name:x-a app.http.title:demo",
        )
        self.assertTrue(any("analyzed" in w.reason for w in result.warnings))


class PublicApiTests(unittest.TestCase):
    """Verify equivalent library and CLI artifacts and unsupported-field diagnostics."""

    def test_expansion_limit(self):
        """Report the full affected expression when preserving its grouping is impractical."""
        query = " AND ".join(f"(port:{i} OR port:{i + 10})" for i in range(1, 10))
        result = run_query("censys", query)
        self.assertIsNone(result.artifact)
        self.assertIn("256", result.warnings[0].reason)
        self.assertIn("port:19", result.warnings[0].predicate)

    def test_invalid_cookie_name(self):
        """An equals sign separates the cookie value and cannot form part of a name."""
        for target in ("censys", "modat"):
            result = run_query(target, "http_cookiename.lk:x=y")
            self.assertIsNone(result.artifact)
            self.assertIn("token characters", result.warnings[-1].reason)

    def test_examples(self):
        """The portable port and negative favicon example matches the target reference."""
        expected = (
            "host.services:(port=8443 and endpoints.http.favicons.hash_shodan=-12345)",
            "port=8443 and http.favicon.mmh3=-12345",
            "category:datascan port:8443 app.favicon.imagemmh3:-12345",
        )
        for target, output in zip(ENGINES, expected):
            with self.subTest(target=target):
                result = run_query(target, "port:8443 AND http_favicon_mmhash:-12345")
                self.assertEqual(result.artifact, output)

    def test_invalid_operands(self):
        """Unknown fields and malformed scalar values cannot become query operators."""
        for target in ENGINES:
            for predicate in (
                "future_field:abc",
                "port:-10",
                "http_favicon_mmhash:2147483648",
                "x509_sha256:broken",
            ):
                with self.subTest(target=target, predicate=predicate):
                    result = run_query(target, f"{predicate} OR port:443")
                    self.assertIsNotNone(result.artifact)
                    self.assertEqual(result.warnings[0].predicate, predicate)
                    self.assertNotIn("broken", result.artifact)

    def test_wordpress_from_cli(self):
        """Each installed engine returns the same WordPress detection to both entry points."""
        for target in ENGINES:
            with self.subTest(target=target):
                result = convert(FIXTURE.read_text(encoding="utf-8"), target)
                self.assertIn("530492348", result.artifact)
                stdout, stderr = StringIO(), StringIO()
                with redirect_stdout(stdout), redirect_stderr(stderr):
                    code = main(["-in", str(FIXTURE), "-type", target])
                self.assertEqual((code, stdout.getvalue()), (0, result.artifact + "\n"))
                for w in result.warnings:
                    self.assertIn(w.reason, stderr.getvalue())
