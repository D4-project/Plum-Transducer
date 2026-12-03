"""Verify Nuclei templates and replay recorded HTTP responses with the native engine."""

import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import yaml

from plum_transducer import convert

_MD5 = "900150983cd24fb0d6963f7d28e17f72"
_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
_HASH_RULE = f"http_favicon_md5:{_MD5} http_favicon_sha256:{_SHA256} http_favicon_mmhash:-868969266"
_WORDPRESS = (
    Path(__file__).parent / "fixtures" / "plum-antibodies" / "tags" / "wordpress.yaml"
)


def render(query):
    """Translate a named fixture and return its artifact and diagnostics."""
    return convert({"name": "sample", "query": query}, "nuclei")


def document(query):
    """Parse the generated YAML for a representable rule."""
    return yaml.safe_load(render(query).artifact)


class TemplateTests(unittest.TestCase):
    """Exercise evidence selection, Boolean branches and diagnostics for lost semantics."""

    def test_header_cookie_boundaries(self):
        """A substring cannot cross a header line or extend into a cookie value."""
        cases = (
            ("http_header:X-Test", "X-Test: ", "X-Test-Mode: "),
            ("http_header.bg:X-Prod", "X-Product: 1", "Other: X-Product"),
            (
                "http_headval:x-test.lk:Ac.me",
                "X-Test: product AC.ME",
                "X-Test: no\nY: Ac.me",
            ),
            ("http_headval:x-test:Ready", "X-Test: Ready\t\r", "X-Test: Ready-ish"),
            (
                "http_cookiename.lk:session",
                "Set-Cookie: MySESSIONId=1",
                "Set-Cookie: a=session",
            ),
            (
                "http_cookiename.bg:sid",
                "Set-Cookie: SID2=1",
                "Set-Cookie: sid\nOther: a=b",
            ),
        )
        for source, match, miss in cases:
            with self.subTest(source=source):
                (matcher,) = document(source)["http"][0]["matchers"]
                self.assertEqual(matcher["part"], "all_headers")
                self.assertRegex(match, matcher["regex"][0])
                self.assertNotRegex(miss, matcher["regex"][0])

    def test_page_and_icon(self):
        """A mixed conjunction reads the page first and hashes a successful icon response."""
        source = f"http_title.bg:Example http_header:X-Test http_favicon_md5:{_MD5}"
        result = render(source)
        (request,) = yaml.safe_load(result.artifact)["http"]
        self.assertEqual(request["path"], ["{{BaseURL}}", "{{RootURL}}/favicon.ico"])
        self.assertEqual(request["matchers-condition"], "and")
        title, header, icon = request["matchers"]
        self.assertEqual((title["part"], header["part"]), ("body_1", "all_headers_1"))
        self.assertEqual(
            icon["dsl"],
            [f"status_code_2 == 200 && len(body_2) > 0 && md5(body_2) == '{_MD5}'"],
        )
        self.assertTrue(
            any(
                "discovery" in w.reason and w.predicate.endswith(_MD5)
                for w in result.warnings
            )
        )

    def test_tls_fields_and_missing_evidence(self):
        """Keep leaf CNs distinct and require known absence behavior for negation."""
        (request,) = document("x509_subject_cn:Acme x509_issuer_cn.bg:Demo")["ssl"]
        self.assertEqual(request["address"], "{{Host}}:{{Port}}")
        subject, issuer = request["matchers"]
        self.assertEqual((subject["part"], issuer["part"]), ("subject_cn", "issuer_cn"))
        self.assertRegex("ACME", subject["regex"][0])
        self.assertNotRegex("Acme Demo", subject["regex"][0])
        self.assertRegex("Demo CA", issuer["regex"][0])
        result = render("x509_subject_cn:Acme AND NOT x509_issuer_cn:Demo")
        self.assertIsNone(result.artifact)
        self.assertIn("NOT x509_issuer_cn:Demo", {w.predicate for w in result.warnings})

    def test_incomplete_branches(self):
        """Omit unusable conjunctions, retaining independent OR alternatives and warnings."""
        sources = (
            "http_favicon_path.bg:/wp-content/",
            f"http_title:Red NOT http_favicon_md5:{_MD5}",
            "http_header:X-Product x509_subject_cn:Product",
        )
        for source in sources:
            with self.subTest(source=source):
                self.assertIsNone(render(source).artifact)
                partial = render(source + " OR http_header:X-Other")
                (request,) = yaml.safe_load(partial.artifact)["http"]
                self.assertEqual(len(request["matchers"]), 1)
                self.assertIn("X-Other:", request["matchers"][0]["regex"][0])
                self.assertTrue(
                    all(
                        w.rule == "sample" and w.target == "nuclei"
                        for w in partial.warnings
                    )
                )

    def test_grouping(self):
        """Distribute OR while retaining every required matcher in the resulting branches."""
        requests = document(
            "(http_header:X-A OR http_header:X-B) AND NOT http_header:X-C"
        )["http"]
        self.assertEqual(len(requests), 2)
        for req, name in zip(requests, ("X-A", "X-B")):
            self.assertEqual(req["matchers-condition"], "and")
            positive, negative = req["matchers"]
            self.assertIn(name, positive["regex"][0])
            self.assertIn("X-C", negative["regex"][0])
            self.assertTrue(negative["negative"])

    def test_literal_and_metadata(self):
        """Rule data cannot supply a Nuclei placeholder, XPath expression or request path."""
        rule = {
            "name": "{{randstr}}\nhttp:",
            "query": """http_title.lk:"O'Brien {{randstr}} (demo)" """,
        }
        result = convert(rule, "nuclei")
        template = yaml.safe_load(result.artifact)
        self.assertNotIn("{{randstr}}", result.artifact)
        self.assertRegex(template["id"], "^[a-z0-9-]+$")
        self.assertEqual(template["http"][0]["path"], ["{{BaseURL}}"])
        self.assertIn(r"O\x27Brien", template["http"][0]["matchers"][0]["xpath"][0])
        self.assertEqual(result, convert(rule, "nuclei"))


@unittest.skipUnless(shutil.which("nuclei"), "Nuclei CLI is required for native replay")
class NativeTests(unittest.TestCase):
    """Run Nuclei against templates and saved responses without network targets."""

    def nuclei(self, *args):
        """Run the local Nuclei binary and fail the test on a nonzero exit."""
        run = subprocess.run(
            ["nuclei", "-duc", "-ni", "-nc", *map(str, args)],
            text=True,
            capture_output=True,
            check=False,
            timeout=60,
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        return run.stdout

    def test_validate(self):
        """The native validator accepts WordPress, TLS and paired HTTP responses."""
        rules = [
            _WORDPRESS.read_text(encoding="utf-8"),
            {"query": _HASH_RULE},
            {"query": "http_title.bg:Example AND " + _HASH_RULE},
            {"query": "x509_subject_cn:Acme AND x509_issuer_cn.bg:Demo"},
            {"query": "http_server:Example OR x509_issuer_cn:Demo"},
        ]
        with tempfile.TemporaryDirectory() as work:
            for number, rule in enumerate(rules):
                artifact = convert(rule, "nuclei").artifact
                Path(work, f"rule-{number}.yaml").write_text(artifact, encoding="utf-8")
            self.nuclei("-validate", "-t", work)

    def replay(self, template, fixtures):
        """Return the names of saved HTTP responses that Nuclei matched."""
        with tempfile.TemporaryDirectory() as work:
            path = Path(work, "test.yaml")
            path.write_text(yaml.safe_dump(template, sort_keys=False), encoding="utf-8")
            records = Path(work, "responses")
            records.mkdir()
            for name, response in fixtures.items():
                (records / (name + ".txt")).write_bytes(response.encode("utf-8"))
            output = self.nuclei(
                "-t",
                path,
                "-passive",
                "-u",
                records,
                "-jsonl",
                "-silent",
                "-ot",
                "-omit-raw",
            )
            return {
                Path(json.loads(line)["matched-at"]).stem
                for line in output.splitlines()
            }

    def test_page_replay(self):
        """Only the recording with the correct header, HTML title and absent exclusion matches."""
        source = 'http_headval:x-example.bg:Acme/ http_title:"Red Fox" NOT http_header:X-Debug'
        good = "HTTP/1.1 200 OK\r\nX-Example: Acme/App\r\n\r\n<head><title>Red Fox</title></head>"
        fixtures = {
            "hit": good,
            "other-header": good.replace("X-Example", "X-Other"),
            "other-body": good.replace("<title>", "<div>").replace(
                "</title>", "</div>"
            ),
            "excluded": good.replace("X-Example:", "X-Debug: \r\nX-Example:"),
        }
        self.assertEqual(self.replay(document(source), fixtures), {"hit"})

    def test_icon_replay(self):
        """Replay the actual icon matcher set on bytes, an HTTP error and a near miss."""
        template = document(_HASH_RULE)
        request = template["http"][0]
        self.assertEqual(request["path"], ["{{RootURL}}/favicon.ico"])
        # Nuclei's passive adapter accepts BaseURL recordings only.
        request["path"] = ["{{BaseURL}}"]
        good = "HTTP/1.1 200 OK\r\nContent-Type: image/x-icon\r\n\r\nabc"
        fixtures = {
            "hit": good,
            "other": good + "d",
            "empty": good[:-3],
            "error": good.replace("200 OK", "404 Not Found"),
        }
        self.assertEqual(self.replay(template, fixtures), {"hit"})
