"""Check a wheel installation with its Python interpreter and CLI entry points.

Run `python -I /path/to/Plum-Transducer/test/installed_package.py` from outside
the checkout, using the interpreter of the environment containing the wheel.
"""

from importlib.metadata import distribution
import os
from pathlib import Path
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import unittest

import plum_transducer
from plum_transducer import convert


class InstalledPackageTests(unittest.TestCase):
    """Compare installed entry points from a directory containing only input rules."""

    def setUp(self):
        """Locate the console scripts and module command in the active environment."""
        self.commands = [(sys.executable, "-I", "-m", "plum_transducer")]
        for name in ("plum-tranducer", "plum-transducer"):
            command = shutil.which(name, path=sysconfig.get_path("scripts"))
            self.assertIsNotNone(command, f"Missing installed command {name}")
            self.commands.append((command,))

    def check_cli(self, source, target, code, stdout, stderr, *flags):
        """Pass the same rule to all entry points and check their exit code and streams."""
        with tempfile.TemporaryDirectory() as work:
            path = Path(work, "rule.yaml")
            path.write_text(source, encoding="utf-8")
            for command in self.commands:
                with self.subTest(
                    command=command, target=target, source=source, flags=flags
                ):
                    result = subprocess.run(
                        [*command, "--input", str(path), "--target", target, *flags],
                        cwd=work,
                        env={**os.environ, "PYTHONPATH": "", "PYTHONNOUSERSITE": "1"},
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=30,
                    )
                    self.assertEqual(
                        (result.returncode, result.stdout, result.stderr),
                        (code, stdout, stderr),
                    )

    def check_conversion(self, name, query, target):
        """Check CLI parity with every structured warning returned by the library."""
        source = f"name: {name}\nquery: {query}\n"
        result = convert(source, target)
        stdout = "" if result.artifact is None else result.artifact + "\n"
        stderr = "".join(
            f"warning: {w.rule!r} ({w.target}) {w.predicate!r}: {w.reason}\n"
            for w in result.warnings
        )
        self.check_cli(source, target, int(result.artifact is None), stdout, stderr)
        return result

    def test_import_from_distribution(self):
        """Verify that the imported module belongs to the installed distribution."""
        installed = distribution("plum-transducer").locate_file(
            "plum_transducer/__init__.py"
        )
        self.assertTrue(installed.samefile(plum_transducer.__file__))

    def test_distribution_license(self):
        """Verify the installed wheel declares BSD 2-Clause and includes its text."""
        package = distribution("plum-transducer")
        self.assertEqual(package.metadata["License-Expression"], "BSD-2-Clause")
        self.assertEqual(package.metadata.get_all("License-File"), ["LICENSE"])
        license_file = next(file for file in package.files if file.name == "LICENSE")
        self.assertIn(
            "BSD 2-Clause License",
            license_file.locate().read_text(encoding="utf-8"),
        )

    def test_five_engines(self):
        """Load all renderers from the wheel and compare their artifacts and diagnostics."""
        for target in ("shodan", "censys", "modat", "onyphe", "nuclei"):
            with self.subTest(target=target):
                result = self.check_conversion(
                    "redmine", "http_favicon_mmhash:603314", target
                )
                self.assertIn("603314", result.artifact)
                if target == "shodan":
                    self.assertEqual(result.artifact, "http.favicon.hash:603314")
                    self.assertEqual(result.warnings, ())

    def test_approximation_and_unsupported_rule(self):
        """Check the documented Caddy and XOOPS examples and quiet-mode behavior."""
        for name, query, artifact in (
            ("caddy", "http_server:caddy", '"Server: caddy"'),
            ("xoops", "http_favicon_md5:9187F6607B402DF8BBC2AEB69A07BBCA", None),
        ):
            result = self.check_conversion(name, query, "shodan")
            self.assertEqual(result.artifact, artifact)
            (warning,) = result.warnings
            self.assertEqual(
                (warning.rule, warning.target, warning.predicate),
                (name, "shodan", query),
            )
            stdout = "" if artifact is None else artifact + "\n"
            self.check_cli(
                f"name: {name}\nquery: {query}\n",
                "shodan",
                int(artifact is None),
                stdout,
                "",
                "--no-warnings",
            )

    def test_invalid_input(self):
        """Malformed input raises ValueError and exits with an error even in quiet mode."""
        for source in ("query: [", "query: 'port:443 AND'"):
            with self.assertRaises(ValueError) as error:
                convert(source, "shodan")
            self.check_cli(
                source, "shodan", 2, "", f"error: {error.exception}\n", "--no-warnings"
            )


if __name__ == "__main__":
    unittest.main()
