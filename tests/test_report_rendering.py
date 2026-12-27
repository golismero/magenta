"""End-to-end regression tests for report rendering and the Obsidian export.

The inputs are chosen so that only parsers without third-party dependencies run.
"""

import json
import os
import tempfile
import unittest

from libmagenta.engine import MagentaReporter

MAGENTA_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("MAGENTA_HOME", MAGENTA_ROOT)

# Produces a single finding with severity "none", that is, a note.
WAFW00F_JSON = json.dumps(
    [
        {
            "url": "http://waf.example",
            "detected": True,
            "firewall": "ExampleWAF",
            "manufacturer": "ExampleCorp",
        }
    ]
)

# Produces a single finding with severity "critical", that is, an issue.
TESTSSL_CSV = (
    '"id","fqdn/ip","port","severity","finding","cve","cwe"\n'
    '"heartbleed","tls.example/192.0.2.1","443","CRITICAL","VULNERABLE",'
    '"CVE-2014-0160","CWE-119"\n'
)


def _generate(directory, files):
    scans = os.path.join(directory, "scans")
    os.makedirs(scans)
    for name, content in files.items():
        with open(os.path.join(scans, name), "w", encoding="utf-8") as fd:
            fd.write(content)
    reporter = MagentaReporter()
    reporter.set_language("en")
    # Use "halt" so a parser failure can't pass for an empty report.
    return reporter, reporter.process_files(scans, on_error="halt")


class TestNotes(unittest.TestCase):
    def test_severity_none_finding_is_rendered_as_note(self):
        # Used to crash with "too many values to unpack" when collecting the
        # tool names from the notes.
        with tempfile.TemporaryDirectory() as tmp:
            _, result = _generate(tmp, {"wafw00f.json": WAFW00F_JSON})
            self.assertEqual(result["metadata"]["severity_count"]["notes"], 1)
            self.assertEqual(len(result["sections"]["notes"]), 1)
            self.assertIn("### Web Application Firewall Detected", result["report"])
            # Markdown special characters are escaped in the report.
            self.assertIn(r"http://waf\.example", result["report"])
            # The tool must be listed even if it only produced notes.
            tools = [tool["name"] for tool in result["metadata"]["tools"]]
            self.assertEqual(len(tools), 1)
            self.assertIn("wafw00f", tools[0].lower())


class TestObsidianExport(unittest.TestCase):
    def test_export_without_chart(self):
        # Reports with a single issue have no chart. Used to crash with KeyError.
        with tempfile.TemporaryDirectory() as tmp:
            reporter, result = _generate(tmp, {"testssl.csv": TESTSSL_CSV})
            self.assertNotIn("chart", result["metadata"])
            vault = os.path.join(tmp, "vault")
            reporter.export_as_obsidian(result, vault)
            with open(os.path.join(vault, ".magenta", "metadata.json")) as fd:
                self.assertEqual(json.load(fd)["severity_count"]["issues"], 1)
            with open(os.path.join(vault, ".magenta", "issues.json")) as fd:
                self.assertEqual(len(json.load(fd)), 1)

    def test_export_with_chart_and_notes(self):
        # The chart is left out of the debug metadata, but exporting must not
        # remove it from the report itself.
        with tempfile.TemporaryDirectory() as tmp:
            reporter, result = _generate(
                tmp, {"testssl.csv": TESTSSL_CSV, "wafw00f.json": WAFW00F_JSON}
            )
            result["metadata"]["chart"] = "ZmFrZQ=="
            vault = os.path.join(tmp, "vault")
            reporter.export_as_obsidian(result, vault)
            self.assertEqual(result["metadata"]["chart"], "ZmFrZQ==")
            with open(os.path.join(vault, ".magenta", "metadata.json")) as fd:
                self.assertNotIn("chart", json.load(fd))
            notes = [name for name in os.listdir(vault) if name.endswith("-notes")]
            self.assertEqual(len(notes), 1)
            self.assertIn(
                "1-web_application_firewall_detected.md",
                os.listdir(os.path.join(vault, notes[0])),
            )


if __name__ == "__main__":
    unittest.main()
