import json
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from sra.report_style import check_report_style


class ReportStyleTest(unittest.TestCase):
    def test_vale_checks_both_documents_with_local_rules(self):
        def run(command, **options):
            self.assertIn("--no-global", command)
            self.assertEqual("Report body.", Path(command[-2]).read_text())
            self.assertEqual("Evidence appendix.", Path(command[-1]).read_text())
            self.assertNotIn("AWS_PROFILE", options["env"])
            data = {command[-2]: [{"Check": "SRA.PlainLanguage", "Line": 3}], command[-1]: []}
            return subprocess.CompletedProcess(command, 0, json.dumps(data), "")
        with patch.dict("os.environ", {"SRA_VALE_BIN": "/opt/approved/vale", "AWS_PROFILE": "test-private"}, clear=True), \
                patch("sra.report_style.subprocess.run", side_effect=run):
            status = check_report_style("Report body.", "Evidence appendix.")
        self.assertEqual("flagged", status["state"])
        self.assertEqual([{"document": "report.md", "line": 3, "check": "SRA.PlainLanguage"}], status["alerts"])

    def test_unconfigured_and_unavailable_are_distinct(self):
        with patch.dict("os.environ", {}, clear=True):
            self.assertEqual("not-configured", check_report_style("Report", "Evidence")["state"])
        with patch.dict("os.environ", {"SRA_VALE_BIN": "/missing/vale"}, clear=True), \
                patch("sra.report_style.subprocess.run", side_effect=FileNotFoundError):
            self.assertEqual("unavailable", check_report_style("Report", "Evidence")["state"])
