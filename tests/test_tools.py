import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from sra.core import SRAError
from sra.tool_evidence import AssessmentTools, CisoAssistant, Guardian


ASSESSMENT = "1a0e43ea-615a-4cfa-98df-219b9fa27e83"
GUARDIAN = "project-007"


class ToolEvidenceTest(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.directory = Path(root.name)
        self.project = self.directory / "evidence" / "42"
        self.project.mkdir(parents=True)

    def save(self, path, value):
        path.write_text(json.dumps(value), encoding="utf-8")

    def test_reads_project_linked_native_records_and_both_upstream_exports(self):
        self.save(self.directory / "projects.json", {"42": {"ciso_assessment": ASSESSMENT, "guardian_project": GUARDIAN}})
        ciso = Mock()
        ciso.path = "/api"
        ciso.request.side_effect = [({"id": ASSESSMENT, "version": "3"}, {}), ({"next": None, "results": [
            {"id": "r1", "ref_id": "R-1", "name": "Restore timing exceeds target", "risk_assessment": {"id": ASSESSMENT}},
            {"id": "r2", "name": "Other project risk", "risk_assessment": {"id": "elsewhere"}},
        ]}, {})]
        guardian = Mock()
        guardian.request.side_effect = [({"result": {"project": {"id": GUARDIAN, "revision": 4,
            "document": {"nodes": [{"id": "db"}], "edges": []}}}}, {}), ({"result": {"hasMore": False, "items": [
            {"id": "obs-5", "title": "Backup validation evidence missing", "projectId": GUARDIAN},
            {"id": "obs-9", "title": "Other guardian project", "projectId": "elsewhere"},
        ]}}, {})]
        self.save(self.project / "aws-well-architected-review.json", {"schema_version": "1.4.0", "run_id": "wa-run-1",
            "review_mode": "pillar-scoped", "coverage_audit": {"complete": False}, "findings": [
            {"finding_id": "F1", "title": "Recovery wasn't tested", "bp_ids": ["REL09-BP04"],
             "recommendation": "Run a timed restore in a test environment."}]})
        self.save(self.project / "threat-designer.json", {"id": "threat-run-1", "threat_list": {"threats": [
            {"name": "Unauthorised changes to backups", "stride_category": "Tampering", "target": "Backup vault"}]}})
        tools = AssessmentTools(self.directory, ciso=CisoAssistant(ciso, "fixture"), guardian=Guardian(guardian, "fixture"))
        results = tools.collect("42")
        self.assertEqual(["native-read", "native-read", "imported-partial", "imported"], [item["state"] for item in results])
        self.assertEqual(["Restore timing exceeds target", "Backup validation evidence missing", "Recovery wasn't tested",
                          "Unauthorised changes to backups"], [item["findings"][0]["title"] for item in results])
        self.assertNotIn("Other", str(results))
        self.assertEqual("GET", ciso.request.call_args.kwargs["method"])
        self.assertEqual("findings.list", guardian.request.call_args.kwargs["payload"]["operation"])
        self.assertEqual(["not-configured"] * 4, [item["state"] for item in tools.collect("43")])

    def test_failure_is_visible_and_does_not_stop_other_tools(self):
        self.save(self.directory / "projects.json", {"42": {"ciso_assessment": ASSESSMENT}})
        broken = Mock()
        broken.path = "/api"
        broken.request.side_effect = SRAError("Connector returned HTTP 403.")
        self.save(self.project / "threat-designer.json", {"id": "run-A", "threat_list": {"threats": [
            {"name": "token=sample-credential"}, {"name": "Restore service disruption"}]}})
        rows = AssessmentTools(self.directory, ciso=CisoAssistant(broken, "fixture")).collect("42")
        self.assertEqual("failed", rows[0]["state"])
        self.assertIn("403", rows[0]["detail"])
        self.assertEqual("imported", rows[3]["state"])
        self.assertNotIn("sample-credential", str(rows))

    def test_rejects_a_project_file_symlink_outside_the_approved_directory(self):
        outside = tempfile.NamedTemporaryFile()
        self.addCleanup(outside.close)
        (self.project / "threat-designer.json").symlink_to(outside.name)
        self.assertEqual("failed", AssessmentTools(self.directory).collect("42")[3]["state"])

    def test_native_threat_model_is_launched_only_for_an_explicit_project(self):
        self.save(self.directory / "projects.json", {"42": {"threat_designer": "native"}})
        (self.project / "architecture.png").write_bytes(b"\x89PNG\r\n\x1a\nexample")
        runner = Mock(return_value={"id": "native-A", "status": "COMPLETE", "threat_list": {"threats": [
            {"name": "Restore service disruption", "stride_category": "Denial of Service"}]}})
        records = AssessmentTools(self.directory).collect("42", threat_runner=runner)
        self.assertEqual("native-run", records[3]["state"])
        self.assertEqual("Restore service disruption", records[3]["findings"][0]["title"])
        runner.assert_called_once_with(self.project / "architecture.png")
        runner.reset_mock()
        self.assertEqual("not-configured", AssessmentTools(self.directory).collect("43", threat_runner=runner)[3]["state"])
        runner.assert_not_called()
