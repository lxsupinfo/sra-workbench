import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from sra.__main__ import Workbench
from sra.automation import validate
from sra.core import SRAError
from sra.private import Bedrock, Rovo
from sra.tool_evidence import AssessmentTools


QUOTE = "A role-change event was recorded but no SIEM alert arrived."


def document(ident, *, parent="", text="Design reviewed.", category=""):
    return {"source_id": ident, "source_version": "3", "title": "Fixture " + ident,
            "source": "https://confluence.example/wiki/pages/" + ident,
            "space_id": "17", "space_key": "SRA", "parent_id": parent,
            "classification": category, "text": text}


class FlowTest(unittest.TestCase):
    def wait(self, app, ident):
        for _ in range(100):
            job = app.store.get(ident)["job"]
            if job["stage"] in ("published", "failed", "ready", "uncertain", "review-needed"):
                return job
            time.sleep(.01)
        self.fail("The assessment did not reach a terminal stage.")

    def run_case(self, temp, *, stop_write=False, failed_batch="", write_parent="99", tools=None, review_outage=False, refresh=None):
        source = document("42", text=QUOTE + "\npassword=synthetic-test-credential")
        rovo = Mock()
        rovo.page_id.side_effect = lambda value: value
        docs = {"42": source, "99": document("99", parent="42"),
                "43": document("43", parent="42", text="Do not include classified page.", category="Restricted")}
        def read(ident):
            if ident == "42" and refresh and rovo.page.call_args_list.count((("42",), {})) > 1:
                return {**docs[ident], **refresh}
            return docs[ident]
        rovo.page.side_effect = read
        rovo.children.return_value = ["43"]
        rovo.find_report.return_value = None
        def written(title, report, parent):
            if stop_write:
                raise SRAError("The synthetic transport stopped after submitting the request.")
            return {**document("100", parent=parent["source_id"], text=report), "title": title}
        rovo.create_report.side_effect = written
        model = Mock()
        def model_json(prompt, request, max_tokens):
            if request["review"] == "sra-project-profile":
                return {"fields": {}}
            if review_outage:
                raise SRAError("Second model request was unavailable.")
            return {"reviews": [{"id": row["id"], "verdict": "supported", "basis": "test"}
                                for row in request["claims"]]}
        model.request_json.side_effect = model_json
        examples = [
            {"control": "AU-6", "status": "gap", "evidence": "E1", "quote": QUOTE,
             "observation": "Role changes were absent from detection.", "impact": "Incorrect roles can persist.",
             "fix": "Route role-change events to SOC.", "verification": "Replay a role change and confirm SOC receipt."},
            {"control": "AC-6", "status": "observed", "evidence": "E99", "quote": "Invented proof.",
             "observation": "This should be rejected."},
        ]
        def assess(controls, excerpts, *, scope):
            ids = {item["id"] for item in controls}
            if failed_batch == "all" or (failed_batch in ids and model.allow_failure is not False):
                raise SRAError("The synthetic Bedrock batch was denied.")
            return {"assessments": [{"control": key, "status": "unknown"} for key in ids]
                    + [row for row in examples if row["control"] in ids]}
        model.assess_documents.side_effect = assess
        app = Workbench(Path(temp) / "app.sqlite", rovo=rovo, bedrock=model, parent=write_parent, tools=tools)
        self.addCleanup(app.flow.pool.shutdown)
        data = {"name": "Synthetic supplier project", "type": "new", "root": "42", "nonce": "1234567812345678"}
        case = app.create_project(data)
        return app, case["id"], rovo, model, data

    def test_automated_assessment_filters_sensitive_lines_and_writes_private_report(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict("os.environ", {}, clear=True):
            app, cid, rovo, model, data = self.run_case(temp)
            job = self.wait(app, cid)
            self.assertEqual("published", job["stage"], job)
            self.assertEqual(1, job["gap_count"])
            self.assertGreater(job["unknown_count"], 0)
            self.assertEqual(1, job["source_count"])
            self.assertIn("## 7. References", job["report"])
            self.assertIn("Automated SRA draft", job["report"])
            self.assertIn("## Tool evidence and hypotheses", job["evidence_report"])
            self.assertIn("## Evidence selection", job["evidence_report"])
            self.assertEqual(["E1"], job["assessment"]["retrieval"]["AU-6"]["anchors"])
            self.assertNotIn("Invented proof", job["report"])
            self.assertNotIn("password=", str(model.assess_documents.call_args))
            self.assertNotIn("classified page", str(model.assess_documents.call_args))
            same = app.create_project(data)
            self.assertEqual(cid, same["id"])
            rovo.create_report.assert_called_once()

    def test_uncertain_write_reconciles_without_another_create(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict("os.environ", {}, clear=True):
            app, cid, rovo, model, _ = self.run_case(temp, stop_write=True)
            self.assertEqual("uncertain", self.wait(app, cid)["stage"])
            calls_before_retry = model.assess_documents.call_count
            rovo.find_report.return_value = "https://confluence.example/wiki/pages/100"
            app.flow.schedule(cid)
            self.assertEqual("published", self.wait(app, cid)["stage"])
            rovo.create_report.assert_called_once()
            self.assertEqual(calls_before_retry, model.assess_documents.call_count)

    def test_partial_batch_failure_is_disclosed_in_the_draft(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict("os.environ", {}, clear=True):
            app, cid, rovo, _, _ = self.run_case(temp, failed_batch="CP-9")
            job = self.wait(app, cid)
            self.assertEqual("review-needed", job["stage"])
            self.assertEqual(1, job["gap_count"])
            self.assertEqual(15, job["unknown_count"])
            self.assertIn("No model assessment was returned for CP-9", job["report"])
            rovo.create_report.assert_not_called()

    def test_retry_and_restart_reuse_valid_batches_and_write_once(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict("os.environ", {}, clear=True):
            first, cid, rovo, model, _ = self.run_case(temp, failed_batch="CP-9")
            self.assertEqual("review-needed", self.wait(first, cid)["stage"])
            first.flow.pool.shutdown(wait=True)
            calls = model.assess_documents.call_count
            self.assertGreater(calls, 1)
            case = first.store.get(cid)
            def interrupted(current):
                current["job"]["stage"] = "assessing"
            first.store.edit(cid, case["revision"], "test", interrupted)
            disabled = Workbench(Path(temp) / "app.sqlite")
            self.addCleanup(disabled.flow.pool.shutdown)
            self.assertEqual("failed", disabled.store.get(cid)["job"]["stage"])
            model.allow_failure = False
            second = Workbench(Path(temp) / "app.sqlite", rovo=rovo, bedrock=model, parent="99")
            self.addCleanup(second.flow.pool.shutdown)
            self.assertEqual("published", self.wait(second, cid)["stage"])
            self.assertEqual(calls + 1, model.assess_documents.call_count)
            rovo.create_report.assert_called_once()

    def test_total_bedrock_failure_does_not_create_a_report(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict("os.environ", {}, clear=True):
            app, cid, rovo, _, _ = self.run_case(temp, failed_batch="all")
            job = self.wait(app, cid)
            self.assertEqual("failed", job["stage"])
            self.assertIn("did not complete any assessment batch", job["error"])
            self.assertFalse(job["report"])
            rovo.create_report.assert_not_called()

    def test_unavailable_independent_review_keeps_the_draft_local(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict("os.environ", {}, clear=True):
            app, cid, rovo, _, _ = self.run_case(temp, review_outage=True)
            job = self.wait(app, cid)
            self.assertEqual("review-needed", job["stage"])
            self.assertEqual(0, job["gap_count"])
            self.assertIn("could not be independently checked", job["report"])
            rovo.create_report.assert_not_called()

    def test_changed_or_reclassified_source_is_held_before_write(self):
        for update in ({"source_version": "4"}, {"classification": "Restricted"}):
            with self.subTest(update=update), tempfile.TemporaryDirectory() as temp, patch.dict("os.environ", {}, clear=True):
                app, cid, rovo, _, _ = self.run_case(temp, refresh=update)
                job = self.wait(app, cid)
                self.assertEqual("review-needed", job["stage"])
                rovo.create_report.assert_not_called()
                if "classification" in update:
                    self.assertFalse(job["report"])
                else:
                    self.assertEqual(["42"], job["assessment"]["currency"]["changed"])

    def test_project_write_mode_uses_the_verified_project_root(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict("os.environ", {}, clear=True):
            app, cid, rovo, _, _ = self.run_case(temp, write_parent="project")
            job = self.wait(app, cid)
            self.assertEqual("published", job["stage"])
            self.assertEqual("42", job["write_parent_id"])
            self.assertEqual("42", rovo.create_report.call_args.args[2]["source_id"])

    def test_report_combines_tool_findings_without_sending_them_to_control_model(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict("os.environ", {}, clear=True):
            root = Path(temp)
            evidence = root / "evidence" / "42"
            evidence.mkdir(parents=True)
            (evidence / "threat-designer.json").write_text(json.dumps({
                "id": "td-synthetic", "threat_list": {"threats": [{"name": "Synthetic backup integrity risk", "mitigations": [
                    "Run an integrity check after recovery."]}]} }), encoding="utf-8")
            app, cid, rovo, model, _ = self.run_case(temp, tools=AssessmentTools(root))
            job = self.wait(app, cid)
            self.assertEqual("published", job["stage"])
            self.assertIn("Synthetic backup integrity risk", job["report"])
            self.assertIn("| AWS Threat Designer | imported |", job["report"])
            self.assertEqual("imported", job["tools"][3]["state"])
            self.assertNotIn("Synthetic backup integrity risk", str(model.assess_documents.call_args_list))
        self.assertNotIn("Run an integrity check after recovery.", rovo.create_report.call_args.args[1])
        self.assertIn("Unverified safeguards from tool · Run an integrity check after recovery.", job["evidence_report"])

    def test_a_prior_design_cannot_be_used_as_current_evidence(self):
        result = validate({"assessments": [
            {"control": "AU-6", "status": "observed", "evidence": "E2", "quote": QUOTE, "observation": "Old behaviour"}
        ]}, ["AU-6"], [{"id": "E2", "role": "prior", "text": QUOTE}])
        self.assertEqual("unknown", result[0]["status"])

    def test_native_mcp_writes_only_with_private_flag_body_and_scoped_parent(self):
        calls = []
        class Fake:
            def request(self, *, payload, extra_headers, response_id):
                calls.append(payload)
                method = payload["method"]
                if method == "initialize":
                    val = {"protocolVersion": "2025-06-18"}
                elif method == "notifications/initialized":
                    return {}, {}
                elif method == "tools/list":
                    keys = ("cloudId", "parent", "title", "contentType", "body", "draft", "private")
                    val = {"tools": [{"name": "createConfluenceContent",
                            "inputSchema": {"properties": {k: {} for k in keys}, "required": list(keys)}}]}
                else:
                    val = {"structuredContent": {"content": {"id": "100"}}}
                return {"id": response_id, "result": val}, {"Mcp-Session-Id": "fixture"}
        adapter = Rovo(Fake(), "test", "https://confluence.example", ["SRA"])
        adapter.page = Mock(return_value=document("100", parent="99"))
        adapter.create_report("Trial", "Synthetic", document("99"))
        args = calls[-1]["params"]["arguments"]
        self.assertIs(args["private"], True)
        self.assertEqual({"spaceId": "17", "parentContentId": "99"}, args["parent"])
        self.assertEqual({"format": "markdown", "value": "Synthetic"}, args["body"])


if __name__ == "__main__":
    unittest.main()
