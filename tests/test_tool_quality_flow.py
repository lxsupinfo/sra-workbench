"""One project through four adapters, evidence reconciliation and report generation."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from sra.__main__ import Workbench
from sra.automation import new_assessment
from sra.report import appendix, render
from sra.tool_evidence import AssessmentTools, CisoAssistant, Guardian


CASE = "1a0e43ea-615a-4cfa-98df-219b9fa27e83"
PROJECT = "settlement-model"
RESULT = "In pre-production recovery exercise DR-08, the settlement register restored in 94 minutes."
CONFLICT = "The signed DR-08 recovery sheet records 52 minutes for the pre-production settlement register."
TARGET = "The approved pre-production settlement register recovery time objective is 60 minutes."
IMPACT = "A missed afternoon settlement deadline can delay the day's settlement batch."
NAMES = ("CISO Assistant", "Guardian Agent", "AWS Well-Architected Review", "AWS Threat Designer")


def page(ident, body, parent="42"):
    return {"source_id": ident, "source_version": "3", "source_modified": "2026-11-20",
            "title": "Settlement fixture " + ident, "classification": "Internal", "space_id": "17",
            "space_key": "SRA", "parent_id": parent, "text": body}


def anchor(page_id, quote):
    return {"page": page_id, "version": "3", "quote": quote}


def write(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


class ToolQualityFlowTest(unittest.TestCase):
    def execute(self, directory, mode):
        root = Path(directory)
        project = root / "evidence" / "42"
        project.mkdir(parents=True)
        ciso = Mock(path="/api")
        ciso.request.side_effect = [({"id": CASE}, {}), ({"results": [
            {"ref_id": "CISO-17", "name": "Settlement cut-off risk", "risk_assessment": CASE, "residual_level": "Low"},
        ]}, {})]
        guardian = Mock()
        guardian_title = "Measured recovery for DR-08 differs" if mode == "conflict" else "DR-08 audit record"
        guardian.request.side_effect = TimeoutError() if mode == "failure" else [
            ({"result": {"project": {"id": PROJECT, "revision": 5,
                                     "document": {"nodes": [{"id": "ledger"}], "edges": []}}}}, {}),
            ({"result": {"items": [{"id": "G-08", "projectId": PROJECT, "title": guardian_title,
                                    "evidence": {"sra": anchor("43", RESULT)}}]}}, {}),
        ]
        write(project / "aws-well-architected-review.json", {
            "schema_version": "1.4", "run_id": "WA-08", "review_mode": "pillar-scoped",
            "coverage_audit": {"complete": True}, "findings": [{
                "finding_id": "WA1", "bp_ids": ["REL09-BP04"], "title": "Exercise recovery",
                "recommendation": "Run a representative restore and retain stage-by-stage timings.",
            }],
        })
        write(project / "threat-designer.json", {"status": "COMPLETE", "id": "TD-08", "threat_list": {"threats": [{
            "name": "Register unavailable during settlement",
            "stride_category": "Denial of Service", "target": "Settlement register",
            "mitigations": ["Test recovering the register before the cutoff with a representative data volume."],
        }]}})
        links = [
            (NAMES[0], CASE, "CISO-17", "Settlement cut-off risk", "supports"),
            (NAMES[1], f"{PROJECT} v5", "G-08", guardian_title, "disagrees" if mode == "conflict" else "supports"),
            (NAMES[2], "WA-08", "WA1, REL09-BP04", "Exercise recovery", "guidance"),
            (NAMES[3], "TD-08", "Threat 1", "Register unavailable during settlement", "scenario"),
        ]
        mapping = {"ciso_assessment": CASE, "guardian_project": PROJECT, "decision_controls": ["CP-10"], "evidence_pages": {
            key: {"kind": kind, "phase": "target", "environment": "pre-production"} for key, kind in
            (("42", "architecture"), ("43", "test"), ("44", "policy"), ("45", "test"))
        }, "risk_scoring": {"reference": "Test matrix rev 1",
            "matrix": {"Low": ["Low", "Low", "Medium"], "Medium": ["Low", "Medium", "High"],
                       "High": ["Medium", "High", "High"]},
            "ratings": {"CP-10": {"finding": anchor("43", RESULT),
                                  "inherent": {"impact": "High", "likelihood": "High", "evidence": anchor("42", IMPACT)}}}},
            "tool_evidence_links": [{"tool": tool, "run": run, "record": record, "title": title,
                                     "relation": relation, "control": "CP-10", "finding": anchor("43", RESULT),
                                     **({"evidence": anchor("45", CONFLICT)} if relation == "disagrees" else {})}
                                    for tool, run, record, title, relation in links]}
        if mode in ("automatic", "threat-verified", "threat-pending"):
            mapping.pop("tool_evidence_links")
        if mode == "failure":
            mapping["required_tools"] = [NAMES[1]]
        if mode == "threat-required":
            mapping["threat_designer"] = "native"
            mapping.pop("tool_evidence_links")
        if mode == "threat-malformed":
            mapping["required_tools"] = [NAMES[3]]
            write(project / "threat-designer.json", {
                "status": "COMPLETE", "id": "TD-08", "threat_list": {"threats": [None]},
            })
        if mode == "well-incomplete":
            mapping["required_tools"] = [NAMES[2]]
            write(project / "aws-well-architected-review.json", {
                "schema_version": "1.4", "run_id": "WA-08", "review_mode": "pillar-scoped",
                "coverage_audit": {}, "findings": [],
            })
        if mode == "actions":
            mapping.update(ciso_register_drafts=True, guardian_review_model="fixture-loopback")
            ciso_reads = iter(ciso.request.side_effect)
            def ciso_request(**arguments):
                try:
                    return next(ciso_reads)
                except StopIteration:
                    pass
                if arguments["path"].endswith(CASE + "/"):
                    return {"id": CASE, "status": "planned", "is_locked": False}, {}
                if arguments["method"] == "GET":
                    return {"results": []}, {}
                return {**arguments["payload"], "id": "ciso-created-1"}, {}
            ciso.request.side_effect = ciso_request
            guardian_reads = iter(guardian.request.side_effect)
            architecture = next(guardian_reads)
            observations = next(guardian_reads)
            def guardian_request(**request):
                operation = request["payload"]["operation"]
                if operation == "projects.get":
                    return architecture
                if operation == "findings.list":
                    return observations
                if operation == "ai.providers.list":
                    return {"result": {"configuration": {"provider": "ollama", "model": "fixture-loopback", "ready": True}}}, {}
                self.assertEqual("ai.run", operation)
                return {"result": {"provider": "ollama", "model": "fixture-loopback", "jobId": "guardian-job-1",
                                   "requestId": request["payload"]["input"]["requestId"], "content": '{"findings": []}'}}, {}
            guardian.request.side_effect = guardian_request
        write(root / "projects.json", {"42": mapping})
        docs = {"42": page("42", IMPACT, ""), "43": page("43", RESULT), "44": page("44", TARGET),
                "45": page("45", CONFLICT if mode == "conflict" else "Exercise participants approved the timing record.")}
        if mode == "threat-pending":
            docs["43"]["text"] = "The recovery plan lists the settlement register as a dependency."
            mapping["evidence_pages"]["43"]["kind"] = "architecture"
            write(root / "projects.json", {"42": mapping})
        rovo = Mock()
        rovo.page.side_effect = docs.__getitem__
        rovo.children.side_effect = lambda ident, **kw: ["43", "44", "45"] if ident == "42" else []
        rovo.find_report.return_value = None
        rovo.create_report.side_effect = lambda title, material, root: {
            **page("99", material), "source": "https://sra-test.invalid/reports/99"}
        bedrock = Mock(model="simulated-settlement-review")
        bedrock.request_json.side_effect = lambda _, payload, cap: (
            {"fields": {}} if payload["review"] == "sra-project-profile" else
            {"reviews": [{"id": item["id"], "verdict": "supported", "basis": "test", "expectation": "supported"}
                         for item in payload["claims"]]})

        def assess(controls, excerpts, *, scope):
            self.assertNotIn("Settlement cut-off risk", str(excerpts))
            ids = {row["text"]: row["id"] for row in excerpts}
            if mode == "threat-pending":
                return {"assessments": [{"control": "CP-10", "status": "unknown"}]}
            self.assertIn(RESULT, ids)
            if mode == "conflict":
                self.assertIn(CONFLICT, ids)
            return {"assessments": [{
                "control": "CP-10", "status": "gap", "evidence": ids[RESULT], "quote": RESULT,
                "observation": "The register recovered in 94 minutes against the approved 60-minute objective.",
                "impact": "Restore completion can pass the settlement cut-off.",
                "fix": "Time each restore stage and address the slowest stage.",
                "verification": "Replay DR-08 and retain restoration time and register validation.",
                "requirement_evidence": ids[TARGET], "requirement_quote": TARGET,
                "expected": "The approved recovery time objective is 60 minutes.",
                "scenario": "A service interruption prevents closure of the settlement batch before the cut-off.",
            }]}
        bedrock.assess_documents.side_effect = assess
        tools = AssessmentTools(root, ciso=CisoAssistant(ciso, "fixture"), guardian=Guardian(guardian, "fixture"))
        app = Workbench(root / "cases.sqlite", rovo=rovo, bedrock=bedrock, parent="project", tools=tools)
        self.addCleanup(app.flow.pool.shutdown)
        case = app.store.create(new_assessment({"name": "Settlement recovery", "root": "42", "type": "new"}))
        if mode == "interrupted":
            artifact = tools.artifact
            def interrupt_well_architected(project, filename, convert):
                if filename == "aws-well-architected-review.json":
                    raise KeyboardInterrupt()
                return artifact(project, filename, convert)
            with patch.object(tools, "artifact", side_effect=interrupt_well_architected):
                with self.assertRaises(KeyboardInterrupt):
                    app.flow.run(case["id"])
            interrupted = app.store.get(case["id"])["job"]
            snapshot = interrupted["hub_snapshot"]
            records = app.flow.hub.records(case["id"], snapshot, "spoke")
            self.assertEqual([(NAMES[3], "imported"), (NAMES[0], "native-read"), (NAMES[1], "native-read"), (NAMES[2], "running")],
                             [(row["name"], row["state"]) for row in records])
            self.assertEqual(0, rovo.create_report.call_count)
            # A recovered run checks the live sources again. The expensive work uses its own exact checkpoints.
            ciso.request.side_effect = [({"id": CASE}, {}), ({"results": [
                {"ref_id": "CISO-17", "name": "Settlement cut-off risk", "risk_assessment": CASE}]}, {})]
            guardian.request.side_effect = [
                ({"result": {"project": {"id": PROJECT, "revision": 5, "document": {"nodes": [], "edges": []}}}}, {}),
                ({"result": {"items": [{"id": "G-08", "projectId": PROJECT, "title": guardian_title}]}}, {}),
            ]
            app.flow.run(case["id"])
            final = app.store.get(case["id"])["job"]
            self.assertEqual(snapshot, final["hub_snapshot"])
            self.assertEqual([2, 2, 2, 2], [row["attempt"] for row in final["tools"]])
            self.assertEqual(1, rovo.create_report.call_count)
            return final, rovo
        app.flow.run(case["id"])
        return app.store.get(case["id"])["job"], rovo

    def test_aligned_conflicting_and_unavailable_tool_results(self):
        for mode in ("aligned", "conflict", "failure"):
            with self.subTest(mode=mode), TemporaryDirectory() as directory, patch.dict(
                    "os.environ", {"SRA_CONTROL_IDS": "CP-10", "SRA_ROVO_AI_CLASSES": "Internal"}, clear=True):
                job, rovo = self.execute(directory, mode)
                self.assertEqual("published" if mode == "aligned" else "review-needed", job["stage"], job)
                self.assertEqual("passed", job["report_integrity"]["state"])
                item = job["assessment"]["risks"][0]
                self.assertEqual(3 if mode == "failure" else 4, len(item["tool_evidence"]))
                self.assertEqual(0 if mode == "conflict" else 1, job["gap_count"])
                self.assertEqual(None if mode == "conflict" else "High",
                                 (item["ratings"]["inherent"] or {}).get("rating"))
                self.assertIsNone(item["ratings"]["residual"])
                self.assertEqual(1 if mode == "aligned" else 0, rovo.create_report.call_count)
                report, appendix = job["report"], job["evidence_report"]
                self.assertIn("### Tool contributions and follow-up", report)
                self.assertIn("## Tool-to-project evidence trace", appendix)
                for section in ("## 4. Risk Summary", "## 5. Control Gaps", "## 6. Threat Model"):
                    subsection = report.split(section, 1)[1].split("\n## ", 1)[0]
                    self.assertTrue(all(ident in subsection for ident in ("R1", "G1", "TM1")), subsection)
                if mode == "conflict":
                    self.assertIn(CONFLICT, appendix)
                    self.assertIn("Evidence disputed", report)
                if mode == "failure":
                    self.assertIn("| Guardian Agent | failed |", report)
                    self.assertIn("G-08 | CP-10 | Follow-up", report)

    def test_source_cited_tool_contributes_without_a_manual_link(self):
        with TemporaryDirectory() as directory, patch.dict(
                "os.environ", {"SRA_CONTROL_IDS": "CP-10", "SRA_ROVO_AI_CLASSES": "Internal"}, clear=True):
            job, _ = self.execute(directory, "automatic")
        self.assertEqual("published", job["stage"])
        self.assertEqual([(NAMES[1], "R1"), (NAMES[3], "R1")],
                         [(link["tool"], link["risk"]) for link in job["assessment"]["tool_evidence"]])
        self.assertIn("Measured in pre-production", job["report"])

    def test_interrupted_collection_commits_spokes_and_recovers_same_attempt(self):
        with TemporaryDirectory() as directory, patch.dict(
                "os.environ", {"SRA_CONTROL_IDS": "CP-10", "SRA_ROVO_AI_CLASSES": "Internal"}, clear=True):
            job, _ = self.execute(directory, "interrupted")
        self.assertEqual("published", job["stage"])
        self.assertTrue(all(len(row["result_fingerprint"]) == 64 for row in job["tools"]))

    def test_bot_executes_optional_guardian_and_ciso_actions(self):
        with TemporaryDirectory() as directory, patch.dict(
                "os.environ", {"SRA_CONTROL_IDS": "CP-10", "SRA_ROVO_AI_CLASSES": "Internal"}, clear=True):
            job, rovo = self.execute(directory, "actions")
        self.assertEqual("published", job["stage"], job["error"])
        self.assertEqual(("native-run", "guardian-job-1"), (job["tools"][1]["state"], job["tools"][1]["reference"]))
        self.assertEqual("registered", job["ciso_registration"]["state"])
        self.assertEqual(1, len(job["ciso_registration"]["references"]))
        rovo.create_report.assert_called_once()

    def test_threat_stage_drives_evidence_and_links_only_after_nist_review(self):
        for mode in ("threat-verified", "threat-pending"):
            with self.subTest(mode=mode), TemporaryDirectory() as directory, patch.dict(
                    "os.environ", {"SRA_CONTROL_IDS": "CP-10", "SRA_ROVO_AI_CLASSES": "Internal"}, clear=True):
                job, rovo = self.execute(directory, mode)
                events = [event["text"] for event in job["events"]]
                self.assertLess(events.index("AWS Threat Designer: imported."), events.index("CISO Assistant: running."))
                review, = job["assessment"]["threat_review"]
                self.assertEqual(("TD-08", "Threat 1", "CP-10"), (review["run"], review["record"], review["control"]))
                self.assertIn("Threat-led evidence checks", job["report"])
                if mode == "threat-verified":
                    self.assertEqual("linked", review["state"])
                    self.assertEqual("R1", review["risk"])
                    self.assertTrue(review["selected"])
                    self.assertIn("R1 · G1 · TM1", job["report"])
                else:
                    self.assertEqual("evidence-needed", review["state"])
                    self.assertEqual([], review["selected"])
                    self.assertEqual(0, job["gap_count"])
                    self.assertEqual("published", job["stage"])
                    self.assertEqual("passed", job["report_integrity"]["state"])
                    self.assertIn("dated recovery exercise", job["report"])
                    first_page = job["report"].split("## 2. Scope and Boundaries", 1)[0]
                    self.assertIn("Evidence to collect before a decision", first_page)
                    self.assertIn("dated recovery exercise", first_page)
                    self.assertIn("Platform recovery lead (proposed)", first_page)
                    self.assertNotIn("Review pending evidence and scope", first_page)
                    for heading in ("## 1. Executive Summary", "## 4. Risk Summary", "## 5. Control Gaps", "## 6. Threat Model"):
                        section = job["report"].split(heading, 1)[1].split("\n## ", 1)[0]
                        self.assertIn("V1", section, section)
                    self.assertIn("meet the approved restoration and data-loss objectives", job["report"])
                    self.assertIn("Conditional impact", job["report"])
                    self.assertIn("Pending | Pending | Pending | V1", job["report"])
                    self.assertIn("V1", job["evidence_report"])
                    gaps = job["report"].split("## 5. Control Gaps", 1)[1].split("\n## ", 1)[0]
                    self.assertIn("Evidence still needed", gaps)
                    self.assertIn("System Recovery and Reconstitution", gaps)
                    threat = job["report"].split("## 6. Threat Model", 1)[1].split("\n## ", 1)[0]
                    self.assertIn("Conditions for this scenario", threat)
                    self.assertIn("Safeguard to verify", threat)
                    self.assertIn("recovery procedure and backups", threat)

    def test_report_integrity_holds_incomplete_output_before_writeback(self):
        for change, mode, expected in (
            ("control", "threat-pending", "Control Gaps · Missing evidence request Q1 for CP-10."),
            ("status", "threat-pending", "Control Gaps · Status differs from the assessment for Q1."),
            ("threat", "threat-pending", "Threat Model · Missing conditions or safeguards for V1."),
            ("safeguard", "threat-pending", "Threat Model · Conditions or safeguards differ from the assessment for V1."),
            ("threat-details", "aligned", "Threat Model · Details differ from the assessment for TM1."),
            ("rating", "aligned", "Risk Summary · Ratings differ from the assessment for R1."),
            ("trace", "aligned", "Control Gaps · Broken reference for G1."),
            ("gap-details", "aligned", "Control Gaps · Details differ from the assessment for G1."),
            ("duplicate", "aligned", "Control Gaps · Broken reference for G1."),
            ("appendix", "threat-pending", "Evidence appendix · Missing tool scenario Threat 1."),
        ):
            with self.subTest(change=change), TemporaryDirectory() as directory, patch.dict(
                    "os.environ", {"SRA_CONTROL_IDS": "CP-10", "SRA_ROVO_AI_CLASSES": "Internal"}, clear=True):
                def changed_report(*args, **kwargs):
                    text = render(*args, **kwargs)
                    if change == "control":
                        return "\n".join(line for line in text.splitlines() if not line.startswith("| Q1 |"))
                    if change == "status":
                        return text.replace("| Evidence still needed before decision |", "| Verified |", 1)
                    if change == "threat":
                        return text.replace(
                            "Verify that the recovery procedure and backups restore the service within approved time and data-loss objectives.",
                            "—", 1)
                    if change == "safeguard":
                        return text.replace(
                            "Verify that the recovery procedure and backups restore the service within approved time and data-loss objectives.",
                            "No recovery test is required.", 1)
                    if change == "threat-details":
                        original = next(line for line in text.splitlines() if line.startswith("| TM1 | R1 · G1 |"))
                        return text.replace(original, "| TM1 | R1 · G1 | Unrelated event. | — | — |", 1)
                    if change == "rating":
                        return text.replace("| High | High | Pending |", "| High | Pending | Pending |", 1)
                    if change == "trace":
                        return text.replace("| G1 | R1 · TM1 |", "| G1 | R1 · TM9 |", 1)
                    if change == "gap-details":
                        original = next(line for line in text.splitlines() if line.startswith("| G1 |"))
                        cells = original.split(" | ")
                        cells[2], cells[4] = "AC-2", "—"
                        return text.replace(original, " | ".join(cells), 1)
                    if change == "duplicate":
                        original = next(line for line in text.splitlines() if line.startswith("| G1 |"))
                        conflict = original.replace("| G1 | R1 · TM1 |", "| G1 | R1 · TM9 |", 1)
                        return text.replace(original, conflict + "\n" + original, 1)
                    return text

                def changed_appendix(*args, **kwargs):
                    text = appendix(*args, **kwargs)
                    if change == "appendix":
                        return "\n".join(line for line in text.splitlines() if not line.startswith("- Threat 1 ·"))
                    return text

                with patch("sra.automation.render", changed_report), patch("sra.automation.appendix", changed_appendix):
                    job, rovo = self.execute(directory, mode)
                self.assertEqual("review-needed", job["stage"])
                self.assertEqual("failed", job["report_integrity"]["state"])
                self.assertIn(expected, job["report_integrity"]["issues"])
                self.assertFalse(job["write_attempted"])
                rovo.create_report.assert_not_called()

    def test_explicit_native_threat_failure_holds_writeback_and_other_spokes_continue(self):
        with TemporaryDirectory() as directory, patch.dict(
                "os.environ", {"SRA_CONTROL_IDS": "CP-10", "SRA_ROVO_AI_CLASSES": "Internal"}, clear=True):
            job, rovo = self.execute(directory, "threat-required")
        self.assertEqual("review-needed", job["stage"])
        self.assertEqual([NAMES[3]], job["incomplete_required_tools"])
        self.assertEqual(["native-read", "native-read", "imported", "failed"], [row["state"] for row in job["tools"]])
        rovo.create_report.assert_not_called()

    def test_required_import_needs_valid_records_and_explicit_coverage(self):
        for mode, tool, state in (("threat-malformed", NAMES[3], "failed"),
                                  ("well-incomplete", NAMES[2], "imported-partial")):
            with self.subTest(mode=mode), TemporaryDirectory() as directory, patch.dict(
                    "os.environ", {"SRA_CONTROL_IDS": "CP-10", "SRA_ROVO_AI_CLASSES": "Internal"}, clear=True):
                job, rovo = self.execute(directory, mode)
                self.assertEqual("review-needed", job["stage"])
                self.assertEqual([tool], job["incomplete_required_tools"])
                self.assertEqual(state, job["tools"][NAMES.index(tool)]["state"])
                rovo.create_report.assert_not_called()
