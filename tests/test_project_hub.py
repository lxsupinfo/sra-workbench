import unittest
import json
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from sra.assurance import build_risks
from sra.automation import Pipeline, new_assessment, validate
from sra.catalog import Catalog
from sra.core import Store, SRAError
from sra.project_hub import ProjectHub
from sra.project_issues import prepare_checks, qualify_risk_impacts, scope_tool_findings
from sra.report import appendix, missing_requests
from sra.tool_evidence import AssessmentTools
from sra.tool_links import apply_links, bind_links

RTO = "Recovery exercise DR-08 restored a usable synthetic ledger in 94 minutes. The approved recovery time objective is 60 minutes."
INGRESS = "The pre-production processing ingress policy permits the whole shared test VPC, although the boundary design requires only the gateway security group."
KEY = "The pre-production dead-letter queue configuration uses the service-managed key; the approved settlement data standard requires the project customer-managed key."
OFFBOARD = "IAM-OFF-17 pre-production test: the disabled partner principal could still submit a settlement message 45 minutes after offboarding."


def excerpt(ident, text, *, environment="pre-production"):
    return {"id": ident, "role": "current", "page": ident, "page_id": ident[1:], "version": "4", "text": text,
            "kind": "test", "phase": "target", "environment": environment,
            "line_start":1, "line_end":1 + text.count("\n")}


def candidate(control, ident, quote, *, observation="A test demonstrates an issue.", **kwargs):
    return {"control": control, "status": "gap", "evidence": ident, "quote": quote,
            "observation": observation, "impact": "Settlement may miss its deadline.",
            "fix": "Time each recovery stage.", "verification": "Retain the timed test and acceptance evidence.",
            **kwargs}


class HubTest(unittest.TestCase):
    def test_unsealed_snapshot_resumes_only_when_the_project_inputs_match(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "sra.sqlite"
            first = ProjectHub(Store(path))
            intake = {"sources": [{"source_id": "42", "source_version": "3"}], "windows": {}}
            attempt = first.begin("case-a", "space:42", intake, resume_key=["scope-v1"])
            first.record("case-a", attempt, "spoke", "CISO Assistant", {"state": "native-read"})
            reopened = ProjectHub(Store(path))
            self.assertEqual(attempt, reopened.begin("case-a", "space:42", intake, resume_key=["scope-v1"]))
            self.assertEqual([{"state": "native-read"}], reopened.records("case-a", attempt, "spoke"))
            reopened.seal("case-a", attempt, {"risks": []})
            fresh = reopened.begin("case-a", "space:42", intake, resume_key=["scope-v1"])
            self.assertNotEqual(attempt, fresh)
            self.assertNotEqual(fresh, reopened.begin("case-a", "space:42", intake, resume_key=["scope-v2"]))
            with self.assertRaises(SRAError):
                reopened.records("case-b", attempt, "spoke")

    def test_execution_lock_prevents_concurrent_work_by_another_store(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "sra.sqlite"
            first, second = Store(path), Store(path)
            with first.execution_lock("case-a") as owner:
                self.assertTrue(owner)
                with second.execution_lock("case-a", wait=False) as duplicate:
                    self.assertFalse(duplicate)
                with second.execution_lock("case-b", wait=False) as independent:
                    self.assertTrue(independent)
            with second.execution_lock("case-a", wait=False) as recovered:
                self.assertTrue(recovered)

    def test_replanning_clears_only_superseded_downstream_work(self):
        with TemporaryDirectory() as directory:
            hub = ProjectHub(Store(Path(directory) / "sra.sqlite"))
            ident = hub.begin("case-a", "space:42", {"sources": [], "windows": {}}, resume_key=["same-input"])
            hub.record("case-a", ident, "spoke", "CISO", {"state": "native-read"})
            hub.record("case-a", ident, "plan", "0", ["old plan"])
            hub.record("case-a", ident, "plan", "1", ["extra obsolete plan"])
            hub.record("case-a", ident, "assessment", "AU-9", ["old result"])
            hub.record("case-a", ident, "verification", "AU-9", ["old review"])
            hub.bind_plan("case-a", ident, [["current plan"]], [])
            self.assertEqual([["current plan"]], hub.records("case-a", ident, "plan"))
            self.assertEqual([], hub.records("case-a", ident, "assessment"))
            self.assertEqual([], hub.records("case-a", ident, "verification"))
            self.assertEqual([{"state": "native-read"}], hub.records("case-a", ident, "spoke"))

    def test_configuration_exception_alone_does_not_establish_a_change_control_failure(self):
        from sra.decision_evidence import adjudicate_decisions

        grant = ("The staging audit archive grants the platform support role permission to change audit retention. "
                 "The approved policy reserves this permission for the audit custodian.")
        unapproved = "The change ticket records that the retention permission was deployed before approval."
        windows = {"E1": dict(excerpt("E1", grant), kind="configuration"), "E2": excerpt("E2", unapproved)}
        primary = candidate("AU-9", "E1", grant, observation="The support role can change retention.")
        mistaken = candidate("CM-3", "E1", grant, observation="The support role can modify retention settings.")
        checked, risks = adjudicate_decisions([primary, mistaken], [], windows, {"CM-3"})
        self.assertEqual(["AU-9"], [risk["control"] for risk in risks])
        self.assertEqual("unknown", next(row["status"] for row in checked if row["control"] == "CM-3"))
        self.assertEqual(["CM-3"], risks[0]["pending_controls"])
        _, independently_supported = adjudicate_decisions(
            [primary, candidate("CM-3", "E2", unapproved)], [], windows, {"CM-3"})
        self.assertEqual({"AU-9", "CM-3"}, {risk["control"] for risk in independently_supported})

    def test_aws_security_group_remediation_uses_supported_allow_rules(self):
        from sra.decision_evidence import qualify_remediation

        windows = {"E5": dict(excerpt("E5", INGRESS), kind="configuration")}
        risk = candidate("SC-7", "E5", INGRESS, fix="Add an explicit deny rule to the security group.",
                         treatment={"interim": "Apply a deny rule to the security group for the shared VPC CIDR.",
                                    "steps": ["Add a deny rule to the security group.", "Verify access from the gateway."],
                                    "success": "A non-gateway connection is denied.", "owner_role": "Platform engineer"})
        risk, = build_risks([risk], [], windows, {"SC-7"})
        qualify_remediation([risk], windows)
        self.assertNotIn("deny rule", str(risk))
        self.assertIn("allow", risk["fix"].lower())
        self.assertIn("aws.amazon.com", str(risk["implementation_references"]))
    def test_observed_failures_can_have_pending_nist_mappings_and_keep_actions(self):
        from sra.decision_evidence import adjudicate_decisions

        timing = "Engineering recorded overall elapsed time and did not capture timing by recovery stage."
        point = "DR-08 measured 10 minutes of data loss against the approved 15-minute recovery point objective."
        alert = "Test OBS-41 produced a dead-letter event but the incident queue received no notification."
        windows = {"E8": excerpt("E8", "\n".join((RTO, point, timing))), "E9": excerpt("E9", alert)}
        checks = [candidate("CP-10", "E8", RTO), candidate("CP-4", "E8", timing),
                  candidate("AU-6", "E9", alert, observation="Audit review does not function.")]
        tool = {"name": "AWS Well-Architected Review", "findings":
                [{"reference": "SEC04-BP02", "title": "Alert failed", "evidence": {"evidence": "E9", "quote": alert}}]}
        reviewed, risks = adjudicate_decisions(checks, [tool], windows, {"CP-10", "AU-6"})
        self.assertEqual(["gap", "unknown", "unknown"], [item["status"] for item in reviewed])
        recovery, notification = risks
        self.assertEqual(["CP-10"], recovery["controls"])
        self.assertEqual(["CP-4"], recovery["pending_controls"])
        self.assertEqual([], notification["controls"])
        self.assertEqual(["AU-6"], notification["pending_controls"])
        self.assertEqual(["SEC04-BP02"], notification["framework"])
        self.assertEqual(alert, notification["observation"])
        self.assertEqual(("10", "15", True), tuple(recovery["recovery_point"][key] for key in ("observed", "target", "met")))
        self.assertEqual(timing, recovery["remediation_evidence"][0]["quote"])
        self.assertIn("RPO", recovery["verification"])
        requests = missing_requests(reviewed, {"AU-6"}, risks=risks)
        self.assertEqual({"CP-4": ["R1"], "AU-6": ["R2"]}, {row["control"]: row["risks"] for row in requests})

        timing_requirement = "The approved contingency plan requires per-stage timing for recovery exercises."
        audit_requirement = "The approved audit reporting procedure requires reporting rejected-manifest events to the incident queue."
        windows.update({"E3": dict(excerpt("E3", timing_requirement), kind="policy"),
                        "E4": dict(excerpt("E4", audit_requirement), kind="policy")})
        for row, ref, quote in ((checks[1], "E3", timing_requirement), (checks[2], "E4", audit_requirement)):
            row.update(expected=quote, requirement_evidence=ref, requirement_quote=quote)
        confirmed, _ = adjudicate_decisions(checks, [tool], windows, set())
        self.assertEqual(["gap", "gap", "gap"], [item["status"] for item in confirmed])
        windows["E4"]["environment"] = "production"
        scoped, _ = adjudicate_decisions(checks, [tool], windows, set())
        self.assertEqual("unknown", scoped[2]["status"])

    def test_report_scope_uses_current_literal_scope_and_a_separate_prior_baseline(self):
        from sra.decision_evidence import documented_scope

        deploy = "The legacy system remains in production."
        review = "Reassess before cutover and when queue ownership or cloud account boundaries change."
        baseline = "The legacy production manifest builder generated a CSV every 15 minutes."
        windows = {"E1": dict(excerpt("E1", deploy + "\n" + review), kind="architecture", phase="current"),
                   "E2": dict(excerpt("E2", baseline), kind="architecture", phase="prior", role="prior")}
        profile = documented_scope({}, windows, "1", "2")
        self.assertEqual(deploy, profile["deployment"]["quote"])
        self.assertEqual(review, profile["review"]["quote"])
        self.assertEqual(baseline, profile["baseline"]["quote"])
        self.assertNotIn("baseline", documented_scope({}, windows, "1", "3"))
        self.assertNotIn("deployment", documented_scope({}, windows, "9", "2"))

    def test_report_uses_conditional_business_impact_for_a_preproduction_recovery_test(self):
        root = dict(excerpt("E1", "Settlement processing has a daily cut-off. "
                                  "Delays can push the batch past the daily reconciliation window."),
                    environment="", kind="architecture", phase="current")
        windows = {"E1": root, "E8": excerpt("E8", RTO)}
        unsafe = dict(candidate("CP-10", "E8", RTO),
                      impact="The production settlement batch will fail.",
                      scenario="The production gateway is unable to operate.")
        risk, = build_risks([unsafe], [], windows, {"CP-10"})
        qualify_risk_impacts([risk], windows, "1")

        self.assertEqual("34", risk["fact"]["overrun"])
        self.assertEqual("If the same recovery delay occurs in production, the batch could miss the daily reconciliation window.",
                         risk["impact"])
        self.assertEqual("E1", risk["impact_evidence"]["evidence"])
        self.assertNotIn("unable to operate", risk["scenario"])
        self.assertIn("production is disrupted", risk["scenario"])
        self.assertNotIn("will fail", risk["impact"])

        newer = "If the dispatch ledger remains unavailable, the dispatch team may miss the carrier handoff cutoff."
        windows["E1"] = dict(root, text=newer)
        qualify_risk_impacts([risk], windows, "1")
        self.assertIn("the dispatch team may miss the carrier handoff cutoff", risk["impact"])
        self.assertEqual(newer, risk["impact_evidence"]["quote"])

        windows["E1"] = dict(root, phase="prior")
        qualify_risk_impacts([risk], windows, "1")
        self.assertNotIn("reconciliation", risk["impact"])
        self.assertNotIn("impact_evidence", risk)

        windows["E8"] = excerpt("E8", RTO, environment="production")
        actual = dict(unsafe, environment="production", impact="The production batch missed the confirmed cut-off.")
        risk, = build_risks([actual], [], windows, set())
        qualify_risk_impacts([risk], windows, "1")
        self.assertEqual(actual["impact"], risk["impact"])

    def test_different_alert_events_do_not_create_a_control_conflict(self):
        missed = "Test OBS-41 produced an event but the incident queue received no notification."
        received = "Final test record OBS-42 shows the incident queue received the notification."
        windows = {"E1": excerpt("E1", missed), "E2": excerpt("E2", received),
                   "E3": excerpt("E3", received.replace("OBS-42", "OBS-41"))}
        conflict = {"control": "AU-6", "status": "conflict", "evidence": "E1", "quote": missed,
                    "other_evidence": "E2", "other_quote": received}
        same = {**conflict, "other_evidence": "E3", "other_quote": windows["E3"]["text"]}
        wrong_environment = {**windows, "E3": dict(windows["E3"], environment="production")}
        self.assertEqual("unknown", prepare_checks([conflict], windows)[0]["status"])
        self.assertEqual("conflict", prepare_checks([same], windows)[0]["status"])
        self.assertEqual("unknown", prepare_checks([same], wrong_environment)[0]["status"])

    def test_tool_candidate_discards_recommendations_about_another_alert_event(self):
        missed = "Test OBS-41 produced a dead-letter event in pre-production, but the operations incident queue received no notification."
        received = "SEC-TIMELINE-33 final test record: on-call received the high-risk event alert in staging."
        windows = {"E1": excerpt("E1", missed + "\n" + received)}
        candidate = {"reference": "SEC04-BP02", "title": "A dead-letter alert was missed. Sec-Timeline-33 also has conflicting records.",
                     "detail": "Production batches failed. Design an unrelated dashboard.",
                     "action": "Reconcile both events and add a dashboard.",
                     "verification": "Replay both alert paths.",
                     "evidence": {"evidence": "E1", "quote": missed}}
        tools = [{"name": "AWS Well-Architected Review", "reference": "WA run", "findings": [candidate]}]
        result, = scope_tool_findings(tools, windows, {})
        safe, = result["findings"]
        self.assertIn("OBS-41", safe["title"])
        self.assertEqual(missed, safe["evidence"]["quote"])
        self.assertNotIn("SEC-TIMELINE-33", str(safe).upper())
        self.assertNotIn("dashboard", str(safe))
        self.assertNotIn("Production batches failed", str(safe))
        self.assertIn("receipt", safe["verification"])
        rule = {"tool": tools[0]["name"], "run": "WA run", "record": "SEC04-BP02", "title": candidate["title"],
                "control": "AU-6", "relation": "supports", "finding": {"page": "1", "version": "4", "quote": missed}}
        link, = bind_links([result], [rule], windows, ["AU-6"])
        self.assertEqual("bound", link["state"])
        self.assertEqual(safe["title"], link["title"])
        mismatched, = bind_links([result], [{**rule, "evidence": {**rule["finding"], "quote": received}}],
                                 windows, ["AU-6"])
        self.assertEqual("follow-up", mismatched["state"])

        combined = dict(candidate, evidence={"evidence": "E1", "quote": windows["E1"]["text"]})
        result, = scope_tool_findings([dict(tools[0], findings=[combined])], windows, {})
        safe, = result["findings"]
        self.assertEqual(missed, safe["evidence"]["quote"])

        alternate = "Test OPS-218 produced an event, but the incident queue received no notification."
        windows["E1"] = excerpt("E1", missed + "\n" + alternate)
        combined = dict(candidate, evidence={"evidence": "E1", "quote": windows["E1"]["text"]})
        result, = scope_tool_findings([dict(tools[0], findings=[combined])], windows, {})
        safe, = result["findings"]
        self.assertNotIn("evidence", safe)
        self.assertIn("separate", safe["verification"])

    def test_supplier_review_requires_affirmative_evidence_of_a_missed_review(self):
        workshop = "The supplier risk workshop assigned Medium impact because manual escalation is required."
        missed = "The required quarterly supplier risk review was not performed."
        scheduled = "The required quarterly supplier risk review has never missed its deadline."
        windows = {row["id"]: row for row in (excerpt("E1", workshop), excerpt("E2", missed), excerpt("E3", scheduled))}
        first = candidate("SR-6", "E1", workshop, observation="No recurring review record was provided.")
        second = candidate("SR-6", "E2", missed, observation=missed)
        pending, confirmed, negated = prepare_checks([first, second, candidate("SR-6", "E3", scheduled)], windows)
        self.assertEqual("unknown", pending["status"])
        self.assertIn("review history", pending["verification"])
        self.assertEqual("gap", confirmed["status"])
        self.assertEqual("unknown", negated["status"])

    def test_recovery_mapping_review_uses_existing_risk_without_changing_control_verdict(self):
        windows = {"E8": excerpt("E8", RTO)}
        checks = [candidate("CP-4", "E8", RTO),
                  {"control":"CP-10", "status":"unknown", "verification":"Obtain restoration evidence."}]
        risks = build_risks(checks, [], windows, {"CP-10"})
        link = {"state":"bound", "control":"CP-10", "relation":"supports",
                "finding":{"evidence":"E8","quote":RTO}, "evidence":{"evidence":"E8","quote":RTO}}
        apply_links(risks, [link], windows)
        request, = missing_requests(checks, {"CP-10"}, risks=risks)
        self.assertEqual("mapping-pending", request["status"])
        self.assertEqual([risks[0]["id"]], request["risks"])
        self.assertEqual("unknown", checks[1]["status"])
        report = appendix([], checks, Catalog(), windows, [], [request], {}, risks)
        self.assertIn("Mapping review pending", report)
        self.assertIn("R1", report)

    def test_threat_designer_reuses_an_unchanged_diagram_and_reruns_for_new_bytes(self):
        with TemporaryDirectory() as directory:
            store = Store(Path(directory) / "sra.sqlite")
            flow = Pipeline(store, Catalog(), None, Mock(model="offline-test"), resume=False)
            self.addCleanup(flow.pool.shutdown)
            diagram = Path(directory) / "architecture.png"
            png = b"\x89PNG\r\n\x1a\n"
            diagram.write_bytes(png + b"before")
            def generate(_, snapshot, **kwargs):
                return {"id":snapshot.read_bytes().hex(), "status":"COMPLETE", "threat_list":{"threats":[{"name":"Restore delay"}]}}
            with patch("sra.automation.run_threat_designer", side_effect=generate) as native:
                first = flow.threat_result(flow.cache_for("case-a"), diagram)
                reused = flow.threat_result(flow.cache_for("case-a"), diagram)
                diagram.write_bytes(png + b"after")
                changed = flow.threat_result(flow.cache_for("case-a"), diagram)
                isolated = flow.threat_result(flow.cache_for("case-b"), diagram)
            self.assertEqual(3, native.call_count)
            self.assertTrue(reused["_checkpoint_reused"])
            self.assertFalse(isolated["_checkpoint_reused"])
            self.assertEqual(first["id"], reused["id"])
            self.assertNotEqual(first["id"], changed["id"])
    def test_numeric_facts_bind_observed_target_and_program_calculates_delta(self):
        raw = candidate("CP-10", "E8", RTO, observation="The recovery took 94 minutes and exceeded the approved 60-minute RTO by 34 minutes.")
        doc = excerpt("E8", RTO)
        record = validate({"assessments": [raw]}, ["CP-10"], [doc])[0]
        self.assertEqual("gap", record["status"])
        self.assertIn("34 minutes", record["observation"])
        self.assertEqual("34", record["fact"]["overrun"])
        raw["observation"] = raw["observation"].replace("by 34 minutes", "by 35 minutes")
        self.assertEqual("unknown", validate({"assessments": [raw]}, ["CP-10"], [doc])[0]["status"])

    def test_offboarding_does_not_promote_one_observation_to_continuous_access_or_a_requirement(self):
        raw = candidate("AC-2", "E4", OFFBOARD, observation="The partner retained access for at least 45 minutes.",
                        expected="Account disablement must be immediate.", requirement_evidence="E4",
                        requirement_quote=OFFBOARD)
        record = validate({"assessments": [raw]}, ["AC-2"], [excerpt("E4", OFFBOARD)])[0]
        self.assertEqual("gap", record["status"])
        self.assertIn("45-minute mark", record["observation"])
        self.assertNotIn("at least", record["observation"])
        self.assertNotIn("expected", record)

    def test_distinct_failures_remain_separate_and_cross_control_links_use_the_same_issue(self):
        window = excerpt("E5", INGRESS + "\n" + KEY)
        windows = {"E5": window, "E8": excerpt("E8", RTO)}
        checks = [candidate("SC-7","E5",INGRESS), candidate("AC-6","E5",INGRESS,observation="Different wording."),
                  candidate("SC-28","E5",KEY), candidate("CM-6","E5",window["text"]),
                  candidate("CP-4","E8",RTO)]
        risks = build_risks(checks, [], windows, {"CP-10", "SC-7", "SC-28"})
        self.assertEqual(3, len(risks))
        restoration = next(row for row in risks if row["evidence"] == "E8")
        link = {"state":"bound", "control":"CP-10", "relation":"supports",
                "finding":{"evidence":"E8","quote":RTO}, "evidence":{"evidence":"E8","quote":RTO}}
        apply_links(risks, [link], windows)
        self.assertEqual(restoration["id"], link["risk"])
        self.assertTrue(restoration["issue_id"])

    def test_hub_stores_immutable_decisions_scoped_to_parent_case_and_clears_revoked_material(self):
        with TemporaryDirectory() as directory:
            hub = ProjectHub(Store(Path(directory) / "sra.sqlite"))
            snapshot = hub.begin("case-a", "space:project", {"sources": [{"source_id": "42", "source_version": "4"}]})
            hub.record("case-a", snapshot, "assessment", "CP-10", [{"control":"CP-10"}])
            self.assertEqual([[{"control":"CP-10"}]], hub.records("case-a", snapshot, "assessment"))
            hub.seal("case-a", snapshot, {"checks": [{"control":"CP-10"}]})
            self.assertEqual({"checks":[{"control":"CP-10"}]}, hub.decision("case-a", snapshot))
            with self.assertRaises(SRAError):
                hub.record("case-a", snapshot, "assessment", "CP-10", [])
            with self.assertRaises(SRAError):
                hub.decision("case-b", snapshot)
            hub.clear("case-a")
            with self.assertRaises(SRAError):
                hub.decision("case-a", snapshot)

    def test_refresh_reuses_profile_and_batches_that_do_not_read_the_changed_source(self):
        fixture = json.loads((Path(__file__).parents[1] / "validation/cases/settlement.json").read_text())
        pages = fixture["pages"]
        pages["616"] = dict(pages["609"], source_id="616", source_version="2",
                            text="The release workshop rated impact High and likelihood Medium because the release gate can pass without a scan when the scanner is unavailable.\n"
                                 "The supplier workshop rated impact and likelihood Medium because partner escalation is required for some incident categories and requires manual routing.")
        metadata = {key: {field: row[field] for field in ("kind", "phase", "environment")}
                    for key, row in pages.items() if row["classification"] == "Internal" and key != "613"}
        rovo = Mock()
        rovo.page.side_effect = lambda key: dict(pages[key])
        rovo.children.side_effect = lambda key, **_: [page["source_id"] for page in pages.values() if page["parent_id"] == key]
        model = Mock(model="offline-scope")
        calls = []

        def respond(_, payload, __):
            if payload["review"] == "sra-project-profile":
                root = payload["evidence"][0]
                quote = next(line for line in root["text"].splitlines() if 30 < len(line) < 260)
                return {"fields":{"purpose":{"value":quote, "quote":quote, "evidence":root["id"]}}}
            return {"reviews":[{"id": row["id"], "verdict":"supported", "basis":"design"} for row in payload["claims"]]}

        def assess(controls, material, *, scope):
            calls.append(tuple(c["id"] for c in controls))
            return {"assessments":[{"control": c["id"], "status":"unknown"} for c in controls]}

        model.request_json.side_effect = respond
        model.assess_documents.side_effect = assess
        with TemporaryDirectory() as directory, patch.dict("os.environ", {
                "SRA_CONTROL_IDS":" ".join(fixture["controls"]), "SRA_ROVO_AI_CLASSES":"Internal"}, clear=True):
            store = Store(Path(directory) / "workbench.sqlite")
            (Path(directory) / "projects.json").write_text(json.dumps({"601": {"evidence_pages": metadata}}))
            tools = AssessmentTools(Path(directory))
            flow = Pipeline(store, Catalog(), rovo, model, tools=tools, resume=False)
            self.addCleanup(flow.pool.shutdown)
            case_id = store.create(new_assessment({"name":"Versioned settlement", "root":"601", "prior":"603", "type":"change"}))["id"]
            flow.run(case_id)
            first = store.get(case_id)["job"]
            self.assertEqual("ready", first["stage"], first.get("error"))
            snapshot = first["hub_snapshot"]
            source = flow.hub.intake(case_id, snapshot)["windows"]
            batches = flow.hub.records(case_id, snapshot, "plan")
            seen = [[source[item["id"]]["page_id"] for item in material] for _, material in batches]
            profile = model.request_json.call_args_list[0].args[1]["evidence"]
            profile_ids = {source[item["id"]]["page_id"] for item in profile}
            changed = next(ident for items in seen for ident in items if sum(ident in batch for batch in seen) == 1
                           and ident not in profile_ids and ident not in {"601","603"})
            index = next(n for n, items in enumerate(seen) if changed in items)
            before = list(calls)
            self.assertGreater(len(before), 1)
            pages[changed]["source_version"] = "99"
            flow.schedule(case_id)
            for _ in range(150):
                second = store.get(case_id)["job"]
                if second["stage"] in {"ready", "review-needed", "failed"}:
                    break
                time.sleep(.01)
            self.assertEqual("ready", second["stage"], second.get("error"))
            self.assertEqual([before[index]], calls[len(before):])
            self.assertEqual(1, sum(call.args[1]["review"]=="sra-project-profile" for call in model.request_json.call_args_list))
            self.assertNotEqual(snapshot, second["hub_snapshot"])
            self.assertIn(second["hub_snapshot"], second["report"])
            self.assertIsNotNone(flow.hub.decision(case_id, snapshot))
            previous_calls = list(calls)
            flow.versions["assessment"] += "-local-validation-change"
            flow.run(case_id)
            self.assertEqual("ready", store.get(case_id)["job"]["stage"])
            self.assertEqual(previous_calls, calls)
