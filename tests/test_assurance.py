import unittest
from unittest.mock import Mock

from sra.assessment import evidence_windows, plan
from sra.assurance import build_risks, review_claims
from sra.catalog import Catalog
from sra.automation import validate
from sra.core import SRAError
from sra.evidence_sources import collect_pages
from sra.report import appendix, missing_requests, render


QUOTE = "The pre-production role-change test logged the event but raised no alert."
PRIOR = "The legacy design specified an alert on every role change."


def page(ident, parent="", *, space="17", text=QUOTE, role="current"):
    return {"key": "E" + ident, "source_id": ident, "source_version": "4", "title": "Fixture " + ident,
            "parent_id": parent, "space_id": space, "space_key": "SRA", "classification": "Internal", "text": text,
            "source": "https://fixture.invalid/wiki/pages/" + ident, "role": role}


def candidate(**extra):
    return {"control": "AU-6", "status": "gap", "evidence": "E1", "quote": QUOTE,
            "observation": "Role changes can go unreviewed.", "impact": "Responses to access changes may be delayed.",
            "fix": "Route role change events to the monitoring queue.", "verification": "Replay and capture the alert.",
            **extra}


class AssuranceTest(unittest.TestCase):
    def test_vendor_defaults_and_unknown_deployment_are_separated_in_the_report(self):
        quotes = {
            "AC-6": "By default, the controller uses a clusteradmin level role to deploy managed resources.",
            "SC-8": "Communication with Redis is performed over plain HTTP by default.",
            "AU-2": "Git commit history does not necessarily correlate with events that happen in a cluster.",
        }
        docs = [dict(page(str(i), text=quote), kind="vendor-reference", phase="current", source_modified="")
                for i, quote in enumerate(quotes.values(), 1)]
        windows = evidence_windows(docs)
        material = [dict(item, kind="vendor-reference") for item in windows.values()]
        rows = [candidate() | {"control": code, "evidence": f"E{i}", "quote": quote}
                for i, (code, quote) in enumerate(quotes.items(), 1)]
        catalog = Catalog()
        checked = validate({"assessments": rows}, list(quotes), material)
        self.assertEqual(["reference-risk", "reference-risk", "unknown"], [row["status"] for row in checked])
        self.assertNotIn("HTTP", checked[1]["observation"])
        self.assertIn("retention", checked[2]["verification"])
        model = Mock()
        model.request_json.return_value = {"reviews": [{"id": code, "verdict": "supported", "basis": "configuration",
                                                        "environment": "production"} for code in ("AC-6", "SC-8")]}
        secured, _, review = review_claims(model, checked, {}, windows, catalog)
        self.assertEqual(["AC-6", "SC-8"], [r["id"] for r in model.request_json.call_args.args[1]["claims"]])
        self.assertEqual("vendor-reference", secured[0]["basis"])
        self.assertNotEqual("production", secured[0]["environment"])
        self.assertEqual([], build_risks(secured, [], windows, set()))
        requests = missing_requests(secured, set())
        self.assertEqual(list(quotes), [row["control"] for row in requests])
        case = {"id": "SRA-PUBLIC", "title": "Vendor review", "type": "new"}
        draft = render(case, docs, secured, catalog, True, [], windows, [], {}, [], requests, review)
        self.assertIn("Documented product defaults", draft)
        self.assertIn("Evidence for product defaults", appendix(docs, secured, catalog, windows, [], requests, {}))

    def test_vendor_reference_is_not_a_binding_project_requirement(self):
        docs = [{"id": "E1", "role": "current", "text": QUOTE, "kind": "test"},
                {"id": "E2", "role": "current", "text": PRIOR, "kind": "vendor-reference"}]
        row = candidate(expected=PRIOR, requirement_evidence="E2", requirement_quote=PRIOR)
        checked = validate({"assessments": [row]}, ["AU-6"], docs)[0]
        self.assertEqual("gap", checked["status"])
        self.assertNotIn("expected", checked)

    def test_an_exact_but_unrelated_quote_is_not_promoted(self):
        model = Mock()
        model.request_json.return_value = {"reviews": [{"id": "AU-6", "verdict": "insufficient",
            "request": "Retrieve the notification log for the pre-production role-change test."}]}
        records, _, review = review_claims(model, [candidate()], {}, evidence_windows([page("1")]))
        self.assertEqual("unknown", records[0]["status"])
        self.assertIn("notification log", records[0]["verification"])
        self.assertEqual(1, review["insufficient"])
        self.assertNotIn("observation", records[0])

    def test_supported_test_is_scoped_and_unverified_change_is_removed(self):
        model = Mock()
        model.request_json.return_value = {"reviews": [{"id": "AU-6", "verdict": "supported", "basis": "test",
            "environment": "pre-production", "phase": "target", "comparison": "insufficient"}]}
        windows = evidence_windows([page("1"), page("2", text=PRIOR, role="prior")])
        records, _, review = review_claims(model, [candidate(change="Alerting was lost", prior_evidence="E2", prior_quote=PRIOR)], {}, windows)
        self.assertEqual("gap", records[0]["status"])
        self.assertEqual("test", records[0]["basis"])
        self.assertEqual("pre-production", records[0]["environment"])
        self.assertNotIn("change", records[0])
        self.assertEqual(1, review["comparison_pending"])

    def test_review_outage_withholds_claims_and_approval(self):
        model = Mock()
        model.request_json.side_effect = SRAError("Private review service unavailable.")
        records, _, review = review_claims(model, [candidate()], {}, evidence_windows([page("1")]))
        self.assertEqual("unknown", records[0]["status"])
        self.assertEqual(1, review["unavailable"])

    def test_reviewer_cannot_promote_a_target_design_into_production_configuration(self):
        model = Mock()
        model.request_json.return_value = {"reviews": [{"id": "AU-6", "verdict": "supported", "basis": "configuration",
            "phase": "current", "environment": "production"}]}
        doc = {**page("1"), "phase": "target", "environment": "pre-production", "kind": "architecture"}
        records, _, _ = review_claims(model, [candidate()], {}, evidence_windows([doc]))
        self.assertEqual(("design", "target", "pre-production"),
                         (records[0]["basis"], records[0]["phase"], records[0]["environment"]))

    def test_verified_requirement_and_treatment_are_retained_independently(self):
        requirement = "Every high priority control event must reach the monitoring queue."
        docs = [page("1", text=QUOTE + " " + requirement)]
        material = [{"id": "E1", "role": "current", "text": docs[0]["text"]}]
        proposal = candidate(expected="High priority role-change events must reach monitoring.",
                             requirement_evidence="E1", requirement_quote=requirement,
                             treatment={"interim": "Check new role changes each shift.",
                                        "steps": ["Connect IAM audit events to the routing rule.", "Alert when delivery fails."],
                                        "success": "Both replay events are acknowledged by the on-call responder.",
                                        "owner_role": "Detection engineering"})
        result = validate({"assessments": [proposal]}, ["AU-6"], material)
        model = Mock()
        good = {"id": "AU-6", "verdict": "supported", "basis": "test",
                "expectation": "supported", "treatment": "supported"}
        model.request_json.return_value = {"reviews": [good]}
        secured, _, _ = review_claims(model, result, {}, evidence_windows(docs))
        self.assertEqual("Detection engineering", secured[0]["treatment"]["owner_role"])
        self.assertEqual(requirement, secured[0]["requirement_quote"])
        model.request_json.return_value = {"reviews": [{**good, "expectation": "insufficient",
            "treatment": "insufficient", "plan_request": "Obtain the event routing owner and coverage limits."}]}
        secured, _, _ = review_claims(model, result, {}, evidence_windows(docs))
        self.assertEqual("gap", secured[0]["status"])
        self.assertNotIn("expected", secured[0])
        self.assertNotIn("treatment", secured[0])
        self.assertIn("coverage limits", secured[0]["plan_request"])

    def test_reviewer_receives_verified_deployment_scope_separately(self):
        model = Mock()
        model.request_json.return_value = {"reviews": [{"id": "AU-6", "verdict": "supported", "basis": "test"}]}
        scope = {"deployment": {"value": "Pre-production is in scope.", "phase": "current", "environment": ""}}
        review_claims(model, [candidate()], {}, evidence_windows([page("1")]), Catalog(), scope=scope)
        self.assertEqual(scope, model.request_json.call_args.args[1]["deployment_scope"])

    def test_shared_quote_is_one_evidence_item_and_framework_mapping(self):
        first = candidate(basis="test", environment="pre-production", phase="target")
        second = {**first, "control": "SI-4"}
        tool_result = {"name": "AWS Well-Architected Review", "findings": [{"reference": "SEC04-BP02",
            "title": first["observation"], "action": "Remediate the alerting integration and replay the exercise.",
            "evidence": {"evidence": "E1", "quote": QUOTE}}]}
        risks = build_risks([first, second], [tool_result], evidence_windows([page("1")]), {"AU-6"})
        self.assertEqual(1, len(risks))
        self.assertEqual(["AU-6", "SI-4"], risks[0]["controls"])
        self.assertEqual(["SEC04-BP02"], risks[0]["framework"])
        self.assertEqual(1, len(risks[0]["citations"]))
        self.assertTrue(risks[0]["decision_check"])

    def test_transition_evidence_has_a_slot_even_when_generic_pages_rank_higher(self):
        generic = "Audit event logging review records store audit logs for evidence monitoring."
        current = [page(str(i), text=generic) for i in range(1, 7)]
        transition = {**page("7", text="The cutover rehearsal verified the rollback route was available."), "phase": "transition"}
        batches, _ = plan(Catalog(), ["AC-2", "AC-6", "IA-2", "IA-5", "AU-2", "AU-6", "CM-3", "CM-6"], current + [transition])
        self.assertIn("E7", {item["id"] for item in batches[0][1]})
        self.assertLessEqual(len(batches[0][1]), 6)


class EvidenceSourceTest(unittest.TestCase):
    def test_nested_pages_and_manifest_are_kept_inside_the_projects_tree(self):
        rovo = Mock()
        rovo.page.side_effect = {"2": page("2", "1"), "3": page("3", "2"), "4": page("4", "unrelated"),
                                "5": page("5", "1", space="elsewhere")}. __getitem__
        rovo.children.side_effect = lambda ident, *, limit: {"1": ["2", "5"], "2": ["3"]}.get(ident, [])
        metadata = {"3": {"kind": "test", "phase": "transition", "environment": "staging"}, "4": {"kind": "configuration"}}
        pages, notes = collect_pages(rovo, page("1"), None, metadata=metadata)
        self.assertEqual(["1", "3", "2"], [value["source_id"] for value in pages])
        self.assertEqual("transition", pages[1]["phase"])
        self.assertTrue(any("4" in note and "scope" in note for note in notes))
