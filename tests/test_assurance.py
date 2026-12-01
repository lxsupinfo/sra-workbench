import unittest
from unittest.mock import Mock

from sra.assessment import evidence_windows, plan
from sra.assurance import build_risks, review_claims
from sra.catalog import Catalog
from sra.core import SRAError
from sra.evidence_sources import collect_pages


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
