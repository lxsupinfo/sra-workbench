import json
import unittest
from sra.project_issues import qualify_risk_impacts
from types import SimpleNamespace

from sra.assessment import BATCH_CONTROLS, BATCH_EVIDENCE_BYTES, BATCH_EXCERPTS, plan
from sra.catalog import Catalog


def page(number, title, body, *, kind="test", phase="target", environment="pre-production"):
    return {"key": f"E{number}", "source_id": str(number), "source_version": "7", "title": title, "role": "current",
            "kind": kind, "phase": phase, "environment": environment, "text": body}


class EvidenceSelectionTest(unittest.TestCase):
    def test_privileged_access_assessment_routes_effective_configuration_to_the_right_control(self):
        fixtures = [
            page(1, "Access lifecycle exercise",
                 "The test recorded disabled access after a timed review of administrative role membership and privilege."),
            page(2, "Entitlements export",
                 "The staging PAM Support-View group inherited the PlatformAdministrator role through a nested directory group. "
                 "The approved role matrix limits Support-View to session metadata read access.", kind="configuration"),
            page(3, "Network boundary export",
                 "The staging admin worker ingress policy allows connections from the entire shared test VPC. "
                 "The approved boundary requires only the managed broker security group.", kind="configuration"),
            page(4, "Audit storage configuration",
                 "The staging audit archive configuration export grants the PAM platform support role permission to change audit retention. "
                 "The approved audit policy reserves that permission for the independent Audit Custodian role.", kind="configuration"),
            page(5, "SOC rehearsal", "The desk received an alert related to audit monitoring, reporting and incident review."),
        ]
        trace = {}
        plan(Catalog(), ["AC-6", "SC-7", "AU-9"], fixtures, trace=trace)
        self.assertEqual(["E2", "E3", "E4"], [trace[code]["anchors"][0] for code in ("AC-6", "SC-7", "AU-9")])
    def test_contingency_plan_test_stays_with_cp4_in_a_mixed_batch(self):
        recovery = page(7, "Measured recovery", "Recovery exercise PAY-DR-61 restored a payment ledger in 68 minutes. "
                        "The approved recovery time objective is 45 minutes. The team did not capture timing by recovery stage.")
        records = [
            page(1, "Access test", "An IAM test recorded denied access, contingency account management and incident readiness."),
            page(2, "Gate test", "The test recorded a release candidate that advanced when dependency scanning failed.", kind="change"),
            page(3, "Supplier workshop", "Supplier risk reviews, monitoring and assurance records are due annually.", kind="attestation"),
        ]
        trace = {}
        batches, _ = plan(Catalog(), ["CP-4", "RA-5", "SR-6", "CM-3"], [*records, recovery], trace=trace)
        self.assertEqual("E7", trace["CP-4"]["anchors"][0])
        self.assertIn("E7", next(row["suggested_evidence"] for controls, _ in batches for row in controls if row["id"] == "CP-4"))
    def test_project_records_win_over_verbose_even_mislabeled_guidance(self):
        guides = [
            page(i, "General operating handbook",
                 "Network system monitoring alert detection audit logs. Disaster recovery reconstitution failover and "
                 "contingency backup restore planning. Encryption KMS key management and protection at rest. "
                 "Teams should follow these guidelines for every environment.", kind="test")
            for i in range(1, 7)
        ]
        positives = [
            page(7, "Recovery drill", "Recovery test WRS-42 restored a usable register in 72 minutes. The approved target is 45 minutes."),
            page(8, "Queue configuration", "The failed notice queue uses an SQS-owned encryption key. Its approved policy requires a customer-managed KMS key.",
                 kind="configuration"),
            page(9, "Alert exercise", "The operations desk received event ALERT-802 during the exercise."),
        ]
        trace = {}
        batches, _ = plan(Catalog(), ["SI-4", "CP-10", "SC-28"], guides + positives, trace=trace)
        materials = {item["id"] for _, evidence in batches for item in evidence}
        self.assertTrue({"E7", "E8", "E9"} <= materials)
        self.assertEqual(["E7"], trace["CP-10"]["anchors"])

    def test_splits_when_distinct_relevant_sources_exceed_a_batch(self):
        names = ["lynx", "cougar", "ocelot", "karakal", "bobcat", "jaguar", "cheetah", "serval"]
        ids = [f"XX-{n}" for n in range(1, len(names) + 1)]
        catalog = SimpleNamespace(controls={key: {"title": name, "objectives": []} for key, name in zip(ids, names)})
        pages = [page(n, name, f"Operational test RUN-{100+n} recorded the {name} response.") for n, name in enumerate(names, 1)]
        batches, _ = plan(catalog, ids, pages)
        self.assertGreater(len(batches), 1)
        self.assertEqual(ids, [control["id"] for group, _ in batches for control in group])
        for group, material in batches:
            self.assertLessEqual(len(group), BATCH_CONTROLS)
            self.assertLessEqual(len(material), BATCH_EXCERPTS)
            for control in group:
                expected = f"E{int(control['id'].split('-')[1])}"
                self.assertIn(expected, control["suggested_evidence"])
                self.assertIn(expected, {item["id"] for item in material})

    def test_keeps_separate_records_for_the_same_event_and_scope(self):
        guides = [page(i, "Monitoring handbook", "Security monitoring alert detection reporting. " * 5,
                       kind="document", phase="current") for i in range(1, 8)]
        records = [
            page(8, "Importer reconciliation",
                 "The system monitoring rehearsal recorded that the desk received notification event ALERT-802."),
            page(9, "Operations acknowledgement", "ALERT-802 timed out."),
            page(10, "Prior deployment test", "The operations desk received another alert for ALERT-802 in production.",
                 environment="production"),
        ]
        trace = {}
        batches, _ = plan(Catalog(), ["SI-4"], guides + records, trace=trace)
        controls, material = batches[0]
        self.assertTrue({"E8", "E9"} <= {item["id"] for item in material})
        self.assertEqual({"E8", "E9"}, set(trace["SI-4"]["anchors"]))
        self.assertEqual(["E8", "E9"], controls[0]["suggested_evidence"])

    def test_preserves_test_result_expressed_as_access_that_still_works(self):
        pages = [
            page(1, "Account management", "Account management access account role entitlement separation permissions.",
                 kind="document"),
            page(2, "Offboarding drill", "In IAM-OFF-17, the disabled partner account could still submit a message "
                 "45 minutes after offboarding."),
        ]
        trace = {}
        plan(Catalog(), ["AC-2"], pages, trace=trace)
        self.assertEqual("project-record", trace["AC-2"]["basis"])
        self.assertEqual(["E2"], trace["AC-2"]["anchors"])

    def test_splits_on_serialized_utf8_budget_before_dropping_control_evidence(self):
        names = ["lynx", "cougar", "ocelot"]
        ids = ["XX-1", "XX-2", "XX-3"]
        catalog = SimpleNamespace(controls={key: {"title": name, "objectives": []} for key, name in zip(ids, names)})
        pages = [page(number, name, f"The test recorded the {name} result. " + "🔍" * 2750)
                 for number, name in enumerate(names, 1)]
        batches, _ = plan(catalog, ids, pages)
        self.assertEqual([2, 1], [len(group) for group, _ in batches])
        for group, material in batches:
            self.assertLessEqual(len(json.dumps(material, ensure_ascii=False).encode("utf-8")), BATCH_EVIDENCE_BYTES)
            for control in group:
                self.assertIn(f"E{control['id'][-1]}", control["suggested_evidence"])
class ScopedImpactTest(unittest.TestCase):
    def test_exact_network_gap_explains_potential_effect_without_claiming_production_exposure(self):
        quote = ("The staging admin worker ingress policy allows connections from the entire shared test VPC; "
                 "the approved boundary design requires only the managed PAM broker security group.")
        risk = {"evidence": "E1", "quote": quote, "control": "SC-7", "impact": "Everyone can access production."}
        source = {"page_id": "2", "role": "current", "phase": "target", "kind": "configuration",
                  "environment": "staging", "text": quote}
        qualify_risk_impacts([risk], {"E1": source}, "1")
        self.assertIn("reach the management interface", risk["scenario"])
        self.assertIn("If", risk["impact"])
        self.assertNotIn("Everyone can access production", risk["impact"])
