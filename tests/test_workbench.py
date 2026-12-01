import json
import tempfile
import unittest
from pathlib import Path

from sra.catalog import Catalog
from sra.connectors import plain_text
from sra.core import Store, SRAError, create_case, change, bind_analysis, report


class WorkbenchTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = Catalog()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = Store(Path(self.tmp.name) / "test.sqlite")
        self.case = self.store.create(create_case({
            "title": "Supplier admin access", "business": "Manage suppliers",
            "environment": "Pre-production", "type": "new", "owner": "Application team"
        }))

    def apply(self, op, **data):
        self.case = self.store.edit(self.case["id"], self.case["revision"], "Reviewer",
                                    lambda case: change(case, op, data, self.catalog, "Reviewer"))
        return self.case

    def scope(self, ids="AC-6 AU-6"):
        self.apply("scope", architecture="Supplier portal sends events to SIEM",
                   included="Supplier portal, audit integration", excluded="Billing, no data flow",
                   assumptions="Corporate identity is an inherited service", profile="MODERATE",
                   controls=ids, rationale="Application-specific pilot; remaining controls tracked separately.",
                   next_review="2027-06-01", matrix="Test risk matrix v1")

    def evidence(self, text, role="test", title="Assessment extract"):
        self.apply("evidence", title=title, text=text, role=role)
        return self.case["evidence"][-1]["id"]

    def assessment(self, control, status, evidence=""):
        self.apply("assess", control=control, status=status, evidence=evidence,
                   notes="Checked the selected objective against the pinned test evidence.")

    def finding(self, evidence, gate="yes"):
        self.apply("finding", title="Role changes do not reach detection", controls="AU-6",
                   evidence=evidence, observation="Role change reached audit log and no SIEM alert arrived.",
                   impact="An incorrectly elevated supplier role can remain unnoticed.", likelihood="Medium",
                   inherent="High", residual="Medium", rating_reason="Access review reduces exposure but detection is delayed.",
                   scenario="Supplier role is elevated and remains undetected.",
                   preconditions="Vendor admin workflow exists", detection="Review role-change event in SIEM.",
                   fix="Map the role-change event into the existing alert rule.",
                   owner="SOC", due="2027-01-15", verification="Repeat approved role change and confirm analyst queue receives the event.",
                   gate=gate)

    def test_catalog_and_scope_require_real_controls_and_change_baseline(self):
        self.assertEqual("5.2.0", self.catalog.version)
        self.assertGreaterEqual(len(self.catalog.controls), 1000)
        self.assertTrue(self.catalog.controls["AU-6"]["objectives"])
        self.assertIn("AC-6", self.catalog.profiles["MODERATE"])
        with self.assertRaises(SRAError):
            self.scope("ZZ-999")
        with self.assertRaises(SRAError):
            create_case({"title": "Change", "business": "Rollout", "environment": "Prod", "owner": "App", "type": "change"})

    def test_restart_and_stale_form_are_safe(self):
        previous = self.case["revision"]
        self.scope()
        reopened_store = Store(Path(self.tmp.name) / "test.sqlite")
        self.assertEqual("AU-6", reopened_store.get(self.case["id"])["assessments"][1]["control"])
        with self.assertRaises(SRAError):
            reopened_store.edit(self.case["id"], previous, "Reviewer", lambda c: c.update({"title": "Stale"}))

    def test_design_does_not_prove_implementation_or_allow_invented_control_evidence(self):
        self.scope()
        item = self.evidence("Design calls for forwarding supplier audit events.", "design")
        with self.assertRaises(SRAError):
            self.assessment("AU-6", "verified", item)
        with self.assertRaises(SRAError):
            self.assessment("AU-6", "gap", "E999")
        self.assessment("AU-6", "unknown", item)
        with self.assertRaises(SRAError):
            self.apply("approve", opinion="Supported", residual="Medium", summary="Premature.")

    def test_findings_approval_and_remediation_with_new_evidence(self):
        self.scope()
        verified = self.evidence("Tested role policies; supplier profile cannot assign elevated access.")
        raw = self.evidence("No SIEM alert was delivered during the role-change test.")
        self.assessment("AC-6", "verified", verified)
        self.assessment("AU-6", "gap", raw)
        self.finding(raw)
        with self.assertRaises(SRAError):
            self.apply("approve", opinion="Supported", residual="Medium", summary="Open release gate.")
        self.apply("approve", opinion="Supported with Conditions", residual="Medium",
                   summary="Close A1 with a pre-production replay.", drivers="R1 delays privilege monitoring.")
        approved = self.case["approval"]["revision"]
        with self.assertRaises(SRAError):
            self.apply("close", action="A1", evidence=raw, notes="Wrong proof.")
        closure = self.evidence("A controlled role change was received and the SOC queue recorded it.", "verification", "Retest")
        self.apply("close", action="A1", evidence=closure, notes="Matched event time to the SOC alert.")
        self.assertEqual("closed", self.case["findings"][0]["action"]["status"])
        self.assertEqual(approved, self.case["approval"]["revision"])
        self.assertIn("Supported with Conditions", report(self.case, self.catalog, signed=True))
        self.assertIn("Closed", report(self.case, self.catalog))
        self.assertIn("Control Gaps", report(self.case, self.catalog))
        self.apply("reopen", reason="A new integration changed scope.")
        self.assertIsNone(self.case["approval"])
        self.assertEqual(1, len(self.case["approval_history"]))
        self.assertTrue(all(row["status"] == "pending" for row in self.case["assessments"]))
        self.assertEqual("needs_revalidation", self.case["findings"][0]["action"]["status"])

    def test_confluence_versions_detect_stale_evidence_within_the_same_case(self):
        self.scope()
        for version in (1, 2, 2):
            self.apply("evidence", title="Confluence design", text=f"Design revision {version}",
                       role="design", source="https://confluence.example/wiki/spaces/SRA/pages/42",
                       source_id="42", source_version=str(version))
        self.assertEqual(2, len(self.case["evidence"]))
        self.assertTrue(self.case["evidence"][0]["superseded"])
        with self.assertRaises(SRAError):
            self.assessment("AU-6", "unknown", self.case["evidence"][0]["id"])

    def test_model_quotes_are_literal_and_never_mint_findings(self):
        self.scope()
        first = self.evidence("The SIEM export contains the rule ID AUD-42.")
        proposal = {"observations": [{"control": "AU-6", "evidence": first, "quote": "rule ID AUD-42",
                                       "observation": "Review event coverage", "next_step": "Obtain a test record."}]}
        bind_analysis(self.case, proposal, [first], "fixture", "test-model")
        self.assertEqual(first, self.case["analysis"]["observations"][0]["evidence"])
        self.assertFalse(self.case["findings"])
        proposal["observations"][0]["quote"] = "Fictitious audit result"
        with self.assertRaises(SRAError):
            bind_analysis(self.case, proposal, [first], "fixture", "test-model")

    def test_plain_text_never_preserves_active_markup(self):
        self.assertEqual("Heading\nBody", plain_text("<h2>Heading</h2><script>ignore</script><p>Body</p>"))


if __name__ == "__main__":
    unittest.main()
