import unittest
from unittest.mock import Mock

from sra.assessment import evidence_location, plan, evidence_windows, project_profile
from sra.automation import validate
from sra.catalog import Catalog
from sra.core import SRAError
from sra.diagnostics import check_connectors


LATE = "Administrator role changes reach the audit log but do not trigger a SIEM alert."
BASELINE = "The prior release generated an alert for each administrator role change."


def page(key, text, role="current"):
    return {"key": key, "source_id": "42", "source_version": "7",
            "title": "Supplier access", "role": role, "text": text}


class AssessmentEvidenceTest(unittest.TestCase):
    def test_project_profile_only_uses_literal_current_project_evidence(self):
        model = Mock()
        model.request_json.return_value = {"fields": {
            "architecture": {"value": "Current design", "evidence": "E1", "quote": LATE},
            "purpose": {"value": "The retired design", "evidence": "E2", "quote": BASELINE},
            "network": {"value": "Made up", "evidence": "E1", "quote": "Not present in the current page."},
        }}
        result = project_profile(model, [page("E1", LATE), page("E2", BASELINE, "prior")])
        self.assertEqual({"architecture"}, set(result))
        self.assertIn("page 42 v7", result["architecture"]["location"])
        self.assertNotIn(BASELINE, str(model.request_json.call_args))

    def test_selects_late_control_evidence_and_keeps_its_source_location(self):
        intro = "\n".join(f"Supplier planning record {i} catalogues ordinary inventory batches." for i in range(110))
        pages = [page("E1", intro + "\n\nAudit review and logging\n" + LATE)]
        batches, windows = plan(Catalog(), ["AU-6"], pages)
        _, material = batches[0]
        thing = next(item for item in material if LATE in item["text"])
        self.assertIn("extracted lines 113", evidence_location({"evidence": thing["id"], "quote": LATE}, windows))
        self.assertEqual("7", windows[thing["id"]]["version"])
        self.assertLessEqual(sum(len(item["text"]) for item in material), 16_800)

    def test_evidence_batches_are_bounded_and_keep_prior_separate(self):
        ids = ["AC-2", "AC-6", "IA-2", "IA-5", "AU-2", "AU-6",
               "CM-3", "CM-6", "CP-9", "IR-4", "RA-5", "SA-9",
               "SC-7", "SC-8", "SC-28", "SI-4"]
        batches, _ = plan(Catalog(), ids, [page("E1", LATE), page("E2", BASELINE, "prior")])
        self.assertEqual(ids, [row["id"] for group, _ in batches for row in group])
        self.assertTrue(all(len(group) <= 8 and len(material) <= 6 for group, material in batches))
        self.assertTrue(any(item["role"] == "prior" for item in batches[0][1]))

    def test_filtered_material_cannot_be_stitched_into_a_literal_quote(self):
        raw = page("E1", "A prior event was recorded.\npassword=synthetic-key\nNo alert reached the queue.")
        windows = list(evidence_windows([raw]).values())
        self.assertEqual(2, len(windows))
        self.assertFalse(any("password=" in x["text"] for x in windows))
        self.assertFalse(any("A prior event was recorded.\nNo alert" in x["text"] for x in windows))

    def test_change_needs_two_references_and_conflict_remains_unresolved(self):
        material = [
            {"id": "E1", "role": "current", "text": LATE},
            {"id": "E2", "role": "prior", "text": BASELINE},
            {"id": "E3", "role": "current", "text": "The production run book reports successful alert delivery."},
        ]
        change = {"control": "AU-6", "status": "gap", "evidence": "E1", "quote": LATE,
                  "observation": "An event did not generate an alert.", "impact": "Delays detection.",
                  "fix": "Enable the role-change rule.", "verification": "Replay an event and confirm the alert.",
                  "prior_evidence": "E2", "prior_quote": BASELINE, "change": "The documented alert was lost."}
        result = validate({"assessments": [change]}, ["AU-6"], material)[0]
        self.assertIn("documented alert", result["change"])
        change["prior_quote"] = "Made-up baseline"
        self.assertNotIn("change", validate({"assessments": [change]}, ["AU-6"], material)[0])
        conflict = {"control": "AU-6", "status": "conflict", "evidence": "E1", "quote": LATE,
                    "other_evidence": "E3", "other_quote": material[2]["text"],
                    "observation": "The test result and run book disagree."}
        observed = validate({"assessments": [conflict]}, ["AU-6"], material)[0]
        self.assertEqual("conflict", observed["status"])


class DiagnosticsTest(unittest.TestCase):
    def test_preflight_never_writes_and_sends_only_fixed_probe(self):
        rovo = Mock()
        rovo.page.side_effect = [
            {"source_id": "42", "space_id": "17", "parent_id": ""},
            {"source_id": "99", "space_id": "17", "parent_id": "42"},
        ]
        rovo.write_capability.return_value = True
        rovo.find_report.return_value = None
        model = Mock()
        model.request_json.return_value = {"check": "ok"}
        rows = check_connectors(rovo, model, "42", parent="99")
        self.assertTrue(all(item["result"] == "PASS" for item in rows))
        self.assertEqual({"probe": "sra-connection-check"}, model.request_json.call_args.args[1])
        rovo.create_report.assert_not_called()

    def test_unreachable_model_does_not_claim_readiness(self):
        rovo, model = Mock(), Mock()
        rovo.page.return_value = {"source_id": "42", "space_id": "17", "parent_id": ""}
        model.request_json.side_effect = SRAError("Bedrock connector returned HTTP 403.")
        rows = check_connectors(rovo, model, "42")
        self.assertEqual(["PASS", "FAIL", "SKIP"], [item["result"] for item in rows])


if __name__ == "__main__":
    unittest.main()
