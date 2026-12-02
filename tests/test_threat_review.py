import unittest

from sra.assessment import BATCH_EXCERPTS, plan
from sra.catalog import Catalog
from sra.threat_review import MAX_PRIORITY_SCENARIOS, THREAT_DESIGNER, link_verified, prioritize, record_selected


class ThreatReviewTest(unittest.TestCase):
    def test_planner_admits_focused_current_record_within_existing_budget(self):
        pages = []
        for index in range(1, 11):
            pages.append({"key": f"E{index}", "source_id": str(80 + index), "source_version": "3",
                          "role": "current", "phase": "target", "environment": "staging", "kind": "test",
                          "text": f"DR-{index} recorded recovery restoration restore rto rpo elapsed minutes ledger."})
        quote = "DR-779 recorded that the billing register recovered after its required deadline."
        pages.extend([
            dict(pages[0], key="E11", source_id="91", text=quote),
            dict(pages[0], key="E12", source_id="92", role="prior", phase="prior", text=quote),
            dict(pages[0], key="E13", source_id="93", kind="vendor-reference", text=quote),
        ])
        baseline, windows = plan(Catalog(), ["CP-10"], pages)
        self.assertNotIn("E11", {row["id"] for row in baseline[0][1]})
        tools = [{"name": THREAT_DESIGNER, "reference": "TD-88", "state": "native-run", "findings": [
            {"title": "Recovery of the billing register exceeds the deadline", "target": "Billing register", "reference": "Threat 1"},
        ]}]
        reviews = prioritize(tools, [], windows, ["CP-10"], {"CP-10"})
        item, = reviews
        self.assertEqual(["E11"], item["candidates"])
        batches, _ = plan(Catalog(), ["CP-10"], pages, focus={"CP-10": item["candidates"]})
        record_selected(reviews, batches)
        self.assertEqual(["E11"], item["selected"])
        self.assertLessEqual(len(batches[0][1]), BATCH_EXCERPTS)

        unsupported = {"id": "R1", "controls": ["CP-10"], "evidence": "E11", "quote": quote, "review": "insufficient"}
        self.assertEqual([], link_verified(reviews, [unsupported], windows))
        self.assertEqual("evidence-needed", item["state"])

    def test_catalogue_budget_does_not_promote_unrelated_conditions_or_uncompleted_tool(self):
        tool = {"name": THREAT_DESIGNER, "reference": "TD-1", "state": "native-partial", "findings": [
            {"title": "Ambiguous design", "target": "System", "reference": "Threat 1"},
            {"title": "Missing MFA for privileged sign-in", "target": "Identity provider", "reference": "Threat 2"},
        ]}
        self.assertEqual([], prioritize([tool], [], {}, ["IA-2"], {"IA-2"}))
        tool["state"] = "native-run"
        rows = prioritize([tool], [], {}, ["IA-2"], {"IA-2"})
        self.assertEqual([("Threat 2", "IA-2", "evidence-needed")],
                         [(row["record"], row["control"], row["state"]) for row in rows])
        tool["findings"] = [{"title": f"Missing MFA on {asset} portal", "target": f"{asset} portal", "reference": f"Threat {i}"}
                            for i, asset in enumerate(("Billing", "Admin", "VPN", "Backup", "Support", "Cloud", "Developer", "Ops"), 1)]
        self.assertEqual(MAX_PRIORITY_SCENARIOS, len(prioritize([tool], [], {}, ["IA-2"], {"IA-2"})))
