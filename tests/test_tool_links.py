import unittest

from sra.assessment import plan
from sra.catalog import Catalog
from sra.tool_links import apply_links, bind_links, evidence_focus, infer_links


TEST = "In pre-production exercise E-17, the recorded role change generated no alert at the SOC."
RECORD = "The SOC recorded a role-change alert for exercise E-17 in pre-production."
TOOL = "Guardian Agent"


def evidence(ident, page, text, environment="pre-production", version="4"):
    return {"id": ident, "page": ident, "page_id": page, "version": version, "text": text, "role": "current",
            "kind": "test", "phase": "target", "environment": environment}


def pointer(page, quote, version="4"):
    return {"page": page, "version": version, "quote": quote}


def rule(**overrides):
    return {"tool": TOOL, "run": "guardian-42 v3", "record": "G41", "title": "Role-change evidence",
            "control": "AU-6", "relation": "disagrees", "finding": pointer("61", TEST),
            "evidence": pointer("62", RECORD), **overrides}


def risk():
    return {"id": "R1", "gap_id": "G1", "scenario_id": "TM1", "action_id": "A1", "controls": ["AU-6"],
            "evidence": "E1", "quote": TEST, "decision_check": False}


class ToolLinksTest(unittest.TestCase):
    def setUp(self):
        self.windows = {"E1": evidence("E1", "61", TEST), "E2": evidence("E2", "62", RECORD)}
        self.tools = [{"name": TOOL, "state": "native-read", "reference": "guardian-42 v3",
                       "findings": [{"reference": "G41", "title": "Role-change evidence",
                                     "action": "Replay a role change and reconcile both test records."}]}]

    def test_same_scope_conflict_is_bound_to_one_risk(self):
        links = bind_links(self.tools, [rule()], self.windows, ["AU-6"])
        self.assertEqual({"AU-6": ["E1", "E2"]}, evidence_focus(links))
        item = risk()
        apply_links([item], links, self.windows)
        self.assertTrue(item["evidence_disputed"])
        self.assertTrue(item["decision_check"])
        self.assertEqual("R1", links[0]["risk"])
        self.assertEqual("E2", item["tool_evidence"][0]["evidence"]["evidence"])

    def test_version_scope_or_tool_change_requires_evidence(self):
        variants = (
            ([rule(evidence=pointer("62", RECORD, version="old"))], self.windows, self.tools),
            ([rule()], {**self.windows, "E2": evidence("E2", "62", RECORD, environment="production")}, self.tools),
            ([rule(title="Changed finding")], self.windows, self.tools),
            ([rule()], self.windows, [{**self.tools[0], "state": "failed", "findings": []}]),
        )
        for rules, windows, tools in variants:
            with self.subTest(rules=rules, windows=windows, tools=tools):
                links = bind_links(tools, rules, windows, ["AU-6"])
                item = risk()
                apply_links([item], links, windows)
                self.assertEqual("follow-up", links[0]["state"])
                self.assertFalse(item.get("evidence_disputed"))

    def test_automatic_link_requires_one_current_risk_and_keeps_thresholds_separate(self):
        item = {**risk(), "control": "AU-6", "ratings": {"residual": None}}
        record = self.tools[0]["findings"][0]
        record["project_evidence"] = pointer("61", TEST, version="old")
        self.assertEqual([], infer_links(self.tools, [], [item], self.windows))
        record["project_evidence"] = pointer("61", TEST)
        self.assertEqual([], infer_links(self.tools, [], [item, {**item, "id": "R2"}], self.windows))
        automatic = infer_links(self.tools, [], [item], self.windows)
        apply_links([item], automatic, self.windows)
        self.assertEqual("reference", automatic[0]["relation"])
        self.assertIsNone(item["ratings"]["residual"])

    def test_grounded_tool_keyword_focus_is_budgeted_and_keeps_primary(self):
        pages = [{"key": f"E{i}", "source_id": str(60+i), "source_version": "4", "role": "current",
                  "phase": "target", "environment": "pre-production", "kind": "test" if i==1 else "document",
                  "text": TEST if i==1 else RECORD if i==8 else "Role change audit log monitoring alerts SIEM review."}
                 for i in range(1, 9)]
        batches, _ = plan(Catalog(), ["AU-6"], pages, focus={"AU-6": ["E8"]})
        group, material = batches[0]
        self.assertLessEqual(len(material), 6)
        self.assertTrue({"E1", "E8"} <= {row["id"] for row in material})
        self.assertIn("E1", group[0]["suggested_evidence"])
