"""Compare saved assessment drafts with human-authored expectations without invoking a model."""

import argparse
import json
from collections import Counter
from pathlib import Path

CASES = Path(__file__).resolve().parent / "cases"
GOLD_FILES = {"settlement-migration-v1": "settlement-gold.json", "delivery-feed-holdout-v1": "delivery-holdout-gold.json"}


def evaluate(folder):
    case = json.loads((folder / "case.json").read_text())
    summary = json.loads((folder / "summary.json").read_text())
    gold = json.loads((CASES / GOLD_FILES[summary["dataset"]]).read_text())
    assert summary["dataset"] == gold["dataset"]
    assessment = case["job"].get("assessment", {})
    sources = {page["key"]: page["source_id"] for page in assessment.get("sources", [])}
    risks = assessment.get("risks", [])
    controls = {row["control"]: row for row in assessment.get("controls", [])}

    matches = {}
    matched_ids = set()
    for finding in gold["findings"]:
        candidates = [risk["id"] for risk in risks
                      if sources.get(risk["evidence"].split(".", 1)[0]) == finding["page"]
                      and set(risk["controls"]) & set(finding["controls"])
                      and all(term.casefold() in risk["quote"].casefold() for term in finding["terms"])]
        matches[finding["issue"]] = candidates
        matched_ids.update(candidates)
    states = {}
    for check in gold["checks"]:
        row = controls.get(check["control"], {})
        tested = row.get("status")
        if row.get("review") == "unavailable" or not tested:
            state = "review unavailable"
        else:
            state = "matched" if tested == check["expected"] else "different"
        states[check["control"]] = {"expected": check["expected"], "actual": tested, "result": state}
    return {
        **summary,
        "gold_findings_matched": sum(bool(value) for value in matches.values()),
        "gold_findings_total": len(matches),
        "matches": matches,
        "additional_or_unmatched": [
            {"id": r["id"], "controls": r["controls"], "observation": r["observation"],
             "source_page": sources.get(r["evidence"].split(".", 1)[0]), "source_quote": r["quote"]}
            for r in risks if r["id"] not in matched_ids],
        "control_probes": states,
        "confirmed_risks": len(risks),
        "scope_facts": len(assessment.get("profile", {})),
        "control_statuses": dict(Counter(r["status"] for r in controls.values())),
        "independent_review": assessment.get("review", {}),
        "checkpoints": case["job"].get("checkpoints", {}),
    }


if __name__ == "__main__":
    cmd = argparse.ArgumentParser(description=__doc__)
    cmd.add_argument("results", nargs="+", type=Path)
    args = cmd.parse_args()
    print(json.dumps([evaluate(path) for path in args.results], ensure_ascii=False, indent=2))
