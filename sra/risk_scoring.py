"""Use a trusted project matrix and versioned source records to score reviewed risks."""

from .assurance import safe
from .core import RATINGS, need


def score(risks, pages, windows, policy):
    if policy is None:
        policy = {}
    need(isinstance(policy, dict), "The project risk scoring configuration must be an object.")
    for risk in risks:
        risk["ratings"] = {"inherent": None, "residual": None}
    if not policy:
        return ""

    title = safe(policy.get("reference"), 160)
    matrix, inputs = policy.get("matrix"), policy.get("ratings", {})
    need(title and isinstance(matrix, dict) and set(matrix) == set(RATINGS)
         and all(isinstance(row, list) and len(row) == len(RATINGS) and all(value in RATINGS for value in row)
                 for row in matrix.values()) and isinstance(inputs, dict),
         "Configure the approved risk matrix reference, Impact rows, and Likelihood columns.")
    by_id = {page["source_id"]: page for page in pages}

    def rating(entry, risk, *, residual=False):
        if not isinstance(entry, dict):
            return None
        impact, likelihood = entry.get("impact"), entry.get("likelihood")
        ref = entry.get("evidence")
        if impact not in RATINGS or likelihood not in RATINGS or not isinstance(ref, dict):
            return None
        source = by_id.get(safe(ref.get("page"), 30))
        quote = safe(ref.get("quote"), 380)
        if (not source or not 12 <= len(quote) <= 380 or quote not in source["text"]
                or source["role"] != "current" or source["source_version"] != ref.get("version")
                or not risk.get("phase") or source["phase"] != risk["phase"]
                or source["environment"].casefold() != risk.get("environment", "").casefold()):
            return None
        if residual and (not source["environment"] or source["kind"] not in ("configuration", "test")
                         or (source["source_id"], quote) == (windows[risk["evidence"]]["page_id"], risk["quote"])):
            return None
        return {"impact": impact, "likelihood": likelihood, "rating": matrix[impact][RATINGS.index(likelihood)],
                "source": f'{source["key"]} · page {source["source_id"]} v{source["source_version"]}', "quote": quote}

    for risk in risks:
        window = windows.get(risk.get("evidence"))
        if not window or risk.get("evidence_disputed"):
            continue
        expected = {"page": window["page_id"], "version": window["version"], "quote": risk["quote"]}
        controls = dict.fromkeys([*risk["controls"], *risk.get("related_controls", [])])
        candidates = [inputs.get(control) for control in controls]
        matches = [entry for entry in candidates if isinstance(entry, dict) and entry.get("finding") == expected]
        if not matches or any(entry != matches[0] for entry in matches[1:]):
            continue
        risk["ratings"]["inherent"] = rating(matches[0].get("inherent"), risk)
        if risk["ratings"]["inherent"]:
            risk["ratings"]["residual"] = rating(matches[0].get("residual"), risk, residual=True)
    return title
