"""Prepare the report decision from independently reviewed findings and project evidence."""

import re
from decimal import Decimal

from .assessment import EVENT_ID, evidence_location
from .assurance import build_risks, evidence_key
from .grounding import VENDOR_REFERENCE
from .project_issues import issue_candidates

STAGE_TIMING = r"(?:per[- ]stage (?:timing|elapsed time)|timing by (?:recovery )?stage)"
MISSING_TIMING = re.compile(rf"\b(?:did not (?:capture|record)|no|omits?|missing)\s+{STAGE_TIMING}\b", re.I)
REQUIRED_TIMING = re.compile(rf"\b(?:requires?|must|shall)\b[^.!?]{{0,100}}{STAGE_TIMING}\b|"
                             rf"\b{STAGE_TIMING}\b[^.!?]{{0,75}}\b(?:is required|shall be recorded|must be recorded)\b", re.I)
REQUIRED_AUDIT = re.compile(r"\baudit\b[^.!?]{0,100}\b(?:requires?|must|shall)\b[^.!?]{0,100}"
                            r"\b(?:reporting|report|review|reviewing)\b", re.I)
CHANGE_CONTROL_EVIDENCE = re.compile(
    r"\b(?:change[- ](?:ticket|record|review|approval|request|control)|"
    r"deployed (?:without|before) approval|unauthorised change|unauthorized change)\b", re.I)
OPTIONAL = re.compile(r"\b(?:optional|not required|no longer|does not require|do not require)\b", re.I)
SG_DENY_RULE = re.compile(r"\b(?:deny|denial)\s+rules?\b", re.I)
SG_RULES = "https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html"
SG_ALLOW_ONLY = "Remove the shared VPC CIDR inbound allow rule and keep inbound access limited to the approved gateway security group."
RPO = re.compile(r"\bmeasured (\d+(?:\.\d+)?) minutes? of data loss\b[^.!?]*?"
                 r"\brecovery point objective (?:of|is) (\d+(?:\.\d+)?) minutes?\b|"
                 r"\bmeasured (\d+(?:\.\d+)?) minutes? of data loss\b[^.!?]*?"
                 r"(?<![\d.])(\d+(?:\.\d+)?)[ -]minute recovery point objective\b", re.I)

ROOT_FACTS = {
    "deployment": re.compile(r"^The legacy [^.]{3,110} remains (?:live|in production)\.$", re.I),
    "review": re.compile(r"^(?:Reassess|Review this assessment) before [^.]{3,260}\.$", re.I),
    "data": re.compile(r"^The service (?:handles|processes|stores) [^.]{3,260}\.$", re.I),
    "actors": re.compile(r"^Actors include [^.]{3,220}\.$|^[^.]{3,55} staff use [^.]{3,150}\.$", re.I),
    "monitoring": re.compile(r"^The [^.]{3,30} test boundary covers [^.]{3,235}routing of alerts [^.]{3,120}\.$", re.I),
}


def approved_requirement(row, source, windows, obligation):
    quote = row.get("requirement_quote", "")
    policy = windows.get(row.get("requirement_evidence"), {})
    if not (row.get("expected") and obligation.search(quote) and not OPTIONAL.search(quote) and policy.get("role") == "current"
            and policy.get("kind") != VENDOR_REFERENCE and quote in policy["text"]):
        return False
    phase, environment = policy["phase"], policy["environment"].strip().casefold()
    return (phase, environment) == (source["phase"], source["environment"].strip().casefold()) or (
        phase == "current" and not environment and policy["kind"] == "policy")


def evidence_scope(source):
    return source["page_id"], source["version"], source["phase"], source["environment"].strip().casefold()


def recovery_context(risk, windows):
    source = windows[risk["evidence"]]
    scope = evidence_scope(source)
    for ident, window in windows.items():
        if window["role"] == "current" and window["kind"] == "test" and evidence_scope(window) == scope:
            for line in window["text"].splitlines():
                yield {"evidence": ident, "quote": line.strip()}


def recovery_point(risk, windows):
    events = set(EVENT_ID.findall(risk["quote"].upper()))
    if len(events) != 1:
        return None
    records = {}
    for pointer in recovery_context(risk, windows):
        quote = pointer["quote"]
        if len(quote) > 340 or set(EVENT_ID.findall(quote.upper())) != events:
            continue
        match = RPO.search(quote)
        if match:
            observed, target = match.groups()[:2] if match[1] else match.groups()[2:]
            records.setdefault((observed, target), pointer)
    if len(records) == 1:
        (observed, target), pointer = next(iter(records.items()))
        return {"observed": observed, "target": target, "met": Decimal(observed) <= Decimal(target),
                "approved": bool(re.search(r"\bapproved (?:\d+(?:\.\d+)?[ -]minute )?recovery point objective\b",
                                           pointer["quote"], re.I)), **pointer}
    return None


def adjudicate_decisions(checks, tools, windows, decision_controls):
    """Keep verified technical issues and proposals distinct from the controls they may affect."""
    pending, candidates = {}, []
    technical_evidence = {evidence_key(row, windows) for row in checks
                          if row["status"] == "gap" and row["control"] != "CM-3"}
    for row in checks:
        code = row["control"]
        source = windows.get(row.get("evidence"), {})
        quote = row.get("quote", "")
        if (code == "CM-3" and row["status"] == "gap" and source.get("kind") == "configuration"
                and evidence_key(row, windows) in technical_evidence and not CHANGE_CONTROL_EVIDENCE.search(quote)):
            pending[code] = ("Obtain the change ticket and approval history for this configuration. "
                             "Check whether approval, implementation and post-change review followed the change policy.")
            continue
        if row["status"] == "gap" and source.get("kind") == "test":
            if (code == "CP-4" and MISSING_TIMING.search(quote)
                    and not approved_requirement(row, source, windows, REQUIRED_TIMING)):
                pending[code] = "Obtain the approved exercise criteria and confirm whether they require per-stage timing."
                continue
            delivery = [line for kind, _, line, _ in issue_candidates(row, source) if kind == "monitoring-delivery"]
            if (code == "AU-6" and len(delivery) == 1
                    and not approved_requirement(row, source, windows, REQUIRED_AUDIT)):
                pending[code] = "Obtain the applicable audit-review procedure, reporting requirement and event records."
                row = {**row, "observation": delivery[0]}
        candidates.append(row)

    risks = build_risks(candidates, tools, windows, decision_controls)
    recoveries = [risk for risk in risks if risk.get("fact", {}).get("kind") == "recovery-time"]
    for risk in recoveries:
        point = recovery_point(risk, windows)
        if point:
            risk["recovery_point"] = point
            if not point["approved"]:
                continue
            if not re.search(r"\b(?:RPO|data loss)\b", risk["verification"], re.I):
                risk["verification"] = (f'{risk["verification"].rstrip(".")}. Retain the measured data loss and confirm it meets '
                                        f'the approved {point["target"]}-minute recovery point objective (RPO).')
            plan = risk.get("treatment")
            if plan and not re.search(r"\b(?:RPO|data loss)\b", plan["success"], re.I):
                risk["treatment"] = {**plan, "success": f'{plan["success"].rstrip(".")} and data loss '
                                     f'is {point["target"]} minutes or less.'}

    adjusted = []
    for row in checks:
        code = row["control"]
        if code not in pending:
            adjusted.append(row)
            continue
        if code == "CP-4":
            pointer = {key: row[key] for key in ("evidence", "quote")}
            matches = [risk for risk in recoveries if pointer in list(recovery_context(risk, windows))
                       and len({event for record in recovery_context(risk, windows)
                                for event in EVENT_ID.findall(record["quote"].upper())}) == 1]
            if len(matches) == 1:
                risk = matches[0]
                risk.setdefault("remediation_evidence", []).append(pointer)
                if not re.search(STAGE_TIMING, risk["fix"], re.I):
                    risk["fix"] += " Capture per-stage timing during the repeat exercise."
            else:
                matches = []
        elif code == "CM-3":
            matches = [risk for risk in risks if evidence_key(risk, windows) == evidence_key(row, windows)]
        else:
            matches = [risk for risk in risks if code in risk["controls"]]
            for risk in matches:
                risk["controls"].remove(code)
                for tool in tools:
                    if tool["name"] != "AWS Well-Architected Review":
                        continue
                    for item in tool["findings"]:
                        pointer = item.get("evidence")
                        if pointer and evidence_key(pointer, windows) == evidence_key(risk, windows):
                            if item["reference"] not in risk["framework"]:
                                risk["framework"].append(item["reference"])
        for risk in matches:
            risk.setdefault("pending_controls", []).append(code)
        adjusted.append({**row, "status": "unknown", "mapping_pending": True, "verification": pending[code]})
    return adjusted, risks


def documented_scope(profile, windows, root_id, prior_id):
    """Reuse explicit source wording where an approved architecture document fills a report field."""
    result = dict(profile)
    for ident, source in windows.items():
        if source["kind"] != "architecture":
            continue
        sentences = re.split(r"(?<=\.)\s+|\n+", source["text"])
        approved = (source["page_id"] == root_id and source["role"] == "current" and source["phase"] == "current")
        baseline = (source["page_id"] == prior_id and source["role"] == "prior")
        for raw in sentences:
            quote = raw.strip()
            if not 12 <= len(quote) <= 340 or quote.startswith("#") or quote[-1] != ".":
                continue
            keys = [key for key, pattern in ROOT_FACTS.items() if approved and pattern.fullmatch(quote)]
            if baseline:
                keys.append("baseline")
            for key in keys:
                anchor = {"evidence": ident, "quote": quote}
                result.setdefault(key, {**anchor, "value": quote, "basis": "design", "phase": source["phase"],
                                        "environment": source["environment"], "location": evidence_location(anchor, windows)})
    return result


def qualify_remediation(risks, windows):
    for risk in risks:
        source = windows.get(risk.get("evidence"), {})
        quote = risk.get("quote", "")
        if ("SC-7" not in risk["controls"] or not re.search(r"\bVPC\b", quote, re.I)
                or not any(kind == "processing-boundary" for kind, _, _, _ in issue_candidates(risk, source))):
            continue
        plan = risk.get("treatment", {})
        actions = [risk["fix"], plan.get("interim", ""), *plan.get("steps", [])]
        if not any(SG_DENY_RULE.search(action) for action in actions):
            continue
        if SG_DENY_RULE.search(risk["fix"]):
            risk["fix"] = SG_ALLOW_ONLY
        if plan:
            risk["treatment"] = {**plan,
                                 "interim": "" if SG_DENY_RULE.search(plan["interim"]) else plan["interim"],
                                 "steps": [SG_ALLOW_ONLY if SG_DENY_RULE.search(step) else step for step in plan["steps"]]}
        risk["implementation_references"] = [{"title": "AWS VPC security group rules", "url": SG_RULES}]
