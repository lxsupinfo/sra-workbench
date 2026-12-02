"""Conservative concordance of scoped evidence to a project issue."""

import re
from decimal import Decimal

from .assessment import EVENT_ID, evidence_location
from .checkpoints import digest
from .grounding import NONPROD, fact_statement, offboarding_fact, recovery_fact


# Each pattern must describe an observed condition and its missing safeguard.
# The control order selects the strongest assessment when several touch it.
CONDITIONS = (
    ("processing-boundary", ("SC-7", "AC-3", "AC-6", "CM-6"),
     re.compile(r"\bingress\b.*\b(?:permits|allows)\b.*\b(?:requires only|only permitted)\b", re.I)),
    ("queue-key-policy", ("SC-28", "SC-12", "SC-13", "CM-6"),
     re.compile(r"\b(?:queue|storage)\b.*\buses the service-managed key\b.*\brequires\b.*\bcustomer-managed key\b", re.I)),
    ("monitoring-delivery", ("SI-4", "AU-6", "IR-4"),
     re.compile(r"\b(?:test|exercise)\b.*\b(?:received no notification|did not receive (?:an? )?alert)\b", re.I)),
    ("dependency-scan-missed", ("RA-5", "SA-11", "SI-7", "SI-2"),
     re.compile(r"\bdependency scan was skipped\b", re.I)),
    ("supplier-handoff", ("SA-9", "SR-3", "IR-6", "SA-4"),
     re.compile(r"\b(?:schedule|agreement)\b.*\bcontains no named escalation handoff\b", re.I)),
)
SUPPLIER_REVIEW = r"(?:supplier|third-party) (?:risk )?(?:reviews?|assessments?)"
MISSED_SUPPLIER_REVIEW = re.compile(
    rf"\b{SUPPLIER_REVIEW}\s+(?:(?:was|were|is|are)\s+(?:missed|skipped|overdue)|"
    rf"(?:was|were|has been|have been|has|have)\s+not\s+(?:been\s+)?(?:performed|completed|conducted))\b"
    rf"|\bno\s+{SUPPLIER_REVIEW}\b\s+(?:was|were|has been|have been)\s+(?:performed|completed|conducted)\b",
    re.I,
)
REVIEW_OBLIGATION = re.compile(r"\b(?:required|scheduled|due|quarterly|monthly|annually|periodic)\b", re.I)
OBSERVED_SUPPLIER_SOURCES = {"test", "attestation", "configuration", "change"}
BUSINESS_WINDOW = re.compile(
    r"\b(?:recovery |processing |settlement )?delays (?:can|could|may) push the batch past the "
    r"(?P<window>[a-z][a-z -]{2,65} (?:window|cutoff|cut-off|deadline))\.", re.I)
BUSINESS_CUTOFF = re.compile(
    r"\bIf the [a-z][a-z -]{2,85} (?:is|remains) unavailable, "
    r"(?P<effect>the [a-z][a-z -]{2,55} (?:may|could) miss the "
    r"[a-z][a-z -]{2,65} (?:window|cutoff|cut-off|deadline))\.", re.I)
NONPROD_EVIDENCE = re.compile(r"\b(?:pre[- ]?production|non[- ]?prod(?:uction)?|staging|sandbox|UAT)\b", re.I)


def matching_conflict(row, left, right):
    if not left or not right:
        return False
    left_scope = left["phase"], left["environment"].strip().casefold()
    right_scope = right["phase"], right["environment"].strip().casefold()
    first = set(EVENT_ID.findall(row.get("quote", "").upper())) - {row["control"]}
    second = set(EVENT_ID.findall(row.get("other_quote", "").upper())) - {row["control"]}
    return left_scope == right_scope and first == second and len(first) <= 1


def proves_missed_supplier_review(row, source, windows):
    proof = row.get("quote", "")
    if not (source and source["role"] == "current" and source["kind"] in OBSERVED_SUPPLIER_SOURCES
            and proof in source["text"] and MISSED_SUPPLIER_REVIEW.search(proof)):
        return False
    if REVIEW_OBLIGATION.search(proof):
        return True
    policy = windows.get(row.get("requirement_evidence"), {})
    requirement = row.get("requirement_quote", "")
    return bool(policy.get("kind") == "policy" and policy["role"] == "current"
                and (policy["phase"], policy["environment"]) == (source["phase"], source["environment"])
                and requirement in policy["text"] and re.search(SUPPLIER_REVIEW, requirement, re.I)
                and REVIEW_OBLIGATION.search(requirement))


def issue_candidates(row, source):
    if not source or source["role"] != "current" or not row.get("quote") or row["quote"] not in source["text"]:
        return []
    found = []
    for part in row["quote"].splitlines():
        line = part.strip()
        if not line:
            continue
        recovery = recovery_fact(line)
        offboard = offboarding_fact(line)
        if recovery and Decimal(recovery["overrun"]) > 0:
            found.append(("recovery-time", ("CP-10", "CP-4"), line, recovery))
        if offboard:
            found.append(("post-offboarding-submission", ("AC-2", "AC-3", "AC-6"), line, offboard))
        found.extend((kind, controls, line, None) for kind, controls, rule in CONDITIONS if rule.search(line))
    return found


def isolated_alert_finding(quote, source):
    """Recover a single explicitly recorded alert failure from a mixed citation."""
    eligible = []
    for kind, _, line, _ in issue_candidates({"quote": quote}, source):
        events = set(EVENT_ID.findall(line.upper()))
        if kind != "monitoring-delivery" or len(events) != 1 or len(line) > 340:
            continue
        event, = events
        references = sum(event in EVENT_ID.findall(other.upper()) for other in source["text"].splitlines())
        if references == 1:
            eligible.append((event, line))
    if len(eligible) != 1:
        return None
    event, line = eligible[0]
    return {
        "observation": f"Alert was not delivered in test {event}",
        "impact": "The recorded notification did not reach the receiving queue in the assessed test.",
        "fix": "Trace the cited alert from the triggering rule to the receiving queue. Correct any confirmed delivery issue.",
        "verification": f"Repeat test {event} in the same environment. Retain the event ID and proof of alert receipt.",
        "quote": line,
    }


def prepare_checks(checks, windows):
    adjusted = []
    for row in checks:
        source = windows.get(row.get("evidence"))
        conditions = issue_candidates(row, source) if row["status"] == "gap" else []
        if row["status"] == "conflict" and not matching_conflict(row, source, windows.get(row.get("other_evidence"))):
            adjusted.append({"control": row["control"], "status": "unknown", "attempted_evidence": row.get("evidence", ""),
                             "verification": "Obtain separate records for the same event, asset and environment before "
                                             "reconciling their outcomes."})
        elif row["control"] == "SR-6" and row["status"] == "gap" and not proves_missed_supplier_review(row, source, windows):
            adjusted.append({"control": "SR-6", "status": "unknown", "attempted_evidence": row.get("evidence", ""),
                             "verification": "Obtain the approved supplier review schedule and dated review history. "
                                             "Confirm whether a required review was missed."})
        elif (row["control"] == "AU-9" and any(kind == "queue-key-policy" and not re.search(r"\baudit\b", quote, re.I)
                                              for kind, _, quote, _ in conditions)):
            adjusted.append({"control": row["control"], "status": "unknown", "attempted_evidence": row["evidence"],
                             "verification": "Obtain an audit-record inventory and evidence of protection for its actual storage."})
        elif ("immediat" in row.get("expected", "").lower() and
              "immediat" not in row.get("requirement_quote", "").lower() and
              any(kind == "post-offboarding-submission" for kind, _, _, _ in conditions)):
            adjusted.append({key: value for key, value in row.items()
                             if key not in ("expected", "requirement_evidence", "requirement_quote")})
        else:
            adjusted.append(row)
    return adjusted


def qualify_risk_impacts(risks, windows, root_id):
    """Keep projections from a non-production test out of the observed business record."""
    business_effects = {}
    for ident, source in windows.items():
        if (source["page_id"] == root_id and source["kind"] == "architecture"
                and source["role"] == "current" and source["phase"] == "current"):
            for match in BUSINESS_WINDOW.finditer(source["text"]):
                effect = f"the batch could miss the {match['window'].casefold()}"
                business_effects.setdefault(effect, {"evidence": ident, "quote": match[0]})
            for match in BUSINESS_CUTOFF.finditer(source["text"]):
                business_effects.setdefault(match["effect"].casefold(), {"evidence": ident, "quote": match[0]})
    for risk in risks:
        source = windows.get(risk.get("evidence"), {})
        environment = source.get("environment") or risk.get("environment", "")
        if not (NONPROD.search(environment) or NONPROD_EVIDENCE.search(environment)
                or (not environment and NONPROD_EVIDENCE.search(risk.get("quote", "")))
                or (not environment and source.get("phase") == "target")):
            continue
        risk.pop("impact_evidence", None)
        risk["impact"] = "Production impact is unmeasured. Confirm which production workflows use this control."
        risk["scenario"] = "Confirm where the same control is used and what would happen if it failed there."
        quote = risk.get("quote", "")
        conditions = {kind for kind, _, _, _ in issue_candidates(risk, source)}
        if "processing-boundary" in conditions:
            risk["scenario"] = "If deployed with the same ingress rule, workloads outside the approved access path could reach the management interface."
            risk["impact"] = "If that reachability extends to production, more workloads could initiate connections to the management service."
        elif (risk["control"] == "AC-6" and re.search(r"\binherited\b.{0,120}\b(?:admin(?:istrator)?|platformadministrator)\b", quote, re.I)
              and re.search(r"\blimits?\b.{0,100}\bread(?:-only| access)\b", quote, re.I)):
            risk["scenario"] = "If the same role mapping is deployed, a group intended for read access could inherit administrative permissions."
            risk["impact"] = "The affected group could change privileged platform settings if the same permissions are granted in production."
        elif risk["control"] in ("IA-2", "IA-2.1", "IA-2.2") and re.search(r"\b(?:no second factor|sole authentication factor|password-only)\b", quote, re.I):
            risk["scenario"] = "If production uses the same sign-in path, a privileged session could be admitted without a second factor."
            risk["impact"] = "A compromised password could be enough to start that privileged session if the same path is enabled in production."
        elif risk["control"] == "AU-9" and re.search(r"\bgrants?\b.{0,130}\bpermission to change\b.{0,60}\baudit retention\b", quote, re.I):
            risk["scenario"] = "If production inherits these permissions, a role outside independent audit custody could change audit retention."
            risk["impact"] = "A production retention change could shorten the period of audit evidence available for an investigation."
        if (re.search(r"\brejected[- ]manifest\b", risk.get("quote", ""), re.I)
                and "monitoring-delivery" in conditions):
            risk["impact"] = "If the same alert fails in production, operators may miss a rejected manifest that needs attention."
            risk["scenario"] = "If a manifest is rejected in production and no alert is delivered, operators may miss the rejection."
        if risk.get("fact", {}).get("kind") == "recovery-time":
            risk["scenario"] = "If the service in production is disrupted, restoration could exceed the approved recovery time."
            if len(business_effects) == 1:
                effect, anchor = next(iter(business_effects.items()))
                risk["impact"] = f"If the same recovery delay occurs in production, {effect}."
                risk["impact_evidence"] = anchor
            else:
                risk["impact"] = "If the same recovery delay occurs in production, the service could remain unavailable beyond its approved recovery time."


def scope_tool_findings(tools, windows, controls):
    """Only use a cited event to scope the Well-Architected candidate."""
    scoped = []
    for tool in tools:
        if tool["name"] != "AWS Well-Architected Review":
            scoped.append(tool)
            continue
        findings = []
        for finding in tool["findings"]:
            findings.append(scope_tool_finding(finding, windows, controls))
        scoped.append({**tool, "findings": findings})
    return scoped


def scope_tool_finding(finding, windows, controls):
    pointer = finding.get("evidence")
    if not pointer:
        return finding
    quote = pointer["quote"]
    source = windows.get(pointer["evidence"])
    cited = set(EVENT_ID.findall(quote.upper())) - controls.keys()
    narrative = " ".join(finding.get(field, "") for field in ("title", "detail", "action", "verification"))
    mentioned = set(EVENT_ID.findall(narrative.upper())) - controls.keys()
    if len(cited) <= 1 and mentioned <= cited:
        return finding
    reference = {"reference": finding["reference"], "original_title_key": digest(finding["title"])}
    isolated = isolated_alert_finding(quote, source)
    if isolated:
        anchor = {**pointer, "quote": isolated["quote"]}
        return {**reference, "title": isolated["observation"],
                "detail": evidence_location(anchor, windows) + f" · “{isolated['quote']}”",
                "action": isolated["fix"], "verification": isolated["verification"], "evidence": anchor}
    return {**reference, "title": "Review event evidence separately",
            "detail": "The review refers to events that the cited evidence does not distinguish.",
            "action": "Use separate evidence for each event.",
            "verification": "Obtain separate records with event IDs and observed outcomes in the assessed environment.",
            "event_evidence_needed": True}


def condition_id(source, kind, quote):
    return "I" + digest([source["page_id"], source["phase"], source["environment"].casefold(),
                         kind, " ".join(quote.split())])[:12]


def issue_groups(checks, windows):
    groups, multiple, fallback = {}, [], []
    for row in checks:
        source = windows.get(row.get("evidence"))
        matches = [(kind, controls, quote, fact) for kind, controls, quote, fact in issue_candidates(row, source)
                   if row["control"] in controls]
        if len(matches) != 1:
            (multiple if matches else fallback).append((row, source, matches))
            continue
        kind, controls, quote, fact = matches[0]
        ident = condition_id(source, kind, quote)
        candidates = groups.setdefault(ident, [])
        candidates.append((row, controls, quote, fact))

    for row, source, matches in multiple:
        # A broad configuration check can refer to several isolated issues.
        linked = [(condition_id(source, kind, quote), controls, quote, fact)
                  for kind, controls, quote, fact in matches]
        if all(ident in groups for ident, _, _, _ in linked):
            for ident, controls, quote, fact in linked:
                groups[ident].append((row, controls, quote, fact))
        else:
            fallback.append((row, source, matches))

    issues = []
    for ident, candidates in groups.items():
        primary, related, quote, fact = min(candidates, key=lambda entry: entry[1].index(entry[0]["control"]))
        result = {**primary, "issue_id": ident, "quote": quote, "related_controls": list(related),
                  "controls": list(dict.fromkeys(row["control"] for row, _, _, _ in candidates)),
                  "citations": [{"evidence": primary["evidence"], "quote": quote}], "framework": []}
        if fact:
            result.update(fact=fact, observation=fact_statement(fact))
        issues.append(result)
    return issues, [row for row, _, _ in fallback]
