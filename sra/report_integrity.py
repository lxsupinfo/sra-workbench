"""Check that the rendered report carries the sealed assessment records."""

import re

from .report import evidence_request_status, markdown
from .threat_review import THREAT_DESIGNER, verification_tasks


def sections(document):
    parts = re.split(r"^#{2,3} (.+)$", document, flags=re.M)
    return dict(zip(parts[1::2], parts[2::2]))


def table_rows(section, columns):
    for line in section.splitlines():
        if line.startswith("| ") and line.endswith(" |"):
            cells = tuple(cell.strip() for cell in re.split(r"(?<!\\)\|", line[1:-1]))
            if len(cells) == columns and all(cells):
                yield cells


def has_content(value):
    return bool(value.strip(" -–—"))


def single_row(rows, matches):
    found = [row for row in rows if matches(row)]
    return found[0] if len(found) == 1 else None


def check_report_integrity(report, evidence, decision, tools):
    main, appendix = sections(report), sections(evidence)
    issues = []
    for heading in ("1. Executive Summary", "4. Risk Summary", "5. Control Gaps", "6. Threat Model"):
        if heading not in main:
            issues.append(f"Report · Missing section {heading}.")
    if not evidence.startswith("# Evidence appendix\n"):
        issues.append("Evidence appendix · Missing document heading.")

    risks = decision["risks"]
    summary = list(table_rows(main.get("4. Risk Summary", ""), 6))
    gaps = list(table_rows(main.get("5. Control Gaps", ""), 6))
    threats = list(table_rows(main.get("6. Threat Model", ""), 5))
    actions = list(table_rows(main.get("1.1 Actions Table", ""), 6))
    for risk in risks:
        ident, gap, scenario, action = (risk[key] for key in ("id", "gap_id", "scenario_id", "action_id"))
        prefix = f"{ident} · {gap} · {scenario} — "
        row = single_row(summary, lambda cells: cells[0].split(" · ", 1)[0] == ident)
        inherent = risk.get("ratings", {}).get("inherent") or {}
        residual = risk.get("ratings", {}).get("residual") or {}
        expected = (inherent.get("likelihood", "Pending"), inherent.get("rating", "Pending"),
                    residual.get("rating", "Pending"))
        if not row or not row[0].startswith(prefix) or row[-1] != action:
            issues.append(f"Risk Summary · Missing linked risk {ident}.")
        else:
            impact_rating, _, impact_statement = row[1].partition(" · ")
            if row[2:5] != expected or impact_rating != inherent.get("impact", "Unrated"):
                issues.append(f"Risk Summary · Ratings differ from the assessment for {ident}.")
            if not has_content(impact_statement) or impact_statement != markdown(risk["impact"]):
                issues.append(f"Risk Summary · Business impact differs from the assessment for {ident}.")
        gap_row = single_row(gaps, lambda cells: cells[0] == gap)
        if not gap_row or gap_row[1] != f"{ident} · {scenario}" or gap_row[-1] != action:
            issues.append(f"Control Gaps · Broken reference for {gap}.")
        else:
            qualifier = "Disputed evidence. " if risk.get("evidence_disputed") else ""
            expected_observation = qualifier + markdown(risk["observation"]) + " ("
            if not gap_row[3].startswith(expected_observation):
                issues.append(f"Control Gaps · Observation differs from the assessment for {gap}.")
        threat = single_row(threats, lambda cells: cells[0] == scenario)
        if not threat or threat[1] != f"{ident} · {gap}":
            issues.append(f"Threat Model · Broken reference for {scenario}.")
        else:
            event = markdown(risk.get("scenario") or risk["observation"])
            condition = markdown(risk.get("preconditions", "")) or "Confirm the conditions with the project team."
            detection = markdown(risk.get("detection", "")) or "Confirm the detection evidence."
            if threat[2:] != (event, condition, f"Proposed {action}. {detection}"):
                issues.append(f"Threat Model · Details differ from the assessment for {scenario}.")
        action_row = single_row(actions, lambda cells: cells[0] == action)
        if not action_row or action_row[1].split(",", 1)[0] != ident:
            issues.append(f"Executive Summary · Missing corrective action {action}.")
        elif (action_row[2], action_row[-1]) != (markdown(risk["fix"]), markdown(risk["verification"])):
            issues.append(f"Executive Summary · Corrective action differs from the assessment for {action}.")

    control_rows = list(table_rows(appendix.get("NIST control evidence", ""), 3))
    controls = {row[0].split(" · ", 1)[0] for row in control_rows}
    for check in decision["checks"]:
        control = check["control"]
        if control not in controls:
            issues.append(f"Evidence appendix · Missing control evidence for {control}.")
    requests = list(table_rows(main.get("Evidence requests", ""), 5))
    request_notes = set(appendix.get("Evidence requests", "").splitlines())
    for request in decision["requests"]:
        ident, control = request["id"], request["control"]
        if not risks or request["decision_check"] or request["status"] in ("conflict", "mapping-pending"):
            row = single_row(requests, lambda cells: cells[0] == ident)
            if not row or not row[1].startswith(control + " · ") or not all(map(has_content, row[2:])):
                issues.append(f"Control Gaps · Missing evidence request {ident} for {control}.")
            elif row[-1] != evidence_request_status(request):
                issues.append(f"Control Gaps · Status differs from the assessment for {ident}.")
            elif row[3] != markdown(request["request"]):
                issues.append(f"Control Gaps · Requested evidence differs from the assessment for {ident}.")
        if not any(line.startswith(f"- **{ident} · {control}** ") for line in request_notes):
            issues.append(f"Evidence appendix · Missing evidence request {ident} for {control}.")

    pending_checks = list(table_rows(main.get("Threat-led evidence checks", ""), 3))
    pending_threats = list(table_rows(main.get("Design hypotheses for verification", ""), 4))
    appendix_trace = appendix.get("Threat-led retrieval trace", "")
    for task in verification_tasks(decision["threat_review"]):
        ident, record, control = task["id"], task["record"], task["control"]
        row = single_row(summary, lambda cells: cells[0].split(" · ", 1)[0] == record)
        if not row or not row[0].startswith(f"{record} · {control} — ") or row[-1] != ident or row[2:5] != ("Pending",) * 3:
            issues.append(f"Risk Summary · Missing or incorrectly rated design scenario {ident}.")
        else:
            label, _, impact = row[1].partition(" · ")
            if label != "Conditional impact" or impact != markdown(task["impact"]):
                issues.append(f"Risk Summary · Missing conditional business impact for {ident}.")
        prefix = ident + " · "
        if task["state"] == "deferred":
            prefix = "Candidate evidence exceeded the batch limit. " + prefix
        matching_check = single_row(pending_checks, lambda row: row[0].startswith(record + " · "))
        verification = (matching_check[2][len(prefix):] if matching_check and matching_check[1] == control
                        and matching_check[2].startswith(prefix) else "")
        requested, _, acceptance = verification.partition(" **Pass when** ")
        if not (has_content(requested) and has_content(acceptance)):
            issues.append(f"Control Gaps · Missing evidence or acceptance criteria for {ident}.")
        elif (requested, acceptance) != (markdown(task["request"]), markdown(task["acceptance"])):
            issues.append(f"Control Gaps · Verification details differ from the assessment for {ident}.")
        threat = single_row(pending_threats, lambda cells: cells[0].startswith(record + " · "))
        if not threat or threat[-1] != f"{control} · {ident}" or not all(map(has_content, threat[1:3])):
            issues.append(f"Threat Model · Missing conditions or safeguards for {ident}.")
        elif threat[1:3] != (markdown(task["condition"]), markdown(task["safeguard"])):
            issues.append(f"Threat Model · Conditions or safeguards differ from the assessment for {ident}.")
        if f"  - **{ident}** · " not in appendix_trace:
            issues.append(f"Evidence appendix · Missing verification trace for {ident}.")

    register = appendix.get(THREAT_DESIGNER, "")
    recorded = set(re.findall(r"^- (Threat \d+) · \S", register, flags=re.M))
    for tool in tools:
        if tool["name"] == THREAT_DESIGNER:
            for finding in tool["findings"]:
                if finding["reference"] not in recorded:
                    issues.append(f"Evidence appendix · Missing tool scenario {finding['reference']}.")

    return {"state": "failed" if issues else "passed", "issues": issues}
