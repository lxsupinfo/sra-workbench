"""Check that the rendered report carries the sealed assessment records."""

import re

from .report import evidence_request_status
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
    gaps = {row[0]: row for row in table_rows(main.get("5. Control Gaps", ""), 6)}
    threats = {row[0]: row for row in table_rows(main.get("6. Threat Model", ""), 5)}
    actions = {row[0]: row for row in table_rows(main.get("1.1 Actions Table", ""), 6)}
    for risk in risks:
        ident, gap, scenario, action = (risk[key] for key in ("id", "gap_id", "scenario_id", "action_id"))
        prefix = f"{ident} · {gap} · {scenario} — "
        row = next((cells for cells in summary if cells[0].startswith(prefix) and cells[-1] == action), None)
        inherent = risk.get("ratings", {}).get("inherent") or {}
        residual = risk.get("ratings", {}).get("residual") or {}
        expected = (inherent.get("likelihood", "Pending"), inherent.get("rating", "Pending"),
                    residual.get("rating", "Pending"))
        if row is None:
            issues.append(f"Risk Summary · Missing linked risk {ident}.")
        else:
            impact_rating, _, impact_statement = row[1].partition(" · ")
            if row[2:5] != expected or impact_rating != inherent.get("impact", "Unrated"):
                issues.append(f"Risk Summary · Ratings differ from the assessment for {ident}.")
            if not has_content(impact_statement):
                issues.append(f"Risk Summary · Missing business impact for {ident}.")
        gap_row = gaps.get(gap)
        if not gap_row or gap_row[1] != f"{ident} · {scenario}" or gap_row[-1] != action:
            issues.append(f"Control Gaps · Broken reference for {gap}.")
        if scenario not in threats or threats[scenario][1] != f"{ident} · {gap}":
            issues.append(f"Threat Model · Broken reference for {scenario}.")
        if action not in actions or actions[action][1].split(",", 1)[0] != ident:
            issues.append(f"Executive Summary · Missing corrective action {action}.")

    control_rows = list(table_rows(appendix.get("NIST control evidence", ""), 3))
    controls = {row[0].split(" · ", 1)[0] for row in control_rows}
    for check in decision["checks"]:
        control = check["control"]
        if control not in controls:
            issues.append(f"Evidence appendix · Missing control evidence for {control}.")
    requests = {row[0]: row for row in table_rows(main.get("Evidence requests", ""), 5)}
    request_notes = set(appendix.get("Evidence requests", "").splitlines())
    for request in decision["requests"]:
        ident, control = request["id"], request["control"]
        if not risks or request["decision_check"] or request["status"] in ("conflict", "mapping-pending"):
            row = requests.get(ident)
            if not row or not row[1].startswith(control + " · ") or not all(map(has_content, row[2:])):
                issues.append(f"Control Gaps · Missing evidence request {ident} for {control}.")
            elif row[-1] != evidence_request_status(request):
                issues.append(f"Control Gaps · Status differs from the assessment for {ident}.")
        if not any(line.startswith(f"- **{ident} · {control}** ") for line in request_notes):
            issues.append(f"Evidence appendix · Missing evidence request {ident} for {control}.")

    pending_checks = list(table_rows(main.get("Threat-led evidence checks", ""), 3))
    pending_threats = {row[-1]: row for row in table_rows(main.get("Design hypotheses for verification", ""), 4)}
    appendix_trace = appendix.get("Threat-led retrieval trace", "")
    for task in verification_tasks(decision["threat_review"]):
        ident, record, control = task["id"], task["record"], task["control"]
        row = next((cells for cells in summary if cells[0].startswith(f"{record} · {control} — ")
                    and cells[-1] == ident), None)
        if not row or row[2:5] != ("Pending",) * 3:
            issues.append(f"Risk Summary · Missing or incorrectly rated design scenario {ident}.")
        else:
            label, _, impact = row[1].partition(" · ")
            if label != "Conditional impact" or not has_content(impact):
                issues.append(f"Risk Summary · Missing conditional business impact for {ident}.")
        prefix = ident + " · "
        matching_check = next((row for row in pending_checks if row[0].startswith(record + " · ")
                               and row[1] == control and row[2].startswith(prefix)), None)
        verification = matching_check[2][len(prefix):] if matching_check else ""
        requested, _, acceptance = verification.partition(" **Pass when** ")
        if not (has_content(requested) and has_content(acceptance)):
            issues.append(f"Control Gaps · Missing evidence or acceptance criteria for {ident}.")
        threat = pending_threats.get(f"{control} · {ident}")
        if not threat or not threat[0].startswith(record + " · ") or not all(map(has_content, threat[1:3])):
            issues.append(f"Threat Model · Missing conditions or safeguards for {ident}.")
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
