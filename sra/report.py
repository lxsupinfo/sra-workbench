"""Render the decision report and its local evidence appendix from one assessment."""

import html
import re
from collections import Counter
from urllib.parse import urlsplit

from .assessment import PROFILE_FIELDS, evidence_location
from .private import SECRET
from .wa_review import PUBLIC_BASE

STATES = {"gap": "Supported finding", "observed": "Documented observation", "unknown": "Evidence needed",
          "conflict": "Sources disagree", "inherited": "Inheritance documented", "not-applicable": "Excluded with evidence"}
BASES = {"test": "Test record", "configuration": "Configuration record", "design": "Design evidence",
         "policy": "Policy evidence", "attestation": "Attestation", "document": "Documentary evidence"}
PHASES = {"target": "Target state", "transition": "During migration", "current": "Current scope", "prior": "Prior state"}


def markdown(value):
    text = str(value).replace("\n", " ").replace("\r", " ")
    if SECRET.search(text):
        return "[withheld by the local sensitive-pattern filter]"
    text = re.sub(r"(?i)https?://\S+", "[reference omitted]", text)
    return re.sub(r"([\\\x60*_{\[\]()!|$~])", r"\\\1", html.escape(text, quote=False))


def citation(row, windows, ref="evidence", quote="quote"):
    return f"{evidence_location(row, windows, ref)} — “{markdown(row[quote])}”"


def source_reference(page):
    title = markdown(page["title"])
    source = str(page.get("source", ""))
    url = urlsplit(source)
    if url.scheme == "https" and url.hostname and not (url.username or url.password or SECRET.search(source)) and re.fullmatch(
            r"https://[A-Za-z0-9.:-]+/[A-Za-z0-9_./?=\-%]+", source):
        title = f"[{title}]({source})"
    date = f" · {page['source_modified']}" if page.get("source_modified") else ""
    return f"**{page['key']}** {title} · page {page['source_id']} v{page['source_version']}{date}"


def basis(row):
    return " · ".join(part for part in (BASES.get(row.get("basis"), "Documentary evidence"),
                                      PHASES.get(row.get("phase"), ""), markdown(row.get("environment", ""))) if part)


def missing_requests(results, decision_controls):
    pending = [{"control": row["control"], "status": "conflict" if row.get("review") == "contradicted" else row["status"],
                "request": row.get("verification", "Retrieve the control evidence."),
                "decision_check": row["control"] in decision_controls}
               for row in results if row["status"] in ("unknown", "conflict")]
    pending.sort(key=lambda row: not row["decision_check"])
    return [{"id": f"Q{index}", **row} for index, row in enumerate(pending, 1)]


def render(case, pages, results, catalog, org_controls, omissions, windows, tools, profile, risks, requests, review):
    counts = Counter(row["status"] for row in results)
    mandatory = [risk["action_id"] for risk in risks if risk["decision_check"]] + [row["id"] for row in requests if row["decision_check"]]
    focus = [risk for risk in risks if risk["decision_check"]] or risks[:3]
    importance = [f"- **{risk['id']}** · {markdown(risk.get('decision_topic') or catalog.controls[risk['control']]['title'])}"
                  for risk in focus[:3]]

    def fact(key):
        row = profile.get(key)
        if not row:
            return f"- **{PROFILE_FIELDS[key]}** · Project evidence requested."
        return f"- **{PROFILE_FIELDS[key]}** · {markdown(row['value'])} ({basis(row)} · {row['location']})"

    out = [f"# {markdown(case['title'])} — Security Risk Assessment", "",
           f"**Automated SRA draft.** SRA report reference {case['id']}", "", "## 1. Executive Summary", "",
           "- **Security opinion** · Awaiting authorised decision.",
           "- **Residual risk** · Awaiting the organisation’s approved risk assessment based on implemented controls."]
    if importance:
        out += ["", "**Main decision topics**", "", *importance]
    else:
        out.append("- **Main decision topics** · Review the evidence coverage and pending checks below.")
    if mandatory:
        out.append(f"- **Check before decision** · {', '.join(mandatory)}. See Actions and Evidence Requests.")
    if review["unavailable"]:
        out.append("- **Review status** · Some claims could not be independently checked. This draft is held locally.")
    out += [f"- **Assessment evidence** · {len(risks)} candidate risks, {counts['observed']} documented control observations, "
            f"{counts['inherited']} documented inheritances, {counts['not-applicable']} exclusions supported, "
            f"{len(requests)} controls awaiting evidence or reconciliation.", "",
            "### 1.1 Actions Table", "",
            "| Action | Related risk and controls | Required outcome | Owner | Due date | Acceptance evidence | Status |",
            "| --- | --- | --- | --- | --- | --- | --- |"]
    for risk in risks:
        linked = ", ".join([risk["id"], *risk["controls"], *risk["framework"]])
        out.append(f"| {risk['action_id']} | {linked} | {markdown(risk['fix'])} | Unassigned | To agree | "
                   f"{markdown(risk['verification'])} | {'Check before decision' if risk['decision_check'] else 'Proposed'} |")
    if not risks:
        out.append("| — | — | Review pending evidence and scope | — | — | See below | Pending |")

    out += ["", "## 2. Scope and Boundaries", "",
            "Assessment type · " + ("Architecture change" if case["type"] == "change" else "New project"),
            "", "### 2.1 In Scope", "", fact("purpose"), fact("deployment"),
            f"- {len(pages)} versioned sources. NIST SP 800-53/53A {catalog.version} · {len(results)} "
            + ("organisation-selected controls." if org_controls else "selected pilot controls."),
            "", "### 2.2 Out of Scope", "", fact("exclusions"),
            *[f"- {markdown(note)}" for note in omissions],
            "", "### 2.3 Assessment Validity and Re-assessment Triggers", "", fact("review"),
            "- Reassess if deployment boundaries, data sensitivity or relied-upon controls change.",
            "", "## 3. System Overview", "",
            *[fact(key) for key in ("architecture", "actors", "data", "authentication", "network", "monitoring")]]
    if case["type"] == "change":
        out += ["", "### Before, after and during migration", ""]
        changes = [row for row in results if row.get("change")]
        for row in changes:
            out += [f"- **{row['control']}** · {markdown(row['change'])}",
                    f"  - Before: {evidence_location(row, windows, 'prior_evidence')}",
                    f"  - After: {evidence_location(row, windows)}"]
        if not changes:
            out.append("- A paired comparison awaits evidence from both architecture versions.")
        migration = [row for row in results if row.get("phase") == "transition" and row["status"] != "unknown"]
        out.extend(f"- **During migration · {row['control']}** · {markdown(row['observation'])} ({evidence_location(row, windows)})"
                   for row in migration)
        if not migration:
            out.append("- During migration · Verify the cutover and rollback controls for this change.")
    out += ["", "## 4. Risk Summary", "",
            "| Risk | Event or condition | Business consequence | Evidence scope | Treatment |", "| --- | --- | --- | --- | --- |"]
    for risk in risks:
        out.append(f"| {risk['id']} | {markdown(risk.get('scenario') or risk['observation'])} | {markdown(risk['impact'])} | "
                   f"{basis(risk)} | {risk['action_id']} · Inherent and residual ratings pending |")
    if not risks:
        out.append("| — | Candidate risks await supporting evidence in the reviewed scope | — | — | — |")

    out += ["", "## 5. Control Gaps", ""]
    for risk in risks:
        identifiers = ", ".join([*risk["controls"], *risk["framework"]])
        out += [f"### {risk['id']} · {identifiers}", "", markdown(risk["observation"]), "",
                f"**Basis** · {basis(risk)}", "", f"**Evidence** · {citation(risk, windows)}", "",
                f"**Treatment and closure** · {risk['action_id']}", ""]
    if requests:
        out += ["### Evidence requests", ""]
        visible = [row for index, row in enumerate(requests)
                   if row["decision_check"] or row["status"] == "conflict" or (not risks and index < 3)]
        if visible:
            out += ["| Request | Control | Evidence to obtain | Priority |", "| --- | --- | --- | --- |"]
        for row in visible:
            priority = "Check before decision" if row["decision_check"] else "Reconcile" if row["status"] == "conflict" else "Follow up"
            out.append(f"| {row['id']} | {row['control']} | {markdown(row['request'])} | {priority} |")
        remaining = len(requests) - len(visible)
        if remaining:
            out += ["", f"Additional evidence requests in the local appendix · {remaining}."]

    out += ["", "## 6. Threat Model", ""]
    if risks:
        out += ["| Scenario | Related risk | Preconditions | Prevention and detection | Controls |", "| --- | --- | --- | --- | --- |"]
    for risk in risks:
        condition = markdown(risk.get("preconditions", "")) or "Confirm the conditions with the project team."
        detection = markdown(risk.get("detection", "")) or "Confirm the detection evidence."
        out.append(f"| {risk['scenario_id']} | {risk['id']} | {condition} | Proposed {risk['action_id']}. {detection} | {', '.join(risk['controls'])} |")
    hypotheses = [item for tool in tools if tool["name"] == "AWS Threat Designer" for item in tool["findings"]]
    if hypotheses:
        out += ["", "### Design hypotheses for verification", ""]
        for item in hypotheses[:2]:
            action = f" · Proposed check: {markdown(item['action'])}" if item["action"] else ""
            out.append(f"- {markdown(item['title'])}{action}")
    if not risks and not hypotheses:
        out.append("Record the system boundaries and project evidence needed to develop a threat scenario.")

    out += ["", "## 7. References", "", *[f"- {source_reference(page)}" for page in pages], "",
            "### Assessment coverage", "",
            f"- Independent evidence check · {review['accepted']} claims supported, {review['insufficient']} insufficient, "
            f"{review['contradicted']} contradicted, {review['unavailable']} unavailable, {review['comparison_pending']} comparisons pending.",
            "- The local evidence appendix contains detailed control results and tool coverage.", "",
            "| Tool | Run result | Project evidence coverage |", "| --- | --- | --- |"]
    for tool in tools:
        if tool.get("ledger") or tool["state"] == "failed":
            note = markdown(tool["detail"])
        else:
            note = f"{len(tool['findings'])} records available for review."
        out.append(f"| {tool['name']} | {tool['state']} | {note} |")
    return "\n".join(out) + "\n"


def appendix(pages, results, catalog, windows, tools, requests, profile):
    out = ["# Evidence appendix", "", "## Source inventory", "", "| Source | Evidence kind | Scope |", "| --- | --- | --- |"]
    for page in pages:
        scope = PHASES.get(page.get("phase"), "Current scope")
        environment = markdown(page.get("environment", ""))
        value = f"{scope} · {environment}" if environment else scope
        out.append(f"| {source_reference(page)} | {page.get('kind', 'document')} | {value} |")
    if profile:
        out += ["", "## Project fact evidence", ""]
        for key, row in profile.items():
            out.append(f"- **{PROFILE_FIELDS[key]}** · {citation(row, windows)}")
    out += ["", "## NIST control evidence", "", "| Control | Assessment state | Evidence |", "| --- | --- | --- |"]
    for row in results:
        key = row["control"]
        entry = catalog.controls[key]
        references = [evidence_location(row, windows, field) for field in ("evidence", "other_evidence") if row.get(field)]
        location = ", ".join(references) or "—"
        out.append(f"| {key} · {markdown(entry['title'])} | {STATES[row['status']]} | {location} |")
    changes = [row for row in results if row.get("change")]
    if changes:
        out += ["", "## Bound evidence for architecture comparisons", ""]
        for row in changes:
            out += [f"- **{row['control']}**",
                    f"  - Before: {citation(row, windows, 'prior_evidence', 'prior_quote')}",
                    f"  - After: {citation(row, windows)}"]
    scoped = [row for row in results if row["status"] in ("inherited", "not-applicable", "conflict")]
    if scoped:
        out += ["", "## Scope exceptions and conflicting sources", ""]
        for row in scoped:
            out += [f"- **{row['control']} · {STATES[row['status']]}** {markdown(row['observation'])}",
                    f"  - {citation(row, windows)}"]
            if row.get("other_evidence"):
                out.append(f"  - {citation(row, windows, 'other_evidence', 'other_quote')}")
    if requests:
        out += ["", "## Evidence requests", "", *[f"- **{r['id']} · {r['control']}** {markdown(r['request'])}" for r in requests]]
    out += ["", "## Tool evidence and hypotheses", ""]
    for tool in tools:
        out += [f"### {tool['name']}", "", f"{tool['state']} · {markdown(tool['detail'])}", ""]
        for item in tool["findings"]:
            out.append(f"- {markdown(item['reference'])} · {markdown(item['title'])}. {markdown(item['detail'])}")
        if tool.get("ledger"):
            out += ["", "| AWS reference | Status | Project evidence | Digest |", "| --- | --- | --- | --- |"]
            for row in tool["ledger"]:
                reference = f"[{row['id']}]({PUBLIC_BASE}{row['href']})"
                out.append(f"| {reference} | {row['status'].replace('-', ' ')} | {markdown(row['evidence']) or '—'} | {row['digest'] or '—'} |")
        out.append("")
    return "\n".join(out) + "\n"
