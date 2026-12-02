"""Render the decision report and its local evidence appendix from one assessment."""

import html
import re
from collections import Counter
from urllib.parse import urlsplit

from .assessment import PROFILE_FIELDS, evidence_location
from .grounding import VENDOR_REFERENCE
from .private import SECRET
from .threat_review import verification_tasks
from .tool_evidence import COMPLETE_TOOL_STATES
from .wa_review import PUBLIC_BASE

STATES = {"gap": "Supported finding", "observed": "Documented observation", "unknown": "Evidence needed",
          "reference-risk": "Documented product default",
          "conflict": "Sources disagree", "inherited": "Inheritance documented", "not-applicable": "Excluded with evidence"}
BASES = {"test": "Test record", "configuration": "Configuration record", "design": "Design evidence",
         VENDOR_REFERENCE: "Vendor reference",
         "policy": "Policy evidence", "attestation": "Attestation", "document": "Documentary evidence"}
PHASES = {"target": "Target state", "transition": "During migration", "current": "Current scope", "prior": "Prior state"}
STRIDE = {"Spoofing", "Tampering", "Repudiation", "Information Disclosure", "Denial of Service", "Elevation of Privilege"}
PROFILE_EVIDENCE = {
    "purpose": "Record the workload, its business purpose and the decision in scope.",
    "deployment": "Name the environment, deployment stage and services covered.",
    "exclusions": "Record the services or environments excluded from the review.",
    "review": "Confirm the next review milestone with the project owner.",
    "architecture": "Provide the dated deployment diagram and main service dependencies.",
    "actors": "Identify the human and workload identities that use the system.",
    "data": "Identify the data types, classification and storage locations.",
    "authentication": "Provide the configured identity provider and sign-in or credential flow.",
    "network": "Show the deployed trust boundaries and the traffic paths they govern.",
    "monitoring": "Show where security events are recorded and how they reach the monitoring team.",
}
EVIDENCE_OWNERS = {
    "CP": "Platform recovery lead", "SC": "Network security lead", "AC": "IAM lead",
    "IA": "IAM lead", "AU": "Security monitoring lead", "SI": "Security operations lead",
}
EVIDENCE_REQUESTS = {
    "AC-3": "Retain the approved access rules and a dated test showing which in-scope actions succeed or are denied.",
    "AC-6": "Retain the approved role matrix and effective permissions. Record any privilege outside approved duties.",
    "AU-6": "Retain the approved log-review procedure, a dated sample event and the monitoring or analyst record that shows how it was reviewed.",
    "SC-7": "Retain the approved network boundary, deployed rules and dated results for traffic allowed and denied at that boundary.",
    "SA-9": "Retain the service owner, approved provider responsibilities and evidence that the assigned controls are monitored.",
}
CONTROL_REVIEW = {
    "AC-3": "The system enforces approved permissions on protected resources.",
    "AC-6": "People and workloads have only the permissions required for their duties.",
    "AU-6": "The responsible team reviews audit records and escalates unusual activity.",
    "SC-7": "Traffic crossing the approved boundary is limited to authorised paths.",
    "SA-9": "The project and service provider have clear control responsibilities and a way to monitor them.",
    "CP-10": "A recovery exercise shows that the service can be restored within the approved objectives.",
}
EKS_GUIDE = "https://docs.aws.amazon.com/eks/latest/userguide/"


def markdown(value):
    text = str(value).replace("\n", " ").replace("\r", " ")
    if SECRET.search(text):
        return "[withheld by the local sensitive-pattern filter]"
    text = re.sub(r"(?i)https?://\S+", "[reference omitted]", text)
    return re.sub(r"([\\\x60*_{\[\]()!|$~])", r"\\\1", html.escape(text, quote=False))


def citation(row, windows, ref="evidence", quote="quote"):
    return f"{evidence_location(row, windows, ref)} — “{markdown(row[quote])}”"


def reference_label(value):
    return markdown(value if len(value) <= 56 or SECRET.search(value) else f"{value[:22]}…{value[-12:]}")


def source_reference(page):
    title = markdown(page["title"])
    source = str(page.get("source", ""))
    url = urlsplit(source)
    if url.scheme == "https" and url.hostname and not (url.username or url.password or SECRET.search(source)) and re.fullmatch(
            r"https://[A-Za-z0-9.:-]+/[A-Za-z0-9_./?=\-%]+", source):
        title = f"[{title}]({source})"
    date = f" · {page['source_modified']}" if page.get("source_modified") else " · modification date unavailable"
    return f"**{page['key']}** {title} · page {page['source_id']} v{page['source_version']}{date}"


def basis(row):
    return " · ".join(part for part in (BASES.get(row.get("basis"), "Documentary evidence"),
                                      PHASES.get(row.get("phase"), ""), markdown(row.get("environment", ""))) if part)


def published_architecture(pages, purpose):
    if "eks pod identity" not in purpose.casefold():
        return []
    references = {page["source"]: page["key"] for page in pages
                  if page.get("kind") == VENDOR_REFERENCE and page.get("source")}
    flow = references.get(EKS_GUIDE + "pod-id-how-it-works.html")
    boundary = references.get(EKS_GUIDE + "pod-identities.html")
    if not (flow and boundary):
        return []
    return [
        "", "### Published AWS reference design", "",
        f"- **Credential flow** · EKS projects a Pod Identity token into a pod with an associated service account. "
        f"The node's Pod Identity Agent uses EKS Auth to retrieve temporary role credentials for the workload's AWS SDK. ({flow})",
        f"- **Network and identity checks** · Test whether each in-scope workload can reach EC2 instance metadata, including any "
        f"host-networked workloads. Check the identity the SDK actually selects after migration. Earlier credential sources "
        f"may still take precedence. ({flow}, {boundary})",
        "- **Permission checks** · Review Kubernetes RBAC for changes to Kubernetes objects. Review AWS IAM for changes "
        "to EKS Pod Identity associations, including the permission to pass the chosen role when creating an association. "
        f"[AWS association prerequisites]({EKS_GUIDE}pod-id-association.html)",
        "- **Project evidence** · Obtain the deployed settings and test records to verify how this project uses the reference design.",
    ]


def missing_requests(results, decision_controls, *, risks=()):
    known = {}
    for risk in risks:
        if risk.get("evidence_disputed"):
            continue
        for control in risk.get("pending_controls", ()):
            known.setdefault(control, []).append(risk["id"])
        for link in risk.get("tool_evidence", []):
            references = known.setdefault(link["control"], [])
            if link["state"] == "linked" and risk["id"] not in references:
                references.append(risk["id"])
    pending = [{"control": row["control"], "status": "mapping-pending" if row.get("mapping_pending") else
                ("conflict" if row.get("review") == "contradicted" else row["status"]),
                "request": row.get("verification", "Retrieve the control evidence."),
                "decision_check": row["control"] in decision_controls}
               for row in results if row["status"] in ("unknown", "conflict", "reference-risk")]
    for item in pending:
        if item["status"] == "unknown" and item["request"] in {
            "Retrieve the control evidence.", "Obtain approved configuration or a dated test for this control.",
            "Obtain evidence specific to the scoped assessment objective.",
        }:
            item["request"] = EVIDENCE_REQUESTS.get(item["control"], item["request"])
        references = known.get(item["control"])
        if item["status"] == "mapping-pending":
            item["risks"] = references or []
            if references:
                ids = ", ".join(references)
                item["request"] = f"Related issue {ids}. {item['request']}"
        if item["status"] == "unknown" and references:
            text = ", ".join(references)
            item.update(status="mapping-pending", risks=references,
                        request=f"The project facts are recorded under {text}. Review the {item['control']} mapping "
                                "and record any control-specific evidence still needed.")
    pending.sort(key=lambda row: not row["decision_check"])
    return [{"id": f"Q{index}", **row} for index, row in enumerate(pending, 1)]


def evidence_request_status(request):
    label = {"conflict": "Sources disagree", "mapping-pending": "Control mapping to verify",
             "reference-risk": "Product behaviour to verify"}.get(request["status"], "Evidence still needed")
    return label + (" before decision" if request["decision_check"] else "")


def control_gap_cells(risk, windows):
    identifiers = ", ".join([*risk["controls"], *risk["framework"]])
    if risk.get("pending_controls"):
        pending = "Mapping pending for " + ", ".join(risk["pending_controls"])
        identifiers = " · ".join(filter(None, (identifiers, pending)))
    linked_controls = sorted({row["control"] for row in risk.get("tool_evidence", [])} - set(risk["controls"]))
    if linked_controls:
        identifiers += " · Related tool controls " + ", ".join(linked_controls)
    expected = (f"{markdown(risk['expected'])} ({evidence_location(risk, windows, 'requirement_evidence')})"
                if risk.get("expected") else "Confirm the applicable control requirement.")
    qualifier = "Disputed evidence. " if risk.get("evidence_disputed") else ""
    observation = f"{qualifier}{markdown(risk['observation'])} ({basis(risk)} · {evidence_location(risk, windows)})"
    return (risk["gap_id"], f"{risk['id']} · {risk['scenario_id']}", identifiers,
            observation, expected, risk["action_id"])


def render(case, pages, results, catalog, org_controls, omissions, windows, tools, profile, risks, requests, review,
           matrix="", currency=None, *, tool_links=(), snapshot="", missing_tools=(), ciso_registration=None,
           threat_review=()):
    counts = Counter(row["status"] for row in results)
    tasks = verification_tasks(threat_review)
    tasks_by_record = {(task["run"], task["record"]): task for task in tasks}
    defaults = [row for row in results if row["status"] == "reference-risk"]
    disputed = sum(bool(row.get("evidence_disputed")) for row in risks)
    mandatory = [risk["action_id"] for risk in risks if risk["decision_check"]] + [row["id"] for row in requests if row["decision_check"]]
    levels = {"High": 3, "Medium": 2, "Low": 1}
    residual_count = sum(bool(risk.get("ratings", {}).get("residual")) for risk in risks)

    def priority(risk):
        ratings = risk.get("ratings", {})
        residual = ratings.get("residual")
        chosen = residual or ratings.get("inherent") or {}
        return (not risk["decision_check"], -levels.get(chosen.get("rating"), 0), not bool(residual))

    def title(risk):
        measured = risk.get("fact", {})
        if measured.get("kind") == "recovery-time":
            scope = risk.get("environment") or "assessed scope"
            text = markdown(f'Recovery took {measured["observed"]} minutes against a {measured["target"]}-minute target in {scope}')
        else:
            observation = risk.get("observation", "").strip().rstrip(".")
            fallback = observation if 18 <= len(observation) <= 105 else catalog.controls[risk["control"]]["title"]
            text = markdown(risk.get("decision_topic") or fallback)
        return text + (" · Evidence disputed" if risk.get("evidence_disputed") else "")

    def fact(key):
        row = profile.get(key)
        if not row:
            return f"- **{PROFILE_FIELDS[key]}** · {PROFILE_EVIDENCE[key]}"
        return f"- **{PROFILE_FIELDS[key]}** · {markdown(row['value'])} ({basis(row)} · {row['location']})"

    out = [f"# {markdown(case['title'])} — Security Risk Assessment", "",
           f"**Automated SRA draft.** SRA report reference {case['id']}", "", "## 1. Executive Summary", "",
           "- **Security opinion** · Awaiting authorised decision.",
           "- **Overall residual risk** · Awaiting authorised determination."]
    if risks:
        out.append(f"- **Rating coverage** · Residual risk can be rated for {residual_count} of {len(risks)} listed risks.")
    if risks:
        out += ["", "### Issues to discuss before approval", "",
                "| Issue | Why it matters | Decision and closure evidence |",
                "| --- | --- | --- |"]
        for risk in sorted(risks, key=priority)[:3]:
            ratings = risk.get("ratings", {})
            residual = ratings.get("residual")
            level = f"residual {residual['rating']}" if residual else "residual pending"
            environment = risk.get("environment")
            context = (("Measured" if risk.get("basis") == "test" else "Documented") + f" in {markdown(environment)}. ") if environment else ""
            out.append(f"| {risk['id']} · {title(risk)} ({level}) | {context}{markdown(risk['impact'])} | "
                       f"{risk['action_id']} · {markdown(risk['verification'])} |")
        out.append("")
        for risk in risks:
            point = risk.get("recovery_point")
            if point:
                outcome = "within" if point["met"] else "above"
                out.append(f'- **{risk["id"]} · Data loss** · {point["observed"]} minutes, {outcome} the '
                           f'{point["target"]}-minute target ({evidence_location(point, windows)}).')
    else:
        if requests or threat_review:
            out.append("- **Decision status** · Evidence is still needed for a deployment risk rating.")
        else:
            out.append("- **Decision status** · Review the scope and results before signing off.")
    if mandatory:
        out.append(f"- **Check before decision** · {', '.join(mandatory)}. See Actions and Evidence Requests.")
    if review["unavailable"]:
        out.append("- **Review status** · Some claims could not be independently checked. This draft is held locally.")
    if defaults:
        out.append(f"- **Product defaults to verify** · {len(defaults)} in the vendor documentation.")
    if disputed:
        out.append(f"- **Decision hold** · Resolve conflicting evidence for {disputed} risk(s) before publishing.")
    if missing_tools:
        out.append(f"- **Tool coverage hold** · Wait for {', '.join(missing_tools)} before write-back. See Tool coverage.")
    out += [f"- **Assessment evidence** · Supported risks {len(risks) - disputed}, control observations {counts['observed']}, "
            f"documented inheritances {counts['inherited']}, supported exclusions {counts['not-applicable']}, "
            f"controls awaiting evidence or reconciliation {len(requests)}."]
    if risks:
        out += ["", "### 1.1 Actions Table", "",
                "| Action | Risk and controls | Required change | Responsible role | Timing | Acceptance evidence |",
                "| --- | --- | --- | --- | --- | --- |"]
    for risk in risks:
        linked = ", ".join([risk["id"], *risk["controls"], *risk["framework"]])
        owner = markdown(risk.get("treatment", {}).get("owner_role", ""))
        timing = "Before decision" if risk["decision_check"] else "Agree with owner"
        out.append(f"| {risk['action_id']} | {linked} | {markdown(risk['fix'])} | "
                   f"{owner + ' (proposed)' if owner else 'Assign a role'} | {timing} | "
                   f"{markdown(risk['verification'])} |")
    if not risks and (threat_review or requests):
        evidence_actions = {}
        for item in [*tasks, *requests]:
            evidence_actions.setdefault(item["control"], item)
        out += ["", "### Evidence to collect before a decision", "",
                "| Check | Responsible role | Timing | Evidence to retain |",
                "| --- | --- | --- | --- |"]
        for control, item in list(evidence_actions.items())[:3]:
            ref = markdown(item["id"])
            subject = markdown(item.get("target") or catalog.controls[control]["title"])
            owner = EVIDENCE_OWNERS.get(control.split("-")[0], "Project control owner")
            evidence = item["request"]
            if item.get("acceptance"):
                evidence += " Pass when " + item["acceptance"][0].lower() + item["acceptance"][1:]
            out.append(f"| {ref} · {subject} · {control} | {owner} (proposed) | Before the deployment decision | {markdown(evidence)} |")

    out += ["", "## 2. Scope and Boundaries", "",
            "Assessment type · " + ("Architecture change" if case["type"] == "change" else "New project"),
            "", "### 2.1 In Scope", "", fact("purpose"), fact("deployment"),
            f"- {len(pages)} versioned sources. NIST SP 800-53/53A {catalog.version} · {len(results)} "
            + ("organisation-selected controls." if org_controls else "selected pilot controls."),
            "", "### 2.2 Out of Scope", "", fact("exclusions"),
            *[f"- {markdown(note)}" for note in omissions],
            "", "### 2.3 Assessment Validity and Re-assessment Triggers", "", fact("review"),
            "- Reassess if deployment boundaries, data sensitivity or relied-upon controls change.",
            "", "## 3. System Overview", ""]
    reference_design = published_architecture(pages, profile.get("purpose", {}).get("value", case["title"]))
    if reference_design:
        out += [*reference_design, "", "### Project details to confirm", ""]
    out.extend(fact(key) for key in ("architecture", "actors", "data", "authentication", "network", "monitoring"))
    if case["type"] == "change":
        out += ["", "### Before, after and during migration", ""]
        changes = [row for row in results if row.get("change")]
        for row in changes:
            out += [f"- **{row['control']}** · {markdown(row['change'])}",
                    f"  - Before: {evidence_location(row, windows, 'prior_evidence')}",
                    f"  - After: {evidence_location(row, windows)}"]
        if not changes:
            if profile.get("baseline"):
                out.append(f"- **Before · Documented architecture** · {citation(profile['baseline'], windows)}")
            if profile.get("architecture"):
                out.append(f"- **After · Assessed architecture** · {citation(profile['architecture'], windows)}")
            if not profile.get("baseline") or not profile.get("architecture"):
                out.append("- Obtain the missing architecture version for a paired comparison.")
        migration = [row for row in results if row.get("phase") == "transition" and row["status"] != "unknown"]
        out.extend(f"- **During migration · {row['control']}** · {markdown(row['observation'])} ({evidence_location(row, windows)})"
                   for row in migration)
        if not migration:
            out.append("- During migration · Verify the cutover and rollback controls for this change.")
    out += ["", "## 4. Risk Summary", "",
            "Impact is what the business could lose. Likelihood is the chance of the event. "
            "Inherent risk is the exposure before safeguards. Residual risk is what remains after safeguards shown to be in use. "
            "These draft ratings apply to the environment assessed.",
            "", f"Risk matrix · {markdown(matrix)}." if matrix else
            "Risk matrix · Awaiting the approved project matrix and rating evidence.", "",
            "| Risk and trace IDs | Business impact | Likelihood | Inherent risk | Residual risk | Action |",
            "| --- | --- | --- | --- | --- | --- |"]
    for risk in risks:
        ratings = risk.get("ratings", {})
        inherent, residual = ratings.get("inherent"), ratings.get("residual")
        impact = (inherent["impact"] + " · ") if inherent else "Unrated · "
        out.append(f"| {risk['id']} · {risk['gap_id']} · {risk['scenario_id']} — {title(risk)} | {impact}{markdown(risk['impact'])} | "
                   f"{inherent['likelihood'] if inherent else 'Pending'} | {inherent['rating'] if inherent else 'Pending'} | "
                   f"{residual['rating'] if residual else 'Pending'} | {risk['action_id']} |")
    for task in tasks:
        out.append(f"| {markdown(task['record'])} · {task['control']} — {markdown(task['target'] or task['title'])} | "
                   f"Conditional impact · {markdown(task['impact'])} | Pending | Pending | Pending | {task['id']} |")
    if tasks:
        out += ["", "The design scenarios need project evidence about exposure and business impact, plus an approved risk "
                "matrix, before assigning likelihood and inherent risk. Residual risk also needs evidence that the safeguards operate. "
                "If a check fails, record the observed gap and assign a corrective action."]
    if not risks and not tasks:
        out.append("| — | Candidate risks await supporting evidence in the reviewed scope | — | — | — | — |")
    if defaults:
        out += ["", "### Documented product defaults", "",
                "Verify these defaults against the deployed configuration before using them in a project risk decision.", "",
                "| Control | Documented behaviour | Deployment evidence to obtain |",
                "| --- | --- | --- |"]
        for row in defaults:
            out.append(f"| {row['control']} | {markdown(row['observation'])} ({evidence_location(row, windows)}) | "
                       f"{markdown(row['verification'])} |")
    rated = [risk for risk in risks if any(risk.get("ratings", {}).values())]
    if rated:
        out += ["", "### Rating evidence", ""]
    for risk in rated:
        out.append(f"- **{risk['id']}** · {basis(risk)}")
        for stage in ("inherent", "residual"):
            record = risk["ratings"][stage]
            if record:
                out.append(f"  - {stage.title()} {record['rating']} · Impact {record['impact']} · "
                           f"Likelihood {record['likelihood']} · {record['source']} — “{markdown(record['quote'])}”")
        if not risk["ratings"]["residual"]:
            out.append("  - Residual risk pending · Obtain evidence of the implemented controls and their effect.")

    out += ["", "## 5. Control Gaps", ""]
    if risks:
        out += ["| Gap | Risk / threat | Controls | What the evidence shows | What should happen | Action |",
                "| --- | --- | --- | --- | --- | --- |"]
    for risk in risks:
        out.append("| " + " | ".join(control_gap_cells(risk, windows)) + " |")
    if not risks:
        out += ["No control gap was substantiated in the evidence reviewed."]
        if requests:
            out.append(f"Project evidence is still needed to assess {len(requests)} controls.")
    if requests:
        out += ["", "### Evidence requests", ""]
        visible = [row for row in requests
                   if not risks or row["decision_check"] or row["status"] in ("conflict", "mapping-pending")]
        if visible:
            out += ["| Request | NIST control | What to verify | Evidence to retain | Status |",
                    "| --- | --- | --- | --- | --- |"]
        for row in visible:
            control = row["control"]
            objective = CONTROL_REVIEW.get(control) or catalog.controls[control]["title"]
            out.append(f"| {row['id']} | {control} · {markdown(catalog.controls[control]['title'])} | "
                       f"{markdown(objective)} | {markdown(row['request'])} | {evidence_request_status(row)} |")
        remaining = len(requests) - len(visible)
        if remaining:
            out += ["", f"Additional evidence requests in the local appendix · {remaining}."]
    if threat_review:
        risk_by_id = {risk["id"]: risk for risk in risks}
        out += ["", "### Threat-led evidence checks", "",
                "| Scenario | Control to check | Review outcome |", "| --- | --- | --- |"]
        for item in threat_review:
            risk = risk_by_id.get(item.get("risk"))
            if risk:
                outcome = f'{risk["id"]} · {risk["gap_id"]} · {risk["scenario_id"]} · {evidence_location(risk, windows)}'
            else:
                task = tasks_by_record.get((item["run"], item["record"]))
                if task:
                    outcome = f"{task['id']} · {markdown(task['request'])} **Pass when** {markdown(task['acceptance'])}"
                else:
                    outcome = markdown(item["request"])
                if item["state"] == "deferred":
                    outcome = "Candidate evidence exceeded the batch limit. " + outcome
            out.append(f'| {markdown(item["record"])} · {markdown(item["title"])} | {item["control"]} | {outcome} |')
    out += ["", "## 6. Threat Model", ""]
    if risks:
        out += ["| Scenario | Risk / gap | Threat event | Preconditions | Prevention and detection |", "| --- | --- | --- | --- | --- |"]
    for risk in risks:
        condition = markdown(risk.get("preconditions", "")) or "Confirm the conditions with the project team."
        detection = markdown(risk.get("detection", "")) or "Confirm the detection evidence."
        event = markdown(risk.get("scenario") or risk["observation"])
        out.append(f"| {risk['scenario_id']} | {risk['id']} · {risk['gap_id']} | {event} | {condition} | "
                   f"Proposed {risk['action_id']}. {detection} |")
    linked_threats = {(link["run"], link["record"]) for link in tool_links
                      if link["state"] == "linked" and link["tool"] == "AWS Threat Designer"}
    hypotheses = [(tool["reference"], item) for tool in tools if tool["name"] == "AWS Threat Designer" for item in tool["findings"]
                  if (tool.get("reference"), item["reference"]) not in linked_threats]
    if hypotheses:
        out += ["", "### Design hypotheses for verification", ""]
        out += [f"{len(hypotheses)} unverified design scenarios. The appendix retains the original scenarios and tool suggestions.", ""]
        if tasks:
            out += ["The conditions below explain how each prioritised design scenario could arise.", "",
                    "| Design scenario | Conditions for this scenario | Safeguard to verify | Control and check |",
                    "| --- | --- | --- | --- |"]
            for task in tasks:
                out.append(f"| {markdown(task['record'])} · {markdown(task['title'])} | {markdown(task['condition'])} | "
                           f"{markdown(task['safeguard'])} | {task['control']} · {task['id']} |")
        else:
            examples = {}
            for _, item in hypotheses:
                category = item.get("category")
                examples.setdefault(category if category in STRIDE else "Uncategorised", item)
            out.extend("- " + " · ".join(markdown(part) for part in (item["title"], item["detail"]) if part)
                       for item in examples.values())
    guardian_questions = [item for tool in tools if tool["name"] == "Guardian Agent" for item in tool["findings"]
                          if item.get("review_kind") == "design-question"]
    if guardian_questions:
        out += ["", "### Independent architecture questions", "",
                "The appendix retains Guardian's original questions and unverified evidence suggestions.", ""]
        out.extend(f"- {markdown(item['title'])}" for item in guardian_questions)
    if not risks and not hypotheses and not guardian_questions:
        out.append("Record the system boundaries and project evidence needed to develop a threat scenario.")

    if risks:
        out += ["", "### Proposed remediation plans", ""]
    for risk in sorted(risks, key=priority):
        out += [f"#### {risk['action_id']} · {risk['id']} · {title(risk)}", ""]
        plan = risk.get("treatment")
        if not plan:
            out += [f"- **Plan to complete** · {markdown(risk.get('plan_request') or 'Confirm implementation steps and pass criteria with the responsible role.')}", ""]
            continue
        if plan["interim"]:
            out.append(f"- **Until the fix is in place** · {markdown(plan['interim'])}")
        out.extend(f"- **Step {i}** · {markdown(step)}" for i, step in enumerate(plan["steps"], 1))
        out += [f"- **Pass when** · {markdown(plan['success'])}",
                f"- **Retain** · {markdown(risk['verification'])}", ""]

    if tool_links:
        out += ["", "### Tool contributions and follow-up", "",
                "| Tool record | Risk or control | Contribution | Evidence or next check |",
                "| --- | --- | --- | --- |"]
        labels = {"supports": "Corroborating record", "reference": "References the same project evidence",
                  "disagrees": "Conflicting record",
                  "guidance": "Proposed safeguard", "scenario": "Design scenario"}
        for link in tool_links:
            record = f"{markdown(link['tool'])} · {reference_label(link['record'])}"
            if link["state"] == "linked":
                ref = evidence_location(link["evidence"], windows)
                verification = link["verification"] or link["action"]
                detail = f"{ref}. {markdown(verification)}" if verification else ref
                out.append(f"| {record} | {link['risk']} · {link['control']} | {labels[link['relation']]} | {detail} |")
            else:
                out.append(f"| {record} | {link['control']} | Follow-up | {markdown(link['reason'])} |")

    out += ["", "## 7. References", "", *[f"- {source_reference(page)}" for page in pages], "",
            "### Assessment coverage", "",
            f"- Model evidence review · {review['accepted']} claims supported, {review['insufficient']} insufficient, "
            f"{review['contradicted']} contradicted, {review['unavailable']} unavailable, {review['comparison_pending']} comparisons pending.",
            "- The local evidence appendix contains detailed control results and tool coverage."]
    if snapshot:
        out.append(f"- Project evidence snapshot · {snapshot}.")
    if currency:
        note = (f"Source page versions checked at {currency['checked_at']} · "
                f"{currency['matched']} versions confirmed, {len(currency['undated'])} without a modification date.")
        if currency["changed"] or currency["unavailable"]:
            note += " Evidence changed or could not be confirmed. Refresh the assessment before relying on it."
        out += ["", "### Evidence currency", "", f"- {note}",
                "- Version checks confirm the source revision. Test dates and applicability come from the evidence itself."]
    out += ["", "### Tool coverage", "", "| Tool | Run result | Project evidence coverage |", "| --- | --- | --- |"]
    for tool in tools:
        if tool.get("ledger") or tool["state"] not in COMPLETE_TOOL_STATES:
            note = markdown(tool["detail"])
        else:
            note = f"{len(tool['findings'])} records available for review."
        if tool.get("reference"):
            note += f" · Ref {reference_label(tool['reference'])}"
        elapsed = f" · {tool['elapsed_ms']} ms" if type(tool.get("elapsed_ms")) is int else ""
        out.append(f"| {tool['name']} | {tool['state']} | {note}{elapsed} |")
    if ciso_registration:
        out += ["", "- CISO draft registration · " + markdown(ciso_registration["state"])]
        if ciso_registration["references"]:
            out.append("- CISO draft references · " + ", ".join(markdown(ref) for ref in ciso_registration["references"]))
        if ciso_registration.get("detail"):
            out.append("- CISO reconciliation · " + markdown(ciso_registration["detail"]))
    return "\n".join(out) + "\n"


def appendix(pages, results, catalog, windows, tools, requests, profile, risks=(), *, retrieval=None, tool_links=(), snapshot="",
             threat_review=()):
    out = ["# Evidence appendix", "", "## Source inventory", "", "| Source | Evidence kind | Scope |", "| --- | --- | --- |"]
    tasks_by_record = {(task["run"], task["record"]): task for task in verification_tasks(threat_review)}
    if snapshot:
        out[2:2] = [f"Project evidence snapshot · {snapshot}.", ""]
    for page in pages:
        scope = PHASES.get(page.get("phase"), "Current scope")
        environment = markdown(page.get("environment", ""))
        value = f"{scope} · {environment}" if environment else scope
        out.append(f"| {source_reference(page)} | {page.get('kind', 'document')} | {value} |")
    if profile:
        out += ["", "## Project fact evidence", ""]
        for key, row in profile.items():
            out.append(f"- **{PROFILE_FIELDS.get(key, 'Prior architecture baseline')}** · {citation(row, windows)}")
    out += ["", "## NIST control evidence", "", "| Control | Assessment state | Evidence |", "| --- | --- | --- |"]
    disputed_controls = {key for risk in risks if risk.get("evidence_disputed") for key in risk["controls"]}
    pending_mappings = {row["control"]: row["risks"] for row in requests if row["status"] == "mapping-pending"}
    for row in results:
        key = row["control"]
        entry = catalog.controls[key]
        references = [evidence_location(row, windows, field) for field in ("evidence", "other_evidence") if row.get(field)]
        location = ", ".join(references) or "—"
        label = "Evidence disputed" if key in disputed_controls else STATES[row["status"]]
        if key in pending_mappings:
            label = "Mapping review pending"
            if pending_mappings[key]:
                location = " · ".join(("Project facts", ", ".join(pending_mappings[key]), location))
        out.append(f"| {key} · {markdown(entry['title'])} | {label} | {location} |")
    if retrieval:
        out += ["", "## Evidence selection", "",
                "These are retrieval signals. Control evidence verdicts appear above.", "",
                "| Control | Batch | Priority evidence sent | Selection signal |",
                "| --- | --- | --- | --- |"]
        labels = {"project-record": "Project record suggested", "text-match": "Text match only",
                  "no-text-match": "No text match selected"}
        for key, item in retrieval.items():
            refs = ", ".join(item["anchors"]) or "—"
            text = labels[item["basis"]]
            if item["deferred_context"]:
                text += " · Additional context exceeded the batch limit"
            out.append(f"| {key} | {item['batch']} | {refs} | {text} |")
    if risks:
        out += ["", "## Evidence for control gaps", ""]
        for risk in risks:
            out.append(f"- **{risk['gap_id']} · {risk['id']}** · {citation(risk, windows)}")
            if risk.get("issue_id"):
                out.append(f"  - Project issue {risk['issue_id']} · Related controls {', '.join(risk['related_controls'])}")
            if risk.get("expected"):
                out.append(f"  - Expected behaviour · {citation(risk, windows, 'requirement_evidence', 'requirement_quote')}")
            if risk.get("impact_evidence"):
                out.append(f"  - Business context for the conditional impact · {citation(risk['impact_evidence'], windows)}")
            if risk.get("recovery_point"):
                out.append(f"  - Measured data loss and recorded target · {citation(risk['recovery_point'], windows)}")
            for item in risk.get("remediation_evidence", []):
                out.append(f"  - Evidence supporting the proposed improvement · {citation(item, windows)}")
            for reference in risk.get("implementation_references", []):
                out.append(f"  - Implementation reference · [{markdown(reference['title'])}]({reference['url']})")
    defaults = [row for row in results if row["status"] == "reference-risk"]
    if defaults:
        out += ["", "## Evidence for product defaults", ""]
        out.extend(f"- **{row['control']}** · {citation(row, windows)}" for row in defaults)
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
    if tool_links:
        out += ["", "## Tool-to-project evidence trace", ""]
        for link in tool_links:
            out.append(f"- **{markdown(link['tool'])} · {markdown(link['record'])}** · Run {markdown(link['run'])} · {link['control']}")
            if link["state"] == "linked":
                out.append(f"  - {link['risk']} · {link['relation']} · {citation(link['evidence'], windows)}")
            else:
                out.append(f"  - Follow-up · {markdown(link['reason'])}")
    if threat_review:
        out += ["", "## Threat-led retrieval trace", ""]
        for item in threat_review:
            selected = [evidence_location({"evidence": ident}, windows) for ident in item["selected"]]
            references = ", ".join(selected) or "No current project excerpt selected"
            out.append(f'- **{markdown(item["run"])} · {markdown(item["record"])}** · {item["control"]} · {references}')
            task = tasks_by_record.get((item["run"], item["record"]))
            if task:
                out.append(f'  - **{task["id"]}** · {markdown(task["request"])} **Pass when** {markdown(task["acceptance"])}')
            elif not item.get("risk"):
                out.append(f'  - Evidence to request · {markdown(item["request"])}')
    out += ["", "## Tool evidence and hypotheses", ""]
    for tool in tools:
        reference = f" · Ref {markdown(tool['reference'])}" if tool.get("reference") else ""
        out += [f"### {tool['name']}", "", f"{tool['state']} · {markdown(tool['detail'])}{reference}", ""]
        if tool.get("result_fingerprint"):
            out += [f"Result fingerprint · {tool['result_fingerprint'][:12]}", ""]
        if tool["name"] in ("Guardian Agent", "AWS Threat Designer") and tool["findings"]:
            out += ["Original tool output. Confirm applicability before using a suggestion in a project decision.", ""]
        for item in tool["findings"]:
            out.append(f"- {markdown(item['reference'])} · {markdown(item['title'])}. {markdown(item['detail'])}")
            if item.get("verification"):
                out.append(f"  - Evidence to request · {markdown(item['verification'])}")
            if item.get("mitigations"):
                out.append("  - Unverified safeguards from tool · " + " · ".join(markdown(action) for action in item["mitigations"]))
        if tool.get("ledger"):
            out += ["", "| AWS reference | Status | Project evidence | Digest |", "| --- | --- | --- | --- |"]
            for row in tool["ledger"]:
                reference = f"[{row['id']}]({PUBLIC_BASE}{row['href']})"
                out.append(f"| {reference} | {row['status'].replace('-', ' ')} | {markdown(row['evidence']) or '—'} | {row['digest'] or '—'} |")
        out.append("")
    return "\n".join(out) + "\n"
