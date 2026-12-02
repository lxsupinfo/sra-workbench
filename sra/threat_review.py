"""Route threat hypotheses to bounded, versioned project evidence."""

import re

from .assessment import direct_record, words
from .tool_evidence import COMPLETE_TOOL_STATES, TOOLS, clean


THREAT_DESIGNER = TOOLS[-1]
MAX_PRIORITY_SCENARIOS = 6
GENERIC_ASSET_WORDS = {"app", "application", "component", "platform", "service", "workload"}
OBSERVED = {"configuration", "test", "attestation"}

# Topics indicate what evidence to look for. They never establish a control gap.
CHECKS = (
    (("IA-2.1", "IA-2", "IA-5"), r"\b(?:mfa|second factor|password.only|single.factor)\b",
     "Obtain a dated privileged sign-in test that records the factors required and the admission result.",
     "Someone using a stolen password could gain privileged access and change protected settings.",
     "The sign-in record shows that the approved second factor is required before privileged access is granted.",
     "A privileged sign-in path accepts a password as the sole factor.",
     "Apply the approved second factor to each privileged sign-in path, including emergency access where the policy requires it."),
    (("AC-2", "AC-3"), r"\b(?:offboard\w*|deprovision\w*|account revocation|departing account)\b",
     "Obtain a dated offboarding test and compare access removal to the approved deadline.",
     "A former user could still access the service after leaving the organisation.",
     "The offboarding record shows that access was removed by the approved deadline.",
     "An account or active session remains usable after the user loses entitlement.",
     "Check that offboarding removes the account's entitlements and handles existing sessions within the approved time."),
    (("IA-5", "AC-3"), r"\b(?:credential (?:provider|chain|source)|migration[^.]{0,50}credential[^.]{0,50}fallback)\b",
     "Retain dated pre- and post-migration caller identity results and the workload's credential provider settings.",
     "The application could retain access under its legacy identity, bypassing the permissions approved for the migration.",
     "The workload uses only the intended identity after cutover, including after restart.",
     "A legacy credential source stays available and the workload still selects it after migration.",
     "Remove retired credential sources from the workload after validating the replacement and confirm the effective identity on restart."),
    (("SC-7", "AC-4", "AC-3"), r"\b(?:node metadata|instance metadata|imds)\b",
     "Retain node metadata settings, the workload network modes and dated caller identity results for each in-scope mode.",
     "The workload could receive node-level permissions, broadening the systems or data it can reach.",
     "Workloads use the approved identity and any permitted node metadata access is recorded and approved.",
     "A workload can reach node metadata and access credentials intended for the host.",
     "Restrict node metadata access to approved workloads and scope the node role to its required duties."),
    (("SC-7", "AC-4", "AC-3"), r"\b(?:ingress|network isolation|segmentation|cross.pod|network polic\w*|agent endpoint)\b",
     "Retain the deployed network and identity settings and a dated isolation test for this traffic path.",
     "A workload could act under another workload's permissions and reach services or data outside its approved scope.",
     "The expected identity is issued to the authorised workload. A workload outside that identity boundary is denied those credentials.",
     "A workload shares a credential boundary and the service fails to enforce the requesting workload's identity.",
     "Verify that the credential service issues credentials only for the requester's approved workload identity."),
    (("AC-6", "AC-3"), r"\b(?:rbac|clusterrolebinding\w*|rolebinding\w*)\b",
     "Retain the deployed RBAC bindings and a dated authorisation test for representative service accounts.",
     "A workload or user could gain permissions to change resources outside its approved scope.",
     "Allowed actions succeed and out-of-scope actions are denied against the approved access matrix.",
     "A service account or administrator has a role binding outside the approved scope.",
     "Scope role bindings to approved subjects and resources. Use the resulting authorisation decisions to verify the boundary."),
    (("AC-6", "AC-3"), r"\b(?:trust polic\w*|role trust)\b",
     "Retain the role trust policy, approved workload association list and dated authorisation results for an approved and an out-of-scope identity.",
     "An unintended workload could receive the role's permissions and access or modify resources the role protects.",
     "Approved associations match the deployed configuration. Only approved identities receive the role in the scoped test.",
     "The configured trust conditions or workload associations admit an identity outside the approved list.",
     "Scope role trust and association changes to approved principals, and verify which workloads can receive the role."),
    (("AC-6", "AC-3"), r"\b(?:over.broad|over.entitle\w*|excess(?:ive)? (?:privilege|permission)|privilege escalation|least.privilege|entitlement|permission scope)\b",
     "Retain effective role permissions and a dated test of access inside and outside the approved scope.",
     "An over-permissioned identity could read or change resources beyond its business function.",
     "Effective permissions match the approved role matrix and tested out-of-scope actions are denied.",
     "An identity can exercise permissions that exceed its approved role.",
     "Limit effective permissions to approved actions and resources, and check for privilege inherited through other roles."),
    (("AU-9",), r"\b(?:audit retention|log tampering|log deletion|logging integrity|audit archive)\b",
     "Retain audit store retention settings and a dated authorisation test for record changes.",
     "Incident responders could lose the evidence needed to determine what happened.",
     "Unauthorised roles cannot change retention or remove records and retention meets the approved requirement.",
     "A role can alter the audit store or shorten retention outside its approved duties.",
     "Separate audit administration from application access and enforce the approved retention period."),
    (("SI-4", "AU-6"), r"\b(?:alert\w*|notification|monitoring|detection)\b",
     "Obtain a dated detection exercise showing the triggering event, destination and observed delivery.",
     "The incident could go unnoticed until the effect reaches staff or customers.",
     "The expected event reaches the monitoring team within the approved time and creates the expected alert.",
     "A relevant event is absent or fails to reach the monitoring team in time.",
     "Test delivery from the event source through alert creation to the responsible monitoring team."),
    (("CP-10", "CP-4", "CP-9"), r"\b(?:recover\w*|restore\w*|restoration|rto|rpo|failover|register unavailable)\b",
     "Obtain a dated recovery exercise for this asset with measured restoration time and data loss.",
     "An interruption could delay the business process that depends on this asset or leave it working from incomplete records.",
     "The recorded results meet the approved restoration and data-loss objectives.",
     "The asset becomes unavailable and restoration misses the business deadline or loses more data than permitted.",
     "Verify that the recovery procedure and backups restore the service within approved time and data-loss objectives."),
    (("SC-28", "SC-12"), r"\b(?:at.rest|storage encryption|key management|kms|encryption key)\b",
     "Retain the deployed storage encryption settings and the effective permissions on the associated keys.",
     "A party outside the approved access boundary could read stored data or use the key.",
     "Storage encryption and key permissions match the approved policy for the data and environment.",
     "A storage resource is unencrypted or the decryption key is available outside approved duties.",
     "Apply the approved storage encryption and check effective key permissions for the roles in scope."),
)


def matches_record(text, topic, asset_words):
    if not topic or not asset_words or not re.search(topic, text, re.I):
        return False
    overlap = words(text) & asset_words
    return len(overlap) >= min(len(asset_words), 2)


def route_scenario(label, controls):
    for codes, topic, *review in CHECKS:
        if not re.search(topic, label, re.I):
            continue
        for code in codes:
            if code in controls:
                return code, topic, *review
    return None


def prioritize(tools, manual, windows, controls, decision_controls):
    """Reserve retrieval slots for a short list of material, in-scope hypotheses."""
    existing = {(link["run"], link["record"]) for link in manual if link["tool"] == THREAT_DESIGNER}
    candidates = []
    for tool in tools:
        if tool["name"] != THREAT_DESIGNER or tool["state"] not in COMPLETE_TOOL_STATES:
            continue
        for row in tool["findings"]:
            if (tool["reference"], row["reference"]) in existing:
                continue
            target = clean(row.get("target"), 140)
            asset_words = words(target) - GENERIC_ASSET_WORDS
            label = row["title"] + " " + target
            route = route_scenario(label, controls)
            if route is None:
                continue
            control, expression, request, *_ = route
            evidence = [
                ident for ident, source in windows.items()
                if source["role"] == "current" and source["kind"] in OBSERVED and source["version"]
                and any(matches_record(line, expression, asset_words) and direct_record({**source, "text": line})
                        for line in source["text"].splitlines())
            ]
            candidates.append({"tool": THREAT_DESIGNER, "run": tool["reference"], "record": row["reference"],
                               "title": row["title"], "target": target, "control": control,
                               "request": request, "candidates": evidence[:2], "selected": [],
                               "state": "evidence-needed", "topic": expression})
    candidates.sort(key=lambda row: (row["control"] not in decision_controls, not row["candidates"]))
    prioritized = {}
    for row in candidates:
        key = row["control"], tuple(sorted(words(row["target"]))), row["topic"]
        prioritized.setdefault(key, row)
        if len(prioritized) >= MAX_PRIORITY_SCENARIOS:
            break
    return list(prioritized.values())


def verification_tasks(reviews):
    """Give each pending scenario an audit reference and a testable outcome."""
    tasks = []
    for row in reviews:
        if row.get("risk") or row["state"] == "linked":
            continue
        record = re.fullmatch(r"Threat (\d+)", row["record"])
        route = route_scenario(row["title"] + " " + row["target"], (row["control"],))
        if record and route:
            _, _, request, impact, acceptance, condition, safeguard = route
            tasks.append({**row, "id": f"V{record[1]}", "request": request, "impact": impact, "acceptance": acceptance,
                          "condition": condition, "safeguard": safeguard})
    return tasks


def record_selected(reviews, batches):
    packets = {row["id"]: {item["id"] for item in material} for group, material in batches for row in group}
    for row in reviews:
        row["selected"] = [ident for ident in row["candidates"] if ident in packets.get(row["control"], ())]
        if row["selected"]:
            row["state"] = "evidence-selected"
        elif row["candidates"]:
            row["state"] = "deferred"


def link_verified(reviews, risks, windows):
    """Link a scenario only when independent NIST review supports the same scoped condition."""
    links = []
    for row in reviews:
        if not row["selected"]:
            continue
        asset_words = words(row["target"]) - GENERIC_ASSET_WORDS
        matches = [risk for risk in risks if risk.get("review") == "accepted"
                   and row["control"] in risk["controls"] and risk["evidence"] in row["selected"]
                   and not risk.get("evidence_disputed") and risk["evidence"] in windows
                   and matches_record(risk["quote"], row["topic"], asset_words)]
        if len(matches) != 1:
            row["state"] = "evidence-needed"
            continue
        risk, = matches
        anchor = {"evidence": risk["evidence"], "quote": risk["quote"]}
        links.append({**{key: row[key] for key in ("tool", "run", "record", "title", "control")},
                      "relation": "scenario", "state": "bound", "finding": anchor, "evidence": anchor,
                      "action": "", "verification": row["request"]})
    return links
