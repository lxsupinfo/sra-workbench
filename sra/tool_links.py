"""Tie project-scoped tool records to current, versioned SRA evidence."""

from .checkpoints import digest
from .core import need
from .project_issues import matching_conflict
from .grounding import VENDOR_REFERENCE, locate_quote
from .private import SECRET
from .tool_evidence import TOOLS, clean

RELATIONS = {"supports", "disagrees", "guidance", "scenario"}
OBSERVED = {"test", "configuration", "attestation"}


def source_anchor(windows, record):
    need(isinstance(record, dict) and isinstance(record.get("page"), str)
         and isinstance(record.get("version"), str) and isinstance(record.get("quote"), str),
         "A tool link needs a project page, version and quote.")
    quote = record["quote"]
    if SECRET.search(quote):
        return None
    matches = []
    for ident, row in windows.items():
        if (row["page_id"], row["version"]) != (record["page"], record["version"]):
            continue
        if row["role"] != "current" or row["kind"] == VENDOR_REFERENCE:
            continue
        original = locate_quote(quote, row["text"])
        if original and not SECRET.search(original):
            matches.append({"evidence": ident, "quote": original})
    return matches[0] if len(matches) == 1 else None


def evidence_scope(source):
    return source["phase"], source["environment"].strip().casefold()


def bind_links(tools, rules, windows, controls):
    if rules is None:
        return []
    need(isinstance(rules, list) and len(rules) <= 80, "Configure up to eighty project tool evidence links.")
    links = []
    seen = set()
    for rule in rules:
        fields = ("tool", "run", "record", "title", "control", "relation")
        need(isinstance(rule, dict) and all(clean(rule.get(key)) == rule.get(key) and rule.get(key) for key in fields)
             and rule["tool"] in TOOLS and rule["control"] in controls and rule["relation"] in RELATIONS,
             "Invalid project tool evidence link.")
        key = tuple(rule[field] for field in ("tool", "run", "record", "control", "relation"))
        need(key not in seen, "Duplicate project tool evidence link.")
        seen.add(key)
        link = {field: rule[field] for field in fields}
        link["state"] = "follow-up"
        title_key = digest(rule["title"])
        records = [item for tool in tools if tool["name"] == rule["tool"] and tool.get("reference") == rule["run"]
                   for item in tool["findings"] if item.get("reference") == rule["record"]
                   and (item.get("title") == rule["title"] or item.get("original_title_key") == title_key)]
        if len(records) != 1:
            link["reason"] = "The linked tool run or record could not be confirmed."
        else:
            bind_record(link, rule, records[0], windows)
        links.append(link)
    return links


def bind_record(link, rule, record, windows):
    if record.get("event_evidence_needed"):
        link["reason"] = record["verification"]
        return
    finding = source_anchor(windows, rule.get("finding"))
    evidence = source_anchor(windows, rule["evidence"]) if "evidence" in rule else finding
    if not finding or not evidence:
        link["reason"] = "Retrieve the correct version of the linked project evidence."
        return
    left, right = (windows[item["evidence"]] for item in (finding, evidence))
    if evidence_scope(left) != evidence_scope(right):
        link["reason"] = "Confirm that the evidence refers to the same environment and phase."
        return
    if record.get("original_title_key") and record.get("evidence") != finding:
        link["reason"] = "Link the tool record to the exact cited alert event."
        return
    if record.get("original_title_key") and evidence != finding and not matching_conflict(
            {"quote": finding["quote"], "other_quote": evidence["quote"], "control": link["control"]}, left, right):
        link["reason"] = "Obtain a record for the same alert event before linking the evidence."
        return
    if link["relation"] == "disagrees" and (
            evidence == finding or not right["environment"].strip() or right["kind"] not in OBSERVED):
        link["reason"] = "Obtain a separate test, configuration or attestation from the same environment."
        return
    link.update(state="bound", title=record["title"], finding=finding, evidence=evidence,
                action=clean(record.get("action")), verification=clean(record.get("verification")))


def evidence_focus(links):
    focused = {}
    for link in links:
        if link["state"] == "bound":
            refs = focused.setdefault(link["control"], [])
            for key in ("finding", "evidence"):
                ident = link[key]["evidence"]
                if ident not in refs:
                    refs.append(ident)
    return focused


def infer_links(tools, existing, risks, windows):
    """Match a tool's own citation to one supported finding without altering its rating."""
    handled = {(row["tool"], row["run"], row["record"]) for row in existing}
    links = []
    for tool in tools:
        run = tool.get("reference")
        if not run or tool["name"] == "AWS Threat Designer":
            continue
        for row in tool["findings"]:
            record = row.get("reference")
            origin = row.get("project_evidence")
            key = tool["name"], run, record
            if not record or not origin or key in handled or row.get("event_evidence_needed"):
                continue
            anchor = source_anchor(windows, origin)
            matches = [risk for risk in risks if anchor and risk["evidence"] == anchor["evidence"]
                       and locate_quote(risk["quote"], anchor["quote"])]
            if len(matches) != 1:
                continue
            risk = matches[0]
            links.append({"tool": tool["name"], "run": run, "record": record, "title": row["title"],
                          "control": risk["control"], "relation": "guidance" if tool["name"] == "AWS Well-Architected Review"
                          else "reference", "state": "bound", "finding": anchor, "evidence": anchor,
                          "action": clean(row.get("action")), "verification": clean(row.get("verification"))})
            handled.add(key)
    return links


def apply_links(risks, links, windows):
    for link in links:
        if link["state"] != "bound":
            continue
        finding = link["finding"]
        source = windows[finding["evidence"]]
        matched = [risk for risk in risks if link["control"] in (*risk["controls"], *risk.get("related_controls", ()))
                   and risk["evidence"] in windows
                   and evidence_scope(windows[risk["evidence"]]) == evidence_scope(source)
                   and (windows[risk["evidence"]]["page_id"], windows[risk["evidence"]]["version"]) ==
                       (source["page_id"], source["version"])
                   and (risk["quote"] in finding["quote"] or finding["quote"] in risk["quote"])]
        if len(matched) != 1:
            link.update(state="follow-up", reason="Reconcile the tool record with the project control evidence.")
            continue
        risk = matched[0]
        link.update(state="linked", risk=risk["id"])
        risk.setdefault("tool_evidence", []).append(link)
        if link["relation"] == "disagrees":
            risk["evidence_disputed"] = True
            risk["decision_check"] = True
