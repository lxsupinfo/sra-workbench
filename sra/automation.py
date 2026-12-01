import hashlib
import html
import os
import re
import threading
from concurrent.futures import ThreadPoolExecutor

from .assessment import PROFILE_FIELDS, evidence_location, plan, project_profile
from .catalog import control_id
from .core import SRAError, create_case, field, need, now
from .private import SECRET, require_clean
from .tool_evidence import AssessmentTools
from .threat_designer import run as run_threat_designer
from .wa_review import PUBLIC_BASE, aws_reader, run as run_wa_review

DEFAULT_CONTROLS = "AC-2 AC-6 IA-2 IA-5 AU-2 AU-6 CM-3 CM-6 CP-9 IR-4 RA-5 SA-9 SC-7 SC-8 SC-28 SI-4"
ACTIVE = {"queued", "reading", "tools", "assessing", "writing"}
LABELS = {"queued": "Queued", "reading": "Reading Confluence", "assessing": "Checking evidence in Bedrock",
          "tools": "Collecting independent assessment evidence",
          "writing": "Writing report to Confluence", "ready": "Report ready locally", "published": "Report in Confluence",
          "failed": "Needs attention", "uncertain": "Write-back needs reconciliation", "new": "Ready to start"}


def new_assessment(data):
    name = field(data, "name", "Project name", limit=110)
    root = field(data, "root", "Confluence project page", limit=600)
    prior = field(data, "prior", "Prior architecture page", limit=600, optional=data.get("type") == "new")
    require_clean(name)
    case = create_case({"title": name, "owner": "Local operator", "environment": "Documented project scope",
                        "business": "Review the security posture of the documented project.",
                        "type": data.get("type"), "prior": prior})
    case["job"] = {
        "root": root, "prior": prior, "stage": "new", "events": [], "report": "", "url": "",
        "error": "", "write_attempted": False, "source_count": 0, "gap_count": 0, "unknown_count": 0,
    }
    return case


def event(job, state, text):
    job["stage"] = state
    job["events"].append({"at": now(), "stage": state, "text": text})


def scope_controls(catalog):
    configured = os.environ.get("SRA_CONTROL_IDS", "").strip()
    codes = list(dict.fromkeys(control_id(word) for word in (configured or DEFAULT_CONTROLS).replace(",", " ").split()))
    need(1 <= len(codes) <= 40 and all(code in catalog.controls and not catalog.controls[code]["withdrawn"] for code in codes),
         "Configure between one and forty valid, current NIST control IDs.")
    return codes, bool(configured)


def space_id(page):
    return page.get("space_id") or page.get("space_key", "")


def controls_without_evidence(ids, request):
    return [{"control": key, "status": "unknown", "verification": request} for key in ids]


def validate(rows, ids, allowed):
    need(isinstance(rows, dict) and isinstance(rows.get("assessments"), list), "Bedrock returned an invalid assessment.")
    sources = {doc["id"]: doc for doc in allowed}
    seen = {}
    for raw in rows["assessments"][:50]:
        if not isinstance(raw, dict) or raw.get("control") not in ids:
            continue
        control = raw["control"]
        if control in seen and seen[control]["status"] != "unknown":
            continue

        def safe(key, cap=480):
            value = raw.get(key, "")
            return value.strip()[:cap] if isinstance(value, str) and not SECRET.search(value) else ""

        def citation(ref_key, quote_key, role):
            ref, quote = safe(ref_key, 30), safe(quote_key, 381)
            source = sources.get(ref)
            if source and source["role"] == role and 12 <= len(quote) <= 380 and quote in source["text"]:
                return {ref_key: ref, quote_key: quote}
            return {}

        status = raw.get("status")
        current = citation("evidence", "quote", "current")
        observation, impact, fix = safe("observation"), safe("impact"), safe("fix")
        record = {"control": control, "status": "unknown",
                  "verification": safe("verification") or "Confirm the control with configuration, a test result or an owner attestation."}
        if current and observation:
            if status == "observed" or (status == "gap" and impact and fix and safe("verification")):
                record.update(current, status=status, observation=observation, impact=impact, fix=fix,
                              scenario=safe("scenario"), preconditions=safe("preconditions"), detection=safe("detection"))
            elif status == "conflict":
                other = citation("other_evidence", "other_quote", "current")
                if other and other["other_quote"] != current["quote"]:
                    record.update(current, **other, status=status, observation=observation)
            if record["status"] in ("gap", "observed") and safe("change"):
                prior = citation("prior_evidence", "prior_quote", "prior")
                if prior and prior["prior_quote"] != current["quote"]:
                    record.update(prior, change=safe("change"))
        seen[control] = record
    need(bool(seen), "Bedrock returned no assessment for the requested controls.")
    return [seen.get(key) or {"control": key, "status": "unknown",
                             "verification": "Obtain evidence specific to the scoped assessment objective."} for key in ids]


def markdown(value):
    text = str(value).replace("\n", " ").replace("\r", " ")
    if SECRET.search(text):
        return "[withheld by the local sensitive-pattern filter]"
    text = re.sub(r"(?i)https?://\S+", "[external reference omitted]", text)
    text = html.escape(text, quote=False)
    return re.sub(r"([\\\x60*_{\[\]()!|$~])", r"\\\1", text)


def render(case, pages, results, catalog, org_controls, omissions, windows, tools=(), profile=None):
    gaps = [row for row in results if row["status"] == "gap"]
    unknowns = [row for row in results if row["status"] == "unknown"]
    conflicts = [row for row in results if row["status"] == "conflict"]
    observed = [row for row in results if row["status"] == "observed"]

    def cited(row, ref="evidence", quote="quote"):
        return f"{evidence_location(row, windows, ref)} — “{markdown(row[quote])}”"

    profile = profile or {}

    def profile_line(key):
        label = PROFILE_FIELDS[key]
        row = profile.get(key)
        if row:
            return f"- **{label}** · {markdown(row['value'])} ({row['location']})"
        return f"- **{label}** · Awaiting source evidence."

    marker = "SRA report reference " + case["id"]
    out = [f"# {markdown(case['title'])} — Security Risk Assessment", "",
           f"**Automated SRA draft. Security opinion and risk acceptance pending.** {marker}", "",
           "## 1. Executive Summary", "",
           f"Reviewed {len(pages)} project or baseline pages against {len(results)} selected NIST controls. "
           f"Recorded {len(gaps)} candidate gaps, {len(observed)} documented observations and "
           f"{len(unknowns) + len(conflicts)} controls awaiting confirmation ({len(conflicts)} with conflicting evidence).",
           "", f"Assessment objective: Evaluate the security posture of {markdown(case['title'])} for the documented use case.",
           "- **Security opinion** · Pending authorised review.",
           "- **Overall residual risk** · Pending application of the approved risk matrix to implemented controls.",
           "- **Key decision** · Review the documented issues and evidence requests before deciding on approval.",
           *(f"- **Main risk driver** · {markdown(row['observation'])}" for row in gaps[:3]),
           "- **Required conditions** · Proposed closure criteria are listed below. Security approval and gating decisions are pending.", "",
           "### 1.1 Actions Table", "",
           "| ID | Related risk / scenario | Required outcome | Owner | Due date | Acceptance evidence | Status |",
           "| --- | --- | --- | --- | --- | --- | --- |"]
    independent = [finding for tool in tools for finding in tool["findings"] if finding.get("verification")]
    duplicated = set()
    for i, gap in enumerate(gaps, 1):
        related = [f"R{i}", f"TM{i}", gap["control"]]
        for index, item in enumerate(independent):
            if item["action"] == gap["fix"] and item["verification"] == gap["verification"]:
                related.append(markdown(item["reference"]))
                duplicated.add(index)
        out.append(f"| A{i} | {', '.join(related)} | {markdown(gap['fix'])} | To confirm | To confirm | {markdown(gap['verification'])} | Proposed |")
    separate = [item for index, item in enumerate(independent) if index not in duplicated]
    for index, item in enumerate(separate, len(gaps) + 1):
        out.append(f"| A{index} | {markdown(item['reference'])} | {markdown(item['action'])} | To confirm | To confirm | {markdown(item['verification'])} | Proposed |")
    if not gaps and not independent:
        out.append("| — | — | No sufficiently supported candidate gap in the sampled evidence | — | — | — | — |")
    out += ["", "## 2. Scope and Boundaries", "",
            "Assessment type: " + ("Architecture change" if case["type"] == "change" else "New project") + ".",
            f"Control reference: NIST SP 800-53 / 800-53A {catalog.version}. Selection: " +
            ("configured organization controls." if org_controls else "pilot subset; remaining catalog entries were outside this run."),
            "", "### 2.1 In Scope", "", profile_line("purpose"), profile_line("deployment"),
            *[f"- {page['key']} {markdown(page['title'])} · revision {page['source_version']} · {page['role']}" for page in pages],
            *[f"- {markdown(note)}" for note in omissions],
            "", "### 2.2 Out of Scope", "", profile_line("exclusions"),
            "- Review coverage is bounded by the approved source pages, mapped tool records and selected controls.",
            "", "### 2.3 Assessment Validity and Re-assessment Triggers", "", profile_line("review"),
            "- Re-assess material changes to integrations, data classification, trust boundaries, operating environment or the controls on which this decision depends.",
            "", "## 3. System Overview", "",
            *[profile_line(key) for key in ("architecture", "actors", "data", "authentication", "network", "monitoring")]]
    for row in observed:
        out.append(f"- **{row['control']}** {markdown(row['observation'])} · {cited(row)}")
    if case["type"] == "change":
        out += ["", "### Documented architecture changes", ""]
        changes = [row for row in results if row.get("change")]
        for row in changes:
            out += [f"- **{row['control']}** {markdown(row['change'])}",
                    f"  - Prior: {cited(row, 'prior_evidence', 'prior_quote')}",
                    f"  - Current: {cited(row)}"]
        if not changes:
            out.append("The assessment could not verify a control-relevant change from paired prior and current excerpts.")
    out += ["", "## 4. Risk Summary", "", "| ID | Risk event | Business impact | Inherent risk | Key mitigations | Residual risk |",
            "| --- | --- | --- | --- | --- | --- |"]
    for i, gap in enumerate(gaps, 1):
        out.append(f"| R{i} | {markdown(gap['scenario'] or gap['observation'])} | {markdown(gap['impact'])} | Pending | Proposed A{i} · {gap['control']} · TM{i} | Pending |")
    if not gaps:
        out.append("| — | No risk statement supported by the sampled sources | — | Pending | — | Pending |")
    out += ["", "## 5. Control Gaps", ""]
    for i, gap in enumerate(gaps, 1):
        out += [f"### {gap['control']} · R{i}", "", markdown(gap["observation"]), "",
                f"Evidence: {cited(gap)}", "", f"Recommendation: {markdown(gap['fix'])}", "",
                f"Verify closure: {markdown(gap['verification'])}", ""]
    if conflicts:
        out += ["### Conflicting evidence", ""]
        for row in conflicts:
            out += [f"- **{row['control']}** {markdown(row['observation'])}",
                    f"  - {cited(row)}", f"  - {cited(row, 'other_evidence', 'other_quote')}",
                    f"  - To resolve: {markdown(row['verification'])}", ""]
    out += ["### Evidence still needed", ""]
    out += [f"- **{row['control']}** {markdown(row['verification'])}" for row in unknowns]
    if not unknowns:
        out.append("No additional evidence requests were recorded in this run.")
    states = {"gap": "Candidate gap", "observed": "Documented observation",
              "unknown": "Evidence needed", "conflict": "Conflicting evidence"}
    gap_actions = {row["control"]: f"A{index}" for index, row in enumerate(gaps, 1)}
    out += ["", "### NIST control assessment", "", "| Control and assessment question | Current state | Gap / finding | Recommendation | Evidence |",
            "| --- | --- | --- | --- | --- |"]
    for row in results:
        refs = ", ".join(evidence_location(row, windows, key) for key in ("evidence", "other_evidence") if row.get(key))
        entry = catalog.controls[row["control"]]
        heading = f"{row['control']} · {markdown(entry['title'])}"
        reference = gap_actions.get(row["control"], "Confirm evidence" if row["status"] in ("unknown", "conflict") else "—")
        text = markdown(row.get("observation", "")) or "—"
        out.append(f"| {heading} | {states[row['status']]} | {text} | {reference} | {refs or '—'} |")

    def tool_records(record):
        lines = [f"### {record['name']}", ""]
        for item in record["findings"]:
            parts = [item["reference"], item["title"], item["detail"]]
            if item["action"]:
                parts.append("Suggested action: " + item["action"])
            if item.get("verification"):
                parts.append("Verify closure: " + item["verification"])
            lines.append("- " + " · ".join(markdown(part) for part in parts if part))
        return [*lines, ""]

    for record in tools:
        if record["name"] != "AWS Threat Designer" and record["findings"]:
            out += ["", *tool_records(record)]
    out += ["", "## 6. Threat Model", ""]
    if gaps:
        out += ["| Scenario ID | Scenario | Preconditions | Preventive control | Detection | Related controls |",
                "| --- | --- | --- | --- | --- | --- |"]
    for i, gap in enumerate(gaps, 1):
        out.append(f"| TM{i} | {markdown(gap['scenario'] or gap['impact'])} | {markdown(gap['preconditions'] or 'To verify')} | Proposed action A{i} | {markdown(gap['detection'] or 'To establish')} | {gap['control']} · {gap['evidence']} |")
    if not gaps:
        out.append("No supported threat scenario was generated from the selected evidence.")
    for record in tools:
        if record["name"] == "AWS Threat Designer" and record["findings"]:
            out += ["", *tool_records(record)]
    out += ["", "## 7. References", "", "Excerpt locations use line numbers from the locally extracted page text.", ""]
    for page in pages:
        out.append(f"- **{page['key']}** {markdown(page['title'])} · page {page['source_id']} · revision {page['source_version']} · {page['source']}")
    if tools:
        out += ["", "### Assessment tools", "", "| Tool | Result | Run or record | Details |", "| --- | --- | --- | --- |"]
        for record in tools:
            out.append(f"| {record['name']} | {record['state']} | {markdown(record['reference']) or '—'} | {markdown(record['detail'])} |")
        for record in tools:
            if record.get("ledger"):
                out += ["", "### AWS Well-Architected Security pillar coverage", "",
                        "| AWS reference | Result | Current project evidence | Document digest |", "| --- | --- | --- | --- |"]
                for row in record["ledger"]:
                    reference = f"[{row['id']}]({PUBLIC_BASE}{row['href']})"
                    out.append(f"| {reference} | {row['status'].replace('-', ' ')} | {markdown(row['evidence']) or '—'} | {row['digest'] or '—'} |")
    return "\n".join(out) + "\n"


class Pipeline:
    def __init__(self, store, catalog, rovo, bedrock, *, parent="", read_children=True, tools=None):
        self.store, self.catalog, self.rovo, self.bedrock = store, catalog, rovo, bedrock
        self.parent, self.read_children = parent, read_children
        self.tools = tools or AssessmentTools.configured()
        self.controls, self.org_controls = scope_controls(catalog)
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.lock = threading.Lock()
        for case in store.list():
            stage = case.get("job", {}).get("stage")
            if stage in ACTIVE:
                pending = case["job"]["write_attempted"]
                self.update(case["id"], "uncertain" if pending else "failed",
                            "Previous run stopped. Resume using the next available action.")

    @property
    def enabled(self):
        return bool(self.rovo and self.bedrock)

    def update(self, case_id, stage, message, **data):
        with self.lock:
            case = self.store.get(case_id)
            def apply(current):
                job = current["job"]
                job.update(data)
                event(job, stage, message)
                return "automated_sra_" + stage
            return self.store.edit(case_id, case["revision"], "SRA workflow", apply)

    def schedule(self, cid):
        need(self.enabled, "Configure approved private Rovo and Bedrock connectors to run an assessment.")
        with self.lock:
            case = self.store.get(cid)
            need(case["job"]["stage"] not in ACTIVE, "This assessment is already running.")
            need(case["job"]["stage"] not in ("published", "ready"), "The report is already ready.")
            def queue(current):
                current["job"]["error"] = ""
                event(current["job"], "queued", "Assessment queued.")
                return "automated_sra_queued"
            self.store.edit(cid, case["revision"], "Local operator", queue)
        self.pool.submit(self.run, cid)

    def run(self, cid):
        case = self.store.get(cid)
        try:
            if case["job"]["write_attempted"]:
                self.publish(case, reconcile=True)
                return
            self.update(cid, "reading", "Reading the project page and permitted project documents.")
            root = self.rovo.page(case["job"]["root"])
            root["role"] = "current"
            pages, omissions = [root], []
            if self.read_children:
                try:
                    related = self.rovo.children(root["source_id"], limit=4)
                except SRAError:
                    related = []
                    omissions.append("Related pages could not be discovered. The assessment relied on the configured project sources.")
                for ident in related:
                    try:
                        child = self.rovo.page(ident)
                        if child["parent_id"] != root["source_id"] or space_id(child) != space_id(root):
                            omissions.append("Related page skipped because its project parent or space could not be confirmed.")
                            continue
                        if child["title"].startswith("Automated SRA — "):
                            continue
                        pages.append({**child, "role": "current"})
                    except SRAError:
                        omissions.append("A related page could not be read within the configured project scope.")
            if case["job"]["prior"]:
                prior = self.rovo.page(case["job"]["prior"])
                need(prior["source_id"] != root["source_id"] and space_id(root) == space_id(prior),
                     "Use a distinct prior architecture page from the same approved project space.")
                pages.append({**prior, "role": "prior"})
            for seq, page in enumerate(pages, 1):
                page["key"] = f"E{seq}"
            other = {"restricted", "highly restricted", "secret", "top secret"}
            allow = {item.strip().casefold() for item in os.environ.get("SRA_ROVO_AI_CLASSES", "").split(",") if item.strip()}
            def permitted(page):
                category = page["classification"].casefold().strip()
                return category not in other and (not allow or category in allow)
            approved = [page for page in pages if permitted(page)]
            if len(approved) < len(pages):
                omissions.append("Restricted pages were excluded from inference and report references.")
            batches, windows = plan(self.catalog, self.controls, approved)
            need(bool(batches), "No usable current-state excerpts remain in the approved project documents.")
            self.update(cid, "tools", "Checking the independent SRA tools linked to this Confluence project.")
            tools = self.tools.collect(root["source_id"], threat_runner=lambda diagram: run_threat_designer(self.bedrock, diagram),
                                       wa_runner=lambda: run_wa_review(self.bedrock, aws_reader(), approved))
            tool_status = [{"name": row["name"], "state": row["state"], "detail": row["detail"],
                            "count": len(row["findings"])} for row in tools]
            self.update(cid, "assessing", "Comparing selected NIST controls with bounded project excerpts.",
                        source_count=len(approved), tools=tool_status)
            checks, failures, selected = [], [], set()
            for controls, material in batches:
                codes = [item["id"] for item in controls]
                selected.update(item["id"] for item in material)
                try:
                    result = self.bedrock.assess_documents(controls, material)
                    checks.extend(validate(result, codes, material))
                except SRAError as exc:
                    failures.append(str(exc))
                    omissions.append("No model assessment was returned for " + ", ".join(codes) + ".")
                    checks.extend(controls_without_evidence(codes, "Rerun this control after resolving the Bedrock batch failure."))
            if len(failures) == len(batches):
                raise SRAError("Bedrock did not complete any assessment batch. " + failures[0])
            if len(selected) < len(windows):
                omissions.append(f"Reviewed {len(selected)} of {len(windows)} eligible excerpts selected for the controls in scope.")
            profile = project_profile(self.bedrock, approved)
            report = render(case, approved, checks, self.catalog, self.org_controls, omissions, windows, tools, profile)
            fields = {"report": report, "space_id": space_id(root), "root_id": root["source_id"],
                      "gap_count": sum(r["status"] == "gap" for r in checks),
                      "unknown_count": sum(r["status"] in ("unknown", "conflict") for r in checks)}
            if not self.parent:
                self.update(cid, "ready", "Local draft ready. No write-back destination is configured.", **fields)
            else:
                case = self.update(cid, "writing", "Draft ready; checking the authorised Confluence destination.", **fields)
                self.publish(case)
        except SRAError as exc:
            current = self.store.get(cid)
            after_write = current["job"]["write_attempted"]
            self.update(cid, "uncertain" if after_write else "failed", "The assessment needs attention.",
                        error=str(exc))
        except Exception:
            current = self.store.get(cid)
            self.update(cid, "uncertain" if current["job"]["write_attempted"] else "failed",
                        "The assessment needs attention.",
                        error="A connector returned an unexpected response. No automatic write retry was made.")

    def publish(self, case, reconcile=False):
        cid, job = case["id"], case["job"]
        target = job.get("write_parent_id") or (job["root_id"] if self.parent == "project" else self.parent)
        parent = self.rovo.page(target)
        need(space_id(parent) == job["space_id"] and bool(parent["space_id"]) and
             (parent["source_id"] == job["root_id"] or parent["parent_id"] == job["root_id"]),
             "The write-back parent must be the approved project page or its direct child in the same space.")
        title = f"Automated SRA — {case['title']} ({cid})"
        check = "SRA digest " + hashlib.sha256(job["report"].encode()).hexdigest()
        material = job["report"] + "\n" + check + "\n"
        require_clean(material)
        existing = self.rovo.find_report(title, check, parent)
        if existing:
            self.update(cid, "published", "Existing matching Confluence report verified.", url=existing)
            return
        need(not reconcile, "A write was attempted. Search has not confirmed the exact report yet; no duplicate will be created.")
        self.update(cid, "writing", "Authorized one-time create operation started.",
                    write_attempted=True, write_parent_id=parent["source_id"])
        page = self.rovo.create_report(title, material, parent)
        need(check in page["text"] and page["parent_id"] == parent["source_id"]
             and page["space_id"] == parent["space_id"], "The created report or parent could not be verified.")
        self.update(cid, "published", "Report written to and verified in Confluence.", url=page["source"])
