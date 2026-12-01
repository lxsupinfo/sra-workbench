import hashlib
import os
import threading
from concurrent.futures import ThreadPoolExecutor

from .assessment import plan, project_profile
from .assurance import build_risks, review_claims
from .catalog import control_id
from .core import SRAError, create_case, field, need, now
from .evidence_sources import collect_pages, space_id
from .private import SECRET, require_clean
from .report import appendix, missing_requests, render
from .tool_evidence import AssessmentTools
from .threat_designer import run as run_threat_designer
from .wa_review import aws_reader, run as run_wa_review

DEFAULT_CONTROLS = "AC-2 AC-6 IA-2 IA-5 AU-2 AU-6 CM-3 CM-6 CP-9 IR-4 RA-5 SA-9 SC-7 SC-8 SC-28 SI-4"
ACTIVE = {"queued", "reading", "tools", "assessing", "verifying", "writing"}
LABELS = {"queued": "Queued", "reading": "Reading Confluence", "assessing": "Checking evidence in Bedrock",
          "tools": "Collecting independent assessment evidence", "verifying": "Verifying assessment claims",
          "review-needed": "Report held for verification",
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
            if status in ("observed", "inherited", "not-applicable") or (status == "gap" and impact and fix and safe("verification")):
                record.update(current, status=status, observation=observation, impact=impact, fix=fix,
                              scenario=safe("scenario"), preconditions=safe("preconditions"), detection=safe("detection"),
                              decision_topic=safe("decision_topic", 100))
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
            mapping = self.tools.project_mapping(root["source_id"])
            priorities = mapping.get("decision_controls", [])
            need(isinstance(priorities, list) and all(isinstance(code, str) for code in priorities),
                 "Decision controls must be an array of assessment control IDs.")
            decision_controls = {control_id(code) for code in priorities}
            need(decision_controls <= set(self.controls), "Decision controls must be part of the selected NIST scope.")
            prior = self.rovo.page(case["job"]["prior"]) if case["job"]["prior"] else None
            approved, omissions = collect_pages(self.rovo, root, prior, metadata=mapping.get("evidence_pages"),
                                                discover=self.read_children)
            batches, windows = plan(self.catalog, self.controls, approved)
            need(bool(batches), "No usable current-state excerpts remain in the approved project documents.")
            _, profile, profile_review = review_claims(self.bedrock, [], project_profile(self.bedrock, approved), windows)
            scope = {key: {field: row[field] for field in ("value", "phase", "environment")} for key, row in profile.items()}
            self.update(cid, "tools", "Checking the independent SRA tools linked to this Confluence project.")
            tools = self.tools.collect(root["source_id"], mapping=mapping, threat_runner=lambda diagram: run_threat_designer(self.bedrock, diagram),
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
                    result = self.bedrock.assess_documents(controls, material, scope=scope)
                    checks.extend(validate(result, codes, material))
                except SRAError as exc:
                    failures.append(str(exc))
                    omissions.append("No model assessment was returned for " + ", ".join(codes) + ".")
                    checks.extend(controls_without_evidence(codes, "Rerun this control after resolving the Bedrock batch failure."))
            if len(failures) == len(batches):
                raise SRAError("Bedrock did not complete any assessment batch. " + failures[0])
            if len(selected) < len(windows):
                omissions.append(f"Reviewed {len(selected)} of {len(windows)} eligible excerpts selected for the controls in scope.")
            self.update(cid, "verifying", "Independently checking whether project evidence supports each material claim.")
            checks, _, review = review_claims(self.bedrock, checks, {}, windows)
            review = {key: value + profile_review[key] for key, value in review.items()}
            risks = build_risks(checks, tools, windows, decision_controls)
            requests = missing_requests(checks, decision_controls)
            report = render(case, approved, checks, self.catalog, self.org_controls, omissions, windows,
                            tools, profile, risks, requests, review)
            evidence = appendix(approved, checks, self.catalog, windows, tools, requests, profile)
            fields = {"report": report, "evidence_report": evidence, "space_id": space_id(root), "root_id": root["source_id"],
                      "gap_count": len(risks), "unknown_count": len(requests),
                      "assessment": {"sources": [{k: p[k] for k in ("key", "source_id", "source_version", "kind", "phase", "environment")}
                                                  for p in approved], "profile": profile, "controls": checks,
                                     "risks": risks, "requests": requests, "review": review}}
            if review["unavailable"]:
                self.update(cid, "review-needed", "Verification is incomplete. The draft is available locally for review or retry.", **fields)
            elif not self.parent:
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
