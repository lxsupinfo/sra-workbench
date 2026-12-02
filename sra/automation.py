import hashlib
import inspect
import json
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from secrets import token_hex
from tempfile import TemporaryDirectory

from .assessment import plan, profile_sources, project_profile
from .assurance import review_claims, safe as safe_text
from .catalog import control_id
from .checkpoints import Checkpoints, digest, implementation_version
from .core import SRAError, create_case, field, need, now
from .decision_evidence import adjudicate_decisions, documented_scope, qualify_remediation
from .evidence_sources import collect_pages, confirm_versions, space_id
from .grounding import (AUTHENTICATOR, NO_AUTHENTICATOR_EVIDENCE, REFERENCE_REQUESTS, VENDOR_REFERENCE,
                        documented_default, fact_statement, locate_quote, offboarding_fact, recovery_fact, retain_independent_test_fact,
                        source_register, supports_observation)
from .private import SECRET, require_clean
from .project_hub import ProjectHub
from .project_issues import prepare_checks, qualify_risk_impacts, scope_tool_findings
from .report import appendix, missing_requests, render
from .report_integrity import check_report_integrity
from .report_style import check_report_style
from .risk_scoring import score
from .tool_evidence import COMPLETE_TOOL_STATES, TOOLS, AssessmentTools, threat_designer as verify_threat_result
from .tool_links import apply_links, bind_links, evidence_focus, infer_links
from .threat_designer import run as run_threat_designer
from .threat_review import THREAT_DESIGNER, link_verified, prioritize, record_selected
from .wa_review import aws_reader, run as run_wa_review

DEFAULT_CONTROLS = "AC-2 AC-6 IA-2 IA-5 AU-2 AU-6 CM-3 CM-6 CP-9 IR-4 RA-5 SA-9 SC-7 SC-8 SC-28 SI-4"
ACTIVE = {"queued", "reading", "tools", "evidence-selection", "assessing", "verifying", "report-check", "style-check", "writing"}
LABELS = {"queued": "Queued", "reading": "Reading Confluence", "assessing": "Checking evidence in Bedrock",
          "tools": "Collecting independent assessment evidence", "verifying": "Verifying assessment claims",
          "evidence-selection": "Selecting evidence for priority threat scenarios",
          "report-check": "Checking report completeness",
          "style-check": "Checking report language",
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


def tool_status(row):
    return {**{key: row[key] for key in ("name", "state", "detail", "reference", "elapsed_ms", "attempt",
                                        "started_at", "completed_at", "result_fingerprint")},
            "count": len(row["findings"])}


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
    sources = source_register(allowed)
    current_sources = [source for source in sources.values() if source["role"] == "current"]
    reference_only = bool(current_sources) and all(source["kind"] == VENDOR_REFERENCE for source in current_sources)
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

        def citation(ref_key, quote_key, role, *, limit=380):
            ref, quote = safe(ref_key, 30), safe(quote_key, limit + 1)
            source = sources.get(ref)
            if source and source["role"] == role:
                quote = locate_quote(quote, source["text"], limit=limit)
                if quote and not SECRET.search(quote):
                    return {ref_key: ref, quote_key: quote}
            return {}

        status = raw.get("status")
        record = {"control": control, "status": "unknown",
                  "verification": safe("verification") or "Confirm the control with configuration, a test result or an owner attestation."}
        vendor_citation = sources.get(safe("evidence", 30), {}).get("kind") == VENDOR_REFERENCE
        if reference_only or vendor_citation:
            record["verification"] = REFERENCE_REQUESTS.get(control, "Obtain approved configuration or a dated test for this control.")
            if vendor_citation and status in ("gap", "observed"):
                bound = citation("evidence", "quote", "current", limit=1200)
                default = documented_default(control, bound.get("quote", ""))
                if default:
                    topic, proof = default
                    record.update(evidence=bound["evidence"], quote=proof, status="reference-risk", observation=topic)
            seen[control] = record
            continue
        current = citation("evidence", "quote", "current")
        observation, impact, fix = safe("observation"), safe("impact"), safe("fix")
        if current and control == "IA-5" and status == "gap" and (
                not AUTHENTICATOR.search(current["quote"]) or NO_AUTHENTICATOR_EVIDENCE.search(current["quote"])):
            record["verification"] = "Obtain credential- or authenticator-specific configuration or a dated test. Access after offboarding does not establish the credential mechanism."
            current = {}
        requirement = citation("requirement_evidence", "requirement_quote", "current") if status == "gap" else {}
        if requirement and sources[requirement["requirement_evidence"]]["kind"] == VENDOR_REFERENCE:
            requirement = {}
        expected = safe("expected")
        factual_text = current.get("quote", "")
        if current and requirement:
            observed_scope = sources[current["evidence"]]
            required_scope = sources[requirement["requirement_evidence"]]
            if all(observed_scope[k] == required_scope[k] for k in ("phase", "environment")):
                if requirement["requirement_quote"] not in factual_text:
                    factual_text += "\n" + requirement["requirement_quote"]
        grounded = current and observation and supports_observation(
            observation, sources[current["evidence"]]["environment"], factual_text)
        if current and status == "gap" and observation and not grounded:
            observation = retain_independent_test_fact(control, observation, sources[current["evidence"]],
                                                       current["quote"], factual_text)
            grounded = bool(observation)
        if grounded:
            if status in ("observed", "inherited", "not-applicable") or (status == "gap" and impact and fix and safe("verification")):
                record.update(current, status=status, observation=observation, impact=impact, fix=fix,
                              scenario=safe("scenario"), preconditions=safe("preconditions"), detection=safe("detection"),
                              decision_topic=safe("decision_topic", 100))
            elif status == "conflict":
                other = citation("other_evidence", "other_quote", "current")
                if (other and other["other_quote"] != current["quote"]
                        and sources[other["other_evidence"]]["kind"] != VENDOR_REFERENCE):
                    record.update(current, **other, status=status, observation=observation)
            if record["status"] == "gap":
                fact = recovery_fact(factual_text) if control in ("CP-4", "CP-10") else (
                    offboarding_fact(current["quote"]) if control in ("AC-2", "AC-3", "AC-6") else None)
                if fact and (fact["kind"] != "recovery-time" or Decimal(fact["overrun"]) > 0):
                    record.update(fact=fact, observation=fact_statement(fact))
                if fact and fact["kind"] == "post-offboarding-submission":
                    clause = requirement.get("requirement_quote", "").lower()
                    if "immediat" in expected.lower() and "immediat" not in clause:
                        expected = ""
                if expected and requirement and supports_observation(
                        expected, sources[requirement["requirement_evidence"]]["environment"], requirement["requirement_quote"]):
                    record.update(requirement, expected=expected)
                proposal = raw.get("treatment")
                if isinstance(proposal, dict) and isinstance(proposal.get("steps"), list):
                    steps = [safe_text(step, 280) for step in proposal["steps"][:3]]
                    success = safe_text(proposal.get("success"), 280)
                    if len(steps) >= 2 and all(steps) and success:
                        record["treatment"] = {
                            "steps": steps, "success": success,
                            "interim": safe_text(proposal.get("interim"), 280),
                            "owner_role": safe_text(proposal.get("owner_role"), 100),
                        }
            if record["status"] in ("gap", "observed") and safe("change"):
                prior = citation("prior_evidence", "prior_quote", "prior")
                if (prior and prior["prior_quote"] != current["quote"]
                        and sources[prior["prior_evidence"]]["kind"] != VENDOR_REFERENCE):
                    record.update(prior, change=safe("change"))
        seen[control] = record
    need(bool(seen), "Bedrock returned no assessment for the requested controls.")
    return [seen.get(key) or {"control": key, "status": "unknown",
                             "verification": "Obtain evidence specific to the scoped assessment objective."} for key in ids]
class Pipeline:
    def __init__(self, store, catalog, rovo, bedrock, *, parent="", read_children=True, tools=None, resume=True):
        self.store, self.catalog, self.rovo, self.bedrock = store, catalog, rovo, bedrock
        self.hub = ProjectHub(store)
        self.parent, self.read_children = parent, read_children
        self.tools = tools or AssessmentTools.configured()
        self.controls, self.org_controls = scope_controls(catalog)
        self.versions = {
            "proposal": implementation_version("private.py", "ai_contracts.py"),
            "assessment": implementation_version("grounding.py", "private.py", "ai_contracts.py", contract=inspect.getsource(validate)),
            "profile": implementation_version("assessment.py", "assurance.py", "private.py", "ai_contracts.py"),
            "review": implementation_version("assurance.py", "private.py", "ai_contracts.py"),
            "threat": implementation_version("threat_designer.py", "tool_evidence.py", "private.py"),
            "wa": implementation_version("wa_review.py", "assessment.py", "private.py"),
            "threat-review": implementation_version("threat_review.py", "tool_links.py"),
        }
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.lock = threading.Lock()
        if not resume:
            return
        pending_cases = []
        for case in store.list():
            job = case.get("job", {})
            if job.get("stage") not in ACTIVE and not job.get("resume_on_startup"):
                continue
            cid = case["id"]
            with store.execution_lock(cid, wait=False) as available:
                if not available:
                    continue
                job = store.get(cid).get("job", {})
                if job.get("stage") not in ACTIVE:
                    if job.get("resume_on_startup"):
                        pending_cases.append(cid)
                    continue
                pending = job["write_attempted"]
                self.update(cid, "uncertain" if pending else "failed",
                            "Previous write stopped. The existing report will be checked when the connector is available."
                            if pending else "Previous run stopped. Completed model batches can be reused.",
                            resume_on_startup=True)
                pending_cases.append(cid)
        if self.enabled:
            for cid in pending_cases:
                try:
                    self.schedule(cid, recovering=True)
                except SRAError:
                    if store.get(cid)["job"]["stage"] not in ACTIVE | {"ready", "published"}:
                        raise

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

    def schedule(self, cid, *, recovering=False):
        need(self.enabled, "Configure approved private Rovo and Bedrock connectors to run an assessment.")
        dispatch = token_hex(12)
        with self.store.execution_lock(cid, wait=False) as available, self.lock:
            need(available, "This assessment is already running.")
            case = self.store.get(cid)
            if recovering and not case["job"].get("resume_on_startup"):
                return
            need(case["job"]["stage"] not in ACTIVE, "This assessment is already running.")
            need(case["job"]["stage"] != "published", "The report is already published.")
            def queue(current):
                job = current["job"]
                job.pop("resume_on_startup", None)
                if not job["write_attempted"]:
                    job.update(report="", evidence_report="", assessment={}, hub_snapshot="", tools=[], report_style={},
                               report_integrity={})
                job["error"] = ""
                job["dispatch"] = dispatch
                event(job, "queued", "Assessment queued.")
                return "automated_sra_queued"
            self.store.edit(cid, case["revision"], "Local operator", queue)
        self.pool.submit(self.run, cid, dispatch)

    def cache_for(self, cid):
        engine = getattr(self.bedrock, "model", "")
        return Checkpoints(self.store, cid, [self.catalog.version, engine if isinstance(engine, str) else "test-transport"])

    def threat_result(self, cache, diagram):
        with diagram.open("rb") as stream:
            image = stream.read(3_000_001)
        need(8 < len(image) <= 3_000_000 and image.startswith(b"\x89PNG\r\n\x1a\n"),
             "Supply an approved project architecture PNG under 3 MB.")
        try:
            package = version("threat-designer-cli")
        except PackageNotFoundError:
            package = "unavailable"

        context = [self.versions["threat"], package, hashlib.sha256(image).hexdigest()]
        generated = False

        def generate():
            nonlocal generated
            generated = True
            with TemporaryDirectory(prefix="sra-diagram-") as directory:
                frozen = Path(directory) / "architecture.png"
                frozen.write_bytes(image)
                result = run_threat_designer(self.bedrock, frozen, checkpoints=cache, context=context)
            verify_threat_result(result)
            rows = result["threat_list"]["threats"]
            return {"id": result["id"], "status": result.get("status", "COMPLETE"),
                    "threat_list": {"threats": [{key: row[key] for key in ("name", "stride_category", "target", "mitigations")
                                                 if key in row} for row in rows if isinstance(row, dict)]}}

        result = cache.run("tool:threat", context, generate,
                           reusable=lambda row: bool(row["threat_list"]["threats"]) and not SECRET.search(json.dumps(row)))
        return {**result, "_checkpoint_reused": not generated}

    def prepare(self, cid, cache, *, include_tools=True):
        case = self.store.get(cid)
        self.update(cid, "reading", "Reading the project page and permitted project documents.")
        root = self.rovo.page(case["job"]["root"])
        mapping = self.tools.project_mapping(root["source_id"])
        required_tools = mapping.get("required_tools", [])
        need(isinstance(required_tools, list) and all(isinstance(tool, str) and tool in TOOLS for tool in required_tools),
             "Required tools must be an array of supported tool names.")
        guardian_model = mapping.get("guardian_review_model", "")
        ciso_registration = mapping.get("ciso_register_drafts", False)
        need(isinstance(guardian_model, str) and (not guardian_model or bool(mapping.get("guardian_project"))),
             "Set a Guardian project when enabling its independent review.")
        need(type(ciso_registration) is bool and (not ciso_registration or bool(mapping.get("ciso_assessment"))),
             "Set a scoped CISO assessment when enabling draft registration.")
        enabled_actions = (ciso_registration, bool(guardian_model), mapping.get("well_architected") == "security",
                           mapping.get("threat_designer") == "native")
        required_tools = list(dict.fromkeys([*required_tools, *(name for name, enabled in zip(TOOLS, enabled_actions)
                                                                  if enabled)]))
        priorities = mapping.get("decision_controls", [])
        need(isinstance(priorities, list) and all(isinstance(code, str) for code in priorities),
             "Decision controls must be an array of assessment control IDs.")
        decision_controls = {control_id(code) for code in priorities}
        need(decision_controls <= set(self.controls), "Decision controls must be part of the selected NIST scope.")
        prior = self.rovo.page(case["job"]["prior"]) if case["job"]["prior"] else None
        approved, omissions = collect_pages(self.rovo, root, prior, metadata=mapping.get("evidence_pages"),
                                            discover=self.read_children)
        retrieval = {}
        batches, windows = plan(self.catalog, self.controls, approved, trace=retrieval)
        need(bool(batches), "No usable current-state excerpts remain in the approved project documents.")
        source_ids = sorted(page["source_id"] for page in approved)
        scope_key = "source-membership"
        previous = self.store.checkpoint(cid, scope_key, scope_key) or []
        if set(previous) - set(source_ids):
            self.store.clear_checkpoints(cid)
            self.hub.clear(cid)
        self.store.save_checkpoint(cid, scope_key, scope_key, source_ids)
        sources = [{key: value for key, value in page.items() if key != "text"} for page in approved]
        snapshot = self.hub.begin(cid, f"{space_id(root)}:{root['source_id']}", {"sources": sources, "windows": windows},
                                  resume_key=[mapping, self.controls, cache.identity, self.versions, include_tools])
        selection = profile_sources(approved)
        profile_material, profile_windows = selection
        profile_dependencies = [(ident, profile_windows[ident]["page_id"], profile_windows[ident]["version"])
                                for ident in profile_material]
        _, profile, profile_review = cache.run(
            "profile", [self.versions["profile"], profile_material, profile_dependencies], lambda: review_claims(
                self.bedrock, [], project_profile(self.bedrock, approved, selection=selection), windows),
            reusable=lambda item: not item[2]["unavailable"] and bool(item[1]))
        self.hub.record(cid, snapshot, "profile", "verified", profile)
        scope = {key: {field: row[field] for field in ("value", "phase", "environment")} for key, row in profile.items()}
        deployment = {key: scope[key] for key in ("deployment", "exclusions") if key in scope}
        self.update(cid, "tools", "Checking the independent SRA tools linked to this Confluence project.",
                    hub_snapshot=snapshot, tools=[])
        tools = []
        if include_tools:
            previous = {row["name"]: row for row in self.hub.records(cid, snapshot, "spoke")}
            visible = {}

            def progress(name, record):
                changes = []
                if record is None:
                    abandoned = previous.get(name, {})
                    attempt = abandoned.get("attempt", 0) + 1
                    started = now()
                    if abandoned.get("state") == "running":
                        stale = {**tool_status(abandoned), "state": "interrupted", "completed_at": started}
                        changes.append(("spoke-attempt", f"{name}:{attempt - 1}", stale))
                    record = {"name": name, "state": "running", "reference": "", "detail": "Checking the configured input.",
                              "elapsed_ms": None, "findings": []}
                    completed_at = None
                    fingerprint = None
                else:
                    attempt = visible[name]["attempt"]
                    started = visible[name]["started_at"]
                    completed_at = now()
                    record = scope_tool_findings([record], windows, self.catalog.controls)[0]
                    fingerprint = digest([name, record["reference"], record["findings"], record.get("ledger")])
                record = {**record, "attempt": attempt, "started_at": started, "completed_at": completed_at,
                          "result_fingerprint": fingerprint}
                status = tool_status(record)
                self.hub.record_all(cid, snapshot, [*changes,
                    ("spoke", name, record),
                    ("spoke-attempt", f"{name}:{attempt}", status),
                ])
                visible[name] = status
                self.update(cid, "tools", f"{name}: {record['state']}.", tools=list(visible.values()))

            self.tools.collect(
                root["source_id"], mapping=mapping,
                threat_runner=lambda diagram: self.threat_result(cache, diagram),
                wa_runner=lambda: run_wa_review(self.bedrock, aws_reader(), approved, cache=cache,
                                                cache_version=self.versions["wa"],
                                                practice_ids=mapping.get("well_architected_practices")),
                guardian_runner=lambda: self.tools.client("guardian").assess(mapping["guardian_project"], guardian_model, cid,
                                                     lambda operation: self.store.claim_operation(cid, operation)),
                progress=progress,
                order=(THREAT_DESIGNER, *TOOLS[:-1]),
            )
            tools = sorted(self.hub.records(cid, snapshot, "spoke"), key=lambda row: TOOLS.index(row["name"]))
            need(set(visible) == set(TOOLS) and all(row["state"] != "running" for row in tools),
                 "The tool results are incomplete. Retry the assessment to continue.")
        tool_links = bind_links(tools, mapping.get("tool_evidence_links"), windows, self.controls) if include_tools else []
        if include_tools:
            self.update(cid, "evidence-selection", "Selecting project evidence and verification tasks for priority threat scenarios.")
        threat_review = prioritize(tools, tool_links, windows, self.controls, decision_controls)
        focus = evidence_focus(tool_links)
        for check in threat_review:
            if not check["candidates"]:
                continue
            references = focus.setdefault(check["control"], [])
            references.extend(ident for ident in check["candidates"] if ident not in references)
        if focus:
            batches, windows = plan(self.catalog, self.controls, approved, trace=retrieval, focus=focus)
        record_selected(threat_review, batches)
        self.hub.bind_plan(cid, snapshot, batches, tool_links, threat_review=threat_review)
        self.update(cid, "assessing", "Comparing selected NIST controls with bounded project excerpts.",
                    source_count=len(approved), tools=[tool_status(row) for row in tools])
        return {"root_id": root["source_id"], "space_id": space_id(root), "risk_scoring": mapping.get("risk_scoring"),
                "decision_controls": sorted(decision_controls), "approved": approved, "omissions": omissions,
                "retrieval": retrieval, "batches": batches, "windows": windows, "profile": profile,
                "profile_review": profile_review, "scope": scope, "deployment": deployment,
                "tools": tools, "tool_links": tool_links, "hub_snapshot": snapshot, "required_tools": required_tools,
                "ciso_registration_assessment": mapping.get("ciso_assessment") if ciso_registration else None}

    def register_ciso_drafts(self, cid, assessment, risks, windows):
        drafts = []
        for risk in risks:
            document = windows[risk["evidence"]]
            title = safe_text(risk.get("decision_topic") or risk["observation"], limit=200)
            quote = safe_text(" ".join(risk["quote"].split()), limit=380)
            need(bool(title and quote) and document["role"] == "current",
                 "The CISO draft needs checked current project evidence.")
            reference = "SRA-" + digest([cid, risk["issue_id"]])[:20]
            description = f"SRA evidence: page {document['page_id']} v{document['version']}\n{quote}\n\nDraft from {cid}. Controls: {', '.join(risk['controls'])}."
            require_clean(description)
            drafts.append({"ref_id": reference, "name": title, "description": description})
        if not drafts:
            return {"state": "no-eligible-risks", "references": []}
        references = self.tools.client("ciso").register(assessment, drafts, lambda operation: self.store.claim_operation(cid, operation))
        return {"state": "registered", "references": references}

    def assess_batch(self, cache, state, index):
        snapshot = state.get("hub_snapshot")
        batches = self.hub.records(cache.case_id, snapshot, "plan") if snapshot else state["batches"]
        controls, material = batches[index]
        windows, scope = state["windows"], state["scope"]
        codes = [item["id"] for item in controls]
        slot = ",".join(codes)
        versions = sorted((item["id"], windows[item["id"]]["page_id"], windows[item["id"]]["version"])
                          for item in material)
        context = [controls, material, versions]

        def validate_proposal():
            proposed = cache.run(
                f"proposal:{slot}", [self.versions["proposal"], context, scope],
                lambda: self.bedrock.assess_documents(controls, material, scope=scope),
                reusable=lambda rows: not SECRET.search(json.dumps(rows)))
            return validate(proposed, codes, material)

        try:
            result = cache.run(
                f"assessment:{slot}", [self.versions["assessment"], context, scope], validate_proposal)
        except SRAError as exc:
            outcome = (slot, context, controls_without_evidence(
                codes, "Rerun this control after resolving the Bedrock batch failure."), str(exc))
        else:
            outcome = (slot, context, result, None)
        if snapshot:
            self.hub.record(cache.case_id, snapshot, "assessment", slot, outcome)
        return outcome

    def finalize(self, cid, cache, state, completed, failures, *, allow_write=True):
        case = self.store.get(cid)
        approved, windows, tools = state["approved"], state["windows"], state["tools"]
        snapshot = state.get("hub_snapshot")
        if snapshot:
            completed = self.hub.records(cid, snapshot, "assessment")
            need(len(completed) == len(state["batches"]), "The project assessment has incomplete batch results.")
            sources = self.hub.intake(cid, snapshot)
            windows = sources["windows"]
            saved_tools = self.hub.records(cid, snapshot, "tools")[0]
            tools = saved_tools.get("tools") or sorted(self.hub.records(cid, snapshot, "spoke"), key=lambda row: TOOLS.index(row["name"]))
        profile, deployment, retrieval = state["profile"], state["deployment"], state["retrieval"]
        decision_controls = set(state["decision_controls"])
        omissions = list(state["omissions"])
        for slot, _, _, failure in completed:
            if failure is not None:
                omissions.append("No model assessment was returned for " + slot.replace(",", ", ") + ".")
        selected = {item["id"] for _, material in state["batches"] for item in material}
        if len(selected) < len(windows):
            omissions.append(f"Selected {len(selected)} of {len(windows)} eligible excerpts for the controls in scope.")
        self.update(cid, "verifying", "Independently checking whether project evidence supports each material claim.")
        checks, review = [], dict(state["profile_review"])
        for slot, context, records, _ in completed:
            records = prepare_checks(records, windows)
            checked, _, counts = cache.run(
                f"review:{slot}", [self.versions["review"], context, records, deployment],
                lambda: review_claims(self.bedrock, records, {}, windows, self.catalog, scope=deployment),
                reusable=lambda item: not item[2]["unavailable"])
            checks.extend(checked)
            if snapshot:
                self.hub.record(cid, snapshot, "verification", slot, checked)
            for name, value in counts.items():
                review[name] += value
        if snapshot:
            checks = [row for batch in self.hub.records(cid, snapshot, "verification") for row in batch]
        else:
            sources = {"sources": [{key: value for key, value in page.items() if key != "text"} for page in approved],
                       "windows": windows}
            snapshot = self.hub.begin(cid, f"{state['space_id']}:{state['root_id']}", sources)
        checks = prepare_checks(checks, windows)
        checks, risks = adjudicate_decisions(checks, tools, windows, decision_controls)
        profile = documented_scope(profile, windows, state["root_id"], case["job"]["prior"])
        qualify_risk_impacts(risks, windows, state["root_id"])
        qualify_remediation(risks, windows)
        tool_links = [dict(link) for link in (saved_tools["links"] if state.get("hub_snapshot") else state.get("tool_links", []))]
        tool_links.extend(infer_links(tools, tool_links, risks, windows))
        apply_links(risks, tool_links, windows)
        threat_review = saved_tools.get("threat_review", []) if state.get("hub_snapshot") else []
        verified_threats = link_verified(threat_review, risks, windows)
        apply_links(risks, verified_threats, windows)
        tool_links.extend(verified_threats)
        linked = {(row["run"], row["record"]): row["risk"] for row in verified_threats if row["state"] == "linked"}
        for item in threat_review:
            risk = linked.get((item["run"], item["record"]))
            if risk:
                item.update(state="linked", risk=risk)
            elif item["state"] == "evidence-selected":
                item["state"] = "evidence-needed"
            item.pop("topic", None)
        disputed = sum(bool(risk.get("evidence_disputed")) for risk in risks)
        matrix = score(risks, approved, windows, state["risk_scoring"])
        requests = missing_requests(checks, decision_controls, risks=risks)
        currency = confirm_versions(self.rovo, approved)
        if currency["unavailable"]:
            self.store.clear_checkpoints(cid)
            self.hub.clear(cid)
            self.update(cid, "review-needed", "Some project sources are no longer available in the approved scope.",
                        error="Confirm access to the scoped pages and run the assessment again.",
                        report="", evidence_report="", assessment={}, hub_snapshot="")
            return
        completed_tools = {tool["name"] for tool in tools if tool["state"] in COMPLETE_TOOL_STATES}
        missing_tools = sorted(set(state.get("required_tools", [])) - completed_tools)
        registration = {}
        if allow_write and state.get("ciso_registration_assessment"):
            if currency["changed"] or failures or review["unavailable"] or disputed or missing_tools:
                registration = {"state": "held", "references": []}
            else:
                try:
                    registration = self.register_ciso_drafts(cid, state["ciso_registration_assessment"], risks, windows)
                except SRAError as error:
                    registration = {"state": "unconfirmed", "references": [], "detail": str(error)}
        decision = {"checks": checks, "risks": risks, "requests": requests, "tool_links": tool_links,
                    "matrix": matrix, "review": review, "profile": profile, "ciso_registration": registration,
                    "threat_review": threat_review}
        self.hub.seal(cid, snapshot, decision)
        decision = self.hub.decision(cid, snapshot)
        checks, risks, requests = (decision[key] for key in ("checks", "risks", "requests"))
        tool_links, matrix, review, profile = (decision[key] for key in ("tool_links", "matrix", "review", "profile"))
        report = render(case, sources["sources"], checks, self.catalog, self.org_controls, omissions, windows,
                        tools, profile, risks, requests, review, matrix, currency, tool_links=tool_links,
                        snapshot=snapshot, missing_tools=missing_tools, ciso_registration=registration,
                        threat_review=decision["threat_review"])
        evidence = appendix(sources["sources"], checks, self.catalog, windows, tools, requests, profile, risks,
                            retrieval=retrieval, tool_links=tool_links, snapshot=snapshot, threat_review=decision["threat_review"])
        self.update(cid, "report-check", "Checking the rendered report against the sealed assessment.")
        integrity = check_report_integrity(report, evidence, decision, tools, windows=windows)
        self.update(cid, "style-check", "Checking report and evidence appendix language with the local rules.")
        style = check_report_style(report, evidence)
        fields = {"report": report, "evidence_report": evidence, "space_id": state["space_id"], "root_id": state["root_id"],
                  "hub_snapshot": snapshot, "incomplete_required_tools": missing_tools, "ciso_registration": registration,
                  "report_style": style, "report_integrity": integrity,
                  "gap_count": len(risks) - disputed, "unknown_count": len(requests) + disputed,
                  "checkpoints": {"reused": cache.reused, "completed": cache.completed},
                  "assessment": {"sources": [{k: p.get(k, "") for k in ("key", "source_id", "source_version", "source_modified", "kind", "phase", "environment")}
                                              for p in approved], "profile": profile, "controls": checks,
                                 "risks": risks, "requests": requests, "review": review, "risk_matrix": matrix,
                                 "currency": currency, "retrieval": retrieval, "tool_evidence": tool_links,
                                 "threat_review": decision["threat_review"]}}
        if integrity["state"] == "failed":
            self.update(cid, "review-needed", "The report is held locally because required content is missing or inconsistent.",
                        error="Review the report completeness results before publishing.", **fields)
        elif currency["changed"]:
            self.update(cid, "review-needed", "Project evidence changed during the assessment. Refresh before publishing.", **fields)
        elif failures:
            self.update(cid, "review-needed", "Some model batches did not complete. Retry to reuse the completed work.", **fields)
        elif review["unavailable"]:
            self.update(cid, "review-needed", "Verification is incomplete. The draft is available locally for review or retry.", **fields)
        elif disputed:
            self.update(cid, "review-needed", "Resolve conflicting project evidence before scoring or publishing the assessment.", **fields)
        elif missing_tools:
            self.update(cid, "review-needed", "Required tool evidence is incomplete. Retry to reuse completed work.", **fields)
        elif registration.get("state") == "unconfirmed":
            self.update(cid, "review-needed", "CISO draft registration needs reconciliation before Confluence write-back.", **fields)
        elif not self.parent or not allow_write:
            self.update(cid, "ready", "Local draft ready. No write-back destination is configured.", **fields)
        else:
            case = self.update(cid, "writing", "Draft ready; checking the authorised Confluence destination.", **fields)
            self.publish(case)

    def run(self, cid, dispatch=None):
        with self.store.execution_lock(cid):
            job = self.store.get(cid)["job"]
            if job["stage"] == "published" or (dispatch is not None and
                    (job.get("dispatch") != dispatch or job["stage"] != "queued")):
                return
            self._execute(cid)

    def _execute(self, cid):
        case = self.store.get(cid)
        try:
            if case["job"]["write_attempted"]:
                self.publish(case, reconcile=True)
                return
            cache = self.cache_for(cid)
            state = self.prepare(cid, cache)
            completed = [self.assess_batch(cache, state, index) for index in range(len(state["batches"]))]
            failures = [record[3] for record in completed if record[3] is not None]
            if len(failures) == len(completed):
                raise SRAError("Bedrock did not complete any assessment batch. " + failures[0])
            self.finalize(cid, cache, state, completed, failures)
        except SRAError as exc:
            current = self.store.get(cid)
            after_write = current["job"]["write_attempted"]
            hidden = {}
            if current["job"]["stage"] == "reading":
                self.hub.clear(cid)
                self.store.clear_checkpoints(cid)
                hidden = {"report": "", "evidence_report": "", "assessment": {}, "hub_snapshot": ""}
            self.update(cid, "uncertain" if after_write else "failed", "The assessment needs attention.",
                        error=str(exc), **hidden)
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
