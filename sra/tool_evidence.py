"""Collect project-scoped results from the tools alongside the NIST assessment."""

import json
import re
import stat
from pathlib import Path

from .core import SRAError, need
from .private import CISO_PIN, GUARDIAN_PIN, SECRET, Endpoint, load_secret

TOOLS = ("CISO Assistant", "Guardian Agent", "AWS Well-Architected Review", "AWS Threat Designer")
MAX_ROWS = 20
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)


def clean(value, limit=360):
    if not isinstance(value, str) or SECRET.search(value):
        return ""
    return " ".join(value.split())[:limit]


def finding(title, *, reference="", detail="", action=""):
    return {"title": clean(title), "reference": clean(reference, 120),
            "detail": clean(detail), "action": clean(action)}


def connector(prefix, pin, client):
    endpoint = Endpoint.configured(prefix, pin)
    if not endpoint:
        return None
    token = load_secret(prefix + "_TOKEN_FILE")
    need(bool(token) and endpoint.https and not any(char in token for char in "\r\n"),
         "This tool needs an approved HTTPS bridge and a scoped credential.")
    return client(endpoint, token)


class CisoAssistant:
    def __init__(self, endpoint, token):
        self.endpoint = endpoint
        self.headers = {"Authorization": "Token " + token}

    def read(self, assessment):
        need(isinstance(assessment, str) and bool(UUID.fullmatch(assessment)), "Configure the CISO risk assessment UUID.")
        base = self.endpoint.path.rstrip("/") or "/api"
        doc, _ = self.endpoint.request(method="GET", path=f"{base}/risk-assessments/{assessment}/", extra_headers=self.headers)
        need(doc.get("id") == assessment, "CISO Assistant did not confirm the configured assessment.")
        page, _ = self.endpoint.request(method="GET", path=f"{base}/risk-scenarios/", extra_headers=self.headers,
                                        query={"risk_assessment": assessment, "page_size": 50})
        records = page.get("results")
        need(isinstance(records, list), "CISO Assistant returned no risk scenario results.")
        rows = []
        for entry in records:
            if not isinstance(entry, dict):
                continue
            bound = entry.get("risk_assessment")
            if (bound.get("id") if isinstance(bound, dict) else bound) != assessment:
                continue
            level = entry.get("residual_level")
            level = clean(level.get("name")) if isinstance(level, dict) else clean(level)
            detail = " · ".join(part for part in (clean(entry.get("treatment")), level) if part)
            rows.append(finding(entry.get("name"), reference=entry.get("ref_id") or entry.get("id"), detail=detail))
        note = "Existing scenarios in the linked CISO risk assessment. Ratings are CISO records."
        return "native-partial" if page.get("next") else "native-read", assessment, note, rows


class Guardian:
    def __init__(self, endpoint, token):
        self.endpoint = endpoint
        self.headers = {"Authorization": "Bearer " + token}

    def operation(self, name, arguments):
        response, _ = self.endpoint.request(payload={"operation": name, "input": arguments}, extra_headers=self.headers)
        value = response.get("result")
        need(isinstance(value, dict), "Guardian did not return a structured operation result.")
        return value

    def read(self, ident):
        need(isinstance(ident, str) and bool(re.fullmatch(r"[A-Za-z0-9_-]{1,100}", ident)),
             "Configure the Guardian project ID.")
        value = self.operation("projects.get", {"id": ident}).get("project")
        need(isinstance(value, dict) and value.get("id") == ident and type(value.get("revision")) is int,
             "Guardian did not confirm the project and revision.")
        doc = value.get("document")
        need(isinstance(doc, dict) and isinstance(doc.get("nodes"), list) and isinstance(doc.get("edges"), list),
             "Guardian did not return the project architecture.")
        page = self.operation("findings.list", {"limit": 100})
        items = page.get("items")
        need(isinstance(items, list), "Guardian did not return a findings list.")
        rows = [finding(item.get("title"), reference=item.get("id"),
                        detail=" · ".join(part for part in (clean(item.get("severity")), clean(item.get("status"))) if part))
                for item in items if isinstance(item, dict) and item.get("projectId") == ident]
        note = f"Guardian revision {value['revision']}, {len(doc['nodes'])} diagram nodes, {len(doc['edges'])} connections. Linked findings only."
        return "native-partial" if page.get("hasMore") else "native-read", f"{ident} v{value['revision']}", note, rows


def read_document(root, path):
    try:
        if not path.resolve().is_relative_to(root.resolve()):
            raise SRAError("The tool input points outside the approved directory.")
        info = path.stat()
        need(stat.S_ISREG(info.st_mode) and info.st_size <= 3_000_000, "Tool input must be a JSON file under 3 MB.")
        with path.open("rb") as stream:
            data = stream.read(3_000_001)
        need(len(data) <= 3_000_000, "The tool input exceeds the size limit.")
        value = json.loads(data)
    except FileNotFoundError:
        return None
    except SRAError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise SRAError("The project tool input could not be read as JSON.") from exc
    need(isinstance(value, dict), "The project tool input must be a JSON object.")
    return value


def well_architected(value):
    findings, audit = value.get("findings"), value.get("coverage_audit")
    mode, ident = value.get("review_mode"), clean(value.get("run_id"), 120)
    need(isinstance(findings, list) and isinstance(audit, dict) and ident and clean(value.get("schema_version"))
         and mode in ("full", "quick", "pillar-scoped"), "Invalid AWS Well-Architected structured export.")
    rows = []
    for row in findings:
        if not isinstance(row, dict):
            continue
        refs = row.get("bp_ids") or []
        refs = [bp for bp in refs if isinstance(bp, str) and re.fullmatch(r"[A-Z]{2,4}\d{2}-BP\d{2}", bp)] if isinstance(refs, list) else []
        reference = ", ".join(filter(None, [clean(row.get("finding_id"), 40), *refs[:4]]))
        rows.append(finding(row.get("title"), reference=reference, detail=row.get("impact"), action=row.get("recommendation")))
    state = "imported-partial" if audit.get("complete") is False else "imported"
    return state, ident, f"Imported {mode} review. Coverage is limited to the supplied review.", rows


def threat_designer(value):
    group = value.get("threat_list")
    rows = group.get("threats") if isinstance(group, dict) else None
    ident = clean(value.get("id"), 120)
    need(isinstance(rows, list) and ident and value.get("status", "COMPLETE") == "COMPLETE",
         "Expected a completed AWS Threat Designer CLI export.")
    out = []
    for index, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            continue
        tags = " · ".join(part for part in (clean(row.get("stride_category")), clean(row.get("target"))) if part)
        mitigation = row.get("mitigations")
        action = next((clean(item) for item in mitigation if clean(item)), "") if isinstance(mitigation, list) else ""
        out.append(finding(row.get("name"), reference=f"Threat {index}", detail=tags, action=action))
    return "imported", ident, "Imported design threat scenarios. Verify against the current architecture.", out


class AssessmentTools:
    def __init__(self, directory, *, ciso=None, guardian=None):
        self.directory, self.ciso, self.guardian = directory, ciso, guardian

    @classmethod
    def configured(cls):
        return cls(Path("/run/sra-secrets"))

    def mapped(self, key, ident):
        if not ident:
            return None
        client = self.ciso if key == "ciso" else self.guardian
        if not client:
            params = ("SRA_CISO", CISO_PIN, CisoAssistant) if key == "ciso" else ("SRA_GUARDIAN", GUARDIAN_PIN, Guardian)
            client = connector(*params)
        need(client is not None, "A project mapping exists but its private tool bridge is not configured.")
        return client.read(ident)

    def artifact(self, project, filename, convert):
        value = read_document(self.directory, self.directory / "evidence" / project / filename)
        return convert(value) if value is not None else None

    def project_mapping(self, project):
        need(isinstance(project, str) and bool(re.fullmatch(r"\d{1,30}", project)), "Invalid Confluence project ID.")
        mappings = read_document(self.directory, self.directory / "projects.json") or {}
        entry = mappings.get(project, {})
        need(isinstance(entry, dict), "Invalid project tool mapping.")
        return entry

    def collect(self, project, *, threat_runner=None, wa_runner=None, mapping=None):
        entry = self.project_mapping(project) if mapping is None else mapping

        def threat():
            if entry.get("threat_designer") != "native":
                return self.artifact(project, "threat-designer.json", threat_designer)
            need(threat_runner is not None, "Native Threat Designer needs the configured Bedrock runner.")
            goal = self.directory / "evidence" / project / "architecture.png"
            try:
                need(goal.resolve().is_relative_to(self.directory.resolve()) and goal.is_file()
                     and 8 < goal.stat().st_size <= 3_000_000, "Supply an approved project architecture PNG under 3 MB.")
                with goal.open("rb") as stream:
                    need(stream.read(8) == b"\x89PNG\r\n\x1a\n", "The architecture input must be a PNG.")
            except OSError as exc:
                raise SRAError("The approved architecture image could not be read.") from exc
            _, ref, _, rows = threat_designer(threat_runner(goal))
            return "native-run", ref, "Ran the AWS Threat Designer pipeline on the approved architecture diagram.", rows

        wa_ledger = None

        def well():
            nonlocal wa_ledger
            if entry.get("well_architected") != "security":
                return self.artifact(project, "aws-well-architected-review.json", well_architected)
            need(wa_runner is not None, "Live AWS Well-Architected review is not available.")
            result = wa_runner()
            wa_ledger = result["ledger"]
            return result["state"], result["reference"], result["detail"], result["findings"]

        operations = (lambda: self.mapped("ciso", entry.get("ciso_assessment")),
                      lambda: self.mapped("guardian", entry.get("guardian_project")),
                      well,
                      threat)
        records = []
        for name, operation in zip(TOOLS, operations):
            try:
                result = operation()
                if result is None:
                    state, ref, detail, rows = "not-configured", "", "No approved input configured for this project.", []
                else:
                    state, ref, detail, rows = result
            except SRAError as exc:
                state, ref, detail, rows = "failed", "", str(exc), []
            accepted = [row for row in rows if row["title"]]
            if len(accepted) > MAX_ROWS:
                detail += f" Showing {MAX_ROWS} of {len(accepted)} usable records."
            record = {"name": name, "state": state, "reference": ref, "detail": detail, "findings": accepted[:MAX_ROWS]}
            if name == "AWS Well-Architected Review" and wa_ledger is not None:
                record["ledger"] = wa_ledger
            records.append(record)
        return records
