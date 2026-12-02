import copy
import datetime as dt
import fcntl
import hashlib
import html
import json
import secrets
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path
from urllib.parse import urlsplit

from .catalog import control_id

RATINGS = ("Low", "Medium", "High")
OPINIONS = ("Supported", "Supported with Conditions", "Not Supported")
ASSESSMENTS = {
    "pending": "Pending", "verified": "Verified in scope", "gap": "Confirmed gap",
    "unknown": "Unable to determine", "design": "Design reviewed",
    "inherited": "Inherited and verified", "na": "Not applicable",
}
EVIDENCE_ROLES = {
    "design": "Design / policy", "config": "Observed configuration", "test": "Test / runtime",
    "interview": "Interview / attestation", "verification": "Remediation verification",
}
ACTIONS = {"open": "Open", "closed": "Closed", "needs_revalidation": "Needs revalidation"}


class SRAError(ValueError):
    pass


def need(ok, message):
    if not ok:
        raise SRAError(message)


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def field(data, key, label=None, limit=4000, optional=False):
    value = data.get(key, "")
    label = label or key.replace("_", " ").capitalize()
    need(isinstance(value, str), f"{label} must be text.")
    value = value.strip()
    need(optional or bool(value), f"{label} is required.")
    need(len(value) <= limit, f"{label} exceeds {limit:,} characters.")
    return value


def day(data, key):
    value = field(data, key)
    try:
        need(dt.date.fromisoformat(value).isoformat() == value, f"{key} must be YYYY-MM-DD.")
    except ValueError as exc:
        raise SRAError(f"{key.replace('_', ' ').capitalize()} must be YYYY-MM-DD.") from exc
    return value


def choice(data, key, values):
    value = field(data, key)
    need(value in values, f"Invalid {key.replace('_', ' ')}.")
    return value


def tokens(data, key):
    return list(dict.fromkeys(field(data, key, optional=True).replace(",", " ").upper().split()))


def create_case(data):
    kind = choice(data, "type", ("new", "change"))
    prior = field(data, "prior", "Previous review or architecture baseline", optional=kind == "new")
    return {
        "id": "SRA-" + secrets.token_hex(4).upper(), "revision": 0,
        "title": field(data, "title", limit=160), "business": field(data, "business"),
        "environment": field(data, "environment", limit=160),
        "owner": field(data, "owner", limit=160), "type": kind, "prior": prior,
        "created": now(), "scope": None, "assessments": [], "evidence": [],
        "findings": [], "approval": None, "approval_history": [], "analysis": None,
        "publications": [],
    }


class Store:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not self.path.exists():
            self.path.touch(mode=0o600, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS cases (id TEXT PRIMARY KEY, body TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS intake_requests (
                    token TEXT PRIMARY KEY, case_id TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY, case_id TEXT, at TEXT, actor TEXT,
                    event TEXT, revision INTEGER
                );
                CREATE UNIQUE INDEX IF NOT EXISTS case_revision ON events(case_id, revision);
                CREATE TABLE IF NOT EXISTS assessment_checkpoints (
                    case_id TEXT NOT NULL, slot TEXT NOT NULL, fingerprint TEXT NOT NULL, body TEXT NOT NULL,
                    PRIMARY KEY (case_id, slot)
                );
                CREATE TABLE IF NOT EXISTS operation_intents (
                    case_id TEXT NOT NULL, operation TEXT NOT NULL,
                    PRIMARY KEY (case_id, operation)
                );
            """)

    def create(self, case, actor="Local operator", request_id=None):
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            if request_id:
                prior = conn.execute("SELECT case_id FROM intake_requests WHERE token = ?", (request_id,)).fetchone()
                if prior:
                    return self.fetch(conn, prior[0])
                conn.execute("INSERT INTO intake_requests VALUES (?, ?)", (request_id, case["id"]))
            conn.execute("INSERT INTO cases VALUES (?, ?)", (case["id"], json.dumps(case)))
            self.log(conn, case, actor, "create")
        return case

    def list(self):
        with closing(sqlite3.connect(self.path)) as conn:
            return [json.loads(row[0]) for row in conn.execute("SELECT body FROM cases ORDER BY rowid DESC")]

    @contextmanager
    def execution_lock(self, case_id, *, wait=True):
        database = self.path.resolve()
        directory = database.parent / ".sra-execution-locks"
        directory.mkdir(mode=0o700, exist_ok=True)
        name = hashlib.sha256(f"{database.name}\0{case_id}".encode()).hexdigest()
        with (directory / name).open("a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX if wait else fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                yield False
            else:
                yield True

    def get(self, case_id):
        with closing(sqlite3.connect(self.path)) as conn:
            return self.fetch(conn, case_id)

    @staticmethod
    def fetch(conn, case_id):
        row = conn.execute("SELECT body FROM cases WHERE id = ?", (case_id,)).fetchone()
        need(row is not None, "Assessment not found.")
        return json.loads(row[0])

    def edit(self, case_id, revision, actor, apply):
        with closing(sqlite3.connect(self.path, timeout=10)) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            case = self.fetch(conn, case_id)
            need(case["revision"] == revision, "This assessment changed. Reload and review the latest version.")
            before = copy.deepcopy(case)
            event = apply(case)
            if case == before:
                return case
            case["revision"] += 1
            conn.execute("UPDATE cases SET body = ? WHERE id = ?", (json.dumps(case), case_id))
            self.log(conn, case, actor, event or "edit")
            return case

    def events(self, case_id):
        with closing(sqlite3.connect(self.path)) as conn:
            return list(conn.execute(
                "SELECT at, actor, event, revision FROM events WHERE case_id = ? ORDER BY revision DESC",
                (case_id,),
            ))

    def checkpoint(self, case_id, slot, fingerprint):
        with closing(sqlite3.connect(self.path)) as conn:
            row = conn.execute("SELECT body FROM assessment_checkpoints WHERE case_id = ? AND slot = ? AND fingerprint = ?",
                               (case_id, slot, fingerprint)).fetchone()
            return json.loads(row[0]) if row else None

    def claim_operation(self, case_id, operation):
        with closing(sqlite3.connect(self.path, timeout=10)) as conn, conn:
            return conn.execute("INSERT OR IGNORE INTO operation_intents VALUES (?, ?)",
                                (case_id, operation)).rowcount == 1

    def save_checkpoint(self, case_id, slot, fingerprint, result):
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("""INSERT INTO assessment_checkpoints VALUES (?, ?, ?, ?)
                           ON CONFLICT(case_id, slot) DO UPDATE
                           SET fingerprint=excluded.fingerprint, body=excluded.body""",
                         (case_id, slot, fingerprint, json.dumps(result)))

    def clear_checkpoints(self, case_id):
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("DELETE FROM assessment_checkpoints WHERE case_id = ?", (case_id,))

    @staticmethod
    def log(conn, case, actor, event):
        conn.execute("INSERT INTO events(case_id, at, actor, event, revision) VALUES (?, ?, ?, ?, ?)",
                     (case["id"], now(), actor, event, case["revision"]))


def evidence_rows(case, ids, active=True):
    index = {e["id"]: e for e in case["evidence"]}
    need(all(eid in index and (not active or not index[eid]["superseded"]) for eid in ids),
         "Select evidence IDs from the current assessment revision.")
    return [index[eid] for eid in ids]


def add_evidence(case, data):
    role = choice(data, "role", EVIDENCE_ROLES)
    need(not case["approval"] or role == "verification",
         "Reopen the assessment to change supporting evidence. Verification evidence can still be filed.")
    body = field(data, "text", "Evidence text", limit=2500)
    title = field(data, "title", limit=250)
    source = field(data, "source", limit=1000, optional=True)
    if source:
        url = urlsplit(source)
        need(url.scheme in ("http", "https") and bool(url.hostname) and not url.username,
             "Evidence link must be an HTTP or HTTPS URL.")
    source_id = field(data, "source_id", optional=True)
    version = field(data, "source_version", optional=True)
    need(not source_id or bool(version and source), "A source ID requires a URL and a version.")
    digest = hashlib.sha256(body.encode()).hexdigest()
    existing = [e for e in case["evidence"] if not e["superseded"] and e["source_id"] == source_id
                and e["role"] == role and e["source"] == source]
    if any(e["source_version"] == version and e["digest"] == digest and
           (source_id or e["title"] == title) for e in existing):
        return
    if source_id and existing and any(e["source_version"] != version for e in existing):
        need(all(version.isdigit() and e["source_version"].isdigit() and
                 int(version) > int(e["source_version"]) for e in existing),
             "This page revision conflicts with the retained evidence or is older.")
        replaced = {e["id"] for e in existing}
        for e in existing:
            e["superseded"] = True
        for assessment in case["assessments"]:
            if replaced.intersection(assessment.get("evidence", [])):
                assessment.update(status="pending", notes="", evidence=[])
    case["evidence"].append({
        "id": f'E{len(case["evidence"]) + 1}', "title": title, "role": role, "text": body,
        "source": source, "source_id": source_id, "source_version": version,
        "locator": field(data, "locator", limit=250, optional=True), "digest": digest,
        "superseded": False, "at": now(), "added_revision": case["revision"] + 1,
        "ai_approved": data.get("ai_approved") is True,
    })
    if role != "verification":
        case["analysis"] = None


def set_scope(case, data, catalog):
    profile = choice(data, "profile", ("ORG", *catalog.profiles))
    selected = [control_id(item) for item in tokens(data, "controls")]
    need(bool(selected), "Select at least one assessable NIST control.")
    need(all(key in catalog.controls and not catalog.controls[key]["withdrawn"] for key in selected),
         "Scope includes an unknown or withdrawn control.")
    scope = {
        "architecture": field(data, "architecture"), "included": field(data, "included"),
        "excluded": field(data, "excluded"), "assumptions": field(data, "assumptions", optional=True),
        "rationale": field(data, "rationale", "Selection and exclusion rationale"),
        "profile": profile, "next_review": day(data, "next_review"), "catalog_version": catalog.version,
        "matrix": field(data, "matrix", "Risk matrix reference", optional=True),
    }
    need(not case["findings"] or set(selected) >= {
        control for f in case["findings"] if not f.get("withdrawn") for control in f["controls"]
    }, "Keep controls linked to retained findings in scope until those findings are revalidated.")
    changed_scope = case["scope"] != scope
    previous = {} if changed_scope else {a["control"]: a for a in case["assessments"]}
    case["scope"] = scope
    case["assessments"] = [previous.get(key, {
        "control": key, "status": "pending", "evidence": [], "notes": "",
    }) for key in dict.fromkeys(selected)]
    case["analysis"] = None


def assess(case, data, actor):
    key = control_id(field(data, "control"))
    row = next((x for x in case["assessments"] if x["control"] == key), None)
    need(row is not None, "This control is outside the current SRA scope.")
    status = choice(data, "status", ASSESSMENTS)
    notes = field(data, "notes", "Assessment rationale", optional=status == "pending")
    ids = tokens(data, "evidence")
    rows = evidence_rows(case, ids)
    if status in ("verified", "inherited", "gap"):
        need(any(e["role"] in ("test", "config", "verification") for e in rows),
             "This verdict requires observed configuration or test evidence. Use Design reviewed or Unable to determine if proof is incomplete.")
    if status == "design":
        need(bool(rows), "Select the evidence that supports the design review.")
    row.update(status=status, notes=notes, evidence=ids, actor=actor)


def add_finding(case, data):
    controls = list(dict.fromkeys(control_id(value) for value in tokens(data, "controls")))
    gaps = {x["control"]: x for x in case["assessments"] if x["status"] == "gap"}
    need(bool(controls) and all(item in gaps for item in controls),
         "Record a confirmed control gap before creating a finding.")
    ids = tokens(data, "evidence")
    evidence_rows(case, ids)
    need(all(set(ids).intersection(gaps[c]["evidence"]) for c in controls),
         "Link the observed evidence for every control gap in this finding.")
    number = len(case["findings"]) + 1
    finding = {key: field(data, key) for key in (
        "title", "observation", "impact", "rating_reason", "scenario", "preconditions", "detection",
    )}
    finding.update(
        id=f"R{number}", scenario_id=f"TM{number}", controls=controls, evidence=ids,
        likelihood=choice(data, "likelihood", RATINGS), inherent=choice(data, "inherent", RATINGS),
        residual=choice(data, "residual", RATINGS),
        action={
            "id": f"A{number}", "fix": field(data, "fix"), "owner": field(data, "owner", limit=160),
            "due": day(data, "due"), "verification": field(data, "verification"),
            "gate": data.get("gate") == "yes", "status": "open",
            "created_revision": case["revision"] + 1, "closure": None,
        },
    )
    case["findings"].append(finding)


def close_action(case, data, actor):
    action_id = field(data, "action").upper()
    finding = next((f for f in case["findings"] if f["action"]["id"] == action_id), None)
    need(finding is not None and not finding.get("withdrawn"), "Active action not found.")
    action = finding["action"]
    need(action["status"] != "closed", "This action is already closed.")
    proof = evidence_rows(case, tokens(data, "evidence"))
    need(proof and all(e["role"] == "verification" and e["added_revision"] > action["created_revision"]
                       and e["id"] not in finding["evidence"] for e in proof),
         "Use new remediation verification evidence filed after this action was raised.")
    action["status"] = "closed"
    action["closure"] = {"evidence": [e["id"] for e in proof], "notes": field(data, "notes"),
                         "actor": actor, "at": now()}


def approve(case, data, actor, catalog):
    need(bool(case["scope"] and case["assessments"]), "Confirm scope before recording a security opinion.")
    need(bool(case["scope"].get("matrix")), "Record the risk matrix reference in Scope before signing.")
    opinion = choice(data, "opinion", OPINIONS)
    assessments = case["assessments"]
    need(all(x["status"] != "pending" for x in assessments), "Complete the scoped control assessment first.")
    unresolved = {"unknown", "design"}
    if opinion != "Not Supported":
        need(all(x["status"] not in unresolved for x in assessments),
             "Resolve design-only or undetermined controls before recording a supportive opinion.")
    gap_rows = {x["control"]: x for x in assessments if x["status"] == "gap"}
    covered = set()
    for finding in case["findings"]:
        if finding.get("withdrawn"):
            continue
        fresh = all(not e["superseded"] for e in evidence_rows(case, finding["evidence"], active=False))
        if fresh:
            covered.update(key for key in finding["controls"] if key in gap_rows and
                           set(finding["evidence"]).intersection(gap_rows[key]["evidence"]))
        old_action = finding["action"]
        need(old_action["status"] != "needs_revalidation" or
             (not fresh and any(set(other["controls"]) >= set(finding["controls"])
                                and not other.get("withdrawn")
                                and other["action"]["status"] != "needs_revalidation"
                                for other in case["findings"])),
             "Revalidate affected actions before signing the new assessment.")
    need(set(gap_rows) <= covered, "Each confirmed gap needs a current finding and an action.")
    gates = [f["action"]["id"] for f in case["findings"] if not f.get("withdrawn") and f["action"]["gate"] and
             f["action"]["status"] == "open"]
    if opinion == "Supported":
        need(not gates, "Open release conditions prevent a Supported opinion.")
    if opinion == "Supported with Conditions":
        need(bool(gates), "Mark at least one open action as a release condition.")
    case["approval"] = {
        "opinion": opinion, "residual": choice(data, "residual", RATINGS), "actor": actor, "at": now(),
        "revision": case["revision"] + 1, "summary": field(data, "summary"),
        "drivers": field(data, "drivers", optional=True), "conditions": gates,
        "risk_owner": field(data, "risk_owner", optional=True, limit=160),
        "risk_ref": field(data, "risk_ref", "Risk acceptance reference", optional=True, limit=350),
    }
    need(bool(case["approval"]["risk_owner"]) == bool(case["approval"]["risk_ref"]),
         "Record the risk owner together with the external risk-acceptance reference.")
    case["approval"]["snapshot"] = report(case, catalog)
    case["approval"]["digest"] = hashlib.sha256(case["approval"]["snapshot"].encode()).hexdigest()


def reopen(case, data, actor):
    need(case["approval"] is not None, "This assessment is already in draft.")
    reason = field(data, "reason", "Reason for reopening")
    case["approval_history"].append({**case["approval"], "reopened_by": actor, "reason": reason,
                                     "reopened_at": now()})
    case["approval"] = None
    case["analysis"] = None
    for row in case["assessments"]:
        row.update(status="pending", evidence=[], notes="")
    for item in case["findings"]:
        if item.get("withdrawn"):
            continue
        item["action"]["status"] = "needs_revalidation"
        item["action"]["created_revision"] = case["revision"] + 1


def change(case, operation, data, catalog, actor):
    if operation in ("scope", "assess", "finding", "withdraw"):
        need(case["approval"] is None, "Reopen this signed assessment before changing its conclusions.")
    if operation == "scope":
        set_scope(case, data, catalog)
    elif operation == "evidence":
        add_evidence(case, data)
    elif operation == "assess":
        assess(case, data, actor)
        case["analysis"] = None
    elif operation == "finding":
        add_finding(case, data)
    elif operation == "withdraw":
        ident = field(data, "finding", limit=30).upper()
        item = next((f for f in case["findings"] if f["id"] == ident), None)
        need(item is not None and not item.get("withdrawn"), "Active finding not found.")
        item["withdrawn"] = {"reason": field(data, "reason"), "actor": actor, "at": now()}
    elif operation == "close":
        close_action(case, data, actor)
    elif operation == "approve":
        need(case["approval"] is None, "The current opinion is already recorded.")
        approve(case, data, actor, catalog)
    elif operation == "reopen":
        reopen(case, data, actor)
    else:
        raise SRAError("Unsupported operation.")
    return operation


def bind_analysis(case, proposal, evidence_ids, engine, model):
    need(not case["approval"], "Reopen the assessment before generating a new draft.")
    used = {e["id"]: e for e in evidence_rows(case, evidence_ids)}
    scoped = {x["control"] for x in case["assessments"]}
    votes = proposal.get("observations") if isinstance(proposal, dict) else None
    need(isinstance(votes, list) and len(votes) <= 12, "The analysis response has an invalid structure.")
    records = []
    for row in votes:
        need(isinstance(row, dict), "Invalid analysis record.")
        key = control_id(field(row, "control", limit=80))
        eid = field(row, "evidence", limit=80).upper()
        excerpt = field(row, "quote", limit=450)
        need(key in scoped and eid in used, "The analysis cited a control or source outside its input.")
        need(excerpt in used[eid]["text"], "An analysis excerpt could not be found in the cited evidence.")
        records.append({"control": key, "evidence": eid, "quote": excerpt,
                        "observation": field(row, "observation", limit=1000),
                        "next_step": field(row, "next_step", limit=1000)})
    case["analysis"] = {"engine": engine, "model": model, "at": now(),
                        "evidence": list(used), "observations": records}
    return "analysis"


def report(case, catalog, signed=False):
    approval = case["approval"]
    if signed:
        need(approval is not None, "Record an opinion to export a signed snapshot.")
        return approval["snapshot"]
    esc = lambda value: html.escape(str(value), quote=True)
    tr = lambda values: "<tr>" + "".join(f"<td>{esc(x)}</td>" for x in values) + "</tr>"

    def table(headers, rows):
        head = "".join(f"<th>{esc(x)}</th>" for x in headers)
        return "<table><thead><tr>" + head + "</tr></thead><tbody>" + "".join(map(tr, rows)) + "</tbody></table>"

    def detail(label, value):
        return f"<p><strong>{esc(label)}</strong> {esc(value)}</p>"

    scope = case["scope"] or {}
    findings = [f for f in case["findings"] if not f.get("withdrawn")]
    out = [f"<h1>{esc(case['title'])}</h1>", detail("Assessment", case["id"]),
           detail("NIST SP 800-53 / 800-53A", scope.get("catalog_version", catalog.version)),
           "<h2>1. Executive Summary</h2>", detail("Assessment objective", case["business"])]
    if approval:
        out.extend([detail("Security opinion", approval["opinion"]), detail("Overall residual risk", approval["residual"]),
                    detail("Key decision", approval["summary"]), detail("Main drivers", approval["drivers"] or "—"),
                    detail("Required conditions at sign-off", ", ".join(approval["conditions"]) or "None"),
                    detail("Recorded locally by", f'{approval["actor"]}, {approval["at"]} · revision {approval["revision"]}')])
        if approval["risk_ref"]:
            out.append(detail("Risk acceptance reference", f'{approval["risk_owner"]} · {approval["risk_ref"]}'))
    else:
        out.append("<p>Draft — security opinion pending review.</p>")
    out += ["<h3>1.1 Actions Table</h3>", table(
        ["Action", "Links", "Required outcome", "Owner", "Due", "Evidence required", "Status", "Closure evidence"],
        [[a["id"], f'{f["id"]}, {f["scenario_id"]}, {", ".join(f["controls"])}', a["fix"],
          a["owner"], a["due"], a["verification"], ACTIONS[a["status"]],
          ", ".join((a["closure"] or {}).get("evidence", []))]
         for f in findings for a in [f["action"]]]),
        "<h2>2. Scope and Boundaries</h2>", detail("Environment / review owner", case["environment"] + " / " + case["owner"]),
        detail("Assessment type", "Architecture change" if case["type"] == "change" else "New project"),
        detail("Previous review / baseline", case["prior"] or "—"),
        detail("In scope", scope.get("included", "Pending")), detail("Out of scope", scope.get("excluded", "Pending")),
        detail("Profile / selection rationale", f'{scope.get("profile", "Pending")} · {scope.get("rationale", "")}'),
        detail("Risk matrix reference", scope.get("matrix") or "Not supplied"),
        detail("Next review", scope.get("next_review", "Pending")),
        detail("Re-assessment triggers", "Material changes to architecture, identity, data classification or integrations."),
        "<h2>3. System Overview</h2>", detail("Architecture", scope.get("architecture", "Pending")),
        detail("Assumptions / dependencies", scope.get("assumptions") or "—"),
        "<h2>4. Risk Summary</h2>", table(
            ["Risk ID", "Risk / scenario", "Business impact", "Likelihood", "Inherent risk", "Mitigation", "Residual risk", "Rating rationale"],
            [[f["id"], f'{f["title"]} ({f["scenario_id"]})', f["impact"], f["likelihood"], f["inherent"],
              f["action"]["fix"], f["residual"], f["rating_reason"]] for f in findings]),
        "<h2>5. Control Gaps</h2>", table(
            ["Risk / threat", "Control ID", "Observation", "Recommendation", "Evidence", "Action"],
            [[f'{f["id"]} · {f["scenario_id"]}', ", ".join(f["controls"]), f["observation"], f["action"]["fix"], ", ".join(f["evidence"]),
              f["action"]["id"]] for f in findings]),
        "<h3>Control assessment coverage</h3>", table(
            ["NIST control", "Verdict", "Assessment rationale", "Evidence"],
            [[row["control"], ASSESSMENTS[row["status"]], row["notes"], ", ".join(row["evidence"])]
             for row in case["assessments"]]),
        "<h2>6. Threat Model</h2>", table(
            ["Scenario ID", "Risk / action", "Threat scenario", "Preconditions", "Detection", "Related controls"],
            [[f["scenario_id"], f'{f["id"]} · {f["action"]["id"]}', f["scenario"], f["preconditions"], f["detection"], ", ".join(f["controls"])]
             for f in findings]),
        "<h2>7. References</h2>", "<ul>"]
    for e in case["evidence"]:
        link = esc(e["title"]) + (f' · {esc(e["source"])}' if e["source"] else "")
        version = f" · v{esc(e['source_version'])}" if e["source_version"] else ""
        locator = f" · {esc(e['locator'])}" if e["locator"] else ""
        stale = " · superseded" if e["superseded"] else ""
        out.append(f'<li>{esc(e["id"])} · {link}{version}{locator}{stale} · {esc(e["digest"][:12])}</li>')
    out.extend([f'<li>Official NIST catalog snapshot · {esc(catalog.source["source"])}</li>', "</ul>"])
    return "\n".join(out)
