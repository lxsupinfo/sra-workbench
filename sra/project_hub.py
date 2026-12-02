"""Local, case-scoped project evidence and assessment snapshots."""

import json
import sqlite3
from contextlib import closing
from secrets import token_hex

from .checkpoints import digest
from .core import need


class ProjectHub:
    def __init__(self, store):
        self.path = store.path
        with self.connect() as database:
            database.executescript("""
                CREATE TABLE IF NOT EXISTS hub_snapshots (
                    id TEXT PRIMARY KEY, case_id TEXT NOT NULL, project TEXT NOT NULL,
                    intake TEXT NOT NULL, decision TEXT
                );
                CREATE INDEX IF NOT EXISTS hub_by_project ON hub_snapshots(project, case_id);
                CREATE TABLE IF NOT EXISTS hub_spoke_records (
                    snapshot_id TEXT NOT NULL REFERENCES hub_snapshots(id) ON DELETE CASCADE,
                    stage TEXT NOT NULL, slot TEXT NOT NULL, body TEXT NOT NULL,
                    PRIMARY KEY (snapshot_id, stage, slot)
                );
                CREATE TABLE IF NOT EXISTS hub_open_attempts (
                    case_id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL,
                    snapshot_id TEXT NOT NULL REFERENCES hub_snapshots(id) ON DELETE CASCADE
                );
            """)

    def connect(self):
        database = sqlite3.connect(self.path, timeout=10)
        database.execute("PRAGMA foreign_keys=ON")
        return closing(database)

    def begin(self, case_id, project, intake, *, resume_key=None):
        ident = "H" + token_hex(8)
        fingerprint = digest([project, intake, resume_key]) if resume_key is not None else None
        with self.connect() as database, database:
            database.execute("BEGIN IMMEDIATE")
            if fingerprint:
                active = database.execute("""SELECT s.id FROM hub_open_attempts o JOIN hub_snapshots s ON s.id=o.snapshot_id
                    WHERE o.case_id=? AND o.fingerprint=? AND s.case_id=? AND s.decision IS NULL""",
                                          (case_id, fingerprint, case_id)).fetchone()
                if active:
                    return active[0]
            database.execute("INSERT INTO hub_snapshots VALUES (?, ?, ?, ?, NULL)",
                             (ident, case_id, project, json.dumps(intake)))
            if fingerprint:
                database.execute("""INSERT INTO hub_open_attempts VALUES (?, ?, ?)
                    ON CONFLICT(case_id) DO UPDATE SET fingerprint=excluded.fingerprint, snapshot_id=excluded.snapshot_id""",
                                 (case_id, fingerprint, ident))
        return ident

    @staticmethod
    def snapshot(database, case_id, ident):
        row = database.execute("SELECT intake, decision FROM hub_snapshots WHERE id=? AND case_id=?",
                               (ident, case_id)).fetchone()
        need(row is not None, "The project evidence snapshot is unavailable.")
        return row

    def intake(self, case_id, ident):
        with self.connect() as database:
            return json.loads(self.snapshot(database, case_id, ident)[0])

    def record(self, case_id, ident, stage, slot, value):
        self.record_all(case_id, ident, [(stage, slot, value)])

    def record_all(self, case_id, ident, entries):
        rows = [(stage, slot, json.dumps(value, sort_keys=True)) for stage, slot, value in entries]
        with self.connect() as database, database:
            database.execute("BEGIN IMMEDIATE")
            _, sealed = self.snapshot(database, case_id, ident)
            if sealed:
                for stage, slot, body in rows:
                    previous = database.execute("SELECT body FROM hub_spoke_records WHERE snapshot_id=? AND stage=? AND slot=?",
                                                (ident, stage, slot)).fetchone()
                    need(previous == (body,), "The project evidence snapshot is sealed.")
                return
            database.executemany("""INSERT INTO hub_spoke_records VALUES (?, ?, ?, ?)
                ON CONFLICT(snapshot_id, stage, slot) DO UPDATE SET body=excluded.body""",
                                 [(ident, stage, slot, body) for stage, slot, body in rows])

    def records(self, case_id, ident, stage):
        with self.connect() as database:
            self.snapshot(database, case_id, ident)
            rows = database.execute("""SELECT body FROM hub_spoke_records
                                     WHERE snapshot_id=? AND stage=? ORDER BY rowid""", (ident, stage))
            return [json.loads(row[0]) for row in rows]

    def bind_plan(self, case_id, ident, batches, links, *, threat_review=()):
        entries = [("tools", "results", {"links": links, "threat_review": list(threat_review)}),
                   *(("plan", str(index), batch) for index, batch in enumerate(batches))]
        with self.connect() as database, database:
            database.execute("BEGIN IMMEDIATE")
            _, sealed = self.snapshot(database, case_id, ident)
            need(sealed is None, "The project evidence snapshot is sealed.")
            database.execute("DELETE FROM hub_spoke_records WHERE snapshot_id=? AND stage IN ('tools','plan','assessment','verification')",
                             (ident,))
            database.executemany("INSERT INTO hub_spoke_records VALUES (?, ?, ?, ?)",
                                 [(ident, stage, slot, json.dumps(value, sort_keys=True)) for stage, slot, value in entries])

    def seal(self, case_id, ident, decision):
        body = json.dumps(decision)
        with self.connect() as database, database:
            database.execute("BEGIN IMMEDIATE")
            _, sealed = self.snapshot(database, case_id, ident)
            if sealed:
                need(json.loads(sealed) == json.loads(body), "The project evidence snapshot is sealed.")
                return
            database.execute("UPDATE hub_snapshots SET decision=? WHERE id=?", (body, ident))

    def decision(self, case_id, ident):
        with self.connect() as database:
            _, sealed = self.snapshot(database, case_id, ident)
            return json.loads(sealed) if sealed else None

    def clear(self, case_id):
        with self.connect() as database, database:
            database.execute("DELETE FROM hub_snapshots WHERE case_id=?", (case_id,))
