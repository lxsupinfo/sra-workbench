"""Kill a synthetic worker mid-assessment and resume in a fresh process."""

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from sra.__main__ import Workbench
from sra.core import SRAError
from sra.tool_evidence import AssessmentTools, TOOLS


class LocalConfluence:
    def __init__(self, events, step, folder):
        self.events = events
        self.step, self.folder = step, folder

    def page_id(self, ident):
        return ident

    def page(self, ident):
        return {"source_id": ident, "source_version": "1", "source_modified": "2026-11-20",
                "classification": "Internal", "space_id": "17", "space_key": "SRA", "title": "Synthetic",
                "parent_id": "", "text": "The project deploys a private network and no workload is connected yet."}

    def children(self, ident, *, limit):
        return []

    def find_report(self, title, digest, parent):
        saved = self.folder / "confluence-report.json"
        if self.step == "write-resume" and saved.exists():
            row = json.loads(saved.read_text())
            if row["title"] == title and row["parent"] == parent["source_id"] and digest in row["report"]:
                self.events("reconcile")
                return "https://sra-eval.invalid/reports/899"
        return None

    def create_report(self, title, report, parent):
        self.events("write")
        if self.step == "write-interrupt":
            (self.folder / "confluence-report.json").write_text(json.dumps({"title": title, "parent": parent["source_id"], "report": report}))
            os.kill(os.getpid(), signal.SIGKILL)
        return {"text": report, "parent_id": parent["source_id"], "space_id": parent["space_id"],
                "source": "https://sra-eval.invalid/reports/899"}


class LocalModel:
    model = "synthetic-process-test"

    def __init__(self, step, events):
        self.step, self.events, self.calls = step, events, 0

    def request_json(self, prompt, material, max_tokens):
        assert material["review"] == "sra-project-profile"
        return {"fields": {}}

    def assess_documents(self, controls, material, *, scope):
        self.calls += 1
        self.events("assess", controls=[c["id"] for c in controls])
        if self.step == "interrupt" and self.calls == 2:
            os.kill(os.getpid(), signal.SIGKILL)
        return {"assessments": [{"control": item["id"], "status": "unknown"} for item in controls]}


class LocalTools(AssessmentTools):
    def __init__(self, folder, step):
        super().__init__(folder)
        self.step = step

    def mapped(self, key, ident):
        return "native-read", f"{key}-fixture", "Read the scoped test connector.", []

    def artifact(self, project, filename, convert):
        if self.step == "tool-interrupt" and filename == "aws-well-architected-review.json":
            (self.directory / "tool-started").touch()
            time.sleep(8)
            raise AssertionError("The isolated worker was expected to be killed during tool collection.")
        return "imported", filename, "Validated a completed test export.", []


def worker(step, folder):
    def events(action, **details):
        with (folder / "events.jsonl").open("a") as stream:
            stream.write(json.dumps({"action": action, "process": step, **details}) + "\n")
            stream.flush()

    os.environ["SRA_CONTROL_IDS"] = "AC-2 AC-6 IA-2 IA-5 AU-2 AU-6 CM-3 CM-6 CP-9"
    tools = LocalTools(folder, step) if step.startswith("tool-") else AssessmentTools(folder)
    app = Workbench(folder / "assessments.sqlite", rovo=LocalConfluence(events, step, folder), bedrock=LocalModel(step, events),
                    parent="project", tools=tools)
    if step in ("interrupt", "tool-interrupt", "write-interrupt"):
        app.create_project({"name": "Synthetic restart case", "root": "42", "type": "new", "nonce": "initial-process-01"})
    if step == "tool-observer":
        case = app.store.list()[0]
        job = case["job"]
        assert job["stage"] == "tools"
        try:
            app.flow.schedule(case["id"])
        except SRAError as error:
            assert "already running" in str(error)
        else:
            raise AssertionError("A second process queued a case owned by a live worker.")
        records = app.flow.hub.records(case["id"], job["hub_snapshot"], "spoke")
        assert [(record["name"], record["state"]) for record in records] == list(zip((TOOLS[3], *TOOLS[:3]), ("imported", "native-read", "native-read", "running")))
        (folder / "interrupted-snapshot").write_text(job["hub_snapshot"])
        return
    for _ in range(300):
        case = app.store.list()[0]
        if case["job"]["stage"] == "published":
            (folder / "result.json").write_text(json.dumps(case["job"]["checkpoints"]))
            if step == "tool-resume":
                snapshot = case["job"]["hub_snapshot"]
                attempts = app.flow.hub.records(case["id"], snapshot, "spoke-attempt")
                (folder / "tool-result.json").write_text(json.dumps({"snapshot": snapshot, "attempts": attempts,
                                                                        "tools": case["job"]["tools"]}))
            return
        if step == "write-resume" and case["job"]["stage"] == "uncertain":
            raise RuntimeError("The fresh worker did not schedule search-only reconciliation.")
        time.sleep(.02)
    raise RuntimeError("Synthetic process did not reach published state.")


class ProcessResumeTest(unittest.TestCase):
    def test_lost_write_ack_is_reconciled_automatically_after_process_death(self):
        with tempfile.TemporaryDirectory() as tmp:
            def start(phase):
                return subprocess.run([sys.executable, "-m", "validation.test_process_resume", phase, tmp],
                                      capture_output=True, text=True, timeout=8)

            committed = start("write-interrupt")
            self.assertEqual(-signal.SIGKILL, committed.returncode, committed.stderr)
            recovered = start("write-resume")
            self.assertEqual(0, recovered.returncode, recovered.stderr)
            events = [json.loads(line) for line in (Path(tmp) / "events.jsonl").read_text().splitlines()]
            self.assertEqual(["write", "reconcile"], [event["action"] for event in events if event["action"] != "assess"])
            self.assertFalse(any(event["action"] == "assess" and event["process"] == "write-resume" for event in events))

    def test_worker_lock_and_tool_progress_survive_process_death(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)

            def command(phase):
                return [sys.executable, "-m", "validation.test_process_resume", phase, tmp]

            with subprocess.Popen(command("tool-interrupt"), text=True, stderr=subprocess.PIPE) as running:
                try:
                    deadline = time.monotonic() + 5
                    while not (folder / "tool-started").exists() and running.poll() is None and time.monotonic() < deadline:
                        time.sleep(.02)
                    self.assertTrue((folder / "tool-started").exists())
                    observer = subprocess.run(command("tool-observer"), capture_output=True, text=True, timeout=4)
                    self.assertEqual(0, observer.returncode, observer.stderr)
                finally:
                    running.kill()
                    running.communicate(timeout=4)
            self.assertEqual(-signal.SIGKILL, running.returncode)
            recovered = subprocess.run(command("tool-resume"), capture_output=True, text=True, timeout=10)
            self.assertEqual(0, recovered.returncode, recovered.stderr)
            result = json.loads((folder / "tool-result.json").read_text())
            self.assertEqual((folder / "interrupted-snapshot").read_text(), result["snapshot"])
            self.assertEqual([2, 2, 2, 2], [row["attempt"] for row in result["tools"]])
            interrupted = [row for row in result["attempts"] if row["state"] == "interrupted"]
            self.assertEqual([(TOOLS[2], 1)], [(row["name"], row["attempt"]) for row in interrupted])
            events = [json.loads(line) for line in (folder / "events.jsonl").read_text().splitlines()]
            self.assertEqual(1, sum(row["action"] == "write" for row in events))

    def test_second_batch_only_is_replayed_after_worker_kill(self):
        with tempfile.TemporaryDirectory() as tmp:
            def start(phase):
                return subprocess.run([sys.executable, "-m", "validation.test_process_resume", phase, tmp],
                                      capture_output=True, text=True, timeout=12)

            interrupted = start("interrupt")
            self.assertEqual(-signal.SIGKILL, interrupted.returncode, interrupted.stderr)
            restart = start("resume")
            self.assertEqual(0, restart.returncode, restart.stderr)
            folder = Path(tmp)
            events = [json.loads(line) for line in (folder / "events.jsonl").read_text().splitlines()]
            assesses = [row for row in events if row["action"] == "assess"]
            self.assertEqual([8, 1, 1], [len(row["controls"]) for row in assesses])
            self.assertEqual(["CP-9"], assesses[-1]["controls"])
            self.assertEqual(1, sum(row["action"] == "write" for row in events))
            self.assertGreaterEqual(json.loads((folder / "result.json").read_text())["reused"], 1)


if __name__ == "__main__":
    worker(sys.argv[1], Path(sys.argv[2]))
