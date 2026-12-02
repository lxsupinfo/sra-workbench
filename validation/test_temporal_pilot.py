"""Regression checks for the optional Temporal pilot."""

import asyncio
import importlib.util
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

if importlib.util.find_spec("temporalio") is None:
    raise unittest.SkipTest("Install validation/temporal-requirements.txt to test the pilot.")

from temporalio.client import Client
from temporalio.converter import DataConverter
from temporalio.exceptions import ApplicationError

from sra.temporal_pilot import PilotActivities, submit
from validation.temporal_synthetic import SyntheticPilot, loopback_address


class PilotTest(unittest.TestCase):
    def test_retried_activities_reuse_local_results_and_keep_report_local(self):
        with TemporaryDirectory() as folder:
            fixture = SyntheticPilot(Path(folder), "settlement")
            case = fixture.create_case()
            tasks = fixture.activities
            count = tasks.prepare(case["id"])
            self.assertEqual(5, count)
            self.assertEqual(count, tasks.prepare(case["id"]))
            with self.assertRaises(ApplicationError) as error:
                tasks.verify(case["id"])
            self.assertTrue(error.exception.non_retryable)
            for index in range(count):
                self.assertIsNone(tasks.assess(case["id"], index))
                self.assertIsNone(tasks.assess(case["id"], index))
            self.assertEqual("ready", tasks.verify(case["id"]))
            self.assertEqual("ready", tasks.verify(case["id"]))
            job = fixture.store.get(case["id"])["job"]
            self.assertTrue(job["report"])
            self.assertIn("Evidence selection", job["evidence_report"])
            self.assertEqual(40, len(job["assessment"]["controls"]))
            self.assertEqual(1, job["assessment"]["review"]["accepted"])
            self.assertFalse(job["write_attempted"])
            self.assertEqual(5, len(fixture.model.batches))

    def test_redacts_connector_exception_and_holds_incomplete_case(self):
        with TemporaryDirectory() as folder:
            fixture = SyntheticPilot(Path(folder), "delivery-holdout")
            case_id = fixture.create_case()["id"]
            tasks = fixture.activities
            self.assertEqual(1, tasks.prepare(case_id))
            with patch.object(fixture.model, "assess_documents", side_effect=RuntimeError("EXTERNAL_ERROR_CANARY")):
                with self.assertRaises(ApplicationError) as error:
                    tasks.assess(case_id, 0)
            self.assertNotIn("EXTERNAL_ERROR_CANARY", str(error.exception))
            self.assertTrue(error.exception.__suppress_context__)
            self.assertEqual("review-needed", tasks.hold(case_id))
            job = fixture.store.get(case_id)["job"]
            self.assertFalse(job["report"])
            self.assertFalse(job["write_attempted"])

    def test_pilot_refuses_external_endpoint_and_write_enabled_pipeline(self):
        with self.assertRaises(ValueError):
            loopback_address("203.0.113.18:7233")
        with self.assertRaises(ValueError):
            loopback_address("127.0.0.1:70000")
        self.assertEqual("127.0.0.1:7233", loopback_address("127.0.0.1:7233"))
        with TemporaryDirectory() as folder:
            fixture = SyntheticPilot(Path(folder), "delivery-holdout")
            fixture.pipeline.parent = "project"
            with self.assertRaises(ValueError):
                PilotActivities(fixture.pipeline)

    def test_changed_source_is_held_during_final_verification(self):
        with TemporaryDirectory() as folder:
            fixture = SyntheticPilot(Path(folder), "delivery-holdout")
            case_id = fixture.create_case()["id"]
            tasks = fixture.activities
            tasks.prepare(case_id)
            tasks.assess(case_id, 0)
            fixture.rovo.pages[fixture.data["root"]]["source_version"] = "999"
            self.assertEqual("review-needed", tasks.verify(case_id))
            job = fixture.store.get(case_id)["job"]
            self.assertEqual([fixture.data["root"]], job["assessment"]["currency"]["changed"])
            self.assertFalse(job["write_attempted"])

    def test_reclassified_source_is_not_used_for_a_pending_model_batch(self):
        with TemporaryDirectory() as folder:
            fixture = SyntheticPilot(Path(folder), "delivery-holdout")
            case_id = fixture.create_case()["id"]
            fixture.activities.prepare(case_id)
            fixture.rovo.pages[fixture.data["root"]]["classification"] = "Restricted"
            with self.assertRaises(ApplicationError) as error:
                fixture.activities.assess(case_id, 0)
            self.assertTrue(error.exception.non_retryable)
            self.assertEqual([], fixture.read_batch_calls(case_id))


@unittest.skipUnless(os.environ.get("SRA_TEMPORAL_CLI"), "Set SRA_TEMPORAL_CLI to run the process fault test.")
class TemporalProcessTest(unittest.IsolatedAsyncioTestCase):
    async def test_after_commit_worker_and_server_restart_with_two_cases(self):
        with TemporaryDirectory() as temp:
            folder = Path(temp)
            with socket.socket() as port:
                port.bind(("127.0.0.1", 0))
                address = f"127.0.0.1:{port.getsockname()[1]}"
            processes = []

            def spawn(name, command):
                with (folder / f"{name}.log").open("w") as output:
                    process = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT)
                processes.append(process)
                return process

            def server(name):
                return spawn(name, [os.environ["SRA_TEMPORAL_CLI"], "server", "start-dev", "--headless",
                                    "--ip", "127.0.0.1", "--port", address.rsplit(":", 1)[1],
                                    "--db-filename", str(folder / "server.sqlite")])

            def worker(name, dataset, module):
                return spawn(name, [sys.executable, "-m", module, "worker", "--address", address,
                                    "--case", dataset, "--directory", str(folder / dataset)])

            async def connect():
                deadline = time.monotonic() + 16
                while time.monotonic() < deadline:
                    try:
                        return await asyncio.wait_for(Client.connect(address), 1)
                    except (RuntimeError, TimeoutError):
                        await asyncio.sleep(.1)
                self.fail("Local Temporal Service did not start.")

            try:
                initial = server("initial-server")
                client = await connect()
                settlement = SyntheticPilot(folder / "settlement", "settlement")
                delivery = SyntheticPilot(folder / "delivery-holdout", "delivery-holdout")
                interrupted = worker("before-restart", "settlement", "validation.temporal_fault_worker")
                worker("delivery-worker", "delivery-holdout", "validation.temporal_synthetic")
                case1, case2 = settlement.create_case(), delivery.create_case()
                first, second = await asyncio.gather(submit(client, case1["id"], settlement.queue),
                                                     submit(client, case2["id"], delivery.queue))
                self.assertEqual(-signal.SIGKILL, await asyncio.to_thread(interrupted.wait, 18),
                                 (folder / "before-restart.log").read_text())
                self.assertEqual("ready", await asyncio.wait_for(second.result(), 14))
                initial.terminate()
                await asyncio.to_thread(initial.wait, 6)
                server("resumed-server")
                recovered = await connect()
                resumed = recovered.get_workflow_handle(first.id, run_id=first.first_execution_run_id)
                worker("resumed-worker", "settlement", "validation.temporal_synthetic")
                self.assertEqual("ready", await asyncio.wait_for(resumed.result(), 24))
                for handle, fixture, expected in ((resumed, settlement, 5), (second, delivery, 1)):
                    history = await handle.fetch_history()
                    raw = history.to_json()
                    for private in ("SYNTHETIC_PRIVATE_CANARY", "supplier delivery feed", "Security risk assessment",
                                    "source_version", "suggested_evidence"):
                        self.assertNotIn(private, raw)
                    payloads = await DataConverter.default.decode([part for event in history.events for attrs in (
                        event.workflow_execution_started_event_attributes.input,
                        event.activity_task_scheduled_event_attributes.input,
                        event.activity_task_completed_event_attributes.result,
                        event.workflow_execution_completed_event_attributes.result,
                    ) for part in attrs.payloads])
                    ids = {handle.id, "ready"}
                    self.assertTrue(all(value is None or (type(value) is int and 0 <= value <= expected) or
                                        (isinstance(value, str) and value in ids) for value in payloads))
                    job = fixture.store.get(handle.id)["job"]
                    self.assertEqual("ready", job["stage"])
                    self.assertFalse(job["write_attempted"])
                    batches = fixture.read_batch_calls(handle.id)
                    self.assertEqual(expected, len(batches))
                    self.assertEqual(fixture.data["controls"], [key for batch in batches for key in batch])
                attempts = [event.activity_task_started_event_attributes.attempt for event in
                            (await resumed.fetch_history()).events]
                self.assertIn(2, attempts)
            finally:
                for process in reversed(processes):
                    if process.poll() is None:
                        process.terminate()
                        try:
                            await asyncio.to_thread(process.wait, 5)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            await asyncio.to_thread(process.wait, 5)
