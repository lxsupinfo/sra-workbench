"""Run the opt-in SRA pilot using the checked-in synthetic project fixtures."""

import argparse
import asyncio
from contextvars import ContextVar
from hashlib import sha256
import json
import os
from pathlib import Path

from temporalio.client import Client

from sra.automation import Pipeline, new_assessment
from sra.catalog import Catalog
from sra.core import SRAError, Store
from sra.private import Bedrock
from sra.temporal_pilot import CASE_ID, PilotActivities, serve, submit


CASES = Path(__file__).with_name("cases")
DATASETS = ("settlement", "delivery-holdout")
CURRENT_CASE = ContextVar("synthetic_case_id")
RECOVERY_QUOTES = {
    "settlement": "ledger in 94 minutes",
    "delivery-holdout": "register in 72 minutes",
}


def loopback_address(value):
    host, separator, port = value.rpartition(":")
    if not separator or host != "127.0.0.1" or not port.isascii() or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError("Use a local Temporal endpoint at 127.0.0.1:<port>.")
    return value


class SyntheticRovo:
    def __init__(self, data):
        self.pages = data["pages"]

    def page(self, ident):
        if ident not in self.pages:
            raise SRAError("Synthetic page is unavailable.")
        return dict(self.pages[ident])

    def children(self, ident, *, limit):
        return [key for key, page in self.pages.items() if page["parent_id"] == ident][:limit]

    def project_mapping(self, ident):
        metadata = {key: {field: self.pages[key][field] for field in ("kind", "phase", "environment")}
                    for key in (ident, *self.children(ident, limit=18))
                    if self.pages[key]["classification"] == "Internal"}
        return {"evidence_pages": metadata}


class SyntheticModel(Bedrock):
    def __init__(self, directory, dataset, blocked):
        self.directory = directory
        self.recovery_text = RECOVERY_QUOTES[dataset]
        self.blocked = blocked
        self.batches = []
        super().__init__(self.respond, "synthetic-temporal")

    def ledger(self, case_id):
        return self.directory / f"{case_id}.model.jsonl"

    def respond(self, *, path, payload):
        encoded = payload["messages"][0]["content"][0]["text"]
        if any(marker in encoded for marker in self.blocked):
            raise SRAError("A blocked marker entered the synthetic input.")
        message = json.loads(encoded)
        if "controls" in message:
            ids = [row["id"] for row in message["controls"]]
            self.batches.append(ids)
            with self.ledger(CURRENT_CASE.get()).open("a") as ledger:
                ledger.write(json.dumps(ids) + "\n")
            rows = [{"control": key, "status": "unknown"} for key in ids]
            if "CP-10" in ids:
                match = next(item for item in message["evidence"] if self.recovery_text in item["text"])
                quote = next(line.strip() for line in match["text"].splitlines() if self.recovery_text in line)
                rows[ids.index("CP-10")].update(status="observed", evidence=match["id"], quote=quote, observation=quote)
            body = {"assessments": rows}
        elif message["review"] == "sra-project-profile":
            body = {"fields": {}}
        else:
            body = {"reviews": [{"id": claim["id"], "verdict": "supported", "basis": "test"}
                                for claim in message["claims"]]}
        return {"stopReason": "end_turn", "output": {"message": {"content": [{"text": json.dumps(body)}]}}}


class SyntheticPipeline(Pipeline):
    def assess_batch(self, cache, state, index):
        marker = CURRENT_CASE.set(cache.case_id)
        try:
            return super().assess_batch(cache, state, index)
        finally:
            CURRENT_CASE.reset(marker)


class SyntheticPilot:
    def __init__(self, directory, dataset):
        self.dataset = dataset
        self.data = json.loads((CASES / (dataset + ".json")).read_text())
        self.store = Store(directory / f"temporal-pilot-{dataset}.sqlite")
        self.rovo = SyntheticRovo(self.data)
        self.model = SyntheticModel(directory, dataset, self.data["blocked_markers"])
        self.pipeline = SyntheticPipeline(self.store, Catalog(), self.rovo, self.model, resume=False, tools=self.rovo)
        self.pipeline.controls = self.data["controls"]
        self.pipeline.org_controls = True
        self.activities = PilotActivities(self.pipeline)
        self.queue = "sra-local-pilot-" + sha256(f"{directory.resolve()}:{dataset}".encode()).hexdigest()[:16]

    def create_case(self):
        return self.store.create(new_assessment({
            "name": f"Temporal synthetic test {self.dataset}", "type": self.data.get("assessment_type", "change"),
            "root": self.data["root"], "prior": self.data["prior"],
        }))

    def read_batch_calls(self, case_id):
        ledger = self.model.ledger(case_id)
        return [json.loads(line) for line in ledger.read_text().splitlines()] if ledger.exists() else []

    def export(self, case_id):
        job = self.store.get(case_id)["job"]
        paths = []
        for key in ("report", "evidence_report"):
            if not job[key]:
                continue
            path = self.store.path.parent / f"{case_id}-{key}.md"
            try:
                with open(path, "x", opener=lambda name, flags: os.open(name, flags, 0o600)) as stream:
                    stream.write(job[key])
            except FileExistsError:
                if path.read_text() != job[key]:
                    raise
            paths.append(str(path))
        print(json.dumps({"case_id": case_id, "stage": job["stage"], "controls": len(self.pipeline.controls),
                          "simulated_batches": len(self.read_batch_calls(case_id)), "confluence_writes": 0,
                          "reports": paths}))


async def run(args, activity_type=PilotActivities):
    pilot = SyntheticPilot(args.directory, args.case)
    if args.action == "report":
        pilot.export(args.id)
        return
    client = await Client.connect(loopback_address(args.address))
    worker = asyncio.create_task(serve(client, pilot.queue, activity_type(pilot.pipeline)))
    if args.action == "worker":
        await worker
        return
    case = pilot.create_case()
    try:
        handle = await submit(client, case["id"], pilot.queue)
        print(f"Case: {case['id']}", flush=True)
        result = asyncio.create_task(handle.result())
        done, _ = await asyncio.wait((result, worker), return_when=asyncio.FIRST_COMPLETED)
        if worker in done:
            await worker
            raise RuntimeError("The Temporal worker stopped before the result arrived.")
        result.result()
        pilot.export(case["id"])
    finally:
        worker.cancel()
        await asyncio.gather(worker, return_exceptions=True)


def main(activity_type=PilotActivities):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("run", "worker", "report"))
    parser.add_argument("--case", choices=DATASETS, required=True)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--address", default="127.0.0.1:7233")
    parser.add_argument("--id", help="Case ID for the report command")
    args = parser.parse_args()
    if args.action == "report" and (args.id is None or not CASE_ID.fullmatch(args.id)):
        parser.error("Provide the case ID printed when the workflow started.")
    try:
        loopback_address(args.address)
    except ValueError as exc:
        parser.error(str(exc))
    asyncio.run(run(args, activity_type=activity_type))


if __name__ == "__main__":
    main()
