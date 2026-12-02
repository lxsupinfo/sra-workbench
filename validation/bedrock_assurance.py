"""Run a synthetic SRA through the actual Bedrock model with an isolated local workspace."""

import argparse
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote
from uuid import uuid4

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from sra.automation import new_assessment
from sra.__main__ import Workbench
from sra.core import SRAError
from sra.private import Bedrock
from sra.tool_evidence import AssessmentTools

REGION = "ap-southeast-2"
MODEL = "au.anthropic.claude-sonnet-4-6"
AWS_REGIONS = {REGION, "ap-southeast-4"}
CASES = Path(__file__).resolve().parent / "cases"
DATASETS = ("settlement", "delivery-holdout")


class SyntheticConfluence:
    def __init__(self, pages):
        self.pages = pages
        self.writes = 0

    def page(self, page_id):
        if page_id not in self.pages:
            raise SRAError("Synthetic source is unavailable.")
        return dict(self.pages[page_id])

    def children(self, page_id, *, limit):
        return [key for key, page in self.pages.items() if page["parent_id"] == page_id][:limit]

    def find_report(self, title, digest, parent):
        return next((page["source"] for page in self.pages.values()
                     if page["parent_id"] == parent["source_id"] and page["title"] == title and digest in page["text"]), None)

    def create_report(self, title, material, parent):
        assert self.writes == 0
        self.writes += 1
        self.pages["9001"] = dict(source_id="9001", parent_id=parent["source_id"], space_id=parent["space_id"],
                                  source="https://sra-eval.invalid/reports/9001", title=title, text=material)
        return self.page("9001")


class Transport:
    def __init__(self, runtime, run, run_directory, blocked, *, max_requests):
        self.client, self.run, self.directory, self.blocked = runtime, run, run_directory, blocked
        self.requests = []
        self.max_requests = max_requests

    def _save(self):
        (self.directory / "request-metrics.json").write_text(json.dumps(self.requests, indent=2) + "\n")

    def __call__(self, *, path, payload):
        assert path == f"/model/{quote(MODEL, safe='')}/converse"
        material = payload["messages"][0]["content"][0]["text"]
        if any(marker in material for marker in self.blocked):
            raise SRAError("Synthetic source boundary check refused to send a blocked marker.")
        parsed = json.loads(material)
        stage = parsed.get("review", "assess-controls")
        next_output = payload["inferenceConfig"]["maxTokens"]
        if (len(self.requests) >= self.max_requests or sum(row.get("output_tokens", 0) for row in self.requests) + next_output > 22000
                or sum(row.get("input_tokens", 0) for row in self.requests) + len(material.encode()) > 110000):
            raise SRAError("The synthetic Bedrock benchmark reached its request or token limit.")
        record = {"run": self.run, "sequence": len(self.requests) + 1, "stage": stage}
        self.requests.append(record)
        self._save()
        started = time.monotonic()
        try:
            output = self.client.converse(modelId=MODEL, **payload, requestMetadata={
                "project": "sra-workbench", "mode": "synthetic-eval", "run": self.run, "stage": stage,
                "sequence": str(record["sequence"]),
            })
        except (ClientError, BotoCoreError) as exc:
            record["status"] = getattr(exc, "response", {}).get("Error", {}).get("Code", type(exc).__name__)
            raise SRAError(f"Bedrock benchmark request failed ({record['status']}).") from exc
        else:
            usage = output["usage"]
            record.update(status="ok", input_tokens=usage["inputTokens"], output_tokens=usage["outputTokens"],
                          stop_reason=output["stopReason"], aws_request_id=output["ResponseMetadata"]["RequestId"])
            return output
        finally:
            record["elapsed_seconds"] = round(time.monotonic() - started, 3)
            self._save()


def run(profile, output, variant, dataset):
    assert variant in ("baseline", "evidence-first", "local-grounding")
    fixture = json.loads((CASES / f"{dataset}.json").read_text())
    run_id = f"SRA-SYNTHETIC-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{variant.upper()}-{uuid4().hex[:6].upper()}"
    folder = output / run_id
    folder.mkdir(parents=True, exist_ok=False, mode=0o700)
    summary = {"mode": "synthetic-eval", "provider": "AWS Bedrock Claude Sonnet 4.6 (real)", "variant": variant,
               "dataset": fixture["dataset"], "run": run_id, "model": MODEL, "region": REGION,
               "confluence": "simulated local fixture", "third_party_tools": "omitted in model comparison"}
    session = boto3.Session(profile_name=profile, region_name=REGION)
    cfg = Config(connect_timeout=5, read_timeout=75, retries={"total_max_attempts": 1},
                 user_agent_extra="sra-workbench-synthetic-eval")
    try:
        ctrl = session.client("bedrock", endpoint_url=f"https://bedrock.{REGION}.amazonaws.com", config=cfg)
        binding = ctrl.get_inference_profile(inferenceProfileIdentifier=MODEL)
        regions = {item["modelArn"].split(":")[3] for item in binding["models"]}
        if not (binding["status"] == "ACTIVE" and regions and regions <= AWS_REGIONS):
            raise SRAError("The Australian inference profile could not be confirmed.")
        summary["allowed_destination_regions"] = sorted(regions)
        runtime = session.client("bedrock-runtime", endpoint_url=f"https://bedrock-runtime.{REGION}.amazonaws.com", config=cfg)
        adapter = Transport(runtime, run_id, folder, fixture["blocked_markers"],
                            max_requests=8 if dataset == "delivery-holdout" else 28)
        os.environ["SRA_CONTROL_IDS"] = " ".join(fixture["controls"])
        os.environ["SRA_ROVO_AI_CLASSES"] = "Internal"
        confluence = SyntheticConfluence(fixture["pages"])
        metadata = {key: {field: page[field] for field in ("kind", "phase", "environment")}
                    for key, page in fixture["pages"].items() if page["classification"] == "Internal"}
        metadata.pop("613", None)
        tools = AssessmentTools(folder)
        (folder / "projects.json").write_text(json.dumps({
            fixture["root"]: {"decision_controls": fixture["decision_controls"], "evidence_pages": metadata}}))
        app = Workbench(folder / "assessments.sqlite", rovo=confluence, bedrock=Bedrock(adapter, MODEL),
                        parent="project", tools=tools)
        case = app.store.create(new_assessment({"name": f"{run_id} {dataset}", "type": fixture.get("assessment_type", "change"),
                                                 "root": fixture["root"], "prior": fixture["prior"]}))
        started = time.monotonic()
        app.flow.run(case["id"])
        case = app.store.get(case["id"])
        job = case["job"]
        summary.update(case=case["id"], stage=job["stage"], elapsed_seconds=round(time.monotonic()-started, 3),
                       successful_calls=sum(item["status"] == "ok" for item in adapter.requests),
                       attempts=len(adapter.requests), input_tokens=sum(item.get("input_tokens", 0) for item in adapter.requests),
                       output_tokens=sum(item.get("output_tokens", 0) for item in adapter.requests),
                       mock_confluence_writes=confluence.writes)
        (folder / "case.json").write_text(json.dumps(case, indent=2) + "\n")
        if job.get("report"):
            (folder / "report.md").write_text(job["report"] + "\n" + job["evidence_report"])
    except (ClientError, BotoCoreError, SRAError) as exc:
        summary.update(stage="blocked", error=getattr(exc, "response", {}).get("Error", {}).get("Code", type(exc).__name__))
    (folder / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary), flush=True)
    if summary["stage"] not in ("published", "ready", "review-needed"):
        raise SystemExit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--variant", required=True, choices=("baseline", "evidence-first", "local-grounding"))
    parser.add_argument("--case", choices=DATASETS, default="settlement")
    args = parser.parse_args()
    run(args.profile, args.output, args.variant, args.case)
