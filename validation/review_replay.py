"""Spend one AWS call on a scoped semantic review of saved synthetic findings."""

import argparse
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import boto3
from botocore.config import Config

from validation.bedrock_assurance import CASES, MODEL, REGION, SyntheticConfluence, Transport
from sra.assessment import evidence_windows
from sra.assurance import review_claims
from sra.automation import validate
from sra.catalog import Catalog
from sra.evidence_sources import collect_pages
from sra.private import Bedrock


def replay(origin, destination, profile_name, *, structured=False):
    origin_summary = json.loads((origin / "summary.json").read_text())
    fixture = json.loads((CASES / "delivery-holdout.json").read_text())
    assert origin_summary["dataset"] == fixture["dataset"] and origin_summary["mode"] == "synthetic-eval"
    pages = fixture["pages"]
    confluence = SyntheticConfluence(pages)
    os.environ["SRA_ROVO_AI_CLASSES"] = "Internal"
    metadata = {ident: {name: page[name] for name in ("kind", "phase", "environment")}
                for ident, page in pages.items() if page["classification"] == "Internal"}
    approved, _ = collect_pages(confluence, pages[fixture["root"]], None, metadata=metadata)
    windows = evidence_windows(approved)
    with sqlite3.connect(f"file:{origin / 'assessments.sqlite'}?mode=ro", uri=True) as db:
        raw = dict(db.execute("SELECT slot, body FROM assessment_checkpoints WHERE slot = 'profile' OR slot LIKE 'assessment:%'"))
    authored = [row for slot, body in raw.items() if slot.startswith("assessment:") for row in json.loads(body)]
    _, profile, _ = json.loads(raw["profile"])
    scope = {key: {name: profile[key][name] for name in ("value", "phase", "environment")}
             for key in ("deployment", "exclusions") if key in profile}
    assert "Pre-production" in scope["deployment"]["value"]

    # Reconstruct the locally rejected CP-10 candidate from its explicit cited measurement and target.
    source = next(window for window in windows.values() if window["page_id"] == "713")
    result = "Recovery test WRS-42 restored a usable delivery register in 72 minutes in pre-production."
    target = "The approved time to restore a usable register is 45 minutes."
    recovery = {"control": "CP-10", "status": "gap", "evidence": source["id"], "quote": result,
                "observation": "The pre-production exercise restored the delivery register in 72 minutes, 27 minutes over the approved 45-minute target.",
                "requirement_evidence": source["id"], "requirement_quote": target, "expected": "Restore a usable delivery register in 45 minutes.",
                "impact": "A recovery event could delay the next inventory reconciliation.",
                "fix": "Measure each recovery stage and address the largest observed delay.",
                "verification": "Retain the timed recovery exercise and the restored register integrity results.",
                "scenario": "Recovery takes longer than the approved window after an interruption."}
    authored = [recovery if row["control"] == "CP-10" else row for row in authored]
    scoped = validate({"assessments": authored}, fixture["controls"], list(windows.values()))
    assert next(row for row in scoped if row["control"] == "CP-10")["status"] == "gap"
    assert next(row for row in scoped if row["control"] == "IA-5")["status"] == "unknown"

    kind = "SCHEMA-REVIEW" if structured else "SCOPED-REVIEW"
    run = f"SRA-SYNTHETIC-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{kind}-{uuid4().hex[:6].upper()}"
    folder = destination / run
    folder.mkdir(parents=True, mode=0o700)
    session = boto3.Session(profile_name=profile_name, region_name=REGION)
    cfg = Config(connect_timeout=5, read_timeout=155 if structured else 50, retries={"total_max_attempts": 1},
                 user_agent_extra="sra-workbench-synthetic-eval")
    # The original holdout invocation already confirmed the same model and its Australian destinations.
    assert origin_summary["model"] == MODEL and set(origin_summary["allowed_destination_regions"]) <= {"ap-southeast-2", "ap-southeast-4"}
    client = session.client("bedrock-runtime", endpoint_url=f"https://bedrock-runtime.{REGION}.amazonaws.com", config=cfg)
    transport = Transport(client, run, folder, fixture["blocked_markers"], max_requests=1)
    checked, _, counts = review_claims(Bedrock(transport, MODEL, structured_output=structured), scoped, {}, windows, Catalog(), scope=scope)
    summary = {"run": run, "origin_run": origin_summary["run"], "model": MODEL, "region": REGION,
               "mode": "synthetic-eval", "native_schema": structured, "locally_recomposed_control": "CP-10",
               "premodel_status": {row["control"]: row["status"] for row in scoped},
               "reviewed_status": {row["control"]: row["status"] for row in checked}, "review": counts,
               "requests": transport.requests}
    (folder / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    (folder / "reviewed-controls.json").write_text(json.dumps(checked, indent=2) + "\n")
    print(json.dumps(summary, indent=2), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--origin", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--structured", action="store_true")
    args = parser.parse_args()
    replay(args.origin, args.output, args.profile, structured=args.structured)
