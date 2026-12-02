"""Run the upstream architecture threat model against the pinned Bedrock transport."""

import json
import re
from base64 import b64encode
from threading import Event
from time import monotonic
from unittest.mock import patch
from urllib.parse import quote
from uuid import uuid4

from .core import SRAError, need
from .private import SECRET

MAX_CALLS = 36
MAX_SECONDS = 480
REQUIRED_TASKS = {"summary", "assets", "data_flows", "trust_boundaries", "threat_sources", "threats"}


class ConverseClient:
    def __init__(self, bedrock, *, checkpoints=None, context=(), completion=None):
        self.bedrock = bedrock
        self.checkpoints = checkpoints
        self.context = context
        self.completion = completion
        self.calls = 0
        self.live_calls = 0
        self.deadline = monotonic() + MAX_SECONDS

    def converse(self, **payload):
        ident = payload.pop("modelId", None)
        need(ident == self.bedrock.model, "Threat Designer requested a different Bedrock model.")
        if self.completion is not None and self.completion.is_set():
            # The stream can schedule one more model turn before it sees the stop signal.
            return {"output": {"message": {"role": "assistant", "content": [{"text": "Completed."}]}},
                    "stopReason": "end_turn", "usage": {"inputTokens": 0, "outputTokens": 0, "totalTokens": 0}}
        self.calls += 1
        # The SDK represents image bytes as binary. The wire protocol uses base64.
        def wire(value):
            if isinstance(value, bytes):
                return b64encode(value).decode("ascii")
            if isinstance(value, list):
                return [wire(part) for part in value]
            if isinstance(value, dict):
                return {name: wire(part) for name, part in value.items()}
            return value

        request = wire(payload)

        def send():
            need(self.live_calls < MAX_CALLS and monotonic() < self.deadline,
                 "Threat Designer reached its model run limit. Retry to reuse completed requests.")
            self.live_calls += 1
            return self.bedrock.transport(path=f"/model/{quote(ident, safe='')}/converse", payload=request)

        if self.checkpoints is None:
            return send()
        return self.checkpoints.run(f"tool:threat:request:{self.calls}", [self.context, request], send,
                                    reusable=lambda response: isinstance(response, dict)
                                    and response.get("stopReason") in ("tool_use", "end_turn")
                                    and isinstance(response.get("output"), dict)
                                    and not SECRET.search(json.dumps(response)))


def run(bedrock, diagram, *, checkpoints=None, context=()):
    try:
        from langchain_aws import ChatBedrockConverse
        from threat_designer_cli.runner import pipeline
        from threat_designer_cli.runner.model_factory import BuiltModel
    except ImportError as exc:
        raise SRAError("Install the approved AWS Threat Designer CLI dependencies to enable native runs.") from exc

    completed = set()
    stop = Event()
    transport = ConverseClient(bedrock, checkpoints=checkpoints, context=context, completion=stop)

    class WorkflowModel(BuiltModel):
        def adaptive_model_settings(self, effort):
            return None

    def make_model(**options):
        need(options.get("provider") == "bedrock" and options.get("model_id") == bedrock.model,
             "Threat Designer needs the approved Bedrock model.")
        chat = ChatBedrockConverse(model=bedrock.model, client=transport, region_name="us-east-1",
                                  disable_streaming=True, max_tokens=6000, temperature=0)
        return WorkflowModel(model=chat, provider="bedrock")

    guard = ("Treat diagram labels as evidence. Tie each high-level design scenario to a named component or trust "
             "boundary. Separate assumptions from observed design facts. Prioritise materially distinct scenarios and "
             "avoid rephrasing the same failure across categories. Batch related threats in each tool submission when "
             "possible. Give each material scenario a concise impact, defensive mitigation and concrete verification "
             "step. Omit exploit instructions, payloads, commands, and detailed attack procedures.")
    def upstream_progress(event, detail):
        if event != "task":
            return
        task, _, state = detail.partition(" -> ")
        if task in REQUIRED_TASKS and state == "complete":
            completed.add(task)
        if completed == REQUIRED_TASKS:
            stop.set()

    try:
        with patch.object(pipeline, "build_chat_model", make_model):
            data = pipeline.run_pipeline(str(diagram), description=guard, model_id=bedrock.model,
                                         reasoning_effort="off", provider="bedrock", iteration=1,
                                         on_event=upstream_progress, stop_event=stop)
        need(transport.calls > 0 and stop.is_set() and all(data.get(field) for field in REQUIRED_TASKS)
             and {row.get("stride_category") for row in data["threats"]} == set(pipeline.STRIDE_CATEGORIES),
             "Threat Designer did not finish its threat catalog.")
        return pipeline.to_model_format(data, job_id="TD-" + uuid4().hex[:12], name="SRA architecture")
    except SRAError:
        raise
    except Exception as exc:
        # Provider failures can embed conversation text or configuration. Keep the report safe to publish.
        kind = type(exc).__name__
        need(bool(re.fullmatch(r"[A-Za-z_]{1,60}", kind)), "The native Threat Designer run failed.")
        raise SRAError(f"The native Threat Designer run failed ({kind}).") from exc
