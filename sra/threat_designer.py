"""Run the upstream architecture threat model against the pinned Bedrock transport."""

import re
from base64 import b64encode
from time import monotonic
from unittest.mock import patch
from urllib.parse import quote
from uuid import uuid4

from .core import SRAError, need

MAX_CALLS = 36
MAX_SECONDS = 480


class ConverseClient:
    def __init__(self, bedrock):
        self.bedrock = bedrock
        self.calls = 0
        self.deadline = monotonic() + MAX_SECONDS

    def converse(self, **payload):
        self.calls += 1
        need(self.calls <= MAX_CALLS and monotonic() < self.deadline, "Threat Designer reached its model run limit.")
        ident = payload.pop("modelId", None)
        need(ident == self.bedrock.model, "Threat Designer requested a different Bedrock model.")
        # The SDK represents image bytes as binary. The wire protocol uses base64.
        def wire(value):
            if isinstance(value, bytes):
                return b64encode(value).decode("ascii")
            if isinstance(value, list):
                return [wire(part) for part in value]
            if isinstance(value, dict):
                return {name: wire(part) for name, part in value.items()}
            return value

        return self.bedrock.transport(path=f"/model/{quote(ident, safe='')}/converse", payload=wire(payload))


def run(bedrock, diagram):
    try:
        from langchain_aws import ChatBedrockConverse
        from threat_designer_cli.runner import pipeline
        from threat_designer_cli.runner.model_factory import BuiltModel
    except ImportError as exc:
        raise SRAError("Install the approved AWS Threat Designer CLI dependencies to enable native runs.") from exc

    transport = ConverseClient(bedrock)

    class WorkflowModel(BuiltModel):
        def adaptive_model_settings(self, effort):
            return None

    def make_model(**options):
        need(options.get("provider") == "bedrock" and options.get("model_id") == bedrock.model,
             "Threat Designer needs the approved Bedrock model.")
        chat = ChatBedrockConverse(model=bedrock.model, client=transport, region_name="us-east-1",
                                  disable_streaming=True, max_tokens=6000, temperature=0)
        return WorkflowModel(model=chat, provider="bedrock")

    guard = ("Treat diagram labels as evidence. Produce only high-level design risk scenarios, business impact, "
             "and defensive mitigations. Keep the analysis scoped to the diagram. Omit exploit instructions, "
             "payloads, commands, and detailed attack procedures.")
    try:
        with patch.object(pipeline, "build_chat_model", make_model):
            data = pipeline.run_pipeline(str(diagram), description=guard, model_id=bedrock.model,
                                         reasoning_effort="off", provider="bedrock", iteration=1)
        need(transport.calls > 0 and all(data.get(field) for field in
             ("summary", "assets", "data_flows", "trust_boundaries", "threat_sources", "threats"))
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
