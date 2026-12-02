"""Versioned JSON contracts for the core assessment stages."""

from .core import need

TEXT = {"type": "string"}
PROFILE_KEYS = ("purpose", "architecture", "deployment", "actors", "data", "authentication",
                "network", "monitoring", "exclusions", "review")


def obj(properties, required=()):
    return {"type": "object", "properties": properties, "required": list(required), "additionalProperties": False}


def arr(items):
    return {"type": "array", "items": items}


def enum(*values):
    return {"type": "string", "enum": list(values)}


def text_fields(*names):
    return dict.fromkeys(names, TEXT)


PHASE = enum("current", "prior", "target", "transition")
EVIDENCE = obj({**text_fields("id", "text", "kind", "environment"), "role": enum("current", "prior"), "phase": PHASE},
               ("id", "text", "kind", "environment", "role", "phase"))
SOURCE = obj({**text_fields("quote", "context", "source", "kind", "environment"), "phase": PHASE},
             ("quote", "context", "source", "kind", "environment", "phase"))
SCOPE_VALUE = obj({**text_fields("value", "environment"), "phase": PHASE}, ("value", "phase", "environment"))
SCOPE = obj(dict.fromkeys(PROFILE_KEYS, SCOPE_VALUE))
CITED_FACT = obj(text_fields("value", "evidence", "quote"), ("value", "evidence", "quote"))
NIST = obj({"title": TEXT, "objectives": arr(TEXT)}, ("title", "objectives"))
CONTROL = obj({"id": TEXT, **NIST["properties"], "suggested_evidence": arr(TEXT)},
              ("id", "title", "objectives", "suggested_evidence"))
TREATMENT = obj({**text_fields("interim", "success", "owner_role"), "steps": arr(TEXT)}, ("steps", "success"))
PROPOSAL = obj(text_fields("decision_topic", "scenario", "impact", "fix", "verification", "preconditions", "detection"))
CLAIM = obj({**text_fields("id", "claim", "kind", "comparison", "fact_field", "expected"),
             "sources": arr(SOURCE), "requirement_source": SOURCE, "nist": NIST,
             "proposal": PROPOSAL, "treatment": TREATMENT}, ("id", "claim", "kind", "sources"))
ASSESSMENT = obj({**text_fields("control", "evidence", "quote", "observation", "expected", "requirement_evidence",
                                 "requirement_quote", "decision_topic", "scenario", "impact", "fix", "verification",
                                 "preconditions", "detection", "other_evidence", "other_quote", "change",
                                 "prior_evidence", "prior_quote"), "treatment": TREATMENT,
                  "status": enum("gap", "observed", "unknown", "conflict", "inherited", "not-applicable")},
                 ("control", "status"))
VERDICT = enum("supported", "insufficient", "contradicted")
REVIEW_ROW = obj({**text_fields("id", "environment", "request", "plan_request"), "verdict": VERDICT,
                  "basis": enum("document", "design", "configuration", "test", "policy", "attestation"),
                  "phase": PHASE, "comparison": VERDICT, "expectation": VERDICT, "treatment": VERDICT},
                 ("id", "verdict"))
WA_STATUSES = ("implemented", "partially-implemented", "not-implemented", "not-applicable", "cannot-determine")
WA_PRACTICE = obj(text_fields("id", "title", "guidance"), ("id", "title", "guidance"))
WA_TEXT = ("id", "evidence", "quote", "observation", "impact", "fix", "verification")
WA_ASSESSMENT = obj({**text_fields(*WA_TEXT), "status": enum(*WA_STATUSES)}, (*WA_TEXT, "status"))

CONTRACTS = {
    "sra-project-profile": (
        "sra_profile_v1",
        obj({"review": enum("sra-project-profile"), "fields": obj(dict.fromkeys(PROFILE_KEYS, TEXT)),
             "evidence": arr(EVIDENCE)}, ("review", "fields", "evidence")),
        obj({"fields": obj(dict.fromkeys(PROFILE_KEYS, CITED_FACT))}, ("fields",)),
    ),
    "assess-controls": (
        "sra_controls_v1",
        obj({"controls": arr(CONTROL), "evidence": arr(EVIDENCE), "scope": SCOPE}, ("controls", "evidence", "scope")),
        obj({"assessments": arr(ASSESSMENT)}, ("assessments",)),
    ),
    "sra-verify-findings": (
        "sra_review_v1",
        obj({"review": enum("sra-verify-findings"), "claims": arr(CLAIM), "deployment_scope": SCOPE},
            ("review", "claims")),
        obj({"reviews": arr(REVIEW_ROW)}, ("reviews",)),
    ),
    "aws-wa-security": (
        "sra_wa_security_v1",
        obj({"review": enum("aws-wa-security"), "practices": arr(WA_PRACTICE), "evidence": arr(EVIDENCE)},
            ("review", "practices", "evidence")),
        obj({"assessments": arr(WA_ASSESSMENT)}, ("assessments",)),
    ),
}


def contract(material):
    phase = material.get("review", "assess-controls" if "controls" in material else "")
    return CONTRACTS.get(phase)


def provider_schema(name, output):
    if name != "sra_controls_v1":
        return output
    # Bedrock limits optional properties across the whole schema. Core text fields
    # are always present for native decoding and empty when a row cannot use them.
    core_text = ("evidence", "quote", "observation", "decision_topic", "scenario", "impact",
                 "fix", "verification", "preconditions", "detection")
    row = obj(ASSESSMENT["properties"], [*ASSESSMENT["required"], *core_text])
    return obj({"assessments": arr(row)}, ("assessments",))


def valid(value, schema):
    """Enforce the small JSON Schema subset emitted by this module."""
    kind = schema["type"]
    if kind == "object":
        if not isinstance(value, dict):
            return False
        properties = schema["properties"]
        return set(schema["required"]) <= value.keys() <= properties.keys() and all(
            valid(item, properties[key]) for key, item in value.items())
    if kind == "array":
        return isinstance(value, list) and all(valid(item, schema["items"]) for item in value)
    return isinstance(value, str) and ("enum" not in schema or value in schema["enum"])


def validate_input(material, schema, encoded):
    need(len(encoded.encode()) <= 62000 and valid(material, schema), "Bedrock input did not match the assessment contract.")
    for field, limit in (("controls", 8), ("evidence", 6), ("claims", 6), ("practices", 5)):
        if field in material:
            ids = [item["id"] for item in material[field]]
            need(1 <= len(ids) <= limit and len(ids) == len(set(ids)),
                 "Bedrock input contained too many or duplicate assessment records.")
    evidence = {item["id"] for item in material.get("evidence", [])}
    for control in material.get("controls", []):
        need(set(control["suggested_evidence"]) <= evidence, "A suggested evidence ID was outside the request.")
    need(all(0 < len(item["text"]) <= 2800 for item in material.get("evidence", [])),
         "Bedrock input exceeded the allowed evidence excerpt size.")


def validate_output(result, schema, material):
    need(valid(result, schema), "Bedrock output did not match the assessment contract.")
    for key, inputs, key_field in (("assessments", "controls", "control"), ("reviews", "claims", "id"),
                                   ("assessments", "practices", "id")):
        if key in result and inputs in material:
            ids = [item[key_field] for item in result[key]]
            expected = {item["id"] for item in material[inputs]}
            need(len(ids) == len(expected) and set(ids) == expected,
                 "Bedrock output did not cover exactly the requested assessment records.")


def unique_fields(pairs):
    result = dict(pairs)
    need(len(result) == len(pairs), "Bedrock output repeated a JSON field.")
    return result
