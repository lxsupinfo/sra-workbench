"""Cross-check our fixed contract subset against the independent JSON Schema validator."""

import unittest

from jsonschema import Draft202012Validator

from sra.ai_contracts import CONTRACTS, provider_schema, valid


class ContractConformance(unittest.TestCase):
    def test_schemas_and_representative_malformed_results_agree_with_jsonschema(self):
        samples = [
            {"fields": {"purpose": {"value": "A delivery feed.", "evidence": "E1", "quote": "A delivery feed."}}},
            {"fields": {"approval": {"value": "Approved"}}}, {"fields": []},
            {"assessments": [{"control": "AC-2", "status": "gap", "treatment": {"steps": ["Test."], "success": "Works."}}]},
            {"assessments": [{"control": "AC-2", "status": "unverified"}]},
            {"assessments": [{"control": "AC-2", "status": "gap", "treatment": {"steps": "Test.", "success": "Works."}}]},
            {"reviews": [{"id": "CP-10", "verdict": "supported", "phase": "target"}]},
            {"reviews": [{"id": "CP-10", "verdict": "confirmed"}]},
            {"reviews": [{"id": "CP-10", "verdict": "supported", "basis": True}]},
            {"reviews": [{"id": "CP-10", "verdict": "supported", "approval": "yes"}]},
            [],
        ]
        for name, input_schema, output_schema in CONTRACTS.values():
            for schema in (input_schema, output_schema):
                Draft202012Validator.check_schema(schema)
                validator = Draft202012Validator(schema)
                for sample in samples:
                    with self.subTest(contract=name, sample=sample):
                        self.assertEqual(validator.is_valid(sample), valid(sample, schema))

    def test_all_native_schemas_fit_bedrock_optional_field_limit(self):
        def optionals(schema):
            if schema["type"] == "array":
                return optionals(schema["items"])
            if schema["type"] != "object":
                return 0
            fields = schema["properties"]
            return len(fields) - len(schema["required"]) + sum(optionals(item) for item in fields.values())
        for name, _, response in CONTRACTS.values():
            with self.subTest(contract=name):
                shape = provider_schema(name, response)
                Draft202012Validator.check_schema(shape)
                self.assertLessEqual(optionals(shape), 12)
