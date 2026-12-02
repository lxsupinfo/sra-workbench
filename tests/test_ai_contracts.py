import json
import unittest
from unittest.mock import Mock

from sra.ai_contracts import CONTRACTS, PROFILE_KEYS
from sra.assessment import PROFILE_FIELDS
from sra.core import SRAError
from sra.private import Bedrock


MATERIAL = {
    "review": "sra-verify-findings",
    "claims": [{"id": "AC-2", "claim": "Offboarding left submission access.", "kind": "gap", "sources": []}],
}


def message(value):
    return {"stopReason": "end_turn", "output": {"message": {"content": [{"text": value}]}}}


class ContractTest(unittest.TestCase):
    def test_native_output_schema_is_sent_and_the_result_is_validated_locally(self):
        transport = Mock(return_value=message(json.dumps({"reviews": [{"id": "AC-2", "verdict": "insufficient"}]})))
        model = Bedrock(transport, "test-model", structured_output=True)
        result = model.request_json("Verify only the scoped claim.", MATERIAL, 800)
        sent = transport.call_args.kwargs["payload"]
        schema = sent["outputConfig"]["textFormat"]["structure"]["jsonSchema"]
        self.assertEqual("sra_review_v1", schema["name"])
        self.assertEqual(CONTRACTS["sra-verify-findings"][2], json.loads(schema["schema"]))
        self.assertEqual(MATERIAL, json.loads(sent["messages"][0]["content"][0]["text"]))
        self.assertEqual("insufficient", result["reviews"][0]["verdict"])
        self.assertEqual(set(PROFILE_KEYS), PROFILE_FIELDS.keys())

    def test_unrecognised_input_field_is_refused_before_the_provider_call(self):
        transport = Mock()
        model = Bedrock(transport, "test-model")
        with self.assertRaises(SRAError):
            model.request_json("review", {**MATERIAL, "extra_document": "unexpected"}, 100)
        transport.assert_not_called()

    def test_duplicate_claim_is_refused_before_the_provider_call(self):
        transport = Mock()
        model = Bedrock(transport, "test-model")
        with self.assertRaises(SRAError):
            model.request_json("review", {**MATERIAL, "claims": MATERIAL["claims"] * 2}, 100)
        transport.assert_not_called()

    def test_unknown_enums_fields_duplicate_records_and_duplicate_json_keys_fail_closed(self):
        responses = [
            '{"reviews":[{"id":"AC-2","verdict":"probably"}]}',
            '{"reviews":[{"id":"AC-2","verdict":"supported","reasoning":"ignored?"}]}',
            '{"reviews":[{"id":"AC-3","verdict":"supported"}]}',
            '{"reviews":[{"id":"AC-2","verdict":"supported"},{"id":"AC-2","verdict":"insufficient"}]}',
            '{"reviews":[{"id":"AC-2","verdict":"insufficient","verdict":"supported"}]}',
            '{"reviews":[]}',
        ]
        for value in responses:
            with self.subTest(value=value), self.assertRaises(SRAError):
                Bedrock(Mock(return_value=message(value)), "test-model").request_json("review", MATERIAL, 100)
