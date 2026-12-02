import unittest
from unittest.mock import Mock

from sra.assessment import project_profile

from sra.automation import validate
from sra.grounding import source_register

QUOTE = 'The pre-production recovery test restored the ledger in 94 minutes. The approved target was 60 minutes.'


class GroundedFactsTest(unittest.TestCase):
    def setUp(self):
        self.docs = [{'id': 'E1', 'role': 'current', 'text': QUOTE, 'environment': 'pre-production', 'phase': 'target', 'kind': 'test'}]
        self.candidate = {'control': 'CP-10', 'status': 'gap', 'evidence': 'E1', 'quote': QUOTE,
                          'observation': 'The pre-production recovery test took 94 minutes, 34 minutes above target.',
                          'impact': 'Settlement recovery could run late.', 'fix': 'Identify the slowest recovery stage.',
                          'verification': 'Retain results of a representative recovery test.'}
    def test_register_retains_exact_text_and_the_declared_environment(self):
        self.assertEqual({"E1": {"role": "current", "text": QUOTE, "environment": "pre-production", "phase": "target",
                                 "kind": "test"}},
                         source_register(self.docs))

    def test_only_anchored_observations_can_pass(self):
        for updates, expected in [
            ({}, 'gap'),
            ({'quote': 'The invented report confirmed a fabricated duration.'}, 'unknown'),
            ({'observation': 'The pre-production recovery test took 49 minutes.'}, 'unknown'),
            ({'observation': 'The pre-production recovery test took 34 minutes.'}, 'unknown'),
            ({'observation': 'The recovery test took 94 minutes in production.'}, 'unknown'),
        ]:
            with self.subTest(updates=updates):
                row = {'assessments': [{**self.candidate, **updates}]}
                checked = validate(row, ['CP-10'], self.docs)
                self.assertEqual(expected, checked[0]['status'])

    def test_access_after_offboarding_does_not_establish_the_credential_mechanism(self):
        quote = "IAM-OFF-17 pre-production test: the disabled partner principal could still submit a settlement message 45 minutes after offboarding."
        evidence = [{**self.docs[0], "text": quote}]
        row = {**self.candidate, "control": "IA-5", "quote": quote,
               "observation": "The credentials remained valid for 45 minutes after offboarding."}
        result = validate({"assessments": [row]}, ["IA-5"], evidence)[0]
        self.assertEqual("unknown", result["status"])
        self.assertIn("authenticator-specific", result["verification"])

    def test_recovery_preserves_the_primary_test_fact_when_a_separate_metric_is_uncited(self):
        row = {**self.candidate, "observation": "The recovery took 94 minutes, exceeding the approved 60-minute RTO by 34 minutes. "
               "Data loss was 4 minutes against a 10-minute target."}
        result, = validate({"assessments": [row]}, ["CP-10"], self.docs)
        self.assertEqual("gap", result["status"])
        self.assertEqual("34", result["fact"]["overrun"])
        self.assertNotIn("data loss", result["observation"].lower())
        wrong = {**row, "observation": row["observation"].replace("94 minutes", "49 minutes")}
        result, = validate({"assessments": [wrong]}, ["CP-10"], self.docs)
        self.assertEqual("unknown", result["status"])

    def test_offboarding_retains_the_recorded_attempt_with_a_separate_comparison(self):
        quote = "IAM-OFF-61 staging test: the disabled partner principal could still submit a payment 27 minutes after offboarding."
        target = "Approved staging account-disablement target is 10 minutes from partner offboarding."
        evidence = [{**self.docs[0], "text": f"{target}\n{quote}", "environment": "staging"}]
        row = {**self.candidate, "control": "AC-2", "quote": quote, "requirement_evidence": "E1",
               "expected": target, "requirement_quote": target,
               "observation": "The disabled principal submitted a payment 27 minutes after offboarding in staging, "
                              "exceeding the approved 10-minute disablement target by 17 minutes."}
        result, = validate({"assessments": [row]}, ["AC-2"], evidence)
        self.assertEqual("gap", result["status"])
        self.assertEqual("27", result["fact"]["elapsed"])
        self.assertNotIn("17 minutes", result["observation"])
        wrong = {**row, "observation": row["observation"].replace("27 minutes", "29 minutes")}
        result, = validate({"assessments": [wrong]}, ["AC-2"], evidence)
        self.assertEqual("unknown", result["status"])

    def test_quotation_rebinds_to_one_contiguous_original_span(self):
        source = "The [recovery drill](https://evidence.invalid/42) restored the\n\nledger in 94 minutes."
        row = {**self.candidate, "quote": "The recovery drill restored the ledger in 94 minutes.",
               "observation": "The recovery drill took 94 minutes."}
        evidence = [{**self.docs[0], "text": source}]
        checked = validate({"assessments": [row]}, ["CP-10"], evidence)[0]
        self.assertEqual("gap", checked["status"])
        self.assertEqual(source, checked["quote"])

        for repeated, quote in ((source + "\n\n" + source, row["quote"]), (source, row["quote"].replace("94", "49"))):
            checked = validate({"assessments": [{**row, "quote": quote}]}, ["CP-10"],
                               [{**evidence[0], "text": repeated}])[0]
            self.assertEqual("unknown", checked["status"])

    def test_vendor_reference_does_not_populate_the_project_profile(self):
        doc = {**self.docs[0], "key": "E1", "source_id": "1", "source_version": "2", "kind": "vendor-reference"}
        model = Mock()
        self.assertEqual({}, project_profile(model, [doc]))
        model.request_json.assert_not_called()

    def test_optional_cleartext_cannot_be_labelled_as_a_default(self):
        source = "The service supports plaintext connections, but TLS is enabled by default."
        row = {**self.candidate, "control": "SC-8", "quote": source, "observation": "TLS is disabled by default."}
        evidence = [{**self.docs[0], "text": source, "kind": "vendor-reference"}]
        checked = validate({"assessments": [row]}, ["SC-8"], evidence)[0]
        self.assertEqual("unknown", checked["status"])

    def test_long_exact_vendor_quote_keeps_only_the_decisive_continuous_sentence(self):
        sentence = "The service communicates over plain TCP by default."
        source = "Clients connect to the service to read the operational register. " * 7 + sentence
        self.assertGreater(len(source), 380)
        row = {**self.candidate, "control": "SC-8", "quote": source}
        evidence = [{**self.docs[0], "text": source, "kind": "vendor-reference"}]
        checked = validate({"assessments": [row]}, ["SC-8"], evidence)[0]
        self.assertEqual("reference-risk", checked["status"])
        self.assertEqual(sentence, checked["quote"])
        invented = {**row, "quote": source.replace("operational register", "deployment inventory", 1)}
        checked = validate({"assessments": [invented]}, ["SC-8"], evidence)[0]
        self.assertEqual("unknown", checked["status"])

    def test_profile_keeps_the_root_and_rebinds_the_models_structured_fact(self):
        root = {"key": "E1", "source_id": "1", "source_version": "2", "role": "current",
                "text": "The project provides a private settlement gateway for partner claims."}
        docs = [root] + [
            {**root, "key": f"E{i}", "source_id": str(i),
             "text": "Evidence for architecture integration, deployment model, authenticating users and network boundaries."}
            for i in range(2, 9)
        ]
        bedrock = Mock()
        bedrock.request_json.return_value = {"purpose": {"value": root["text"], "evidence": "E1", "quote": root["text"]}}
        result = project_profile(bedrock, docs)
        sent = bedrock.request_json.call_args.args[1]["evidence"]
        self.assertEqual("E1", sent[0]["id"])
        self.assertLessEqual(len(sent), 6)
        self.assertEqual(root["text"], result["purpose"]["quote"])

    def test_expected_time_can_be_grounded_in_a_separate_same_scope_record(self):
        result = "Recovery restored a usable delivery register in 72 minutes in pre-production."
        threshold = "The approved time to restore a usable register is 45 minutes."
        current = {**self.docs[0], "text": result}
        requirement = {**current, "id": "E2", "text": threshold}
        row = {**self.candidate, "quote": result, "observation": "Restore took 72 minutes, 27 minutes over the 45-minute target.",
               "expected": "Restore within 45 minutes.", "requirement_evidence": "E2", "requirement_quote": threshold}
        for phase, expected in (("target", "gap"), ("transition", "unknown")):
            with self.subTest(phase=phase):
                approved = [current, {**requirement, "phase": phase}]
                self.assertEqual(expected, validate({"assessments": [row]}, ["CP-10"], approved)[0]["status"])

    def test_reported_absence_of_an_authenticator_test_remains_an_evidence_request(self):
        quote = "This record contains no session expiry, authenticator rotation or credential revocation test."
        evidence = [{**self.docs[0], "text": quote}]
        row = {**self.candidate, "control": "IA-5", "quote": quote,
               "observation": "The test record does not verify authenticator lifecycle controls."}
        self.assertEqual("unknown", validate({"assessments": [row]}, ["IA-5"], evidence)[0]["status"])
