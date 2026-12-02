import json
import unittest
from unittest.mock import Mock

from sra.core import SRAError
from sra.private import Endpoint, Bedrock, Rovo, require_clean


class PrivateTest(unittest.TestCase):
    def test_pinned_endpoints_reject_public_host_and_other_private_routes(self):
        for url in ("https://mcp.atlassian.com/v2/mcp", "http://169.254.169.254/foo",
                    "https://10.2.3.4/model", "http://172.30.231.10:8080/mcp?host=example.com",
                    "http://u@172.30.231.10:8080/mcp", "http://172.30.231.12:8080/mcp"):
            with self.subTest(url=url), self.assertRaises(SRAError):
                Endpoint(url, "172.30.231.10", allow_private_http=True)
        target = Endpoint("https://172.30.231.10:8443/mcp", "172.30.231.10", tls_name="rovo.bridge.corp")
        self.assertEqual("rovo.bridge.corp:8443", target.authority)

    def test_secret_data_never_reaches_model_transport(self):
        expected = {"assessments": [{"control": "AU-6", "status": "unknown"}]}
        transport = Mock(return_value={"output": {"message": {"content": [{"text": json.dumps(expected)}]}}})
        model = Bedrock(transport, "approved-model")
        controls = [{"id": "AU-6", "title": "Review audit records", "objectives": [], "suggested_evidence": ["E1"]}]
        source = {"id": "E1", "role": "current", "kind": "test", "phase": "target", "environment": "pre-production"}
        with self.assertRaises(SRAError):
            model.assess_documents(controls, [{**source, "text": "AWS_SECRET_ACCESS_KEY = example"}])
        transport.assert_not_called()
        self.assertEqual(expected, model.assess_documents(controls, [{**source, "text": "Event arrived."}]))
        payload = json.dumps(transport.call_args.kwargs["payload"])
        self.assertIn("Event arrived.", payload)

    def test_sensitive_pattern_blocks_examples(self):
        for value in ("admin@example.org", "-----BEGIN PRIVATE KEY-----", "password=hunter2",
                      "Authorization: Bearer secret", "token: abc123"):
            with self.subTest(value=value), self.assertRaises(SRAError):
                require_clean(value)


if __name__ == "__main__":
    unittest.main()
