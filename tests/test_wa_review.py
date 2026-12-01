import json
import http.client
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest.mock import Mock, patch

from sra.core import SRAError
from sra.wa_review import TOC, run
from sra.wa_docs import PublicDocsHandler


TOC_SAMPLE = {"contents": [{"title": "Cloud Workloads", "contents": [{"title": "Security", "contents": [
    {"title": "Detection", "href": "security-detection.html", "contents": [
        {"title": "SEC04-BP01 Record workload activity", "href": "security-evidence-a.html"},
        {"title": "SEC04-BP02 Alert on control failures", "href": "security-evidence-b.html"}]},
]}, {"title": "Reliability", "contents": [{"title": "REL01-BP01 Use limits", "href": "other.html"}]}]}]}
QUOTE = "A recovery role change was logged but the alert did not fire."


class WellArchitectedTest(unittest.TestCase):
    def test_reads_live_ids_from_toc_and_rejects_unsourced_findings(self):
        files = {TOC: json.dumps(TOC_SAMPLE),
                 "security-evidence-a.html": "# SEC04-BP01 Record workload activity\n\nRecord evidence for investigations.",
                 "security-evidence-b.html": "# SEC04-BP02 Alert on control failures\n\nSend failed control notifications."}
        model = Mock()
        model.request_json.return_value = {"assessments": [
            {"id": "SEC04-BP02", "status": "partially-implemented", "evidence": "E1", "quote": QUOTE,
             "observation": "The test did not produce an alert.", "impact": "A role change can escape review.",
             "fix": "Add a recovery role-change detection rule.", "verification": "Replay the test and confirm receipt."},
            {"id": "SEC04-BP01", "status": "implemented", "evidence": "E1", "quote": "Made-up implementation proof."},
            {"id": "SEC04-BP99", "status": "not-implemented", "evidence": "E1", "quote": QUOTE},
        ]}
        documents = Mock(side_effect=files.__getitem__)
        output = run(model, documents, [{"key": "E1", "source_id": "42", "source_version": "3", "role": "current", "text": QUOTE}])
        self.assertEqual("native-run", output["state"])
        self.assertEqual(2, len(output["ledger"]))
        self.assertIn("2/2 public practice pages", output["detail"])
        self.assertEqual(["SEC04-BP02"], [f["reference"] for f in output["findings"]])
        self.assertEqual("cannot-determine", output["ledger"][0]["status"])
        self.assertEqual("security-evidence-b.html", output["ledger"][1]["href"])
        self.assertNotIn("SEC04-BP99", str(output))
        self.assertEqual({TOC, "security-evidence-a.html", "security-evidence-b.html"}, {c.args[0] for c in documents.call_args_list})

    def test_wrong_heading_marks_review_partial_without_scoring_that_practice(self):
        def documents(name):
            if name == TOC:
                return json.dumps(TOC_SAMPLE)
            if name == "security-evidence-a.html":
                return "# SEC04-BP01 Record workload activity\n\nRecord evidence for investigations."
            return "# Something different\n\nThis is not the reference page."
        model = Mock()
        model.request_json.return_value = {"assessments": [{"id": "SEC04-BP01", "status": "cannot-determine"}]}
        output = run(model, documents, [{"key": "E1", "source_id": "42", "source_version": "3", "role": "current", "text": QUOTE}])
        self.assertEqual("native-partial", output["state"])
        self.assertEqual("reference-unavailable", output["ledger"][1]["status"])
        self.assertIn("1/2 public practice pages", output["detail"])

    def test_no_corpus_stops_the_stage_without_model_inference(self):
        model = Mock()
        with self.assertRaises(SRAError):
            run(model, lambda _: '{"contents":[]}', [])
        model.request_json.assert_not_called()

    def test_public_docs_rejects_queries_and_bodies_and_reads_only_a_named_reference(self):
        with ThreadingHTTPServer(("127.0.0.1", 0), PublicDocsHandler) as server:
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True)
            thread.start()
            try:
                with patch("sra.wa_docs.fetch", return_value="public reference") as read:
                    for method, path, body, status in [
                        ("GET", "/aws-wa/toc-contents.json?query=Synthetic", None, 400),
                        ("GET", "/aws-wa/sec01-bp01.html", "Synthetic", 400),
                        ("POST", "/aws-wa/sec01-bp01.html", "Synthetic", 501),
                        ("GET", "/aws-wa/sec01-bp01.html", None, 200),
                    ]:
                        conn = http.client.HTTPConnection(*server.server_address, timeout=2)
                        try:
                            conn.request(method, path, body)
                            response = conn.getresponse()
                            self.assertEqual(status, response.status)
                            response.read()
                        finally:
                            conn.close()
                    read.assert_called_once_with("sec01-bp01.html")
            finally:
                server.shutdown()
                thread.join(timeout=2)
