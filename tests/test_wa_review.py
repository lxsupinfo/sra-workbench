import json
import http.client
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from sra.checkpoints import Checkpoints
from sra.core import SRAError, Store
from sra.private import Bedrock
from sra.wa_review import TOC, run
from sra.wa_docs import PublicDocsHandler


TOC_SAMPLE = {"contents": [{"title": "Cloud Workloads", "contents": [{"title": "Security", "contents": [
    {"title": "Detection", "href": "security-detection.html", "contents": [
        {"title": "SEC04-BP01 Record workload activity", "href": "security-evidence-a.html"},
        {"title": "SEC04-BP02 Alert on control failures", "href": "security-evidence-b.html"}]},
]}, {"title": "Reliability", "contents": [{"title": "REL01-BP01 Use limits", "href": "other.html"}]}]}]}
QUOTE = "A recovery role change was logged but the alert did not fire."


class WellArchitectedTest(unittest.TestCase):
    def test_targeted_review_only_fetches_and_scores_declared_practices(self):
        read = Mock(side_effect=lambda key: {
            TOC: json.dumps(TOC_SAMPLE),
            "security-evidence-b.html": "# SEC04-BP02 Alert on control failures\n\nMonitor failing controls.",
        }[key])
        model = Mock()
        model.request_json.return_value = {"assessments": [{"id": "SEC04-BP02", "status": "cannot-determine"}]}
        pages = [{"key": "E1", "source_id": "42", "source_version": "3", "role": "current", "text": QUOTE}]
        result = run(model, read, pages, practice_ids=["SEC04-BP02"])
        self.assertEqual("native-run", result["state"])
        self.assertEqual(["SEC04-BP02"], [row["id"] for row in result["ledger"]])
        self.assertIn("1 of 2 published", result["detail"])
        self.assertEqual(2, read.call_count)
        self.assertEqual(1, model.request_json.call_count)

    def test_long_literal_citation_preserves_one_independent_failed_alert(self):
        model = Mock()
        failure = "Test OPS-218 produced a rejected manifest event in staging, but the dispatch operations queue received no notification."
        conflict = ("OPS-219 signed staging rehearsal note: the dispatcher on call received the queue-depth incident alert.\n"
                    "OPS-219 signed staging incident export: the dispatcher on call received no queue-depth incident alert.\n"
                    "Both queue-depth records describe the same staging rehearsal. They have not been reconciled.")
        quote = f"{failure}\n{conflict}"
        inventory = {"contents": [{"title": "SEC04-BP02 Alert on control failures", "href": "alert-review.html"}]}
        files = {TOC: json.dumps(inventory),
                 "alert-review.html": "# SEC04-BP02 Alert on control failures\n\nSend failed control notifications."}
        model.request_json.return_value = {"assessments": [{
            "id": "SEC04-BP02", "status": "partially-implemented", "evidence": "E1", "quote": quote,
            "observation": "OPS-219 conflicts and OPS-218 failed.",
            "impact": "Both alert paths require investigation.", "fix": "Reconcile both alerts.",
            "verification": "Re-run both alerts."
        }]}
        pages = [{"key": "E1", "source_id": "42", "source_version": "3", "role": "current", "text": quote}]
        output = run(model, files.__getitem__, pages)
        self.assertEqual("partially-implemented", output["ledger"][0]["status"])
        self.assertEqual(failure, output["findings"][0]["evidence"]["quote"])
        self.assertNotIn("OPS-219", str(output["findings"]))

        pages[0]["text"] += "\nOPS-218 final staging record: the operations queue received the notification."
        disputed = run(model, files.__getitem__, pages)
        self.assertEqual("cannot-determine", disputed["ledger"][0]["status"])
        self.assertFalse(disputed["findings"])

    def test_native_well_architected_schema_keeps_source_field_names_exact(self):
        inventory = {"contents": [{"title": "SEC04-BP02 Alert on control failures", "href": "alert-review.html"}]}
        files = {TOC: json.dumps(inventory),
                 "alert-review.html": "# SEC04-BP02 Alert on control failures\n\nSend failed control notifications."}
        pages = [{"key": "E1", "source_id": "42", "source_version": "3", "role": "current", "text": QUOTE}]
        row = {"id": "SEC04-BP02", "status": "partially-implemented", "evidence": "E1", "quote": QUOTE,
               "observation": "The recovery role change test did not generate an alert.",
               "impact": "An unexpected recovery role change can escape review.",
               "fix": "Add a recovery role-change detection rule.",
               "verification": "Replay the test and confirm receipt."}
        sent = []

        def review(result):
            def transport(*, path, payload):
                sent.append(payload)
                text = json.dumps({"assessments": [result]})
                return {"stopReason": "end_turn", "output": {"message": {"content": [{"text": text}]}}}

            return run(Bedrock(transport, "test-model", structured_output=True), files.__getitem__, pages)

        good = review(row)
        output_schema = sent[0].get("outputConfig", {}).get("textFormat", {}).get("structure", {}).get("jsonSchema", {})
        self.assertEqual("sra_wa_security_v1", output_schema.get("name"))
        self.assertEqual("partially-implemented", good["ledger"][0]["status"])
        self.assertEqual(QUOTE, good["findings"][0]["evidence"]["quote"])

        invalid = {key: value for key, value in row.items() if key not in {"evidence", "impact"}}
        invalid.update(evidence_id="E1", business_impact=row["impact"])
        failed = review(invalid)
        self.assertEqual("assessment-unavailable", failed["ledger"][0]["status"])
        self.assertEqual([], failed["findings"])

    def test_document_revision_only_reexecutes_the_well_architected_batch_that_used_it(self):
        names = ["linseed", "marigold", "pinecone", "pumice", "saffron", "samphire", "sassafras", "sundew", "tamarind", "turmeric"]
        inventory = [{"title":f"SEC01-BP{index:02} {name}", "href":f"{name}.html"}
                     for index, name in enumerate(names, 1)]
        sources = [dict(key=f"E{index}", source_id=str(index), source_version="1", role="current", text=f"Recorded {name} data.")
                   for index, name in enumerate(names, 1)]
        corpus = {TOC:json.dumps({"contents":inventory}),
                  **{item["href"]: f"# {item['title']}\n\n{name} review."
                     for name, item in zip(names, inventory)}}
        model = Mock()
        model.request_json.side_effect = lambda _, material, __: {"assessments": [
            {"id":item["id"], "status":"cannot-determine"} for item in material["practices"]]}
        with TemporaryDirectory() as directory:
            store = Store(Path(directory)/"sra.sqlite")
            def refresh():
                return run(model, corpus.__getitem__, sources, cache=Checkpoints(store, "case-a", ["model"]), cache_version="code-v1")
            self.assertEqual("native-run", refresh()["state"])
            first_packets = [call.args[1] for call in model.request_json.call_args_list]
            self.assertEqual(2, len(first_packets))
            self.assertNotIn("E10", {row["id"] for row in first_packets[0]["evidence"]})
            self.assertIn("E10", {row["id"] for row in first_packets[1]["evidence"]})
            sources[-1]["source_version"] = "2"
            self.assertEqual(1, refresh()["reused_batches"])
            self.assertEqual(3, model.request_json.call_count)
            self.assertEqual(first_packets[1]["practices"], model.request_json.call_args.args[1]["practices"])
    def test_live_batches_reuse_exact_project_and_public_evidence_versions(self):
        files = {TOC: json.dumps(TOC_SAMPLE),
                 "security-evidence-a.html": "# SEC04-BP01 Record workload activity\n\nRecord evidence for investigations.",
                 "security-evidence-b.html": "# SEC04-BP02 Alert on control failures\n\nSend failed control notifications."}
        model = Mock()
        model.request_json.side_effect = lambda _, material, __: {"assessments": [
            {"id":item["id"], "status":"cannot-determine"} for item in material["practices"]]}
        current = {"key":"E1","source_id":"42","source_version":"3","role":"current","text":QUOTE}
        prior = {"key":"E2","source_id":"9","source_version":"1","role":"prior","text":"Old baseline"}
        with TemporaryDirectory() as directory:
            store = Store(Path(directory)/"sra.sqlite")
            def scan(*pages):
                return run(model, files.__getitem__, pages, cache=Checkpoints(store, "case-a", ["model"]), cache_version="code-v1")
            self.assertEqual(0, scan(current, prior)["reused_batches"])
            self.assertEqual(1, scan(current, dict(prior, source_version="2"))["reused_batches"])
            self.assertEqual(1, model.request_json.call_count)
            current["source_version"] = "4"
            self.assertEqual(0, scan(current, prior)["reused_batches"])
            files["security-evidence-a.html"] += "\nNew revision of the official guidance."
            self.assertEqual(0, scan(current, prior)["reused_batches"])
            self.assertEqual(3, model.request_json.call_count)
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
