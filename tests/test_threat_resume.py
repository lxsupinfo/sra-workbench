import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock

from sra.checkpoints import Checkpoints
from sra.core import SRAError, Store
from sra.threat_designer import ConverseClient


class ThreatResumeTest(unittest.TestCase):
    def test_retry_reuses_only_successful_identical_requests(self):
        with TemporaryDirectory() as directory:
            store = Store(Path(directory) / "local.db")
            history = Checkpoints(store, "one-case", ["pinned-sonnet"])
            result = {"output": {"message": {"content": [{"text": "Review complete."}]}}, "stopReason": "end_turn"}
            live = Mock(side_effect=[result, SRAError("An approved transport timed out."), result, result])
            model = Mock(model="pinned-sonnet", transport=live)

            def send(client, message):
                return client.converse(modelId=model.model, messages=[{"role": "user", "content": [{"text": message}]}])

            first = ConverseClient(model, checkpoints=history, context=["diagram-v1"])
            self.assertEqual(result, send(first, "Identify assets"))
            with self.assertRaises(SRAError):
                send(first, "Identify trust boundaries")

            resumed = ConverseClient(model, checkpoints=Checkpoints(store, "one-case", ["pinned-sonnet"]), context=["diagram-v1"])
            self.assertEqual(result, send(resumed, "Identify assets"))
            self.assertEqual(result, send(resumed, "Identify trust boundaries"))
            self.assertEqual(3, live.call_count)
            different = ConverseClient(model, checkpoints=history, context=["diagram-v2"])
            send(different, "Identify assets")
            self.assertEqual(4, live.call_count)
