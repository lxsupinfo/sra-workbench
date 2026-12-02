"""Generate many boundary cases for the evidence and persistence contracts."""

import tempfile
import unittest
from pathlib import Path

from hypothesis import given, settings, strategies as st

from sra.checkpoints import Checkpoints
from sra.core import Store
from sra.grounding import supports_observation


class EvidenceProperties(unittest.TestCase):
    @given(st.integers(min_value=1, max_value=10000), st.integers(min_value=1, max_value=10000))
    @settings(max_examples=120, database=None, derandomize=True)
    def test_an_elapsed_duration_requires_a_cited_amount(self, observed, invented):
        evidence = f"The test completed recovery in {observed} minutes."
        self.assertEqual(observed == invented, supports_observation(
            f"Recovery took {invented} minutes.", "pre-production", evidence))

    @given(st.sampled_from(["staging", "Pre-production", "test", "Sandbox", "UAT"]),
           st.integers(min_value=1, max_value=1200))
    @settings(max_examples=80, database=None, derandomize=True)
    def test_nonproduction_measurement_does_not_prove_production(self, scope, minutes):
        observation = f"Recovery took {minutes} minutes in production."
        self.assertFalse(supports_observation(observation, scope, f"Recovery took {minutes} minutes."))

    @given(st.integers(min_value=1, max_value=1000),
           st.text(alphabet="abcdefghijklmnopqrstuvwxyz", min_size=1, max_size=16))
    @settings(max_examples=45, database=None, derandomize=True, deadline=None)
    def test_persistent_checkpoint_is_reused_for_the_same_version_and_case_only(self, version, model):
        with tempfile.TemporaryDirectory() as temp:
            db = Path(temp) / "cases.sqlite"
            first = Checkpoints(Store(db), "case-one", model)
            self.assertEqual("original", first.run("slot", {"v": version}, lambda: "original"))
            restart = Checkpoints(Store(db), "case-one", model)
            self.assertEqual("original", restart.run("slot", {"v": version}, lambda: "bad replay"))
            self.assertEqual(1, restart.reused)
            self.assertEqual("revalidated", restart.run("slot", {"v": version + 1}, lambda: "revalidated"))
            other = Checkpoints(Store(db), "case-two", model)
            self.assertEqual("different case", other.run("slot", {"v": version + 1}, lambda: "different case"))
            other_model = Checkpoints(Store(db), "case-one", model + "new")
            self.assertEqual("different model", other_model.run("slot", {"v": version + 1}, lambda: "different model"))
