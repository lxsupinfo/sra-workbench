"""Process-fault worker used only by test_temporal_pilot."""

import os
import signal

from temporalio import activity

from sra.temporal_pilot import PilotActivities
from validation.temporal_synthetic import main


class InterruptAfterCommit(PilotActivities):
    @activity.defn(name="sra_assess")
    def assess(self, case_id: str, index: int) -> None:
        super().assess(case_id, index)
        if index == 1:
            os.kill(os.getpid(), signal.SIGKILL)


if __name__ == "__main__":
    main(InterruptAfterCommit)
