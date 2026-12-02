"""Replay-safe orchestration. Activity arguments contain no project content."""

from datetime import timedelta

from temporalio import workflow
from temporalio.common import RetryPolicy
from temporalio.exceptions import ActivityError


@workflow.defn
class ReadOnlyAssessment:
    @workflow.run
    async def run(self, case_id: str) -> str:
        options = {
            "start_to_close_timeout": timedelta(seconds=12),
            "schedule_to_close_timeout": timedelta(minutes=2),
            "retry_policy": RetryPolicy(initial_interval=timedelta(seconds=1), maximum_attempts=2),
        }
        try:
            count = await workflow.execute_activity("sra_prepare", case_id, result_type=int, **options)
            for index in range(count):
                await workflow.execute_activity("sra_assess", args=[case_id, index], **options)
            return await workflow.execute_activity("sra_verify", case_id, result_type=str, **options)
        except ActivityError:
            return await workflow.execute_activity("sra_hold", case_id, result_type=str, **options)
