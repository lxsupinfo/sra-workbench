"""Optional read-only Temporal runner. All SRA evidence stays in the case database."""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import re

from temporalio import activity
from temporalio.common import WorkflowIDReusePolicy
from temporalio.exceptions import ApplicationError
from temporalio.worker import Worker

from .core import SRAError, need
from .evidence_sources import confirm_versions
from .temporal_workflow import ReadOnlyAssessment


PREPARED = "temporal-pilot:prepared"
SNAPSHOT = "temporal-pilot-v1"
FINAL_STAGES = {"ready", "review-needed"}
CASE_ID = re.compile(r"SRA-[0-9A-F]{8}")


class PilotActivities:
    def __init__(self, pipeline):
        if pipeline.parent or not pipeline.enabled:
            raise ValueError("Provide a read-only SRA pipeline with both connectors.")
        self.pipeline = pipeline
        self.store = pipeline.store

    def _step(self, case_id, handler, *args):
        try:
            need(bool(CASE_ID.fullmatch(case_id)), "Invalid assessment ID.")
            # Both workers may receive a batch if the first times out. Only one can
            # call the model for that case at a time, even across local processes.
            with self.store.execution_lock(case_id):
                job = self.store.get(case_id)["job"]
                need(not job["write_attempted"] and job["stage"] != "published", "Expected a local case.")
                return handler(case_id, job, *args)
        except SRAError:
            raise ApplicationError("SRA step needs review.", type="SraStepRejected", non_retryable=True) from None
        except Exception:
            raise ApplicationError("SRA step did not complete.", type="SraStepFailed") from None

    def _identity(self, cache):
        return [cache.identity, self.pipeline.versions, self.pipeline.controls]

    def _prepared(self, case_id, cache):
        record = self.store.checkpoint(case_id, PREPARED, SNAPSHOT)
        if record:
            need(record["identity"] == self._identity(cache), "The case inputs changed. Start a new pilot case.")
        return record

    @activity.defn(name="sra_prepare")
    def prepare(self, case_id: str) -> int:
        return self._step(case_id, self._prepare)

    def _prepare(self, case_id, job):
        cache = self.pipeline.cache_for(case_id)
        saved = self._prepared(case_id, cache)
        if saved is None:
            need(job["stage"] not in FINAL_STAGES, "The case already has a terminal result.")
            saved = {"identity": self._identity(cache), "state": self.pipeline.prepare(case_id, cache, include_tools=False),
                     "completed": cache.completed, "reused": cache.reused}
            self.store.save_checkpoint(case_id, PREPARED, SNAPSHOT, saved)
        return len(saved["state"]["batches"])

    @activity.defn(name="sra_assess")
    def assess(self, case_id: str, index: int) -> None:
        self._step(case_id, self._assess, index)

    def _assess(self, case_id, job, index):
        cache = self.pipeline.cache_for(case_id)
        prepared = self._prepared(case_id, cache)
        need(prepared is not None and 0 <= index < len(prepared["state"]["batches"]), "Unknown assessment batch.")
        slot = f"temporal-pilot:batch:{index}"
        if self.store.checkpoint(case_id, slot, SNAPSHOT) is None:
            need(job["stage"] not in FINAL_STAGES, "The case already has a terminal result.")
            state = prepared["state"]
            material = state["batches"][index][1]
            references = [row["id"] for row in material] + [row["evidence"] for row in state["profile"].values()]
            sources = {state["root_id"], *(state["windows"][ident]["page_id"] for ident in references)}
            currency = confirm_versions(self.pipeline.rovo, [page for page in state["approved"] if page["source_id"] in sources])
            if currency["unavailable"] or currency["changed"]:
                if currency["unavailable"]:
                    self.store.clear_checkpoints(case_id)
                self.pipeline.update(case_id, "review-needed", "A source changed or became unavailable before assessment.")
                raise SRAError("Refresh the project sources before starting a new pilot case.")
            result = self.pipeline.assess_batch(cache, state, index)
            need(result[3] is None, "The assessment batch needs review.")
            self.store.save_checkpoint(case_id, slot, SNAPSHOT, {
                "result": result, "completed": cache.completed, "reused": cache.reused,
            })

    @activity.defn(name="sra_verify")
    def verify(self, case_id: str) -> str:
        return self._step(case_id, self._verify)

    def _verify(self, case_id, job):
        if job["stage"] in FINAL_STAGES:
            return job["stage"]
        cache = self.pipeline.cache_for(case_id)
        prepared = self._prepared(case_id, cache)
        need(prepared is not None, "The evidence has not been collected.")
        state = prepared["state"]
        records = [self.store.checkpoint(case_id, f"temporal-pilot:batch:{index}", SNAPSHOT)
                   for index in range(len(state["batches"]))]
        need(all(records), "The assessment batches have not completed.")
        for item in [prepared, *records]:
            cache.completed += item["completed"]
            cache.reused += item["reused"]
        self.pipeline.finalize(case_id, cache, state, [item["result"] for item in records], [], allow_write=False)
        return self.store.get(case_id)["job"]["stage"]

    @activity.defn(name="sra_hold")
    def hold(self, case_id: str) -> str:
        return self._step(case_id, self._hold)

    def _hold(self, case_id, job):
        if job["stage"] in FINAL_STAGES:
            return job["stage"]
        self.pipeline.update(case_id, "review-needed", "The Temporal pilot could not complete an assessment step.")
        return "review-needed"


async def submit(client, case_id, queue):
    if not CASE_ID.fullmatch(case_id):
        raise ValueError("Invalid assessment ID.")
    return await client.start_workflow(ReadOnlyAssessment.run, case_id, id=case_id, task_queue=queue,
                                       id_reuse_policy=WorkflowIDReusePolicy.REJECT_DUPLICATE,
                                       execution_timeout=timedelta(minutes=25))


async def serve(client, queue, activities):
    with ThreadPoolExecutor(max_workers=4) as executor:
        worker = Worker(client, task_queue=queue, workflows=[ReadOnlyAssessment],
                        activities=[activities.prepare, activities.assess, activities.verify, activities.hold],
                        activity_executor=executor, max_concurrent_activities=4)
        await worker.run()
