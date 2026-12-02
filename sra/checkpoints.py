"""Persist completed work for a case and reuse it only for identical inputs."""

import hashlib
import json
from pathlib import Path

SCHEMA = "evidence-first-v1"


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def implementation_version(*files, contract=""):
    return digest([contract, [(name, Path(__file__).with_name(name).read_text(encoding="utf-8")) for name in files]])


class Checkpoints:
    def __init__(self, store, case_id, identity):
        self.store, self.case_id, self.identity = store, case_id, identity
        self.reused = 0
        self.completed = 0

    def run(self, slot, context, execute, *, reusable=lambda value: True):
        stamp = digest([SCHEMA, self.identity, context])
        found = self.store.checkpoint(self.case_id, slot, stamp)
        if found is not None:
            self.reused += 1
            return found
        result = execute()
        if reusable(result):
            self.store.save_checkpoint(self.case_id, slot, stamp, result)
            self.completed += 1
        return result
