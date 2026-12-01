import gzip
import hashlib
import json
import re
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "data"


def control_id(value):
    return value.strip().upper().replace("(", ".").replace(")", "")


def prose(part):
    items = []
    if part.get("prose"):
        items.append(part["prose"])
    for child in part.get("parts", []):
        items.extend(prose(child))
    return items


class Catalog:
    def __init__(self):
        self.source = json.loads((DATA / "source.json").read_bytes())
        raw = self.read("catalog.json", compressed=True)["catalog"]
        self.version = raw["metadata"]["version"]
        if self.version != self.source["revision"]:
            raise RuntimeError("Unexpected NIST catalog revision")
        self.controls = {}
        for group in raw["groups"]:
            self.add_controls(group["controls"], group["title"])
        self.profiles = {}
        for name in ("LOW", "MODERATE", "HIGH", "PRIVACY"):
            profile = self.read(f"{name}.json")["profile"]
            self.profiles[name] = {
                control_id(item)
                for selection in profile["imports"]
                for clause in selection["include-controls"]
                for item in clause["with-ids"]
            }
            if not self.profiles[name] <= self.controls.keys():
                raise RuntimeError(f"NIST reference profile {name} contains missing control IDs")

    def read(self, name, compressed=False):
        raw = (DATA / (name + ".gz" if compressed else name)).read_bytes()
        if compressed:
            raw = gzip.decompress(raw)
        if hashlib.sha256(raw).hexdigest() != self.source["sha256"][name]:
            raise RuntimeError(f"Integrity check failed for {name}")
        return json.loads(raw)

    def add_controls(self, controls, family):
        for item in controls:
            key = control_id(item["id"])
            parts = item.get("parts", [])
            self.controls[key] = {
                "id": key, "family": family, "title": item["title"],
                "statement": [line for p in parts if p["name"] == "statement" for line in prose(p)],
                "objectives": [line for p in parts if p["name"] == "assessment-objective" for line in prose(p)],
                "methods": [
                    {"method": next((x["value"] for x in p.get("props", []) if x["name"] == "method"), ""),
                     "objects": prose(p)}
                    for p in parts if p["name"] == "assessment-method"
                ],
                "parameters": item.get("params", []),
                "withdrawn": any(x["name"] == "status" and x["value"] == "withdrawn"
                                 for x in item.get("props", [])),
            }
            self.add_controls(item.get("controls", []), family)

    def search(self, query, profile="", limit=50):
        terms = re.findall(r"[\w.()-]+", query.casefold())[:12]
        items = (item for key, item in self.controls.items()
                 if not profile or key in self.profiles.get(profile, set()))
        matches = [x for x in items if all(t in f'{x["id"]} {x["title"]} {x["family"]}'.casefold()
                                            or control_id(t) == x["id"] for t in terms)]
        normalized = control_id(query)
        matches.sort(key=lambda x: (x["id"] != normalized, x["withdrawn"]))
        return matches[:limit]
