"""Discover and label approved, versioned project sources before assessment."""

import os
import re
from collections import deque

from .core import SRAError, need, now
from .grounding import VENDOR_REFERENCE

MAX_PAGES = 18
MAX_DEPTH = 3
CHILD_LIMIT = 12
KINDS = {"document", "architecture", "policy", "configuration", "test", "change", "attestation", VENDOR_REFERENCE}
PHASES = {"current", "target", "transition", "prior"}


def space_id(page):
    return page.get("space_id") or page.get("space_key", "")


def permitted(page):
    category = page.get("classification", "").casefold().strip()
    allow = {value.strip().casefold() for value in os.environ.get("SRA_ROVO_AI_CLASSES", "").split(",") if value.strip()}
    return category not in {"restricted", "highly restricted", "secret", "top secret"} and (not allow or category in allow)


def collect_pages(rovo, root, prior, *, metadata=None, discover=True):
    project = root["source_id"]
    scope = space_id(root)
    need(bool(scope) and permitted(root), "The project page must be readable and approved for private inference.")
    metadata = {} if metadata is None else metadata
    need(isinstance(metadata, dict) and len(metadata) <= MAX_PAGES, "Configure up to eighteen evidence pages per project.")
    for ident, details in metadata.items():
        need(bool(re.fullmatch(r"[0-9]{1,30}", ident)) and isinstance(details, dict), "Invalid project evidence page mapping.")
        need(details.get("kind", "document") in KINDS and details.get("phase", "current") in PHASES,
             "Invalid evidence kind or phase in the project mapping.")
        value = details.get("environment", "")
        need(isinstance(value, str) and bool(re.fullmatch(r"[\w .-]{0,60}", value)), "Invalid environment in the project mapping.")

    if prior is not None:
        need(prior["source_id"] != project and space_id(prior) == scope and permitted(prior),
             "Use a distinct, approved prior architecture page in the project space.")
    prior_id = prior["source_id"] if prior else None
    pages, notes, cache = {}, [], {project: root}

    def with_metadata(doc, baseline=False):
        ident = doc["source_id"]
        details = metadata.get(ident, {})
        phase = "prior" if baseline else details.get("phase", "current")
        need(ident != project or phase != "prior", "The project page must describe the assessed scope.")
        return {**doc, "phase": phase, "role": "prior" if phase == "prior" else "current",
                "kind": details.get("kind", "document"), "environment": details.get("environment", "")}

    def read(ident):
        if ident not in cache:
            try:
                cache[ident] = rovo.page(ident)
            except SRAError:
                cache[ident] = None
        doc = cache[ident]
        if doc and doc.get("source_id") == ident and space_id(doc) == scope and permitted(doc):
            return doc
        return None

    def add(doc):
        ident = doc["source_id"]
        if ident != prior_id and not doc["title"].startswith("Automated SRA — "):
            pages[ident] = with_metadata(doc)

    add(root)
    limit = MAX_PAGES - bool(prior)
    for ident in metadata:
        if ident in pages or ident == prior_id:
            continue
        if len(pages) >= limit:
            notes.append("The evidence page limit was reached before all configured pages were collected.")
            break
        doc = read(ident)
        parent = doc.get("parent_id") if doc else None
        for _ in range(MAX_DEPTH):
            if parent == project:
                add(doc)
                break
            if not parent or parent == ident or not re.fullmatch(r"[0-9]{1,30}", parent):
                break
            ancestor = read(parent)
            parent = ancestor.get("parent_id") if ancestor else None
        if ident not in pages:
            notes.append(f"Configured evidence page {ident} could not be confirmed within project scope or was excluded by classification.")

    if discover:
        queue = deque([(project, 0)])
        examined = {project}
        while queue and len(pages) < limit:
            parent, depth = queue.popleft()
            try:
                ids = rovo.children(parent, limit=CHILD_LIMIT)
            except SRAError:
                notes.append(f"Related pages could not be enumerated below page {parent}.")
                continue
            if len(ids) >= CHILD_LIMIT:
                notes.append(f"Discovery reached the child limit below page {parent}. Configure important evidence pages explicitly.")
            for ident in ids:
                if ident in examined or ident == prior_id:
                    continue
                if len(pages) >= limit:
                    notes.append("Discovery reached the project evidence page limit.")
                    break
                examined.add(ident)
                doc = read(ident)
                if not doc or doc.get("parent_id") != parent:
                    notes.append("A discovered page was excluded by scope, classification or an unavailable read.")
                    continue
                if doc["title"].startswith("Automated SRA — "):
                    continue
                add(doc)
                if depth + 1 < MAX_DEPTH:
                    queue.append((ident, depth + 1))
        if queue:
            notes.append("Discovery stopped at the project evidence page limit.")
    if prior:
        pages[prior_id] = with_metadata(prior, baseline=True)

    return [{**doc, "key": f"E{index}"} for index, doc in enumerate(pages.values(), 1)], list(dict.fromkeys(notes))


def confirm_versions(rovo, pages):
    """Confirm that the authorised snapshots still match the source at decision time."""
    currency = {"checked_at": now(), "matched": 0, "changed": [], "unavailable": [], "undated": []}
    for page in pages:
        ident = page["source_id"]
        try:
            latest = rovo.page(ident)
        except SRAError:
            currency["unavailable"].append(ident)
            continue
        if latest["source_id"] != ident or space_id(latest) != space_id(page) or not permitted(latest):
            currency["unavailable"].append(ident)
        elif any(latest.get(key) != page.get(key) for key in ("source_version", "source_modified", "text", "parent_id")):
            currency["changed"].append(ident)
        else:
            currency["matched"] += 1
            if not latest.get("source_modified"):
                currency["undated"].append(ident)
    currency["checked_at"] = now()
    return currency
