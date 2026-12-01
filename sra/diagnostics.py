"""Probe the approved bridges without creating a Confluence page."""

from .core import SRAError, need

PROBE = {"probe": "sra-connection-check"}


def check_connectors(rovo, bedrock, project, parent=""):
    checks = []
    root = None

    def probe(key, func):
        try:
            value = func()
        except SRAError as exc:
            checks.append({"name": key, "result": "FAIL", "detail": str(exc)})
            return None
        checks.append({"name": key, "result": "PASS", "detail": value})
        return value

    def read_page():
        nonlocal root
        need(rovo is not None, "The approved private Rovo connector is missing.")
        root = rovo.page(project)
        return "Read a versioned project page inside the approved scope."

    def probe_model():
        need(bedrock is not None, "The approved private Bedrock connector is missing.")
        response = bedrock.request_json('Reply with exactly this JSON object: {"check":"ok"}.', PROBE, 128)
        need(isinstance(response, dict) and response.get("check") == "ok",
             "The Bedrock model did not return the expected JSON probe.")
        return "The configured model returned valid JSON for a synthetic probe."

    probe("ROVO_READ", read_page)
    probe("BEDROCK_CONVERSE", probe_model)

    if parent:
        def check_write():
            need(root is not None, "Resolve the Rovo project read first.")
            dest = root if parent == "project" else rovo.page(parent)
            need(bool(root.get("space_id")) and root["space_id"] == dest.get("space_id") and
                 (dest["source_id"] == root["source_id"] or dest.get("parent_id") == root["source_id"]),
                 "The write-back parent is outside the approved project page and space.")
            need(rovo.write_capability(),
                 "The Rovo bridge does not expose a private create tool with a fixed parent.")
            rovo.find_report("SRA workbench connection check", "Synthetic connection check", dest)
            return "Destination, search and private-create tool found. No page was written. Run a test SRA to verify write permission."
        probe("ROVO_WRITE_SETUP", check_write)
    else:
        checks.append({"name": "ROVO_WRITE_SETUP", "result": "SKIP", "detail": "No write-back parent is configured."})
    return checks
