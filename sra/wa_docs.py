"""Fetch public AWS review references without accepting assessment data."""

import http.client
import json
import re
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .core import SRAError, need
from .wa_review import PAGE, TOC

HOST = "docs.aws.amazon.com"
BASE = "/wellarchitected/latest/framework/"
MAX_BYTES = 900_000


def fetch(name):
    need(name == TOC or bool(PAGE.fullmatch(name)), "Invalid AWS documentation path.")
    path = name if name == TOC else name.removesuffix(".html") + ".md"
    conn = http.client.HTTPSConnection(HOST, context=ssl.create_default_context(), timeout=12)
    try:
        conn.request("GET", BASE + path, headers={"Accept": "application/json, text/plain", "User-Agent": "SRA-Workbench/1.2"})
        response = conn.getresponse()
        need(response.status == 200, "The public AWS reference is unavailable.")
        value = response.read(MAX_BYTES + 1)
        need(bool(value) and len(value) <= MAX_BYTES, "The public AWS reference exceeds the size limit.")
        return value.decode("utf-8")
    except SRAError:
        raise
    except (OSError, ValueError, http.client.HTTPException) as exc:
        raise SRAError("Unable to retrieve the public AWS reference.") from exc
    finally:
        conn.close()


class PublicDocsHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        match = re.fullmatch(r"/aws-wa/([a-z0-9._-]+)", self.path)
        if not match or self.headers.get("Content-Length") not in (None, "0") or self.headers.get("Transfer-Encoding"):
            self.send_error(400)
            return
        name = match[1]
        if name != TOC and not PAGE.fullmatch(name):
            self.send_error(404)
            return
        try:
            raw = json.dumps({"page": name, "content": fetch(name)}, ensure_ascii=False).encode("utf-8")
        except SRAError:
            self.send_error(502)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def serve():
    with ThreadingHTTPServer(("0.0.0.0", 8771), PublicDocsHandler) as server:
        server.serve_forever()
