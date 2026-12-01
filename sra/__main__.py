import argparse
import os
import re
import secrets
import sys
from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import views
from .automation import Pipeline, new_assessment
from .catalog import Catalog
from .core import SRAError, Store, field, need
from .diagnostics import check_connectors
from .private import Bedrock, Rovo

ROOT = Path(__file__).resolve().parents[1]
ASSET = ROOT / "static" / "app.css"
DEFAULT_DB = ROOT / "runtime" / "assessments.sqlite"


def ensure_access_code(directory):
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = directory / "access-code"
    try:
        with open(path, "x", opener=lambda name, flags: os.open(name, flags, 0o600)) as handle:
            handle.write(secrets.token_urlsafe(30) + "\n")
    except FileExistsError:
        pass
    try:
        code = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise SRAError("The local access code could not be read.") from exc
    need(bool(re.fullmatch(r"[A-Za-z0-9_-]{32,80}", code)), "Invalid local access code file.")
    return code


class Workbench:
    def __init__(self, db, *, rovo=None, bedrock=None, parent=None, tools=None):
        self.catalog = Catalog()
        self.store = Store(db)
        self.csrf = secrets.token_urlsafe(32)
        self.access_code = ensure_access_code(Path(db).parent)
        self.session = None
        self.flow = Pipeline(
            self.store, self.catalog, rovo or Rovo.configured(), bedrock or Bedrock.configured(),
            parent=os.environ.get("SRA_ROVO_WRITE_PARENT", "") if parent is None else parent,
            read_children=os.environ.get("SRA_ROVO_READ_CHILDREN", "1") == "1",
            tools=tools,
        )

    def create_project(self, data):
        nonce = field(data, "nonce", "Intake token", limit=80)
        need(bool(re.fullmatch(r"[A-Za-z0-9_-]{16,80}", nonce)), "Reload to obtain a valid intake form.")
        case = new_assessment(data)
        if self.flow.rovo:
            self.flow.rovo.page_id(case["job"]["root"])
            if case["job"]["prior"]:
                self.flow.rovo.page_id(case["job"]["prior"])
        case = self.store.create(case, request_id=nonce)
        if self.flow.enabled and case["job"]["stage"] == "new":
            try:
                self.flow.schedule(case["id"])
            except SRAError as exc:
                if self.store.get(case["id"])["job"]["stage"] == "new":
                    raise exc
        return case


class Handler(BaseHTTPRequestHandler):
    server_version = "SRAWorkbench/1"
    protocol_version = "HTTP/1.1"

    @property
    def app(self):
        return self.server.app

    def log_message(self, *args):
        pass

    def send(self, status, body="", kind="text/html; charset=utf-8", headers=()):
        raw = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        for key, value in [
            ("Content-Type", kind), ("Content-Length", str(len(raw))), ("Cache-Control", "no-store"),
            ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
            ("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"),
            *headers,
        ]:
            self.send_header(key, value)
        self.end_headers()
        if raw:
            self.wfile.write(raw)

    def redirect(self, path, headers=()):
        self.send(303, headers=[("Location", path), *headers])

    def allowed_host(self):
        port = getattr(self.server, "browser_port", self.server.server_address[1])
        return self.headers.get("Host", "") in (f"127.0.0.1:{port}", f"localhost:{port}")

    def authenticated(self):
        if not self.app.session:
            return False
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
            raw = cookie.get("sra_local_session")
            return bool(raw and secrets.compare_digest(raw.value.encode(), self.app.session.encode()))
        except CookieError:
            return False

    def overview(self, error=""):
        self.send(422 if error else 200, views.overview(self.app.store.list(), self.app.csrf, self.app.flow,
                                                         secrets.token_urlsafe(24), error, bool(error)))

    def do_GET(self):
        if not self.allowed_host():
            self.send(403, "Use the local workbench address.")
            return
        path = urlsplit(self.path).path
        if path == "/health":
            self.send(200, '{"status":"ok"}', "application/json")
        elif path == "/static/app.css":
            self.send(200, ASSET.read_bytes(), "text/css; charset=utf-8")
        elif not self.authenticated():
            self.send(200, views.login(self.app.csrf))
        elif path == "/":
            self.overview()
        else:
            match = re.fullmatch(r"/case/(SRA-[0-9A-F]{8})(/report|/evidence)?", path)
            if not match:
                self.send(404, "Page not found.")
                return
            try:
                case = self.app.store.get(match[1])
                need("job" in case, "Assessment not found.")
                if match[2]:
                    appx = match[2] == "/evidence"
                    need(bool(case["job"].get("evidence_report" if appx else "report")), "This report is not ready.")
                    self.send(200, views.report(case, self.app.csrf, evidence=appx))
                else:
                    self.send(200, views.project(case, self.app.csrf, self.app.flow))
            except SRAError as e:
                self.send(404, str(e), "text/plain; charset=utf-8")

    def do_POST(self):
        host = self.headers.get("Host", "")
        origin = self.headers.get("Origin")
        if not self.allowed_host() or origin not in (None, "null", "http://" + host):
            self.close_connection = True
            self.send(403, "Invalid request origin.")
            return
        length = self.headers.get("Content-Length", "")
        if not length.isdigit() or int(length) > 16000:
            self.close_connection = True
            self.send(413, "Invalid request size.")
            return
        try:
            params = parse_qs(self.rfile.read(int(length)).decode(), keep_blank_values=True, max_num_fields=35)
            data = {k: v[-1] for k, v in params.items()}
        except ValueError:
            self.send(400, "Invalid form.")
            return
        if not secrets.compare_digest(data.get("csrf", "").encode(), self.app.csrf.encode()):
            self.send(403, "Invalid or expired form. Reload the page.")
            return
        path = urlsplit(self.path).path
        if path == "/login":
            if not secrets.compare_digest(data.get("access_code", "").encode(), self.app.access_code.encode()):
                self.send(403, views.login(self.app.csrf, error=True))
                return
            self.app.session = secrets.token_urlsafe(32)
            self.redirect("/", [("Set-Cookie", f"sra_local_session={self.app.session}; Path=/; HttpOnly; SameSite=Strict; Max-Age=14400")])
            return
        if not self.authenticated():
            self.send(403, views.login(self.app.csrf))
        elif path == "/logout":
            self.app.session = None
            self.redirect("/", [("Set-Cookie", "sra_local_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")])
        elif path == "/new":
            try:
                case = self.app.create_project(data)
                self.redirect(f"/case/{case['id']}")
            except SRAError as exc:
                self.overview(str(exc))
        else:
            match = re.fullmatch(r"/case/(SRA-[0-9A-F]{8})/run", path)
            if not match:
                self.send(404, "Page not found.")
                return
            try:
                case = self.app.store.get(match[1])
                need("job" in case, "Assessment not found.")
                self.app.flow.schedule(match[1])
                self.redirect(f"/case/{match[1]}")
            except SRAError as exc:
                self.overview(str(exc))


def serve(db, port, browser_port, container=False):
    if container:
        table = Path("/proc/net/route").read_text().splitlines()[1:]
        need(not any(row.split()[1] == "00000000" for row in table if len(row.split()) >= 2),
             "Refusing to start: this container has an external IPv4 default route.")
        ipv6 = Path("/proc/net/if_inet6")
        need(not ipv6.exists() or all(line.split()[-1] == "lo" for line in ipv6.read_text().splitlines()),
             "Refusing to start: IPv6 is enabled on the private bridge.")
    app = Workbench(db)
    address = "0.0.0.0" if container else "127.0.0.1"
    with ThreadingHTTPServer((address, port), Handler) as server:
        server.app = app
        server.browser_port = browser_port or server.server_address[1]
        print(f"SRA Workbench · http://127.0.0.1:{server.browser_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


def main():
    parser = argparse.ArgumentParser(description="Isolated personal SRA workbench")
    parser.add_argument("--db", type=Path, default=Path(os.environ.get("SRA_DB", DEFAULT_DB)))
    commands = parser.add_subparsers(dest="command", required=True)
    web = commands.add_parser("serve")
    web.add_argument("--port", type=int, default=8765)
    web.add_argument("--browser-port", type=int, default=0)
    web.add_argument("--container", action="store_true")
    commands.add_parser("access-code")
    commands.add_parser("aws-docs", help="Serve public AWS framework documents to the isolated workbench.")
    doctor = commands.add_parser("doctor", help="Check configured private SRA connectors without writing a page.")
    doctor.add_argument("--project-page", required=True, help="A page ID or canonical URL in an approved space.")
    args = parser.parse_args()
    try:
        if args.command == "access-code":
            print(ensure_access_code(args.db.parent))
        elif args.command == "aws-docs":
            from .wa_docs import serve as serve_public_docs
            serve_public_docs()
        elif args.command == "doctor":
            rows = check_connectors(Rovo.configured(), Bedrock.configured(), args.project_page,
                                    parent=os.environ.get("SRA_ROVO_WRITE_PARENT", ""))
            for row in rows:
                print(f"{row['result']:4} {row['name']} — {row['detail']}")
            return int(any(row["result"] == "FAIL" for row in rows))
        else:
            serve(args.db, args.port, args.browser_port, args.container)
    except SRAError as exc:
        print(f"SRA Workbench: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
