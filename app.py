"""Start phish-triage.

python app.py              opens the web page
python app.py email.eml    prints a report instead
"""
import json
import os
import sys
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from phishtriage.lookup import look_up
from phishtriage.report import analyse

HERE = Path(__file__).resolve().parent
MAX_SIZE = 15 * 1024 * 1024
PAGES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
}
SAMPLES = {path.stem: path for path in sorted((HERE / "samples").glob("*.eml"))}


def load_config():
    return json.loads((HERE / "config.json").read_text(encoding="utf-8"))


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, body, kind="application/json"):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        # The page may only load its own files, so text from an email can never
        # run as code or contact another website.
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; "
                         "connect-src 'self'; base-uri 'none'; form-action 'none'; "
                         "frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def is_local(self):
        """Refuse other host names, which stops DNS rebinding attacks."""
        port = self.server.server_port
        return self.headers.get("Host") in (f"127.0.0.1:{port}", f"localhost:{port}")

    def do_GET(self):
        if not self.is_local():
            return self.reply(403, {"error": "Local use only."})
        if self.path in PAGES:
            name, kind = PAGES[self.path]
            return self.reply(200, (HERE / "web" / name).read_bytes(), kind)
        if self.path == "/api/samples":
            return self.reply(200, list(SAMPLES))
        # Only names from the fixed list work, so ../ cannot reach other files.
        name = self.path.removeprefix("/api/samples/")
        if name in SAMPLES:
            return self.analyse(SAMPLES[name].read_bytes())
        self.reply(404, {"error": "Not found."})

    def do_POST(self):
        # Other websites cannot send this header without permission.
        if not self.is_local() or self.headers.get("X-Phish-Triage") != "1":
            return self.reply(403, {"error": "Local use only."})
        if self.path not in ("/api/analyse", "/api/lookup"):
            return self.reply(404, {"error": "Not found."})
        try:
            size = int(self.headers.get("Content-Length", ""))
        except ValueError:
            size = 0
        if not 0 < size <= MAX_SIZE:
            self.close_connection = True
            return self.reply(413, {"error": "Choose an email file up to 15 MB."})
        body = self.rfile.read(size)
        if self.path == "/api/analyse":
            return self.analyse(body)
        try:
            wanted = json.loads(body)
            domains, hashes = list(wanted["domains"]), list(wanted["hashes"])
        except (ValueError, KeyError, TypeError):
            return self.reply(400, {"error": "That could not be looked up."})
        self.reply(200, look_up(domains, hashes))

    def analyse(self, raw):
        try:
            result = analyse(raw, load_config())
        except Exception as error:  # a broken email must not stop the app
            print(f"Could not analyse the email: {error!r}")
            return self.reply(422, {"error": "This email could not be read."})
        self.reply(200, result)

    def log_message(self, *args):
        pass


class Server(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows this setting would let two copies share one port.
    allow_reuse_address = os.name != "nt"


def start_server(port=8765):
    """127.0.0.1 means only this computer can reach the app."""
    for number in range(port, port + 10):
        try:
            return Server(("127.0.0.1", number), Handler)
        except OSError:
            continue
    sys.exit("Ports 8765 to 8774 are all in use.")


def main():
    if len(sys.argv) > 1:
        try:
            text = analyse(Path(sys.argv[1]).read_bytes(), load_config())["report"]
        except OSError as error:
            sys.exit(f"Could not read the email: {error}")
        encoding = sys.stdout.encoding or "utf-8"
        print(text.encode(encoding, "replace").decode(encoding))
        return

    server = start_server()
    url = f"http://127.0.0.1:{server.server_port}"
    print(f"phish-triage is running at {url}")
    print("Press Ctrl+C, or the red stop button in PyCharm, to stop it.", flush=True)
    webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopped.")


if __name__ == "__main__":
    main()
