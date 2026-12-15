"""Small signed-JSON HTTP API used between the watchdog and the controller."""
import json
import logging
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .secure_msg import VerificationError

log = logging.getLogger("http")

MAX_BODY = 64 * 1024


def post_signed(url, signer, payload, timeout=5):
    """POST a signed envelope; raises OSError (URLError/HTTPError) on failure."""
    req = urllib.request.Request(url, data=signer.wrap(payload), method="POST",
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read() or b"{}")


def serve(port, verifier, post_routes, get_routes=None):
    """Start a background HTTP server.

    post_routes: path -> fn(payload) -> dict   body must be a valid signed envelope
    get_routes:  path -> fn() -> JSON value    read-only status, unsigned
    """
    get_routes = get_routes or {}

    class Handler(BaseHTTPRequestHandler):
        def _reply(self, code, obj):
            data = json.dumps(obj, indent=2).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            fn = get_routes.get(self.path)
            if fn is None:
                return self._reply(404, {"error": "not found"})
            self._reply(200, fn())

        def do_POST(self):
            fn = post_routes.get(self.path)
            if fn is None:
                return self._reply(404, {"error": "not found"})
            length = int(self.headers.get("Content-Length", 0))
            if length > MAX_BODY:
                return self._reply(413, {"error": "body too large"})
            try:
                body = verifier.open(self.rfile.read(length))
            except VerificationError as e:
                log.warning("rejected request to %s from %s: %s", self.path, self.client_address[0], e)
                return self._reply(401, {"error": str(e)})
            try:
                self._reply(200, fn(body["payload"]) or {})
            except (KeyError, TypeError, ValueError) as e:
                self._reply(400, {"error": repr(e)})

        def log_message(self, fmt, *args):
            log.debug(fmt, *args)

    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    log.info("listening on :%d", port)
    return server
