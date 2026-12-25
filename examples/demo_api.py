"""Synthetic local service for APISentinel's authorization contract tests."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class DemoHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            status = 200
        elif self.path in {"/accounts/1", "/accounts/2"}:
            identity = {"Bearer demo-alice": "/accounts/1",
                        "Bearer demo-bob": "/accounts/2"}.get(self.headers.get("Authorization"))
            status = 401 if identity is None else (200 if identity == self.path else 403)
        elif self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "https://example.invalid")
            self.end_headers()
            return
        else:
            status = 404
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_HEAD = do_GET

    def log_message(self, format, *args):
        # No requests or credentials emitted to the console.
        pass


def main():
    with ThreadingHTTPServer(("127.0.0.1", 8765), DemoHandler) as server:
        print("Demo API listening on http://127.0.0.1:8765", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
