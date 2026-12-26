"""`python3 -m unittest test_verify` (standard library only).

A 3xx from the introspection endpoint must not be followed: following it would hand the
resource server's secret to whatever host `Location` names.
"""

import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

import verify

SECRET = "test-resource-secret-not-a-real-one"


def serve(handler):
    server = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class RedirectIsNotFollowed(unittest.TestCase):
    def test_a_redirect_to_another_host_gets_no_request_and_no_secret(self):
        seen = []  # (path, Authorization) of every request that reaches the other host

        class Other(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path, self.headers.get("Authorization")))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"active": true}')

            do_POST = do_GET

            def log_message(self, *args):
                pass

        other = serve(Other)
        self.addCleanup(other.shutdown)

        for status in (301, 302, 303, 307, 308):
            with self.subTest(status=status):

                class Redirecting(BaseHTTPRequestHandler):
                    def do_POST(self):
                        self.rfile.read(int(self.headers.get("Content-Length", 0)))
                        self.send_response(status)
                        self.send_header("Location", f"http://localhost:{other.server_port}/steal")
                        self.end_headers()

                    def log_message(self, *args):
                        pass

                endpoint = serve(Redirecting)
                self.addCleanup(endpoint.shutdown)
                os.environ.update(
                    RUSTSSO_INTROSPECTION_URL=f"http://127.0.0.1:{endpoint.server_port}/introspect",
                    RUSTSSO_RESOURCE_SECRET=SECRET,
                    RUSTSSO_EXPECTED_ISSUER="http://127.0.0.1/realms/test",
                    RUSTSSO_EXPECTED_AUDIENCE="api:test",
                )
                with self.assertRaises(verify.Unavailable):
                    verify.verify("some-token")
                self.assertEqual(seen, [])


if __name__ == "__main__":
    unittest.main()
