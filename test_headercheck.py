import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

import headercheck as hc

GOOD = [
    ("Strict-Transport-Security", "max-age=31536000"),
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "camera=()"),
    ("Set-Cookie", "id=1; Secure; HttpOnly; SameSite=Lax"),
]


def titles(url, headers):
    return " | ".join(r["title"] for r in hc.analyse(url, headers))


class HeaderTests(unittest.TestCase):
    def test_good_site_has_no_findings(self):
        self.assertEqual(hc.analyse("https://example.test", GOOD), [])

    def test_missing_headers(self):
        text = titles("https://example.test", [])
        for expected in ("Strict-Transport-Security", "Content-Security-Policy", "frame", "nosniff"):
            self.assertIn(expected, text)

    def test_http_is_high(self):
        self.assertEqual(hc.analyse("http://example.test", GOOD)[0]["severity"], "high")

    def test_short_hsts(self):
        self.assertIn("under six months", titles("https://a.test", [("Strict-Transport-Security", "max-age=60")]))

    def test_nonce_makes_unsafe_inline_ignored(self):
        self.assertTrue(hc.check_csp(["script-src 'unsafe-inline'"]))
        self.assertEqual(hc.check_csp(["script-src 'nonce-abc' 'unsafe-inline'"]), [])

    def test_second_strict_policy_counts(self):
        self.assertEqual(hc.check_csp(["script-src *", "script-src 'self'"]), [])

    def test_cookie_flags_and_value_is_not_shown(self):
        text = titles("https://a.test", [("Set-Cookie", "session=topsecret")])
        self.assertIn("Cookie session has no Secure flag", text)
        self.assertNotIn("topsecret", text)

    def test_rejects_other_schemes(self):
        with self.assertRaises(ValueError):
            hc.fetch("file:///etc/passwd")

    def test_control_characters_are_removed(self):
        self.assertEqual(hc.printable("a\x1b[31m"), "a?[31m")

    def test_fetch_reads_error_page_headers(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(404)
                self.send_header("X-Test", "yes")
                self.end_headers()

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        _, status, headers = hc.fetch(f"http://127.0.0.1:{server.server_port}/")
        self.assertEqual(status, 404)
        self.assertIn(("X-Test", "yes"), headers)


if __name__ == "__main__":
    unittest.main()
