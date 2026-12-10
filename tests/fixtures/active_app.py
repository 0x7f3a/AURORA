"""A deliberately weak app for the identity and form-replay tests.

Every flaw is intentional: ``/account`` returns the same document to two
different sessions, the ``/feedback`` form carries an anti-CSRF token that the
server never validates, and ``/greet`` evaluates template arithmetic in its
parameter. The web server is real, so the tests assert on what was actually
sent and received over a socket.
"""

from __future__ import annotations

import threading
from html import escape as html_escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

__all__ = ["ActiveApp"]

_INDEX = """<!doctype html>
<html><head><title>Active lab</title></head>
<body>
<p><a href="/account">account</a></p>
<p><a href="/greet?name=hello">greet</a></p>
<p><a href="/invoice?id=1">invoice</a></p>
<p><a href="/basket/1">basket</a></p>
<p><a href="/search?q=apple">search</a></p>
<form action="/feedback" method="post">
  <input type="hidden" name="csrf_token" value="lab-token-7f3a">
  <input type="text" name="message">
  <button type="submit">Send</button>
</form>
<form action="/feedback-checked" method="post">
  <input type="hidden" name="csrf_token" value="lab-token-7f3a">
  <input type="text" name="message">
  <button type="submit">Send</button>
</form>
</body></html>
"""


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib API
        pass

    def do_GET(self) -> None:  # noqa: N802 - stdlib API
        parsed = urlsplit(self.path)
        query = parse_qs(parsed.query, keep_blank_values=True)

        if parsed.path == "/":
            self._send(200, _INDEX, content_type="text/html; charset=utf-8")
        elif parsed.path == "/account":
            cookie = self.headers.get("Cookie", "")
            if "sessionid=alice" in cookie or "sessionid=bob" in cookie:
                # The same document for two different accounts: the app does
                # not authorize the object against the requesting session.
                self._send(
                    200,
                    "<html><body>account private page</body></html>",
                    content_type="text/html; charset=utf-8",
                )
            else:
                self._send(401, b"sign in required", content_type="text/plain")
        elif parsed.path == "/invoice":
            # Records addressed by a counter, with no session and no owner check.
            records = {
                "1": ("Invoice 1", "alice", "12.00"),
                "2": ("Invoice 2", "bob", "40.00"),
            }
            record = records.get(query.get("id", [""])[0])
            if record is None:
                self._send(404, b"invoice not found")
            else:
                title, owner, amount = record
                self._send(
                    200,
                    f"<html><body><h1>{title}</h1>"
                    f"<p>owner: {owner}</p><p>amount: {amount}</p>"
                    "<p>status: open</p></body></html>",
                    content_type="text/html; charset=utf-8",
                )
        elif parsed.path.startswith("/basket/"):
            ident = parsed.path.rsplit("/", 1)[-1]
            if ident == "1":
                self._send(
                    200,
                    "<html><body><h1>Basket 1</h1><p>item: apple juice</p>"
                    "<p>item: banana juice</p></body></html>",
                    content_type="text/html; charset=utf-8",
                )
            elif ident == "2":
                self._send(
                    200,
                    "<html><body><h1>Basket 2</h1><p>item: carrot juice</p>"
                    "<p>item: fruit press</p></body></html>",
                    content_type="text/html; charset=utf-8",
                )
            else:
                self._send(404, b"basket not found")
        elif parsed.path == "/search":
            # Stand-in for a value pasted into a query: the quote closes the
            # string literal, so a tautology returns the ordinary result and a
            # contradiction returns none. No database error is printed.
            value = query.get("q", [""])[0]
            term = value
            strength = "results"
            if "'" in value:
                term, _, suffix = value.partition("'")
                suffix = suffix.strip().upper()
                if suffix in ("AND '1'='1", "OR '1'='1", "AND 1=1", "OR 1=1"):
                    strength = "results"
                else:
                    strength = "none"
            if strength == "none":
                self._send(
                    200,
                    "<html><body><h1>Search</h1><p>No results.</p>"
                    "<p>Check the term and try again.</p></body></html>",
                    content_type="text/html; charset=utf-8",
                )
            else:
                self._send(
                    200,
                    f"<html><body><h1>Search</h1>"
                    f"<p>Results for {html_escape(term)}: 3 items found.</p>"
                    "<p>Apple Juice (1000ml), Banana Juice (1000ml), "
                    "Carrot Juice (1000ml)</p></body></html>",
                    content_type="text/html; charset=utf-8",
                )
        elif parsed.path == "/greet":
            value = query.get("name", [""])[0]
            # Stand-in for a template engine that evaluates its own syntax.
            evaluated = (
                value.replace("{{7*7}}", "49")
                .replace("${7*7}", "49")
                .replace("<%=7*7%>", "49")
            )
            self._send(
                200,
                f"<html><body><p>Hello {evaluated}</p></body></html>",
                content_type="text/html; charset=utf-8",
            )
        else:
            self._send(404, b"not found")

    def do_POST(self) -> None:  # noqa: N802 - stdlib API
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length)
        route = urlsplit(self.path).path
        if route == "/feedback":
            # The token is accepted whether or not it is present.
            self._send(
                200,
                b"<html><body>feedback saved</body></html>",
                content_type="text/html; charset=utf-8",
            )
        elif route == "/feedback-checked":
            if b"csrf_token=lab-token-7f3a" in body:
                self._send(
                    200,
                    b"<html><body>feedback saved</body></html>",
                    content_type="text/html; charset=utf-8",
                )
            else:
                self._send(403, b"missing or invalid token")
        else:
            self._send(404, b"not found")

    def _send(
        self,
        status: int,
        body: bytes | str,
        *,
        content_type: str = "text/plain; charset=utf-8",
    ) -> None:
        payload = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD" and payload:
            self.wfile.write(payload)


class ActiveApp:
    """The lab application, bound to a loopback port."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self._httpd = ThreadingHTTPServer((host, port), _Handler)
        self._httpd.daemon_threads = True
        self._httpd.block_on_close = False
        self.host = host
        self.port = int(self._httpd.server_address[1])
        self._thread: threading.Thread | None = None

    def url(self, path: str = "/") -> str:
        return f"http://{self.host}:{self.port}{path}"

    def start(self) -> "ActiveApp":
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, name="aurora-active-app", daemon=True
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def __enter__(self) -> "ActiveApp":
        return self.start()

    def __exit__(self, exc_type, exc, traceback) -> None:  # noqa: ANN001 - protocol
        self.stop()
