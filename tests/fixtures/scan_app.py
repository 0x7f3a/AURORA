"""A deliberately weak local application for the scan tests.

Every flaw here is intentional and only exists so the scanner can be checked
against real responses over a real socket: missing hardening headers, a cookie
without flags, a reflected parameter, a database error on a quote, a password
form over plain HTTP, a handful of exposed files, and a script full of planted
client-side flaws (credential-shaped strings, innerHTML sinks, a message
handler without an origin check, storage-based authorization and a redirect
sink in /app.js).
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

__all__ = ["ScanApp"]

_INDEX = """<!doctype html>
<html><head><title>AURORA scan lab</title>
<script src="/app.js"></script>
<script>
const CONFIG={apiKey:"FAKE-API-KEY-1234567890",jwtSecret:"secret"};
const ls={get:(k,d)=>{try{return JSON.parse(localStorage.getItem(k))??d}catch(e){return d}}};
function readJWT(t){try{return JSON.parse(atob(t.split('.')[1]))}catch(e){return null}}
const claims=readJWT(ls.get('token',null))||{};
const admin=claims.role==='admin';
const h=decodeURIComponent(location.hash.slice(1));
document.body.innerHTML='<p>'+h+'</p>';
addEventListener('message',e=>{if(e.data&&e.data.banner){document.body.innerHTML=e.data.banner}});
</script>
</head>
<body>
<!-- TODO: remove the debug admin endpoint before release -->
<h1>Scan lab</h1>
<form action="/login" method="post">
  <input name="username" type="text">
  <input name="password" type="password">
  <button type="submit">Sign in</button>
</form>
<form action="/search" method="get">
  <input name="q" type="text">
</form>
<p><a href="/search?q=hello">search</a></p>
<p><a href="/item?id=1">first item</a></p>
<p><a href="/download?file=readme.txt">readme</a></p>
<p><a href="/go?next=/home">home</a></p>
<p><a href="/missing-page">broken link</a></p>
</body></html>
"""

_APP_JS = """(() => {
  const params = new URLSearchParams(location.search);
  const next = params.get('next');
  if (next) { location.href = next; }
})();
"""


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ScanLab/1.2"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib API
        pass

    def do_GET(self) -> None:  # noqa: N802 - stdlib API
        parsed = urlsplit(self.path)
        query = parse_qs(parsed.query, keep_blank_values=True)
        route = parsed.path

        if route == "/":
            self._send(
                200,
                _INDEX,
                content_type="text/html; charset=utf-8",
                extra=(("Set-Cookie", "sessionid=s3cr3t-value; Path=/"),),
            )
        elif route == "/app.js":
            self._send(200, _APP_JS, content_type="application/javascript")
        elif route == "/search":
            value = query.get("q", [""])[0]
            body = (
                "<!doctype html><html><head><title>results</title></head><body>"
                f"<p>You searched for {value}</p></body></html>"
            )
            self._send(200, body, content_type="text/html; charset=utf-8")
        elif route == "/item":
            value = query.get("id", [""])[0]
            if "'" in value:
                self._send(
                    500,
                    b"You have an error in your SQL syntax near ''",
                    content_type="text/html; charset=utf-8",
                )
            else:
                self._send(200, b"<html><body>item</body></html>", content_type="text/html")
        elif route == "/login":
            self._send(200, b"<html><body>login</body></html>", content_type="text/html")
        elif route == "/.git/config":
            self._send(200, b"[core]\n\tbare = false\n", content_type="text/plain")
        elif route == "/.env":
            self._send(200, b"APP_KEY=base64:not-a-real-key\n", content_type="text/plain")
        elif route == "/download":
            value = query.get("file", [""])[0]
            if "etc/passwd" in value or ".." in value:
                self._send(
                    200,
                    "root:x:0:0:root:/root:/bin/bash\n",
                    content_type="text/plain; charset=utf-8",
                )
            else:
                self._send(
                    200,
                    "AURORA scan lab readme\n",
                    content_type="text/plain; charset=utf-8",
                )
        elif route == "/go":
            self._redirect(query.get("next", ["/"])[0] or "/")
        elif route == "/home":
            self._send(200, b"<html><body>home</body></html>", content_type="text/html")
        elif route == "/robots.txt":
            self._send(200, b"User-agent: *\nDisallow: /admin\n", content_type="text/plain")
        elif route == "/phpinfo.php":
            self._send(200, b"<html><body>PHP Version 8.1.2</body></html>", content_type="text/html")
        else:
            self._send(404, b"not found")

    def _send(
        self,
        status: int,
        body: bytes | str,
        *,
        content_type: str = "text/plain; charset=utf-8",
        extra: tuple[tuple[str, str], ...] = (),
    ) -> None:
        payload = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        for name, value in extra:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD" and payload:
            self.wfile.write(payload)

    def _redirect(self, location: str) -> None:
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()


class ScanApp:
    """The lab application, bound to a loopback port."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self._httpd = ThreadingHTTPServer((host, port), _Handler)
        self._httpd.daemon_threads = True
        self._httpd.block_on_close = False
        self.host = host
        self.port = int(self._httpd.server_address[1])
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def url(self, path: str = "/") -> str:
        return f"{self.base_url}{path}"

    def start(self) -> "ScanApp":
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, name="aurora-scan-app", daemon=True
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def __enter__(self) -> "ScanApp":
        return self.start()

    def __exit__(self, exc_type, exc, traceback) -> None:  # noqa: ANN001 - protocol
        self.stop()
