"""The HTTP server class that the console and the hub share."""

from __future__ import annotations

import http.server
import socketserver


class BoundHTTPServer(http.server.ThreadingHTTPServer):
    """A ThreadingHTTPServer that does not look up the name of the address it binds.

    The stdlib HTTPServer.server_bind ends with socket.getfqdn(host), a reverse DNS lookup.
    Issue #331 has the measurement. Here server_name is the host the socket was bound to.
    """

    def server_bind(self) -> None:
        # Not HTTPServer.server_bind: its socket.getfqdn(host) took 35 s on the macOS CI runner,
        # so `serve --console` started after the 30 s timeout of the test that starts it (#331).
        # Nothing in the gate reads server_name; it is kept, as the bound host, for the stdlib.
        socketserver.TCPServer.server_bind(self)
        self.server_name = str(self.server_address[0])
        self.server_port = self.server_address[1]
