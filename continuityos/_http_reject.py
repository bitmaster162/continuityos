"""Refusals shared by the local HTTP servers: bounded draining and foreign callers."""
import re
from time import monotonic

_LOOPBACK_AUTHORITY = re.compile(
    r"(?:localhost|127(?:\.[0-9]{1,3}){3}|\[::1\])(?::[0-9]{1,5})?", re.IGNORECASE
)


class LoopbackOnlyMixin:
    """Refuse requests that a web page on another site can cause.

    Binding to 127.0.0.1 keeps other machines out, but not the owner's browser. A site
    can point its own name at 127.0.0.1 and read the answers as its own pages, so the
    Host header has to name this machine. A site can also post blindly to a loopback
    port, so a write with an Origin header has to come from this server's own page.
    """

    loopback_only = True

    def parse_request(self):
        if not super().parse_request():
            return False
        error = self._foreign_caller() if self.loopback_only else None
        if error is None:
            return True
        drain_rejected_body(self)
        body = b'{"error": "%s"}' % error
        self.send_response(403)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        return False

    def _foreign_caller(self):
        hosts = [value.strip().lower() for value in self.headers.get_all("Host") or []]
        if len(hosts) != 1 or not _LOOPBACK_AUTHORITY.fullmatch(hosts[0]):
            return b"host not allowed"
        if self.command not in {"GET", "HEAD", "OPTIONS"}:
            origins = [value.strip().lower() for value in self.headers.get_all("Origin") or []]
            if origins and origins != ["http://" + hosts[0]]:
                return b"origin not allowed"
        return None


def drain_rejected_body(handler):
    handler.close_connection = True
    try:
        remaining = int(handler.headers.get("Content-Length", "0"))
    except ValueError:
        return
    if not 0 < remaining <= 65536:
        return
    previous = handler.connection.gettimeout()
    deadline = monotonic() + 0.5
    try:
        while remaining:
            budget = deadline - monotonic()
            if budget <= 0:
                break
            handler.connection.settimeout(budget)
            chunk = handler.rfile.read1(remaining)
            if not chunk:
                break
            remaining -= len(chunk)
    except OSError:
        pass
    finally:
        try:
            handler.connection.settimeout(previous)
        except OSError:
            pass
