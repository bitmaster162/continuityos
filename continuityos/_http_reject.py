"""Bounded draining for read-only HTTP rejection."""
from time import monotonic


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
