from pathlib import Path
import socket
import threading
from http.server import ThreadingHTTPServer

import pytest
from continuityos import company_twin_explorer as explorer, control_center as cc


@pytest.mark.parametrize("surface", ["explorer", "control_center"])
@pytest.mark.parametrize("length,body", [("12", b"{}"), ("invalid", b""), ("65537", b""), ("2", b"{}")])
def test_rejected_body(surface, length, body, tmp_path):
    handler = (explorer._make_handler(Path(__file__).resolve().parents[1] / "examples/company_twin/northstar_labs_2025.json") if surface == "explorer"
               else cc._make_handler(cc.ControlCenterConfig(runtime_root=tmp_path)))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with socket.create_connection(server.server_address, timeout=3) as client:
            client.sendall(b"POST / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: " + length.encode() + b"\r\n\r\n" + body)
            with client.makefile("rb") as response:
                assert b" 405 " in response.readline()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_absolute_drain_budget(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import Mock
    from continuityos import _http_reject
    clock = iter([0.0, 0.0, 0.2, 0.4, 0.6])
    monkeypatch.setattr(_http_reject, "monotonic", lambda: next(clock))
    conn = Mock()
    conn.gettimeout.return_value = None
    stream = Mock()
    stream.read1.return_value = b"x"
    handler = SimpleNamespace(headers={"Content-Length": "10"}, connection=conn, rfile=stream, close_connection=False)
    _http_reject.drain_rejected_body(handler)
    assert stream.read1.call_count == 3
    assert handler.close_connection
    assert conn.settimeout.call_args.args == (None,)
