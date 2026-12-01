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


def test_timeout_restore_failure_does_not_escape():
    from types import SimpleNamespace
    from unittest.mock import Mock
    from continuityos import _http_reject
    conn = Mock()
    conn.gettimeout.return_value = None
    conn.settimeout.side_effect = [None, OSError("closed socket")]
    stream = Mock()
    stream.read1.return_value = b"x"
    handler = SimpleNamespace(headers={"Content-Length": "1"}, connection=conn, rfile=stream, close_connection=False)
    _http_reject.drain_rejected_body(handler)
    assert handler.close_connection
    assert conn.settimeout.call_count == 2
