"""Local servers answer programs and pages of this machine, not other sites in its browser."""
from contextlib import contextmanager
import http.client
from http.server import ThreadingHTTPServer
import json
import threading
from types import SimpleNamespace

import pytest

from continuityos import Memory
from continuityos import api, company_twin_console, company_twin_explorer, control_center
from continuityos import sovereign_twin_api as sovereign


class _Admissions:
    def __init__(self):
        self.proposed = []

    def propose(self, text, **_fields):
        self.proposed.append(text)
        return {"text": text}


def _memory_api(tmp_path, monkeypatch, token=None):
    memory = Memory(str(tmp_path / "api.db"))
    memory.remember("private note about the harbour", namespace="notes")
    server = ThreadingHTTPServer(("127.0.0.1", 0), api.make_handler(memory, token=token))
    server.memory = memory
    return server


def _control_center(tmp_path, monkeypatch):
    config = control_center.ControlCenterConfig(runtime_root=tmp_path)
    return ThreadingHTTPServer(("127.0.0.1", 0), control_center._make_handler(config))


def _explorer(tmp_path, monkeypatch):
    data = {"organization": "Example", "period": {}, "principals": []}
    monkeypatch.setattr(company_twin_explorer, "load_dataset", lambda fixture: data)
    return ThreadingHTTPServer(("127.0.0.1", 0), company_twin_explorer._make_handler(tmp_path / "unused.json"))


def _console(tmp_path, monkeypatch):
    return company_twin_console.make_server(host="127.0.0.1", port=0)


def _sovereign(tmp_path, monkeypatch):
    server = sovereign._TwinServer(("127.0.0.1", 0), sovereign._Handler)
    server.runtime = SimpleNamespace(memory_db=str(tmp_path / "memory.db"))
    server.admissions = _Admissions()
    return server


SERVERS = {
    "memory-api": (_memory_api, "/health"),
    "control-center": (_control_center, "/health"),
    "company-explorer": (_explorer, "/health"),
    "company-console": (_console, "/"),
    "sovereign-twin": (_sovereign, "/health"),
}


@contextmanager
def _running(server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


def _request(server, method, path, headers=(), body=None):
    """Send exactly the given headers. http.client would add its own Host."""
    connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
    try:
        connection.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        for name, value in headers:
            connection.putheader(name, value)
        if body is not None:
            connection.putheader("Content-Length", str(len(body)))
        connection.endheaders(body)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


@pytest.mark.parametrize("name", SERVERS)
def test_only_loopback_names_are_answered(tmp_path, monkeypatch, name):
    build, path = SERVERS[name]
    with _running(build(tmp_path, monkeypatch)) as server:
        port = server.server_port
        for host in (f"127.0.0.1:{port}", f"localhost:{port}", "LOCALHOST", "127.0.0.2", "[::1]:8077"):
            assert _request(server, "GET", path, [("Host", host)])[0] == 200, host
        for headers in (
            [("Host", f"site.example:{port}")],
            [("Host", f"127.0.0.1.site.example:{port}")],
            [("Host", "localhost.site.example")],
            [("Host", "192.168.0.10")],
            [("Host", "")],
            [],
            [("Host", "127.0.0.1"), ("Host", "site.example")],
        ):
            status, body = _request(server, "GET", path, headers)
            assert (status, json.loads(body)) == (403, {"error": "host not allowed"}), headers


@pytest.mark.parametrize("method", ["GET", "POST", "HEAD", "OPTIONS", "DELETE"])
def test_every_method_is_checked_before_the_handler_runs(tmp_path, monkeypatch, method):
    with _running(_memory_api(tmp_path, monkeypatch)) as server:
        status, body = _request(
            server, method, "/remember", [("Host", "site.example")], body=b'{"text": "planted"}')
        assert status == 403
        assert body == (b"" if method == "HEAD" else b'{"error": "host not allowed"}')
        assert server.memory.count() == 1


def test_recall_does_not_leak_through_another_name(tmp_path, monkeypatch):
    with _running(_memory_api(tmp_path, monkeypatch)) as server:
        status, body = _request(server, "GET", "/recall?q=harbour", [("Host", "localhost")])
        assert status == 200 and b"private note" in body
        status, body = _request(server, "GET", "/recall?q=harbour", [("Host", "site.example")])
        assert status == 403 and b"private note" not in body


def test_a_bearer_token_replaces_the_name_check(tmp_path, monkeypatch):
    with _running(_memory_api(tmp_path, monkeypatch, token="secret")) as server:
        headers = [("Host", "memory.internal:8077")]
        assert _request(server, "GET", "/health", headers)[0] == 401
        assert _request(server, "GET", "/health", headers + [("Authorization", "Bearer secret")])[0] == 200


def test_writes_from_other_sites_are_refused(tmp_path, monkeypatch):
    body = b'{"text": "planted"}'
    with _running(_sovereign(tmp_path, monkeypatch)) as server:
        host = f"127.0.0.1:{server.server_port}"
        for origin in ("https://site.example", "null", "http://localhost:3000", f"https://{host}"):
            status, answer = _request(
                server, "POST", "/admissions", [("Host", host), ("Origin", origin)], body)
            assert (status, json.loads(answer)) == (403, {"error": "origin not allowed"}), origin
        assert server.admissions.proposed == []

        own_page = [("Host", host), ("Origin", f"http://{host}")]
        assert _request(server, "POST", "/admissions", own_page, body)[0] == 201
        assert _request(server, "POST", "/admissions", [("Host", host)], body)[0] == 201
        assert server.admissions.proposed == ["planted", "planted"]


def test_an_empty_bind_address_counts_as_remote(monkeypatch):
    monkeypatch.delenv("CONTINUITYOS_ALLOW_REMOTE", raising=False)
    with pytest.raises(RuntimeError, match="refusing to bind"):
        api._assert_bind_allowed("")
    api._assert_bind_allowed("127.0.0.1")
