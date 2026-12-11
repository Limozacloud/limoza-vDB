"""/match: stop when the caller is gone, parse a version once, log size and duration."""
import gzip
import json
import socket
import threading
import time
import urllib.request
from http.server import ThreadingHTTPServer

from ingest import api


class _Conn:
    def close(self):
        pass


def _stub(monkeypatch, calls, delay=0.0):
    def match(*args, **kwargs):
        calls.append(args[1])
        time.sleep(delay)
        return {}

    monkeypatch.setattr(api, "get_conn", _Conn)
    monkeypatch.setattr(api, "load_curations", lambda conn: {})
    monkeypatch.setattr(api, "match", match)
    monkeypatch.setattr(api, "_SECRET", "")


def test_client_gone_only_after_close():
    server, client = socket.socketpair()
    assert not api._client_gone(server)
    client.close()
    assert api._client_gone(server)
    server.close()


def test_request_is_dropped_when_the_caller_leaves(monkeypatch):
    calls: list = []
    _stub(monkeypatch, calls, delay=0.05)
    server = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    body = json.dumps({"components": [{"purl": f"pkg:pypi/p{i}@1"} for i in range(100)]}).encode()
    try:
        client = socket.create_connection(server.server_address)
        client.sendall(b"POST /match HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
        time.sleep(0.3)
        client.close()
        time.sleep(0.5)
        stopped_at = len(calls)
        time.sleep(0.3)
        assert 0 < stopped_at < 100
        assert len(calls) == stopped_at
    finally:
        server.shutdown()
        server.server_close()


def test_waiting_caller_gets_the_whole_answer(monkeypatch):
    calls: list = []
    _stub(monkeypatch, calls)
    assert len(api._bulk_match([{"purl": f"pkg:pypi/p{i}@1"} for i in range(5)], gone=lambda: False)) == 5
    assert len(calls) == 5


def test_a_version_is_parsed_once():
    from ingest import match

    assert match._v("generic", "1.2.3") is match._v("generic", "1.2.3")
    assert match._v("generic", "1.2.3") < match._v("generic", "1.10")


def test_size_and_duration_are_logged_without_content(monkeypatch, capsys):
    _stub(monkeypatch, [])
    server = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    body = json.dumps({"components": [{"purl": "pkg:pypi/secretname@1"}]}).encode()
    try:
        url = "http://127.0.0.1:%d/match" % server.server_address[1]
        urllib.request.urlopen(urllib.request.Request(url, body), timeout=10).read()
        time.sleep(0.2)
    finally:
        server.shutdown()
        server.server_close()
    out = capsys.readouterr().out
    assert "match: 1 components (0 with cpe) in " in out and "secretname" not in out


def test_answers_are_compressed_only_on_request(monkeypatch):
    monkeypatch.setattr(api, "_bulk_match", lambda *a, **k: [{"status": "compliant", "cves": [], "n": i} for i in range(100)])
    monkeypatch.setattr(api, "_SECRET", "")
    server = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = "http://127.0.0.1:%d/match" % server.server_address[1]
    try:
        plain = urllib.request.urlopen(urllib.request.Request(url, b"{}"), timeout=10)
        packed = urllib.request.urlopen(urllib.request.Request(url, b"{}", {"Accept-Encoding": "gzip"}), timeout=10)
        a, b = plain.read(), packed.read()
    finally:
        server.shutdown()
        server.server_close()
    assert plain.headers.get("Content-Encoding") is None
    assert packed.headers.get("Content-Encoding") == "gzip"
    assert gzip.decompress(b) == a and len(b) < len(a) / 3
