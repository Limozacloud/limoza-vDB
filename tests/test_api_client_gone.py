"""/match stops computing when the caller has closed the connection."""
import json
import socket
import threading
import time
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
