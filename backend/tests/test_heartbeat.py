"""
PeakGuard — NOC heartbeat tests / NOC sinyal testleri.

EN: Off by default, clamps the interval, POSTs metadata-only JSON to the
    configured URL, rejects non-http(s) URLs and never raises on failure.
TR: Varsayılan kapalı, aralığı sınırlar, yalnızca üst veri içeren JSON'u
    POST eder, http(s) dışı URL'leri reddeder ve hata durumunda patlamaz.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from api.heartbeat import MIN_INTERVAL_S, NocHeartbeat


class _Sink(BaseHTTPRequestHandler):
    received: list = []

    def do_POST(self):                                  # noqa: N802
        n = int(self.headers.get("Content-Length", 0))
        _Sink.received.append((self.path, json.loads(self.rfile.read(n))))
        self.send_response(204)
        self.end_headers()

    def log_message(self, *a):                          # silence
        pass


def _server():
    srv = HTTPServer(("127.0.0.1", 0), _Sink)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_disabled_by_default_sends_nothing():
    hb = NocHeartbeat(version="t")
    assert hb.status()["enabled"] is False
    assert hb.send_once() is False


def test_interval_is_clamped():
    assert NocHeartbeat.clamp_interval(5) == MIN_INTERVAL_S
    assert NocHeartbeat.clamp_interval("junk") == 300
    assert NocHeartbeat.clamp_interval(900) == 900


def test_rejects_non_http_url():
    hb = NocHeartbeat()
    hb.configure("file:///etc/passwd", 300)
    assert hb.status()["enabled"] is False


def test_posts_metadata_only_payload():
    _Sink.received = []
    srv = _server()
    try:
        hb = NocHeartbeat(version="9.9", capture_running=lambda: True)
        url = f"http://127.0.0.1:{srv.server_port}/api/guard/tok123/heartbeat"
        hb.configure(url, 3600)
        # EN: the background loop fires once right away / TR: ilk sinyal hemen
        for _ in range(50):
            if _Sink.received:
                break
            threading.Event().wait(0.05)
        assert _Sink.received, "no heartbeat received"
        path, body = _Sink.received[0]
        assert path == "/api/guard/tok123/heartbeat"
        assert body["source"] == "peakguard" and body["type"] == "heartbeat"
        assert body["version"] == "9.9" and body["capture_running"] is True
        assert set(body) == {"source", "type", "version", "hostname", "os",
                             "ts", "uptime_s", "capture_running"}
        assert hb.status()["last_ok"] is not None
    finally:
        hb.configure("", 300)
        srv.shutdown()


def test_unreachable_url_never_raises():
    hb = NocHeartbeat()
    with hb._lock:
        hb._url = "http://127.0.0.1:9/never"
    assert hb.send_once() is False
    assert hb.status()["last_error"]
