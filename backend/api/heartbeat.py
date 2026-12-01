"""
PeakGuard — NOC heartbeat / NOC "çalışıyorum" sinyali.

EN: Wiretap only talks to the outside world when an alert fires, so a NOC
    cannot tell a quiet, healthy endpoint from one whose agent was killed or
    whose PC is off. This module POSTs a small status beacon to the Olympeak
    NOC every `noc_heartbeat_interval` seconds (default 300, floor 60).

    * opt-in like every other outbound call — empty `noc_heartbeat_url`
      means nothing is ever sent;
    * the device credential lives in the URL path (the NOC issues one URL
      per enrolled PC), so no secret is kept in a header or in this payload;
    * metadata only: product, version, hostname, OS, uptime and whether
      capture is running — never traffic, process lists or alert content;
    * failures are swallowed (logged at debug) — heartbeat must never
      disturb detection.

TR: Wiretap dışarıya yalnızca alarm olduğunda bağlanır; NOC sessiz ama
    sağlıklı bir bilgisayarı, ajanı kapatılmış ya da kapalı bir bilgisayardan
    ayıramaz. Bu modül `noc_heartbeat_interval` saniyede bir (varsayılan
    300, en az 60) Olympeak NOC'a küçük bir durum sinyali POST eder.
    URL boşsa hiçbir şey gönderilmez. Cihaz kimliği URL yolundadır. Yalnızca
    üst veri gider; trafik, süreç listesi veya alarm içeriği gitmez.
"""

from __future__ import annotations

import json
import logging
import platform
import socket
import threading
import time
import urllib.request
from typing import Callable

logger = logging.getLogger("wiretap.heartbeat")

DEFAULT_INTERVAL_S = 300
MIN_INTERVAL_S = 60
_TIMEOUT_S = 8


class NocHeartbeat:
    """EN: Background beacon thread — configure() starts/stops it live.
    TR: Arka plan sinyal iş parçacığı — configure() canlı açar/kapatır."""

    def __init__(self, version: str = "?",
                 capture_running: Callable[[], bool] | None = None):
        self._lock = threading.Lock()
        self._url = ""
        self._interval = DEFAULT_INTERVAL_S
        self._version = version
        self._capture_running = capture_running or (lambda: False)
        self._started_at = time.time()
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None
        self.last_ok: float | None = None
        self.last_error: str = ""

    # ── configuration / yapılandırma ────────────────────────────────────
    @staticmethod
    def clamp_interval(value) -> int:
        try:
            v = int(value)
        except (TypeError, ValueError):
            return DEFAULT_INTERVAL_S
        return max(MIN_INTERVAL_S, v)

    def configure(self, url: str, interval=DEFAULT_INTERVAL_S,
                  version: str | None = None) -> None:
        url = (url or "").strip()
        if url and not url.lower().startswith(("https://", "http://")):
            logger.warning("noc_heartbeat_url ignored: not an http(s) URL")
            url = ""
        with self._lock:
            self._url = url
            self._interval = self.clamp_interval(interval)
            if version:
                self._version = version
            if url and self._thread is None:
                self._thread = threading.Thread(target=self._loop, daemon=True,
                                                name="noc-heartbeat")
                self._thread.start()
        # EN: wake the loop so a new URL/interval takes effect immediately.
        # TR: yeni URL/aralık hemen geçerli olsun diye döngüyü uyandır.
        self._wake.set()

    def status(self) -> dict:
        with self._lock:
            return {"enabled": bool(self._url), "interval_s": self._interval,
                    "last_ok": self.last_ok, "last_error": self.last_error}

    # ── payload + send / yük + gönderim ─────────────────────────────────
    def payload(self) -> dict:
        try:
            capture = bool(self._capture_running())
        except Exception:                               # noqa: BLE001
            capture = False
        return {
            "source": "peakguard",
            "type": "heartbeat",
            "version": self._version,
            "hostname": socket.gethostname(),
            "os": f"{platform.system()} {platform.release()}".strip(),
            "ts": int(time.time()),
            "uptime_s": int(time.time() - self._started_at),
            "capture_running": capture,
        }

    def send_once(self) -> bool:
        with self._lock:
            url = self._url
        if not url:
            return False
        try:
            req = urllib.request.Request(
                url, data=json.dumps(self.payload()).encode(),
                headers={"Content-Type": "application/json",
                         "User-Agent": f"PeakGuard/{self._version}"},
                method="POST")
            urllib.request.urlopen(req, timeout=_TIMEOUT_S).read()
            self.last_ok = time.time()
            self.last_error = ""
            return True
        except Exception as e:                          # noqa: BLE001
            self.last_error = type(e).__name__
            logger.debug("heartbeat failed: %s", e)
            return False

    def _loop(self) -> None:
        while True:
            with self._lock:
                url, interval = self._url, self._interval
            self._wake.clear()
            if not url:
                # EN: disabled → sleep until configure() wakes us (no exit,
                #     so a quick off→on never races a dying thread).
                # TR: kapalı → configure() uyandırana kadar bekle.
                self._wake.wait()
                continue
            self.send_once()
            self._wake.wait(interval)
