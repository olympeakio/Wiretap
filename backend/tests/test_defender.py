"""
PeakGuard — Defender + USB watch tests / Defender ve USB izleme testleri.
Pure parsing + one-cycle behaviour with a fake PowerShell runner (any OS).
"""

import json

from detection.defender import (
    PS_EVENTS, PS_REMOVABLE, PS_STATUS, DefenderWatch, detection_alert, drive_of, judge_status,
)


def test_events_script_formats():
    s = PS_EVENTS.format(lookback=600)
    assert "AddSeconds(-600)" in s and "Id=1116" in s and "{{" not in s


def test_judge_status():
    ok = {"AMServiceEnabled": True, "AntivirusEnabled": True, "RealTimeProtectionEnabled": True,
          "AntivirusSignatureAge": 1, "AMRunningMode": "Normal"}
    assert judge_status(ok) == []
    off = dict(ok, RealTimeProtectionEnabled=False)
    assert [t for t, _, _ in judge_status(off)] == ["DEFENDER_DISABLED"]
    old = dict(ok, AntivirusSignatureAge=9)
    assert judge_status(old)[0][:2] == ("DEFENDER_OUTDATED", "warning")
    # EN: another AV owns protection → Defender passive is not a fault
    assert judge_status(dict(off, AMRunningMode="Passive Mode")) == []
    assert judge_status(None) == []


def test_drive_and_detection():
    assert drive_of(r"file:_e:\setup\x.exe") == "E:"
    assert drive_of(r"C:\Users\a\Downloads\y.zip") == "C:"
    assert drive_of("") is None
    ev = {"RecordId": 7, "Threat": "Trojan:Win32/Wacatac", "Path": r"file:_E:\fatura.exe", "Severity": "Severe"}
    a = detection_alert(ev, {"E:"})
    assert a["type"] == "USB_THREAT" and a["severity"] == "critical" and a["details"]["usb"] is True
    b = detection_alert(dict(ev, Path=r"file:_C:\Users\a\Downloads\fatura.exe"), {"E:"})
    assert b["type"] == "DEFENDER_THREAT"
    assert detection_alert({"RecordId": 1}, set()) is None


class FakePS:
    def __init__(self):
        self.status = {"AMServiceEnabled": True, "AntivirusEnabled": True,
                       "RealTimeProtectionEnabled": True, "AntivirusSignatureAge": 0, "AMRunningMode": "Normal"}
        self.drives: list[dict] = []
        self.events: list[dict] = []

    def __call__(self, script: str):
        if script == PS_STATUS:
            return 0, json.dumps(self.status)
        if script == PS_REMOVABLE:
            return 0, json.dumps(self.drives[0] if len(self.drives) == 1 else self.drives) if self.drives else ""
        if "Get-WinEvent" in script:
            return 0, json.dumps(self.events) if self.events else ""
        return 1, ""


def _watch():
    ps = FakePS()
    scans: list[str] = []
    w = DefenderWatch(sysname="Windows", run=ps, scan=lambda d: scans.append(d) or True)
    alerts: list[dict] = []
    w.on_alert = alerts.append
    return w, ps, scans, alerts


def test_inert_outside_windows():
    w = DefenderWatch(sysname="Linux", run=lambda s: (1, ""))
    w.configure(True)
    assert w.enabled is False and w.status()["supported"] is False


def test_status_alerts_only_on_change():
    w, ps, _, alerts = _watch()
    w.check_status()
    assert alerts == []
    ps.status["RealTimeProtectionEnabled"] = False
    w.check_status()
    w.check_status()
    assert [a["type"] for a in alerts] == ["DEFENDER_DISABLED"]
    ps.status["RealTimeProtectionEnabled"] = True
    w.check_status()
    ps.status["RealTimeProtectionEnabled"] = False
    w.check_status()
    assert [a["type"] for a in alerts] == ["DEFENDER_DISABLED", "DEFENDER_DISABLED"]


def test_usb_insert_scans_once_and_detection_is_usb():
    w, ps, scans, alerts = _watch()
    ps.drives = [{"DeviceID": "E:", "VolumeName": "KINGSTON", "Size": 16_000_000_000}]
    w.check_usb()
    w.check_usb()
    assert scans == ["E:"]
    assert [a["type"] for a in alerts] == ["USB_INSERTED"]
    assert alerts[0]["severity"] == "info"            # EN: never forwarded to the NOC
    ps.events = [{"RecordId": 42, "Threat": "Worm:Win32/Autorun", "Path": r"file:_E:\autorun.exe"}]
    w.check_events(600)
    w.check_events(600)                               # EN: same RecordId → once
    assert [a["type"] for a in alerts] == ["USB_INSERTED", "USB_THREAT"]
    # EN: stick pulled out before the next event is read → still USB
    ps.drives = []
    w.check_usb()
    ps.events = [{"RecordId": 43, "Threat": "Trojan:Win32/X", "Path": r"file:_E:\b.exe"}]
    w.check_events(600)
    assert alerts[-1]["type"] == "USB_THREAT"


def test_usb_scan_can_be_disabled():
    w, ps, scans, _ = _watch()
    w.usb_scan = False
    ps.drives = [{"DeviceID": "F:", "VolumeName": "", "Size": 1}]
    w.check_usb()
    assert scans == []


# ── wiring in api.main / api.main bağlantısı ──────────────────────────────────

def test_dns_block_alert_filters_categories_and_cools_down(monkeypatch):
    import api.main as m
    sent: list[dict] = []
    monkeypatch.setattr(m, "_security_alert", sent.append)
    monkeypatch.setattr(m, "_dns_alerted", {})
    m._dns_block_alert("ads.example", "ads_trackers")          # policy, not incident
    m._dns_block_alert("bad.example", "phishing_openphish")
    m._dns_block_alert("bad.example", "phishing_openphish")    # cooldown
    m._dns_block_alert("mal.example", "malicious_netapi")
    assert [a["details"]["host"] for a in sent] == ["bad.example", "mal.example"]
    assert all(a["type"] == "DNS_BLOCKED" and a["severity"] == "warning" for a in sent)
    assert "phishing" in sent[0]["message"]


def test_module_alerts_are_forwarded_to_webhook(monkeypatch):
    import asyncio
    import api.main as m
    forwarded: list[dict] = []

    async def fake_notify(ad):
        forwarded.append(ad)

    async def fake_broadcast(_msg):
        return None

    async def run():
        monkeypatch.setattr(m, "_loop", asyncio.get_running_loop())
        monkeypatch.setattr(m, "_notify", fake_notify)
        monkeypatch.setattr(m, "broadcast", fake_broadcast)
        monkeypatch.setattr(m.db, "log_alert", lambda ad: None)
        m._security_alert({"type": "RANSOMWARE_CANARY", "severity": "critical", "message": "canary touched"})
        for _ in range(5):
            await asyncio.sleep(0)
    asyncio.run(run())
    assert [a["type"] for a in forwarded][:1] == ["RANSOMWARE_CANARY"]
