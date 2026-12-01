"""
PeakGuard — Microsoft Defender + USB watch / Defender ve USB izleme (Windows).

EN: Wiretap watches the network; it never opens files. Files arriving by
    USB stick or e-mail attachment are Microsoft Defender's job. This module
    ties the two together so the Olympeak NOC sees them in one place:

      * Defender health (every 5 min): real-time protection off or
        antivirus disabled → DEFENDER_DISABLED (critical); signatures older
        than 3 days → DEFENDER_OUTDATED (warning). Raised on state CHANGE
        only. Skipped when Defender runs in passive mode (a third-party AV
        owns protection — that is not a fault).
      * Defender detections (event IDs 1116, Operational log): each new
        detection → DEFENDER_THREAT (critical); when the file sits on a
        removable drive → USB_THREAT (critical).
      * USB sticks (every 30 s): a newly inserted removable drive is
        reported (USB_INSERTED, info — local UI only, never sent to the NOC)
        and Defender is asked to scan it right away (MpCmdRun custom scan);
        anything found surfaces as USB_THREAT through the event log.

    Read-only towards the system except the optional Defender scan. All
    PowerShell runs with -NoProfile -NonInteractive and a timeout; parsing
    lives in pure functions so it is tested on any OS.

TR: Wiretap ağı izler, dosyaları açmaz. USB bellek ya da e-posta ekiyle gelen
    dosyalar Microsoft Defender'ın işidir. Bu modül ikisini birleştirir:
    Defender kapalı/eski imza alarmı, Defender tespitleri (USB'deyse
    USB_THREAT) ve takılan USB belleğin Defender ile hemen taranması.
"""

from __future__ import annotations

import json
import logging
import os
import platform
import re
import subprocess
import threading
import time
from typing import Callable

logger = logging.getLogger("wiretap.defender")

STATUS_INTERVAL_S = 300
USB_INTERVAL_S = 30
SIGNATURE_MAX_AGE_DAYS = 3
_PS_TIMEOUT_S = 60
_SEEN_CAP = 2000

# EN: Defender status — only the fields we judge on. AMRunningMode is
#     "Normal" when Defender is the active AV; "Passive Mode" / "EDR Block
#     Mode" / "SxS Passive Mode" when another product owns protection.
PS_STATUS = (
    "Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,"
    "RealTimeProtectionEnabled,AntivirusSignatureAge,AMRunningMode,IsTamperProtected "
    "| ConvertTo-Json -Compress"
)

# EN: Detections since a cut-off, read from the event XML by FIELD NAME
#     (not by property index, which differs between Defender versions).
PS_EVENTS = (
    "$s=(Get-Date).AddSeconds(-{lookback}); "
    "Get-WinEvent -FilterHashtable @{{LogName='Microsoft-Windows-Windows Defender/Operational';Id=1116;StartTime=$s}} "
    "-ErrorAction SilentlyContinue | ForEach-Object {{ "
    "$x=[xml]$_.ToXml(); $d=@{{}}; foreach($n in $x.Event.EventData.Data){{ $d[$n.Name]=$n.'#text' }}; "
    "[pscustomobject]@{{RecordId=$_.RecordId; Time=$_.TimeCreated.ToString('o'); "
    "Threat=$d['Threat Name']; Severity=$d['Severity Name']; Category=$d['Category Name']; "
    "Path=$d['Path']; Process=$d['Process Name']; User=$d['Detection User']}} }} "
    "| ConvertTo-Json -Compress"
)

PS_REMOVABLE = (
    "Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=2' "
    "| Select-Object DeviceID,VolumeName,Size | ConvertTo-Json -Compress"
)


def _run_ps(script: str, timeout: int = _PS_TIMEOUT_S) -> tuple[int, str]:
    """EN: Run one PowerShell snippet; never raises. / TR: Tek PowerShell parçası; hata fırlatmaz."""
    try:
        p = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-Command", script],
            capture_output=True, text=True, timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return p.returncode, p.stdout or ""
    except Exception as e:                                  # noqa: BLE001
        return 1, str(e)


def _as_list(raw: str) -> list[dict]:
    """EN: ConvertTo-Json yields an object for one item, a list for many,
    nothing for none. / TR: tek öğe nesne, çok öğe liste, hiç yoksa boş."""
    raw = (raw or "").strip()
    if not raw:
        return []
    try:
        v = json.loads(raw)
    except ValueError:
        return []
    if isinstance(v, dict):
        return [v]
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


# ── pure parsers / saf ayrıştırıcılar ───────────────────────────────────────

def judge_status(st: dict | None) -> list[tuple[str, str, str]]:
    """EN: Problems as (type, severity, message). Empty when healthy, when
    Defender is passive (another AV) or when status is unknown.
    TR: Sorunlar (tür, şiddet, mesaj); sağlıklıysa, pasifse ya da bilinmiyorsa boş."""
    if not st:
        return []
    mode = str(st.get("AMRunningMode") or "Normal")
    if mode.lower() != "normal":
        return []
    out: list[tuple[str, str, str]] = []
    if st.get("AntivirusEnabled") is False or st.get("RealTimeProtectionEnabled") is False \
            or st.get("AMServiceEnabled") is False:
        out.append(("DEFENDER_DISABLED", "critical",
                    "Microsoft Defender real-time protection is OFF"))
    age = st.get("AntivirusSignatureAge")
    if isinstance(age, (int, float)) and age > SIGNATURE_MAX_AGE_DAYS:
        out.append(("DEFENDER_OUTDATED", "warning",
                    f"Microsoft Defender signatures are {int(age)} days old"))
    return out


_DRIVE_RE = re.compile(r"([A-Za-z]):\\")


def drive_of(path: str | None) -> str | None:
    """EN: "file:_E:\\x\\y.exe" / "E:\\x" → "E:". / TR: yoldan sürücü harfi."""
    if not path:
        return None
    m = _DRIVE_RE.search(path)
    return f"{m.group(1).upper()}:" if m else None


def detection_alert(ev: dict, removable: set[str]) -> dict | None:
    """EN: One Defender 1116 record → alert dict (None if unusable).
    TR: Tek Defender 1116 kaydı → alarm sözlüğü."""
    threat = (ev.get("Threat") or "").strip()
    if not threat:
        return None
    path = (ev.get("Path") or "").strip()
    drive = drive_of(path)
    on_usb = bool(drive and drive in removable)
    kind = "USB_THREAT" if on_usb else "DEFENDER_THREAT"
    where = f" on USB drive {drive}" if on_usb else ""
    return {
        "type": kind, "severity": "critical",
        "message": f"Defender detected {threat}{where}",
        "details": {
            "threat": threat[:200], "path": path[:300], "drive": drive or "",
            "usb": on_usb, "severity_name": ev.get("Severity") or "",
            "category": ev.get("Category") or "", "process": (ev.get("Process") or "")[:200],
            "record_id": ev.get("RecordId"),
        },
    }


def removable_letters(rows: list[dict]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for r in rows:
        dev = str(r.get("DeviceID") or "").upper()
        if re.fullmatch(r"[A-Z]:", dev):
            out[dev] = {"label": (r.get("VolumeName") or "")[:64], "size": r.get("Size")}
    return out


# ── watcher / izleyici ─────────────────────────────────────────────────────

class DefenderWatch:
    """EN: Background watcher; inert outside Windows. / TR: Windows dışında pasif."""

    def __init__(self, sysname: str | None = None,
                 run: Callable[[str], tuple[int, str]] = _run_ps,
                 scan: Callable[[str], bool] | None = None) -> None:
        self.sysname = sysname or platform.system()
        self._run = run
        self._scan = scan or self._mpcmdrun_scan
        self.on_alert: Callable[[dict], None] | None = None
        self.enabled = False
        self.usb_scan = True
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._problems: set[str] = set()
        self._seen: list = []
        self._removable: dict[str, dict] = {}
        # EN: letters seen as removable in the last hour — a stick pulled out
        #     before its detection event is read still counts as USB.
        self._recent_usb: dict[str, float] = {}
        self._last_status = 0.0
        self._last_events = 0.0
        self.last_status: dict | None = None
        self.scans_started = 0

    @property
    def supported(self) -> bool:
        return self.sysname == "Windows"

    def status(self) -> dict:
        return {"supported": self.supported, "enabled": self.enabled,
                "usb_scan": self.usb_scan, "defender": self.last_status,
                "problems": sorted(self._problems),
                "removable": sorted(self._removable), "scans_started": self.scans_started}

    def configure(self, enabled: bool, usb_scan: bool = True) -> None:
        self.enabled = bool(enabled) and self.supported
        self.usb_scan = bool(usb_scan)
        if self.enabled and (self._thread is None or not self._thread.is_alive()):
            self._stop.clear()
            self._thread = threading.Thread(target=self._loop, daemon=True, name="defender-watch")
            self._thread.start()
        elif not self.enabled:
            self._stop.set()

    def _emit(self, alert: dict) -> None:
        if self.on_alert:
            try:
                self.on_alert(alert)
            except Exception as e:                          # noqa: BLE001
                logger.debug("defender alert emit failed: %s", e)

    # EN: each step is public so tests can drive one cycle without threads.
    def check_status(self) -> None:
        rc, out = self._run(PS_STATUS)
        rows = _as_list(out) if rc == 0 else []
        st = rows[0] if rows else None
        self.last_status = st
        now = {t for t, _, _ in judge_status(st)}
        for t, sev, msg in judge_status(st):
            if t not in self._problems:                     # EN: alert on change only
                self._emit({"type": t, "severity": sev, "message": msg,
                            "details": {k: st.get(k) for k in ("AntivirusEnabled", "RealTimeProtectionEnabled",
                                                                "AntivirusSignatureAge", "AMRunningMode")}})
        self._problems = now

    def check_usb(self) -> None:
        rc, out = self._run(PS_REMOVABLE)
        if rc != 0:
            return
        current = removable_letters(_as_list(out))
        t = time.time()
        for letter in current:
            self._recent_usb[letter] = t
        self._recent_usb = {k: v for k, v in self._recent_usb.items() if t - v < 3600}
        for letter, info in current.items():
            if letter in self._removable:
                continue
            self._emit({"type": "USB_INSERTED", "severity": "info",
                        "message": f"USB drive inserted: {letter} {info['label']}".strip(),
                        "details": {"drive": letter, "label": info["label"], "size": info["size"]}})
            if self.usb_scan and self._scan(letter):
                self.scans_started += 1
        self._removable = current

    def check_events(self, lookback_s: int) -> None:
        rc, out = self._run(PS_EVENTS.format(lookback=int(lookback_s)))
        if rc != 0:
            return
        removable = set(self._removable) | set(self._recent_usb)
        for ev in _as_list(out):
            rid = ev.get("RecordId")
            if rid is None or rid in self._seen:
                continue
            self._seen.append(rid)
            alert = detection_alert(ev, removable)
            if alert:
                self._emit(alert)
        if len(self._seen) > _SEEN_CAP:
            del self._seen[:len(self._seen) - _SEEN_CAP]

    @staticmethod
    def _mpcmdrun_scan(letter: str) -> bool:
        """EN: Fire-and-forget Defender custom scan of a drive root.
        TR: Sürücü kökünü Defender ile tara (beklemeden)."""
        exe = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"),
                           "Windows Defender", "MpCmdRun.exe")
        if not re.fullmatch(r"[A-Z]:", letter) or not os.path.exists(exe):
            return False
        try:
            subprocess.Popen([exe, "-Scan", "-ScanType", "3", "-File", f"{letter}\\"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            return True
        except Exception as e:                              # noqa: BLE001
            logger.debug("usb scan failed: %s", e)
            return False

    def _loop(self) -> None:
        # EN: first USB pass seeds the set silently-ish (drives already in
        #     at boot are still scanned once — they were never checked).
        while not self._stop.is_set():
            now = time.time()
            try:
                self.check_usb()
                if now - self._last_events >= USB_INTERVAL_S:
                    # EN: overlap the window; RecordId dedup removes repeats.
                    lookback = max(120, int(now - self._last_events) + 60) if self._last_events else 600
                    self.check_events(min(lookback, 3600))
                    self._last_events = now
                if now - self._last_status >= STATUS_INTERVAL_S:
                    self.check_status()
                    self._last_status = now
            except Exception as e:                          # noqa: BLE001
                logger.debug("defender watch cycle failed: %s", e)
            self._stop.wait(USB_INTERVAL_S)
