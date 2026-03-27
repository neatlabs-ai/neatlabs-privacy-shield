"""
NEATLABS™ Windows Privacy Shield — Core Monitor Engine
Real-time system privacy monitoring · Windows-optimized
Copyright (c) 2026 NEATLABS™  |  MIT License
"""

import psutil
import socket
import subprocess
import threading
import time
import os
import sys
import platform
import hashlib
import json
import re
import ctypes
import urllib.parse
from collections import OrderedDict
from datetime import datetime
from collections import deque
from typing import Callable, Dict, List, Optional, Tuple
from dataclasses import dataclass, field


# ─────────────────────────────────────────────
# DATA CLASSES
# ─────────────────────────────────────────────

@dataclass
class ThreatEvent:
    id: int
    severity: str          # "critical", "warning", "info"
    category: str          # "network", "process", "clipboard", "pii", "startup", "dns"
    title: str
    detail: str
    source: str
    timestamp: datetime = field(default_factory=datetime.now)
    mitigated: bool = False
    raw_data: dict = field(default_factory=dict)


@dataclass
class NetworkConnection:
    pid: int
    process: str
    exe: str
    local_addr: str
    remote_addr: str
    remote_host: str
    remote_ip: str
    remote_port: int
    status: str
    is_suspicious: bool
    threat_type: str
    reason: str
    bytes_sent: int = 0
    bytes_recv: int = 0


@dataclass
class ProcessPermission:
    pid: int
    name: str
    exe: str
    permissions: List[str]
    risk_level: str
    conn_count: int
    open_sensitive_files: List[str]
    memory_mb: float
    cpu_percent: float
    username: str
    create_time: float


@dataclass
class StartupItem:
    name: str
    path: str
    hive: str
    risk_level: str
    reason: str


# ─────────────────────────────────────────────
# TRACKER / DOMAIN DATABASE
# ─────────────────────────────────────────────

TRACKER_DOMAINS: Dict[str, Tuple[str, str]] = {
    "doubleclick.net":                    ("tracker",       "Google Ad tracking"),
    "googlesyndication.com":              ("tracker",       "Google AdSense"),
    "googletagmanager.com":               ("tracker",       "Google Tag Manager"),
    "googletagservices.com":              ("tracker",       "Google Tag Services"),
    "google-analytics.com":               ("analytics",     "Google Analytics"),
    "analytics.google.com":               ("analytics",     "Google Analytics"),
    "connect.facebook.net":               ("tracker",       "Facebook SDK"),
    "graph.facebook.com":                 ("tracker",       "Facebook Graph API"),
    "hotjar.com":                         ("session-replay","Hotjar session recording"),
    "static.hotjar.com":                  ("session-replay","Hotjar session recording"),
    "fullstory.com":                      ("session-replay","FullStory session recording"),
    "logrocket.com":                      ("session-replay","LogRocket session recording"),
    "mouseflow.com":                      ("session-replay","Mouseflow session recording"),
    "clarity.ms":                         ("session-replay","Microsoft Clarity"),
    "mixpanel.com":                       ("analytics",     "Mixpanel analytics"),
    "amplitude.com":                      ("analytics",     "Amplitude analytics"),
    "segment.io":                         ("analytics",     "Segment analytics"),
    "api.segment.io":                     ("analytics",     "Segment analytics"),
    "bat.bing.com":                       ("tracker",       "Microsoft Bing Ads"),
    "scorecardresearch.com":              ("tracker",       "Comscore tracking"),
    "quantserve.com":                     ("tracker",       "Quantcast tracking"),
    "taboola.com":                        ("ad",            "Taboola content ads"),
    "outbrain.com":                       ("ad",            "Outbrain ads"),
    "criteo.com":                         ("ad",            "Criteo retargeting"),
    "adnxs.com":                          ("ad",            "AppNexus/Xandr ads"),
    "rubiconproject.com":                 ("ad",            "Rubicon Project ads"),
    "openx.net":                          ("ad",            "OpenX ads"),
    "pubmatic.com":                       ("ad",            "PubMatic ads"),
    "moatads.com":                        ("tracker",       "Oracle Moat tracking"),
    "krxd.net":                           ("tracker",       "Salesforce Krux DMP"),
    "bluekai.com":                        ("tracker",       "Oracle BlueKai DMP"),
    "liveramp.com":                       ("data-broker",   "LiveRamp identity resolution"),
    "liveramp.net":                       ("data-broker",   "LiveRamp identity resolution"),
    "acxiom.com":                         ("data-broker",   "Acxiom data broker"),
    "neustar.biz":                        ("data-broker",   "Neustar identity data"),
    "vortex.data.microsoft.com":          ("telemetry",     "Microsoft telemetry"),
    "watson.telemetry.microsoft.com":     ("telemetry",     "Microsoft Watson crash reports"),
    "settings-win.data.microsoft.com":    ("telemetry",     "Windows settings telemetry"),
    "self.events.data.microsoft.com":     ("telemetry",     "Microsoft event telemetry"),
    "v10.events.data.microsoft.com":      ("telemetry",     "Microsoft event telemetry"),
    "telemetry.apple.com":                ("telemetry",     "Apple telemetry"),
    "metrics.apple.com":                  ("telemetry",     "Apple metrics"),
    "data.flurry.com":                    ("telemetry",     "Flurry analytics"),
    "device-metrics-us.amazon.com":       ("telemetry",     "Amazon device telemetry"),
    "spokeo.com":                         ("data-broker",   "Spokeo people search"),
    "beenverified.com":                   ("data-broker",   "BeenVerified background reports"),
    "intelius.com":                       ("data-broker",   "Intelius background reports"),
    "whitepages.com":                     ("data-broker",   "WhitePages people search"),
    "truthfinder.com":                    ("data-broker",   "TruthFinder background reports"),
    "instantcheckmate.com":               ("data-broker",   "InstantCheckmate background reports"),
    "radaris.com":                        ("data-broker",   "Radaris people search"),
}

KNOWN_RISK_PROCESSES = {
    # Comms — flag capabilities they actually use, not theoretical ones
    "zoom.exe":      (["Camera", "Microphone", "Screen Share", "Clipboard"], "medium"),
    "zoom":          (["Camera", "Microphone", "Screen Share", "Clipboard"], "medium"),
    "teams.exe":     (["Camera", "Microphone", "Screen Share", "Clipboard"], "medium"),
    "slack.exe":     (["Camera", "Microphone", "Clipboard"], "low"),
    "slack":         (["Camera", "Microphone", "Clipboard"], "low"),
    "discord.exe":   (["Camera", "Microphone", "Game Activity"], "low"),
    "discord":       (["Camera", "Microphone", "Game Activity"], "low"),
    # Browsers — just note telemetry, don't flag camera/mic unless actively granted
    "chrome.exe":    (["Telemetry→Google", "Notifications"], "low"),
    "firefox.exe":   (["Notifications"], "low"),
    "msedge.exe":    (["Telemetry→Microsoft", "Notifications"], "low"),
    "opera.exe":     (["Telemetry (Chinese ownership)", "Notifications"], "medium"),
    # Cloud sync — file access is expected; still note it
    "dropbox.exe":   (["File Sync (All Drives)", "Network"], "low"),
    "onedrive.exe":  (["File Sync", "Network"], "low"),
    "googledrivefs.exe": (["File Sync (All Drives)", "Network"], "low"),
    # Privacy-invasive apps — these warrant honest warnings
    "grammarly.exe": (["⚠️ Reads all keystrokes & clipboard"], "high"),
    "cortana.exe":   (["Microphone", "Calendar", "Contacts", "Email", "Location"], "medium"),
    "skype.exe":     (["Camera", "Microphone", "Clipboard"], "low"),
    "spotify.exe":   (["Microphone (optional)", "Network"], "low"),
    # Security & dev tools — LEGITIMATE, lower severity
    "wireshark.exe": (["Network Capture (requires admin)"], "medium"),
    "fiddler.exe":   (["HTTP Proxy (web traffic decryption)"], "medium"),
    "charles.exe":   (["HTTP Proxy (web traffic decryption)"], "medium"),
    "nmap.exe":      (["Network Scanner"], "medium"),
    "burpsuite":     (["HTTP Proxy (web traffic decryption)"], "medium"),
    # Remote access — high because of attack abuse, not because they're bad
    "teamviewer.exe":  (["⚠️ Remote Access (full control)"], "high"),
    "anydesk.exe":     (["⚠️ Remote Access (full control — scam vector)"], "high"),
    "rustdesk.exe":    (["⚠️ Remote Access (full control)"], "high"),
    "LogMeIn.exe":     (["⚠️ Remote Access (full control)"], "high"),
}

SUSPICIOUS_NAME_PATTERNS = [
    "keylog", "stealth", "rat_", "trojan",
    "inject", "exfil", "backdoor", "meterpreter",
]

# Removed: \\appdata\\roaming\\ (causes massive false positives — nearly every app writes here)
SENSITIVE_DIRS_WIN = [
    "\\.ssh\\", "\\.aws\\", "\\.gnupg\\",
    "\\desktop\\", "\\credentials\\", "\\vault\\",
    "\\windows\\system32\\config\\", "\\sam", "\\ntds.dit",
]


# ─────────────────────────────────────────────
# NETWORK MONITOR
# ─────────────────────────────────────────────

class NetworkMonitor:
    """Real network connection monitoring — psutil 6.x compatible"""

    def __init__(self):
        # LRU resolve cache — capped at 500 entries to prevent memory growth
        self._resolve_cache: OrderedDict = OrderedDict()
        self._resolve_cache_max = 500
        self._cache_lock = threading.Lock()
        self.blocked_domains: set = set()
        self.blocked_count: int = 0
        self._prev_io = None
        self._prev_io_time = time.time()
        try:
            self._prev_io = psutil.net_io_counters()
        except Exception:
            pass

    def reverse_resolve(self, ip: str, timeout: float = 1.0) -> str:
        """Reverse DNS with 1-second hard timeout and LRU cache (max 500 entries)."""
        with self._cache_lock:
            if ip in self._resolve_cache:
                # Move to end (most-recently-used)
                self._resolve_cache.move_to_end(ip)
                return self._resolve_cache[ip]
        result = [ip]
        def _lookup():
            try:
                result[0] = socket.gethostbyaddr(ip)[0]
            except Exception:
                pass
        t = threading.Thread(target=_lookup, daemon=True)
        t.start()
        t.join(timeout)
        host = result[0]
        with self._cache_lock:
            self._resolve_cache[ip] = host
            self._resolve_cache.move_to_end(ip)
            # Evict oldest entries when over cap
            while len(self._resolve_cache) > self._resolve_cache_max:
                self._resolve_cache.popitem(last=False)
        return host

    def get_active_connections(self) -> List[NetworkConnection]:
        """Get all active TCP connections — psutil 6.x safe. Capped at 80."""
        MAX_CONNECTIONS = 80
        results     = []
        seen: set   = set()

        try:
            all_conns = psutil.net_connections(kind="tcp")
        except (psutil.AccessDenied, Exception):
            return []

        # Build pid → (name, exe) map safely
        pid_map: Dict[int, Tuple[str, str]] = {}
        for proc in psutil.process_iter(["pid", "name", "exe"]):
            try:
                pid_map[proc.info["pid"]] = (
                    proc.info.get("name") or "Unknown",
                    proc.info.get("exe")  or ""
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

        for conn in all_conns:
            if conn.status not in ("ESTABLISHED", "SYN_SENT", "CLOSE_WAIT"):
                continue
            if not conn.raddr:
                continue

            remote_ip   = conn.raddr.ip
            remote_port = conn.raddr.port

            if remote_ip in ("127.0.0.1", "::1", "0.0.0.0"):
                continue

            dedup = f"{remote_ip}:{remote_port}:{conn.pid}"
            if dedup in seen:
                continue
            seen.add(dedup)

            remote_host = self.reverse_resolve(remote_ip)
            pid = conn.pid or 0
            proc_name, proc_exe = pid_map.get(pid, ("Unknown", ""))

            is_suspicious = False
            threat_type   = ""
            reason        = ""

            for domain, (dtype, desc) in TRACKER_DOMAINS.items():
                if domain in remote_host.lower():
                    is_suspicious = True
                    threat_type   = dtype
                    reason        = desc
                    with self._cache_lock:
                        # Only increment blocked_count for newly seen domains
                        if remote_host not in self.blocked_domains:
                            self.blocked_domains.add(remote_host)
                            self.blocked_count += 1
                    break

            results.append(NetworkConnection(
                pid=pid, process=proc_name, exe=proc_exe,
                local_addr=f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "",
                remote_addr=f"{remote_ip}:{remote_port}",
                remote_host=remote_host, remote_ip=remote_ip, remote_port=remote_port,
                status=conn.status, is_suspicious=is_suspicious,
                threat_type=threat_type, reason=reason,
            ))

        # Sort so suspicious connections are always included within the cap
        results.sort(key=lambda c: (0 if c.is_suspicious else 1))
        return results[:MAX_CONNECTIONS]

    def get_network_throughput(self) -> dict:
        """Real-time bytes/sec throughput"""
        try:
            now  = time.time()
            curr = psutil.net_io_counters()
            if self._prev_io is None:
                self._prev_io = curr
            elapsed = max(0.1, now - self._prev_io_time)
            sent_rate = (curr.bytes_sent - self._prev_io.bytes_sent) / elapsed
            recv_rate = (curr.bytes_recv - self._prev_io.bytes_recv) / elapsed
            self._prev_io = curr
            self._prev_io_time = now
            return {
                "sent_rate":    max(0, sent_rate),
                "recv_rate":    max(0, recv_rate),
                "total_sent":   curr.bytes_sent,
                "total_recv":   curr.bytes_recv,
                "packets_sent": curr.packets_sent,
                "packets_recv": curr.packets_recv,
            }
        except Exception:
            return {"sent_rate": 0, "recv_rate": 0, "total_sent": 0, "total_recv": 0}

    def get_listening_ports(self) -> List[dict]:
        """All open/listening TCP ports — psutil with netstat fallback for non-admin Windows."""
        ports = []
        seen  = set()

        # ── Attempt 1: psutil (works when running as admin) ──────────────────
        try:
            for conn in psutil.net_connections(kind="tcp"):
                if conn.status == psutil.STATUS_LISTEN and conn.laddr:
                    key = (conn.laddr.ip, conn.laddr.port)
                    if key in seen:
                        continue
                    seen.add(key)
                    pid = conn.pid or 0
                    proc_name = "Unknown"
                    try:
                        if pid:
                            proc_name = psutil.Process(pid).name()
                    except Exception:
                        pass
                    ports.append({
                        "port":    conn.laddr.port,
                        "ip":      conn.laddr.ip,
                        "pid":     pid,
                        "process": proc_name,
                    })
        except (psutil.AccessDenied, PermissionError, Exception):
            pass  # fall through to netstat

        # ── Attempt 2: netstat -ano (always works on Windows, no elevation needed) ──
        if not ports and platform.system() == "Windows":
            try:
                result = subprocess.run(
                    ["netstat", "-ano"],
                    capture_output=True, text=True, timeout=10
                )
                # Build pid→name map once
                pid_map: Dict[int, str] = {}
                for proc in psutil.process_iter(["pid", "name"]):
                    try:
                        pid_map[proc.info["pid"]] = proc.info["name"] or "Unknown"
                    except Exception:
                        pass

                for line in result.stdout.splitlines():
                    line = line.strip()
                    if not line.startswith(("TCP", "UDP")):
                        continue
                    parts = line.split()
                    # TCP  0.0.0.0:445  0.0.0.0:0  LISTENING  1234
                    if len(parts) >= 4 and "LISTENING" in parts:
                        try:
                            local = parts[1]
                            pid   = int(parts[-1])
                            # handle both 0.0.0.0:port and [::]:port
                            if local.startswith("["):
                                ip   = local[1:local.index("]")]
                                port = int(local.split(":")[-1])
                            else:
                                ip, port_s = local.rsplit(":", 1)
                                port = int(port_s)
                            key = (ip, port)
                            if key in seen:
                                continue
                            seen.add(key)
                            ports.append({
                                "port":    port,
                                "ip":      ip,
                                "pid":     pid,
                                "process": pid_map.get(pid, "Unknown"),
                            })
                        except Exception:
                            continue
            except Exception:
                pass

        return sorted(ports, key=lambda x: x["port"])

    def check_dns_config(self) -> List[dict]:
        """Check DNS servers for privacy risks"""
        privacy_dns = {
            "1.1.1.1":     ("Cloudflare", "privacy-first, no logging", "info"),
            "1.0.0.1":     ("Cloudflare", "privacy-first, no logging", "info"),
            "9.9.9.9":     ("Quad9",      "security-focused, no logging", "info"),
            "149.112.112.112": ("Quad9",  "security-focused", "info"),
            "8.8.8.8":     ("Google DNS", "Google logs your queries", "warning"),
            "8.8.4.4":     ("Google DNS", "Google logs your queries", "warning"),
            "208.67.222.222": ("OpenDNS", "Cisco-owned, logs queries", "warning"),
            "208.67.220.220": ("OpenDNS", "Cisco-owned, logs queries", "warning"),
        }

        servers = []
        try:
            if platform.system() == "Windows":
                result = subprocess.run(["ipconfig", "/all"], capture_output=True, text=True, timeout=5)
                in_dns = False
                for line in result.stdout.splitlines():
                    if "DNS Servers" in line:
                        ip = line.split(":")[-1].strip()
                        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
                            servers.append(ip)
                        in_dns = True
                    elif in_dns:
                        stripped = line.strip()
                        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", stripped):
                            servers.append(stripped)
                        elif stripped and not stripped[0].isdigit():
                            in_dns = False
            else:
                with open("/etc/resolv.conf") as f:
                    for line in f:
                        if line.startswith("nameserver"):
                            servers.append(line.split()[1])
        except Exception:
            pass

        dns_info = []
        for ip in servers:
            if ip in privacy_dns:
                name, note, risk = privacy_dns[ip]
            elif any(ip.startswith(p) for p in ("192.168.", "10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.", "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.")):
                name = "Router/Local DNS"
                note = "ISP likely handles final resolution — potential logging"
                risk = "warning"
            else:
                name = "Unknown provider"
                note = "Unknown — may log DNS queries"
                risk = "critical"
            dns_info.append({"ip": ip, "name": name, "note": note, "risk": risk})

        return dns_info

    def get_wifi_profiles(self) -> List[dict]:
        """Read saved Wi-Fi profiles and security (Windows)"""
        profiles = []
        if platform.system() != "Windows":
            return profiles
        try:
            result = subprocess.run(["netsh", "wlan", "show", "profiles"],
                                    capture_output=True, text=True, timeout=5)
            for line in result.stdout.splitlines():
                if "All User Profile" in line:
                    name = line.split(":")[-1].strip()
                    det = subprocess.run(
                        ["netsh", "wlan", "show", "profile", f"name={name}", "key=clear"],
                        capture_output=True, text=True, timeout=5
                    )
                    auth, cipher, pw_exposed = "Unknown", "Unknown", False
                    for dline in det.stdout.splitlines():
                        if "Authentication" in dline and ":" in dline:
                            auth = dline.split(":")[-1].strip()
                        if "Cipher" in dline and ":" in dline:
                            cipher = dline.split(":")[-1].strip()
                        if "Key Content" in dline and ":" in dline:
                            pw_exposed = True
                    risk = "critical" if "Open" in auth else "warning" if pw_exposed else "low"
                    profiles.append({"ssid": name, "auth": auth, "cipher": cipher,
                                     "password_visible": pw_exposed, "risk": risk})
        except Exception:
            pass
        return profiles


# ─────────────────────────────────────────────
# PROCESS MONITOR — psutil 6.x compatible
# ─────────────────────────────────────────────

class ProcessMonitor:
    """Real process permission and behavior auditor"""

    def get_processes_with_permissions(self) -> List[ProcessPermission]:
        """
        psutil 6.x FIX:
        - Do NOT include 'connections' or 'open_files' in process_iter() attrs
        - Call proc.net_connections() (psutil 6.x) or proc.connections() (5.x) separately
        """
        results = []
        # Only use attrs that are safe in psutil 6.x
        SAFE_ATTRS = ["pid", "name", "exe", "status", "username", "memory_info", "create_time"]

        for proc in psutil.process_iter(SAFE_ATTRS):
            try:
                info = proc.info
                if info.get("status") == psutil.STATUS_ZOMBIE:
                    continue

                name = (info.get("name") or "").strip()
                exe  = (info.get("exe")  or "").strip()
                pid  = info.get("pid", 0)

                if not name:
                    continue

                permissions = []
                risk_level  = "low"
                conn_count  = 0
                open_sens   = []

                # ── Network connections ──
                # psutil 6.x uses proc.net_connections(); 5.x uses proc.connections()
                try:
                    conns = proc.net_connections()      # psutil 6.x
                    conn_count = len([c for c in conns if c.status in ("ESTABLISHED", "SYN_SENT")])
                except AttributeError:
                    try:
                        conns = proc.connections()      # psutil 5.x fallback
                        conn_count = len([c for c in conns if c.status == "ESTABLISHED"])
                    except Exception:
                        conn_count = 0
                except (psutil.AccessDenied, psutil.NoSuchProcess, Exception):
                    conn_count = 0

                # ── Open files (sensitive path detection) ──
                try:
                    files = proc.open_files()
                    for f in files:
                        pl = f.path.lower().replace("/", "\\")
                        if any(sd in pl for sd in SENSITIVE_DIRS_WIN):
                            open_sens.append(f.path)
                            if "Sensitive Files" not in permissions:
                                permissions.append("Sensitive Files")
                                risk_level = "high"
                except (psutil.AccessDenied, psutil.NoSuchProcess, Exception):
                    pass

                # ── Memory / CPU ──
                mem_mb = 0.0
                try:
                    mi = info.get("memory_info")
                    if mi:
                        mem_mb = mi.rss / 1_048_576
                except Exception:
                    pass

                cpu_pct = 0.0
                # cpu_percent(interval=None) returns 0.0 on first call per process.
                # We skip the blocking interval=0.1 call to keep process scan fast.
                # CPU% column shows 0.0 until psutil has had two measurements.

                username = info.get("username") or ""

                # ── Suspicious name patterns ──
                for pat in SUSPICIOUS_NAME_PATTERNS:
                    if pat in name.lower():
                        permissions.append(f"⚠️ Suspicious: '{pat}'")
                        risk_level = "critical"

                # ── Known app database ──
                if name.lower() in KNOWN_RISK_PROCESSES:
                    kperms, krisk = KNOWN_RISK_PROCESSES[name.lower()]
                    for p in kperms:
                        if p not in permissions:
                            permissions.append(p)
                    rank = ["low", "medium", "high", "critical"]
                    if rank.index(krisk) > rank.index(risk_level):
                        risk_level = krisk

                # ── Network volume flags ──
                if conn_count > 50:
                    permissions.append(f"⚠️ Excessive Network ({conn_count} conns)")
                    if risk_level == "low":
                        risk_level = "medium"
                elif conn_count > 8 and "Network" not in permissions:
                    permissions.append("Network")

                # ── System process from wrong path (MUST be in System32/SysWOW64) ──
                # Only flag the most commonly spoofed critical system processes
                if exe:
                    exe_lower = exe.lower()
                    is_sys32  = "system32" in exe_lower or "syswow64" in exe_lower
                    SPOOFED   = ("lsass.exe", "csrss.exe", "winlogon.exe")
                    if name.lower() in SPOOFED and not is_sys32:
                        permissions.append("⚠️ Critical system process running from non-standard path!")
                        risk_level = "critical"

                if permissions or conn_count > 3:
                    results.append(ProcessPermission(
                        pid=pid, name=name, exe=exe,
                        permissions=list(dict.fromkeys(permissions)),
                        risk_level=risk_level,
                        conn_count=conn_count,
                        open_sensitive_files=open_sens[:5],
                        memory_mb=round(mem_mb, 1),
                        cpu_percent=round(cpu_pct, 1),
                        username=username,
                        create_time=info.get("create_time", 0),
                    ))

            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
            except Exception:
                continue

        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        results.sort(key=lambda x: rank.get(x.risk_level, 4))
        return results

    def get_startup_items(self) -> List[StartupItem]:
        """Windows registry startup items"""
        items = []
        if platform.system() != "Windows":
            return items
        try:
            import winreg
            keys = [
                (winreg.HKEY_CURRENT_USER,  r"Software\Microsoft\Windows\CurrentVersion\Run",      "HKCU\\Run"),
                (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run",      "HKLM\\Run"),
                (winreg.HKEY_CURRENT_USER,  r"Software\Microsoft\Windows\CurrentVersion\RunOnce",  "HKCU\\RunOnce"),
                (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce",  "HKLM\\RunOnce"),
            ]
            for hive, path, label in keys:
                try:
                    key = winreg.OpenKey(hive, path, 0, winreg.KEY_READ)
                    i = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(key, i)
                            risk   = "low"
                            reason = ""
                            vl = value.lower()
                            if any(p in vl for p in ["\\temp\\", "%temp%", "appdata\\local\\temp"]):
                                risk, reason = "critical", "Launching from TEMP — malware indicator"
                            elif any(p in vl for p in ["powershell -enc", "mshta", "wscript", "cscript"]):
                                risk, reason = "high", "Obfuscated script execution"
                            elif "powershell" in vl or ("cmd.exe" in vl and "/c" in vl):
                                risk, reason = "medium", "Script in startup — review manually"
                            elif "appdata" in vl and "microsoft" not in vl:
                                # Only flag AppData entries that are truly unknown
                                # Known legitimate apps install to AppData by design
                                _KNOWN_APPDATA_APPS = [
                                    "slack", "signal", "discord", "teams", "zoom",
                                    "claude", "anthropic", "spotify", "telegram",
                                    "whatsapp", "webex", "cisco", "dropbox", "onedrive",
                                    "google", "chrome", "firefox", "brave", "opera",
                                    "proton", "bitwarden", "lastpass", "1password",
                                    "github", "git", "vscode", "code", "cursor",
                                    "notion", "obsidian", "figma", "loom",
                                    "update.exe", "squirrel",  # Electron auto-updaters
                                    "scrypted", "homebridge",
                                ]
                                is_known = any(k in vl for k in _KNOWN_APPDATA_APPS)
                                if not is_known:
                                    risk, reason = "medium", "Unknown app in AppData — verify manually"
                            items.append(StartupItem(name=name, path=value, hive=label,
                                                     risk_level=risk, reason=reason))
                            i += 1
                        except OSError:
                            break
                    winreg.CloseKey(key)
                except Exception:
                    pass
        except ImportError:
            pass
        return items

    def get_scheduled_tasks(self) -> List[dict]:
        """Suspicious scheduled tasks (Windows)"""
        tasks = []
        if platform.system() != "Windows":
            return tasks
        try:
            result = subprocess.run(
                ["schtasks", "/query", "/fo", "CSV", "/v"],
                capture_output=True, text=True, timeout=10
            )
            lines = result.stdout.splitlines()
            if not lines:
                return tasks
            headers = [h.strip('"') for h in lines[0].split(",")]
            for line in lines[1:100]:  # cap at 100
                try:
                    parts = [p.strip('"') for p in line.split(",")]
                    if len(parts) < len(headers):
                        continue
                    row = dict(zip(headers, parts))
                    action = row.get("Task To Run", "")
                    name   = row.get("TaskName", "")
                    if not action or not name:
                        continue
                    al = action.lower()
                    risk   = "low"
                    reason = ""
                    if any(p in al for p in ["\\temp\\", "%temp%"]):
                        risk, reason = "critical", "Task runs from TEMP — malware indicator"
                    elif "powershell -enc" in al or "mshta" in al:
                        risk, reason = "high", "Obfuscated script execution"
                    elif "powershell" in al:
                        risk, reason = "medium", "PowerShell task — review"
                    if risk != "low":
                        tasks.append({"name": name, "action": action,
                                      "risk": risk, "reason": reason})
                except Exception:
                    continue
        except Exception:
            pass
        return tasks

    def get_wmi_persistence(self) -> List[dict]:
        """
        Scan WMI event subscriptions — a stealthy persistence mechanism used by
        advanced malware (APTs, ransomware pre-staging).
        Uses Get-CimInstance (modern, replaces deprecated Get-WMIObject).
        """
        entries = []
        if platform.system() != "Windows":
            return entries
        try:
            ps_cmd = (
                "Get-CimInstance -Namespace root/subscription -ClassName __EventFilter "
                "| Select-Object Name,Query | ConvertTo-Json -Compress"
            )
            result = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive",
                 "-ExecutionPolicy", "Bypass", "-Command", ps_cmd],
                capture_output=True, text=True, timeout=12
            )
            if result.stdout.strip():
                import json as _json
                raw = result.stdout.strip()
                if raw.startswith("{"):
                    raw = f"[{raw}]"
                try:
                    filters = _json.loads(raw)
                    if isinstance(filters, dict):
                        filters = [filters]
                    for f in filters:
                        name  = f.get("Name", "?")
                        query = f.get("Query", "")
                        if name.startswith("BVTFilter") or name.startswith("SCM"):
                            continue
                        risk   = "high"
                        reason = "WMI Event Subscription — persists across reboots, survives most AV"
                        if any(s in query.lower() for s in
                               ["powershell", "cmd", "wscript", "cscript", "mshta"]):
                            risk   = "critical"
                            reason = "WMI subscription executes script — strong persistence IOC"
                        entries.append({
                            "name":   name,
                            "query":  query[:120],
                            "risk":   risk,
                            "reason": reason,
                            "type":   "WMI EventFilter",
                        })
                except Exception:
                    pass
        except Exception:
            pass

        # Also scan additional persistence registry keys beyond Run/RunOnce
        EXTRA_KEYS = [
            (r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
             "Winlogon — Userinit/Shell hijack"),
            (r"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
             "IFEO — debugger hijack"),
            (r"System\CurrentControlSet\Services",
             "Services — malicious service install"),
        ]
        try:
            import winreg
            for path, label in EXTRA_KEYS:
                try:
                    key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ)
                    # Just check it's readable — flag any non-standard Winlogon values
                    if "Winlogon" in label:
                        for val_name in ("Userinit", "Shell"):
                            try:
                                val, _ = winreg.QueryValueEx(key, val_name)
                                default = {"Userinit": "userinit.exe,",
                                           "Shell":    "explorer.exe"}
                                if val.strip().lower() != default.get(val_name, "").lower():
                                    entries.append({
                                        "name":   f"Winlogon\\{val_name}",
                                        "query":  val[:120],
                                        "risk":   "critical",
                                        "reason": f"Non-default {val_name} value — possible hijack",
                                        "type":   "Registry Hijack",
                                    })
                            except Exception:
                                pass
                    winreg.CloseKey(key)
                except Exception:
                    pass
        except ImportError:
            pass

        return entries


# ─────────────────────────────────────────────
# CLIPBOARD MONITOR
# ─────────────────────────────────────────────

class ClipboardMonitor:
    """Real-time clipboard PII scanner + process ownership + frequency anomaly detection"""

    PII_PATTERNS = {
        "SSN":             re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "Credit Card":     re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b"),
        "Email":           re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
        "Phone":           re.compile(r"\b(?:\+1[-.\s]?)?\(?[0-9]{3}\)?[-.\s]?[0-9]{3}[-.\s]?[0-9]{4}\b"),
        "IPv4":            re.compile(r"\b(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?:\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)){3}\b"),
        "Password Field":  re.compile(r"(?i)(?:password|passwd|pwd)\s*[:=]\s*\S+"),
        "API Key":         re.compile(r"(?i)(?:api[_\-]?key|secret[_\-]?key|access[_\-]?token)\s*[:=]\s*[A-Za-z0-9+/=_\-]{16,}"),
        "AWS Access Key":  re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "Private Key":     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "JWT Token":       re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b"),
    }

    # Processes that legitimately own clipboard frequently — don't flag these
    LEGIT_CLIPBOARD_PROCS = {
        "explorer.exe", "chrome.exe", "firefox.exe", "msedge.exe",
        "notepad.exe", "wordpad.exe", "winword.exe", "excel.exe",
        "outlook.exe", "code.exe", "idea64.exe", "pycharm64.exe",
        "slack.exe", "teams.exe", "discord.exe", "telegram.exe",
        "putty.exe", "wt.exe", "windowsterminal.exe", "cmd.exe",
        "powershell.exe", "python.exe", "python3.exe",
        # Screenshot / snipping tools — legitimately own clipboard after capture
        "snippingtool.exe", "sniptool.exe", "screenclip.exe",
        "screensketch.exe", "greenshot.exe", "sharex.exe",
        "lightshot.exe", "snagit32.exe", "techsmith capture.exe",
        # Password managers — clipboard is their job
        "keepass.exe", "keepassxc.exe", "bitwarden.exe", "1password.exe",
        "lastpass.exe", "dashlane.exe",
        # Media / creative
        "mspaint.exe", "gimp-2.10.exe", "photoshop.exe",
    }

    def __init__(self, callback: Callable[[ThreatEvent], None]):
        self.callback   = callback
        self.last_hash  = ""
        self.running    = False
        self._thread: Optional[threading.Thread] = None
        self._last_seq  = 0
        # Frequency tracking: only count when sequence number CHANGES (new write)
        # {pid: [timestamps of actual writes]}
        self._proc_write_times: Dict[int, list] = {}
        self._proc_lock = threading.Lock()
        self._last_owner_pid: int = 0

    def start(self):
        self.running = True
        self._thread = threading.Thread(target=self._loop, daemon=True, name="ClipboardMon")
        self._thread.start()

    def stop(self):
        self.running = False

    def _get_clipboard_owner_process(self) -> Optional[tuple]:
        """Return (pid, name) of process that currently owns the clipboard."""
        if platform.system() != "Windows":
            return None
        try:
            user32 = ctypes.windll.user32
            hwnd   = user32.GetClipboardOwner()
            if not hwnd:
                return None
            pid = ctypes.c_ulong(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            pid_val = pid.value
            if not pid_val:
                return None
            try:
                return (pid_val, psutil.Process(pid_val).name())
            except Exception:
                return (pid_val, "Unknown")
        except Exception:
            return None

    def _check_frequency_anomaly(self, pid: int, proc_name: str) -> bool:
        """
        Flag if a non-whitelisted process has WRITTEN to clipboard
        more than 8 times in 30 seconds. Only counts actual writes
        (sequence number changes), not passive ownership checks.
        Threshold is higher (8 vs 10) and window is wider (30s vs 20s)
        to reduce false positives on paste-heavy workflows.
        """
        if proc_name.lower() in self.LEGIT_CLIPBOARD_PROCS:
            return False
        now = time.time()
        with self._proc_lock:
            times = self._proc_write_times.setdefault(pid, [])
            times.append(now)
            cutoff = now - 30
            self._proc_write_times[pid] = [t for t in times if t > cutoff]
            count = len(self._proc_write_times[pid])
        return count > 8

    def _loop(self):
        while self.running:
            try:
                if platform.system() == "Windows":
                    user32 = ctypes.windll.user32
                    seq    = user32.GetClipboardSequenceNumber()

                    # Only act when clipboard CONTENT ACTUALLY CHANGED
                    if seq != self._last_seq:
                        self._last_seq = seq

                        # ── Who wrote this? ──
                        owner = self._get_clipboard_owner_process()

                        # ── Frequency anomaly: track writes per process ──
                        if owner:
                            pid, proc_name = owner
                            # Record this write for frequency tracking
                            now = time.time()
                            with self._proc_lock:
                                self._proc_write_times.setdefault(pid, []).append(now)

                            if self._check_frequency_anomaly(pid, proc_name):
                                evt_id = hash(f"clip_freq_{pid}_{proc_name}")
                                self.callback(ThreatEvent(
                                    id=evt_id,
                                    severity="critical",
                                    category="clipboard",
                                    title=f"Clipboard Hijack Behavior: {proc_name} (PID {pid})",
                                    detail=(f"{proc_name} has written to clipboard 8+ times in "
                                            f"30 seconds — consistent with clipper malware behavior."),
                                    source="Clipboard Monitor",
                                    raw_data={"pid": pid, "process": proc_name}
                                ))

                        # ── PII scan on new clipboard content ──
                        content = self._read_clipboard()
                        if content:
                            h = hashlib.md5(content.encode("utf-8", errors="ignore")).hexdigest()
                            if h != self.last_hash:
                                self.last_hash = h
                                for pii_type, _ in self._scan(content):
                                    owner_str = f" (written by {owner[1]})" if owner else ""
                                    self.callback(ThreatEvent(
                                        id=hash(f"clip_{pii_type}_{h}"),
                                        severity="critical",
                                        category="clipboard",
                                        title=f"PII in Clipboard: {pii_type}{owner_str}",
                                        detail=f"Clipboard contains {pii_type} — clear after use.",
                                        source="Clipboard Monitor",
                                        raw_data={"pii_type": pii_type}
                                    ))
                else:
                    # Non-Windows fallback: poll content
                    content = self._read_clipboard()
                    if content:
                        h = hashlib.md5(content.encode("utf-8", errors="ignore")).hexdigest()
                        if h != self.last_hash:
                            self.last_hash = h
                            for pii_type, _ in self._scan(content):
                                self.callback(ThreatEvent(
                                    id=hash(f"clip_{pii_type}_{h}"),
                                    severity="critical", category="clipboard",
                                    title=f"PII in Clipboard: {pii_type}",
                                    detail=f"Clipboard contains {pii_type} — clear after use.",
                                    source="Clipboard Monitor",
                                    raw_data={"pii_type": pii_type}
                                ))
            except Exception:
                pass
            time.sleep(0.5)

    def _read_clipboard(self) -> Optional[str]:
        if platform.system() == "Windows":
            try:
                user32   = ctypes.windll.user32
                kernel32 = ctypes.windll.kernel32
                seq      = user32.GetClipboardSequenceNumber()
                if seq == self._last_seq:
                    return None
                self._last_seq = seq
                if not user32.OpenClipboard(0):
                    return None
                try:
                    handle = user32.GetClipboardData(13)  # CF_UNICODETEXT
                    if not handle:
                        return None
                    ptr = kernel32.GlobalLock(handle)
                    if not ptr:
                        return None
                    try:
                        return ctypes.wstring_at(ptr)
                    finally:
                        kernel32.GlobalUnlock(handle)
                finally:
                    user32.CloseClipboard()
            except Exception:
                return None
        else:
            try:
                import pyperclip
                return pyperclip.paste()
            except Exception:
                return None

    def _scan(self, text: str) -> List[Tuple[str, str]]:
        return [(k, m.group()) for k, pat in self.PII_PATTERNS.items() if (m := pat.search(text))]

    def check_text(self, text: str) -> List[Tuple[str, str]]:
        return self._scan(text)


# ─────────────────────────────────────────────
# BREACH CHECKER
# ─────────────────────────────────────────────

class BreachChecker:
    def __init__(self, api_key: str = ""):
        self.api_key = api_key

    def check_password(self, password: str) -> dict:
        import urllib.request
        sha1   = hashlib.sha1(password.encode()).hexdigest().upper()
        prefix, suffix = sha1[:5], sha1[5:]
        try:
            req = urllib.request.Request(
                f"https://api.pwnedpasswords.com/range/{prefix}",
                headers={"User-Agent": "PrivacyShield-NEATLABS/2.0", "Add-Padding": "true"}
            )
            with urllib.request.urlopen(req, timeout=8) as r:
                for line in r.read().decode().splitlines():
                    h, count = line.split(":")
                    if h == suffix:
                        return {"pwned": True, "count": int(count)}
            return {"pwned": False, "count": 0}
        except Exception as e:
            return {"error": str(e), "pwned": None}

    def check_email(self, email: str) -> dict:
        if not self.api_key:
            return {"error": "HIBP API key required — get one at haveibeenpwned.com/API/Key"}
        import urllib.request, json as _json
        try:
            req = urllib.request.Request(
                f"https://haveibeenpwned.com/api/v3/breachedaccount/{urllib.parse.quote(email)}",
                headers={"hibp-api-key": self.api_key, "User-Agent": "PrivacyShield-NEATLABS/2.0"}
            )
            with urllib.request.urlopen(req, timeout=10) as r:
                return {"error": None, "breaches": _json.loads(r.read()), "clean": False}
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return {"error": None, "breaches": [], "clean": True}
            if e.code == 401:
                return {"error": "Invalid API key"}
            if e.code == 429:
                return {"error": "Rate limited — wait 60 seconds"}
            return {"error": f"HTTP {e.code}"}
        except Exception as e:
            return {"error": str(e)}


# ─────────────────────────────────────────────
# PRIVACY SCORE ENGINE
# ─────────────────────────────────────────────

class PrivacyScoreEngine:
    def calculate(self,
                  connections: List[NetworkConnection] = None,
                  processes: List[ProcessPermission] = None,
                  breach_count: int = 0,
                  broker_exposures: int = 0,
                  startup_items: List[StartupItem] = None,
                  dns_issues: int = 0) -> dict:

        connections   = connections   or []
        processes     = processes     or []
        startup_items = startup_items or []

        score, deductions = 100, []

        suspicious   = [c for c in connections if c.is_suspicious]
        data_brokers = [c for c in connections if c.threat_type == "data-broker"]
        trackers     = [c for c in connections if c.threat_type in ("tracker", "analytics", "ad")]
        session_rep  = [c for c in connections if c.threat_type == "session-replay"]

        if data_brokers:
            ded = min(len(data_brokers) * 10, 25)
            score -= ded
            deductions.append(f"-{ded}  {len(data_brokers)} active data-broker connection(s)")
        if trackers:
            ded = min(len(trackers) * 4, 15)
            score -= ded
            deductions.append(f"-{ded}  {len(trackers)} tracker/analytics connection(s)")
        if session_rep:
            ded = min(len(session_rep) * 8, 20)
            score -= ded
            deductions.append(f"-{ded}  {len(session_rep)} session-replay script(s) active")

        critical_procs = [p for p in processes if p.risk_level == "critical"]
        high_procs     = [p for p in processes if p.risk_level == "high"]
        if critical_procs:
            ded = min(len(critical_procs) * 15, 30)
            score -= ded
            deductions.append(f"-{ded}  {len(critical_procs)} critical-risk process(es)")
        if high_procs:
            ded = min(len(high_procs) * 5, 15)
            score -= ded
            deductions.append(f"-{ded}  {len(high_procs)} high-risk process(es)")

        if breach_count:
            ded = min(breach_count * 7, 20)
            score -= ded
            deductions.append(f"-{ded}  Email found in {breach_count} breach database(s)")

        if broker_exposures:
            ded = min(broker_exposures * 3, 15)
            score -= ded
            deductions.append(f"-{ded}  {broker_exposures} data broker exposure(s)")

        risky_startup = [s for s in startup_items if s.risk_level in ("critical", "high")]
        if risky_startup:
            ded = min(len(risky_startup) * 8, 15)
            score -= ded
            deductions.append(f"-{ded}  {len(risky_startup)} suspicious startup item(s)")

        if dns_issues:
            ded = min(dns_issues * 5, 10)
            score -= ded
            deductions.append(f"-{ded}  DNS privacy concern(s)")

        score = max(0, min(100, score))

        if score >= 85:   label, color = "SECURE",   "#00FF9D"
        elif score >= 70: label, color = "GOOD",     "#7FD4A0"
        elif score >= 55: label, color = "FAIR",     "#FFD700"
        elif score >= 35: label, color = "AT RISK",  "#FFB800"
        else:             label, color = "CRITICAL", "#FF3366"

        return {
            "score":          score,
            "label":          label,
            "color":          color,
            "deductions":     deductions,
            "network_score":  max(0, 100 - len(suspicious) * 8),
            "process_score":  max(0, 100 - len(critical_procs) * 15 - len(high_procs) * 5),
            "breach_score":   max(0, 100 - breach_count * 12),
            "broker_score":   max(0, 100 - broker_exposures * 6),
            "suspicious_connections": len(suspicious),
            "critical_processes":     len(critical_procs),
        }
