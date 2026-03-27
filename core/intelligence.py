"""
PRIVACY SHIELD™ — Intelligence Engine v1.0
DNS Cache Monitor · TLS Certificate Inspector · DLL Injection Auditor
Connection Behavior Baseliner · Data Volume Anomaly · Breach Correlator
NEATLABS™
"""

import subprocess
import socket
import ssl
import platform
import threading
import time
import os
import re
import hashlib
import json
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass, field
import psutil


# ─────────────────────────────────────────────────────────────────────────────
# DATA CLASSES
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class DNSEntry:
    hostname:    str
    ip:          str
    ttl:         int
    first_seen:  str
    risk_score:  int        # 0-100
    risk_reason: str
    is_new:      bool = False
    threat_type: str = ""


@dataclass
class TLSCertInfo:
    host:         str
    ip:           str
    process:      str
    subject:      str
    issuer:       str
    issued:       str
    expires:      str
    days_left:    int
    self_signed:  bool
    recently_issued: bool   # < 30 days old
    risk_level:   str
    risk_reason:  str


@dataclass
class DLLEntry:
    process:     str
    pid:         int
    dll_path:    str
    dll_name:    str
    risk_level:  str
    risk_reason: str
    signed:      bool = True


@dataclass
class ConnectionBaseline:
    process:       str
    remote_ip:     str
    remote_host:   str
    port:          int
    first_seen:    str
    last_seen:     str
    hit_count:     int
    is_anomaly:    bool
    anomaly_reason: str = ""


@dataclass
class VolumeAnomaly:
    process:     str
    pid:         int
    bytes_sent:  int
    bytes_recv:  int
    baseline_sent: int
    baseline_recv: int
    ratio:       float
    is_anomaly:  bool
    reason:      str


# ─────────────────────────────────────────────────────────────────────────────
# KNOWN-GOOD DNS DOMAINS (reduce false positives)
# ─────────────────────────────────────────────────────────────────────────────

KNOWN_GOOD_DOMAINS = {
    # Microsoft
    "microsoft.com", "windows.com", "windowsupdate.com", "msftconnecttest.com",
    "msftncsi.com", "live.com", "outlook.com", "office.com", "office365.com",
    "azure.com", "azureedge.net", "msecnd.net", "visualstudio.com", "bing.com",
    "skype.com", "xbox.com", "microsoftonline.com", "sharepoint.com",
    # Google
    "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com",
    "googlevideo.com", "googletagmanager.com", "goo.gl", "gmail.com",
    "youtube.com", "ytimg.com", "ggpht.com", "google-analytics.com",
    # Apple
    "apple.com", "icloud.com", "mzstatic.com", "akamaized.net",
    # CDNs / Infra
    "cloudflare.com", "cloudfront.net", "fastly.net", "akamai.net",
    "akamaitechnologies.com", "amazonaws.com", "awsstatic.com",
    "github.com", "githubusercontent.com", "github.io",
    # Security/AV
    "avast.com", "avg.com", "malwarebytes.com", "symantec.com",
    "kaspersky.com", "eset.com", "bitdefender.com", "mcafee.com",
    # Common apps
    "spotify.com", "discord.com", "slack.com", "zoom.us", "dropbox.com",
    "onedrive.com", "box.com", "adobe.com", "mozilla.org", "firefox.com",
    "chrome.google.com", "chromium.org", "nvidia.com", "amd.com", "intel.com",
    # Update services
    "update.microsoft.com", "download.windowsupdate.com",
    "au.download.windowsupdate.com", "dl.delivery.mp.microsoft.com",
}

# Suspicious TLDs that warrant closer inspection
SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq",   # Free/abuse-prone TLDs
    ".top", ".xyz", ".club", ".online",   # Commonly abused
    ".ru", ".cn", ".ir", ".kp",           # High-risk country TLDs
}

# High-risk DLL locations (DLLs from here are suspicious)
HIGH_RISK_DLL_PATHS = [
    "\\temp\\", "\\tmp\\", "\\appdata\\local\\temp\\",
    "\\downloads\\", "\\desktop\\",
    "\\public\\", "\\programdata\\temp\\",
    "\\recycle", "\\$recycle.bin\\",
]

# Legitimate DLL paths (no alert needed)
LEGIT_DLL_PATHS = [
    "\\windows\\system32\\", "\\windows\\syswow64\\",
    "\\windows\\winsxs\\", "\\program files\\",
    "\\program files (x86)\\", "\\programdata\\",
]


# ─────────────────────────────────────────────────────────────────────────────
# DNS CACHE MONITOR
# ─────────────────────────────────────────────────────────────────────────────

class DNSCacheMonitor:
    """Parse Windows DNS cache and score each resolved domain."""

    def __init__(self):
        self._known_hosts: set = set()
        self._lock = threading.Lock()
        self._loaded = False

    def get_dns_cache(self) -> List[DNSEntry]:
        """Read Windows DNS client cache via ipconfig /displaydns."""
        if platform.system() != "Windows":
            return self._demo_entries()
        try:
            result = subprocess.run(
                ["ipconfig", "/displaydns"],
                capture_output=True, text=True, timeout=8,
                encoding="utf-8", errors="replace"
            )
            return self._parse_displaydns(result.stdout)
        except Exception:
            return []

    def _parse_displaydns(self, output: str) -> List[DNSEntry]:
        entries = []
        current_host = None
        current_ip   = None
        current_ttl  = 0

        for line in output.splitlines():
            line = line.strip()

            # New record block starts with a hostname line
            if line and not line.startswith("-") and ":" not in line and "." in line:
                if current_host and current_ip:
                    entries.append(self._score_entry(current_host, current_ip, current_ttl))
                current_host = line.lower().rstrip(".")
                current_ip   = None
                current_ttl  = 0

            elif "Record Name" in line or "Record name" in line:
                parts = line.split(":", 1)
                if len(parts) > 1:
                    current_host = parts[1].strip().lower().rstrip(".")

            elif "Time To Live" in line or "TTL" in line:
                try:
                    current_ttl = int(line.split(":")[-1].strip())
                except Exception:
                    pass

            elif "A (Host) Record" in line or "AAAA" in line:
                try:
                    ip = line.split(":")[-1].strip()
                    if re.match(r"[\d\.:a-fA-F]+", ip):
                        current_ip = ip
                except Exception:
                    pass

        if current_host and current_ip:
            entries.append(self._score_entry(current_host, current_ip, current_ttl))

        # Deduplicate by hostname
        seen = set()
        unique = []
        for e in entries:
            if e.hostname not in seen:
                seen.add(e.hostname)
                unique.append(e)

        return unique

    def _score_entry(self, hostname: str, ip: str, ttl: int) -> DNSEntry:
        risk_score  = 0
        risk_reason = ""
        threat_type = ""

        # Check if this is a new host we haven't seen before
        with self._lock:
            is_new = hostname not in self._known_hosts
            if self._loaded:
                if is_new:
                    risk_score  = max(risk_score, 20)
                    risk_reason = "First time seen"
            self._known_hosts.add(hostname)

        # Known-good domain check (suffix match)
        for good in KNOWN_GOOD_DOMAINS:
            if hostname.endswith(good) or hostname == good:
                return DNSEntry(
                    hostname=hostname, ip=ip, ttl=ttl,
                    first_seen=datetime.now().strftime("%H:%M:%S"),
                    risk_score=0, risk_reason="Known legitimate service",
                    is_new=is_new, threat_type="")

        # Suspicious TLD
        for tld in SUSPICIOUS_TLDS:
            if hostname.endswith(tld):
                risk_score  = max(risk_score, 65)
                risk_reason = f"Suspicious TLD: {tld}"
                threat_type = "suspicious-tld"
                break

        # Very short TTL (<= 60s) can indicate fast-flux C2
        if ttl > 0 and ttl <= 60:
            risk_score  = max(risk_score, 45)
            risk_reason += (" · " if risk_reason else "") + f"Very low TTL ({ttl}s) — possible fast-flux"
            threat_type = threat_type or "fast-flux"

        # Long random-looking subdomain (DGA indicator)
        parts = hostname.split(".")
        if parts:
            sub = parts[0]
            if len(sub) > 16 and re.match(r"^[a-z0-9]+$", sub):
                entropy = len(set(sub)) / len(sub)
                if entropy > 0.6:
                    risk_score  = max(risk_score, 55)
                    risk_reason += (" · " if risk_reason else "") + "High-entropy subdomain (possible DGA)"
                    threat_type = threat_type or "dga-indicator"

        # IP in high-risk ranges
        if ip.startswith(("185.","195.","91.","194.","5.","37.","45.")):
            risk_score = max(risk_score, 30)
            risk_reason += (" · " if risk_reason else "") + "IP in commonly abused range"

        if not risk_reason:
            risk_reason = "No issues detected"

        return DNSEntry(
            hostname=hostname, ip=ip, ttl=ttl,
            first_seen=datetime.now().strftime("%H:%M:%S"),
            risk_score=risk_score, risk_reason=risk_reason,
            is_new=is_new, threat_type=threat_type,
        )

    def _demo_entries(self) -> List[DNSEntry]:
        """Non-Windows placeholder."""
        return []

    def mark_loaded(self):
        """Call once after first scan so subsequent scans can detect new entries."""
        with self._lock:
            self._loaded = True


# ─────────────────────────────────────────────────────────────────────────────
# TLS CERTIFICATE INSPECTOR
# ─────────────────────────────────────────────────────────────────────────────

class TLSInspector:
    """Inspect TLS certificates on established HTTPS connections."""

    def __init__(self):
        self._cache: Dict[str, TLSCertInfo] = {}
        self._lock  = threading.Lock()

    def inspect_connection(self, host: str, ip: str,
                           process: str, timeout: float = 2.0) -> Optional[TLSCertInfo]:
        """Grab TLS cert for a host:443 connection. Returns None on failure."""
        cache_key = f"{host}:{ip}"
        with self._lock:
            if cache_key in self._cache:
                return self._cache[cache_key]

        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode    = ssl.CERT_NONE  # We inspect, not validate

            with socket.create_connection((ip, 443), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert    = ssock.getpeercert()
                    der     = ssock.getpeercert(binary_form=True)
                    cipher  = ssock.cipher()

            if not cert:
                return None

            # Parse subject/issuer
            def _get_field(rdns, field):
                for rdn in rdns:
                    for k, v in rdn:
                        if k == field:
                            return v
                return "?"

            subj_rdns = cert.get("subject", [])
            issu_rdns = cert.get("issuer", [])
            subject   = _get_field(subj_rdns, "commonName")
            issuer    = _get_field(issu_rdns, "organizationName") or \
                        _get_field(issu_rdns, "commonName")

            # Parse dates
            not_before = cert.get("notBefore", "")
            not_after  = cert.get("notAfter", "")

            try:
                issued  = datetime.strptime(not_before, "%b %d %H:%M:%S %Y %Z")
                expires = datetime.strptime(not_after,  "%b %d %H:%M:%S %Y %Z")
                days_left = (expires - datetime.utcnow()).days
                issued_str  = issued.strftime("%Y-%m-%d")
                expires_str = expires.strftime("%Y-%m-%d")
                recently_issued = (datetime.utcnow() - issued).days < 30
                age_days        = (datetime.utcnow() - issued).days
            except Exception:
                days_left = -1
                issued_str = expires_str = "?"
                recently_issued = False
                age_days = 999

            # Self-signed: issuer == subject (CN match)
            self_signed = (subject.lower() == issuer.lower()) or \
                          ("self" in issuer.lower())

            # Risk assessment
            risk_level  = "low"
            risk_reason = ""

            if self_signed:
                risk_level  = "high"
                risk_reason = "Self-signed certificate — no trusted CA"
            elif days_left < 0:
                risk_level  = "critical"
                risk_reason = f"Certificate EXPIRED {abs(days_left)} days ago"
            elif days_left < 14:
                risk_level  = "high"
                risk_reason = f"Expires in {days_left} days"
            elif recently_issued and age_days < 7:
                risk_level  = "medium"
                risk_reason = f"Cert issued {age_days} days ago — very new infrastructure"
            elif recently_issued:
                risk_level  = "low"
                risk_reason = f"Cert issued {age_days} days ago"

            # Let's Encrypt on unknown domain = worth noting
            if "let's encrypt" in issuer.lower() and not any(
                    host.endswith(g) for g in KNOWN_GOOD_DOMAINS):
                if risk_level == "low":
                    risk_level  = "medium"
                    risk_reason = "Let's Encrypt cert on unknown domain — verify legitimacy"

            info = TLSCertInfo(
                host=host, ip=ip, process=process,
                subject=subject, issuer=issuer,
                issued=issued_str, expires=expires_str,
                days_left=days_left, self_signed=self_signed,
                recently_issued=recently_issued,
                risk_level=risk_level, risk_reason=risk_reason,
            )
            with self._lock:
                self._cache[cache_key] = info
            return info

        except Exception:
            return None

    def inspect_all_https(self, connections: list) -> List[TLSCertInfo]:
        """Inspect TLS certs for all HTTPS (port 443) connections in parallel."""
        results  = []
        threads  = []
        lock     = threading.Lock()

        def _check(c):
            if c.remote_port != 443:
                return
            host = c.remote_host if c.remote_host != c.remote_ip else c.remote_ip
            info = self.inspect_connection(host, c.remote_ip, c.process, timeout=2.0)
            if info:
                with lock:
                    results.append(info)

        for conn in connections[:20]:  # Cap at 20 to avoid hangs
            t = threading.Thread(target=_check, args=(conn,), daemon=True)
            threads.append(t)
            t.start()

        for t in threads:
            t.join(timeout=3.0)

        return results

    def clear_cache(self):
        with self._lock:
            self._cache.clear()


# ─────────────────────────────────────────────────────────────────────────────
# DLL INJECTION AUDITOR
# ─────────────────────────────────────────────────────────────────────────────

class DLLAuditor:
    """Scan loaded DLLs across processes for injection indicators."""

    def audit_all(self, max_procs: int = 80) -> List[DLLEntry]:
        """Scan loaded DLLs for all running processes."""
        results = []
        count   = 0

        for proc in psutil.process_iter(["pid", "name"]):
            if count >= max_procs:
                break
            try:
                pid  = proc.info["pid"]
                name = proc.info["name"] or "Unknown"
                maps = proc.memory_maps()
                count += 1

                for m in maps:
                    path = getattr(m, "path", "") or ""
                    if not path.lower().endswith(".dll"):
                        continue

                    entry = self._score_dll(name, pid, path)
                    if entry.risk_level != "low":
                        results.append(entry)

            except (psutil.AccessDenied, psutil.NoSuchProcess, Exception):
                continue

        return results

    def _score_dll(self, process: str, pid: int, dll_path: str) -> DLLEntry:
        path_lower  = dll_path.lower().replace("/", "\\")
        dll_name    = os.path.basename(dll_path)
        risk_level  = "low"
        risk_reason = ""

        # Check if from a high-risk location
        for risky in HIGH_RISK_DLL_PATHS:
            if risky in path_lower:
                risk_level  = "critical"
                risk_reason = f"DLL loaded from suspicious path: {risky}"
                break

        # If not already flagged, check if it's NOT in any known-good location
        if risk_level == "low":
            in_legit = any(legit in path_lower for legit in LEGIT_DLL_PATHS)
            if not in_legit and dll_path:
                # DLL from non-standard location
                risk_level  = "medium"
                risk_reason = "DLL loaded from non-standard directory"

        # Unsigned DLL heuristic: no version info in name (rough check)
        if dll_name.startswith("~") or re.match(r"^[a-f0-9]{8,}\.dll$", dll_name.lower()):
            risk_level  = "critical"
            risk_reason = "DLL with hash-like name — possible injected payload"

        return DLLEntry(
            process=process, pid=pid,
            dll_path=dll_path, dll_name=dll_name,
            risk_level=risk_level, risk_reason=risk_reason,
        )


# ─────────────────────────────────────────────────────────────────────────────
# CONNECTION BEHAVIOR BASELINER
# ─────────────────────────────────────────────────────────────────────────────

class ConnectionBaseliner:
    """
    Learns normal connection patterns from the DB and flags anomalies.
    Stored in ShieldDB connection_baseline table (we extend the DB schema).
    """

    def __init__(self, db):
        self.db = db
        self._ensure_table()

    def _ensure_table(self):
        try:
            with self.db._conn() as c:
                c.execute("""
                CREATE TABLE IF NOT EXISTS connection_baseline (
                    id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    process      TEXT NOT NULL,
                    remote_ip    TEXT NOT NULL,
                    remote_host  TEXT,
                    port         INTEGER,
                    first_seen   TEXT,
                    last_seen    TEXT,
                    hit_count    INTEGER DEFAULT 1,
                    UNIQUE(process, remote_ip, port)
                )""")
                c.execute("""
                CREATE TABLE IF NOT EXISTS process_io_baseline (
                    id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    process      TEXT NOT NULL UNIQUE,
                    avg_sent_kb  REAL DEFAULT 0,
                    avg_recv_kb  REAL DEFAULT 0,
                    sample_count INTEGER DEFAULT 0,
                    last_updated TEXT
                )""")
        except Exception:
            pass

    def record_connections(self, connections: list):
        """Record current connections to build the baseline."""
        now = datetime.now().isoformat()
        try:
            with self.db._conn() as c:
                for conn in connections:
                    c.execute("""
                        INSERT INTO connection_baseline
                            (process, remote_ip, remote_host, port, first_seen, last_seen, hit_count)
                        VALUES (?,?,?,?,?,?,1)
                        ON CONFLICT(process, remote_ip, port) DO UPDATE SET
                            last_seen = excluded.last_seen,
                            hit_count = hit_count + 1,
                            remote_host = excluded.remote_host
                    """, (conn.process, conn.remote_ip,
                          conn.remote_host, conn.remote_port, now, now))
        except Exception:
            pass

    def get_anomalies(self, connections: list) -> List[ConnectionBaseline]:
        """Flag connections not seen in the baseline. Suppressed until baseline has 20+ entries."""
        anomalies = []
        try:
            with self.db._conn() as c:
                total = c.execute("SELECT COUNT(*) FROM connection_baseline").fetchone()[0]

            # Don't fire anomaly alerts until baseline is seeded —
            # avoids flooding on first run when everything is "new"
            if total < 20:
                return []

            with self.db._conn() as c:
                for conn in connections:
                    row = c.execute("""
                        SELECT hit_count, first_seen FROM connection_baseline
                        WHERE process=? AND remote_ip=? AND port=?
                    """, (conn.process, conn.remote_ip, conn.remote_port)).fetchone()

                    is_anomaly     = False
                    anomaly_reason = ""

                    # Only flag never-before-seen connections to non-CDN IPs
                    if row is None:
                        # Skip well-known CDN/cloud IPs — these rotate constantly
                        geo = conn.remote_host.lower()
                        is_cdn = any(s in geo for s in [
                            "akamai", "cloudfront", "fastly", "amazonaws",
                            "azure", "google", "akamaitechnologies",
                            "awsglobalaccelerator", "cloudflare",
                        ])
                        if not is_cdn:
                            is_anomaly     = True
                            anomaly_reason = "First time this process contacted this IP:port"

                    # Always flag connections to known C2/exfil ports regardless of baseline
                    if conn.remote_port in (4444, 1080, 9050, 6667, 31337):
                        is_anomaly     = True
                        anomaly_reason = f"High-risk port {conn.remote_port} — investigate immediately"

                    if is_anomaly:
                        anomalies.append(ConnectionBaseline(
                            process=conn.process,
                            remote_ip=conn.remote_ip,
                            remote_host=conn.remote_host,
                            port=conn.remote_port,
                            first_seen=row["first_seen"] if row else datetime.now().isoformat(),
                            last_seen=datetime.now().isoformat(),
                            hit_count=row["hit_count"] if row else 0,
                            is_anomaly=True,
                            anomaly_reason=anomaly_reason,
                        ))
        except Exception:
            pass
        return anomalies

    def get_baseline_stats(self) -> Dict:
        """Summary stats about the learned baseline."""
        try:
            with self.db._conn() as c:
                total   = c.execute("SELECT COUNT(*) FROM connection_baseline").fetchone()[0]
                procs   = c.execute("SELECT COUNT(DISTINCT process) FROM connection_baseline").fetchone()[0]
                oldest  = c.execute("SELECT MIN(first_seen) FROM connection_baseline").fetchone()[0]
                return {"total_known": total, "known_processes": procs,
                        "baseline_since": (oldest or "")[:10]}
        except Exception:
            return {"total_known": 0, "known_processes": 0, "baseline_since": "—"}


# ─────────────────────────────────────────────────────────────────────────────
# DATA VOLUME ANOMALY DETECTOR
# ─────────────────────────────────────────────────────────────────────────────

class VolumeMonitor:
    """Track per-process I/O and flag anomalies vs rolling baseline."""

    def __init__(self, db):
        self.db = db
        self._snapshots: Dict[int, Tuple[int, int, float]] = {}  # pid→(sent,recv,ts)
        self._lock = threading.Lock()

    def snapshot(self) -> List[VolumeAnomaly]:
        """Take a snapshot and return anomalies vs baseline."""
        anomalies = []
        now       = time.time()

        for proc in psutil.process_iter(["pid", "name"]):
            try:
                pid  = proc.info["pid"]
                name = proc.info["name"] or "Unknown"

                try:
                    io = proc.io_counters()
                    sent = io.write_bytes
                    recv = io.read_bytes
                except Exception:
                    continue

                with self._lock:
                    prev = self._snapshots.get(pid)
                    self._snapshots[pid] = (sent, recv, now)

                if prev is None:
                    continue

                prev_sent, prev_recv, prev_ts = prev
                elapsed  = max(now - prev_ts, 1)
                d_sent   = max(sent - prev_sent, 0)
                d_recv   = max(recv - prev_recv, 0)
                rate_sent_kb = d_sent / 1024 / elapsed
                rate_recv_kb = d_recv / 1024 / elapsed

                # Get baseline from DB
                baseline = self._get_baseline(name)

                # Flag if rate is 10x above baseline
                is_anomaly = False
                reason     = ""

                if baseline and baseline["sample_count"] >= 5:
                    if rate_sent_kb > baseline["avg_sent_kb"] * 10 and rate_sent_kb > 100:
                        is_anomaly = True
                        reason = (f"Sending {rate_sent_kb:.0f} KB/s — "
                                  f"{rate_sent_kb/max(baseline['avg_sent_kb'],0.1):.0f}x above normal")
                    elif rate_recv_kb > baseline["avg_recv_kb"] * 10 and rate_recv_kb > 500:
                        is_anomaly = True
                        reason = (f"Receiving {rate_recv_kb:.0f} KB/s — "
                                  f"{rate_recv_kb/max(baseline['avg_recv_kb'],0.1):.0f}x above normal")

                # Always flag very high absolute rates regardless of baseline
                if rate_sent_kb > 5000:
                    is_anomaly = True
                    reason = f"Extremely high send rate: {rate_sent_kb:.0f} KB/s"

                # Update rolling baseline in DB
                self._update_baseline(name, rate_sent_kb, rate_recv_kb)

                if is_anomaly:
                    anomalies.append(VolumeAnomaly(
                        process=name, pid=pid,
                        bytes_sent=int(d_sent), bytes_recv=int(d_recv),
                        baseline_sent=int((baseline or {}).get("avg_sent_kb", 0)),
                        baseline_recv=int((baseline or {}).get("avg_recv_kb", 0)),
                        ratio=rate_sent_kb / max((baseline or {}).get("avg_sent_kb", 0.1), 0.1),
                        is_anomaly=True, reason=reason,
                    ))

            except (psutil.NoSuchProcess, psutil.AccessDenied, Exception):
                continue

        return anomalies

    def _get_baseline(self, process: str) -> Optional[Dict]:
        try:
            with self.db._conn() as c:
                row = c.execute("""
                    SELECT avg_sent_kb, avg_recv_kb, sample_count
                    FROM process_io_baseline WHERE process=?
                """, (process,)).fetchone()
            return dict(row) if row else None
        except Exception:
            return None

    def _update_baseline(self, process: str, sent_kb: float, recv_kb: float):
        """Exponential moving average update — no separate table needed."""
        try:
            with self.db._conn() as c:
                row = c.execute(
                    "SELECT avg_sent_kb, avg_recv_kb, sample_count FROM process_io_baseline WHERE process=?",
                    (process,)).fetchone()
                now = datetime.now().isoformat()
                if row:
                    n   = min(row["sample_count"] + 1, 100)
                    α   = 0.1   # EMA smoothing factor
                    new_sent = row["avg_sent_kb"] * (1-α) + sent_kb * α
                    new_recv = row["avg_recv_kb"] * (1-α) + recv_kb * α
                    c.execute("""
                        UPDATE process_io_baseline
                        SET avg_sent_kb=?, avg_recv_kb=?, sample_count=?, last_updated=?
                        WHERE process=?
                    """, (new_sent, new_recv, n, now, process))
                else:
                    c.execute("""
                        INSERT INTO process_io_baseline
                        (process, avg_sent_kb, avg_recv_kb, sample_count, last_updated)
                        VALUES (?,?,?,1,?)
                    """, (process, sent_kb, recv_kb, now))
        except Exception:
            pass


# ─────────────────────────────────────────────────────────────────────────────
# BREACH CORRELATOR
# ─────────────────────────────────────────────────────────────────────────────

class BreachCorrelator:
    """
    Cross-reference known breached services with currently active connections.
    Surfaces: "You're connected to Ticketmaster AND your Ticketmaster account was breached."
    """

    # Map of breach names → domain patterns to match against active connections
    BREACH_DOMAINS = {
        "AT&T":             ["att.com", "attcdn.com"],
        "Ticketmaster":     ["ticketmaster.com", "tmol.io", "livenation.com"],
        "LinkedIn":         ["linkedin.com", "licdn.com"],
        "Dropbox":          ["dropbox.com", "dropboxstatic.com"],
        "Adobe":            ["adobe.com", "adobestatic.com"],
        "Snapchat":         ["snapchat.com", "snap.com"],
        "Twitter/X":        ["twitter.com", "x.com", "twimg.com"],
        "Facebook/Meta":    ["facebook.com", "meta.com", "fbcdn.net"],
        "23andMe":          ["23andme.com"],
        "Change Healthcare":["changehealthcare.com"],
        "Trello":           ["trello.com", "atlassian.com"],
        "Canva":            ["canva.com"],
        "Gravatar":         ["gravatar.com", "en.gravatar.com"],
        "HaveIBeenPwned":   [],  # meta
        "LastPass":         ["lastpass.com"],
        "Twitch":           ["twitch.tv", "twitchcdn.net"],
        "Uber":             ["uber.com", "ubercab.com"],
        "Spotify":          ["spotify.com", "scdn.co"],
        "Slack":            ["slack.com", "slack-edge.com"],
    }

    def correlate(self, connections: list, breached_services: List[str]) -> List[Dict]:
        """
        connections:      list of NetworkConnection objects
        breached_services: list of breach names the user is known to be in
        """
        if not breached_services:
            return []

        active_domains = set()
        for conn in connections:
            host = conn.remote_host.lower()
            active_domains.add(host)

        hits = []
        for breach in breached_services:
            patterns = self.BREACH_DOMAINS.get(breach, [])
            for pat in patterns:
                for dom in active_domains:
                    if pat in dom:
                        hits.append({
                            "breach":  breach,
                            "domain":  dom,
                            "pattern": pat,
                            "message": (
                                f"You are actively connected to {dom} and your "
                                f"{breach} account was previously breached. "
                                f"Verify your credentials have been changed."
                            )
                        })
                        break

        return hits
