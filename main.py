"""
NEATLABS™ Windows Privacy Shield  v2.0
AI-Powered Personal Privacy Firewall for Windows
Copyright (c) 2026 NEATLABS™  |  MIT License

ARCHITECTURE:
  - Windows 10 1607+ / Python 3.8+
  - Windows-first: DPI awareness, registry/PowerShell/WMI/netsh integration
  - Thread-safe: all bg threads push callables to ui_queue, drained every 50ms
  - OpenAI gpt-4.1-nano (legacy openai==0.28 pattern — intentional)
  - SQLite WAL persistent threat history + score trending (core/database.py)
  - HTML reports via core/html_reporter.py
  - 12 tabs: Dashboard · Network · DNS Intel · Brokers · Breach · Processes ·
              Startup · Open Ports · Wi-Fi/DNS · AI Analyzer · History · Reports · Settings
"""

# ── App constants ──────────────────────────────────────────────────────────────
APP_NAME    = "NEATLABS™ Windows Privacy Shield"
APP_VERSION = "2.0"
APP_TITLE   = f"{APP_NAME}  v{APP_VERSION}  —  AI-Powered Personal Privacy Firewall"
MODEL_NAME  = "gpt-4.1-nano"

# ── Windows DPI Awareness — MUST be before any tkinter import ─────────────────
import sys, ctypes
if sys.platform == "win32":
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass

import customtkinter as ctk
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import threading
import queue
import time
import os
import json
import subprocess
import webbrowser
from datetime import datetime, timedelta
from typing import List, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.monitor import (
    NetworkMonitor, ProcessMonitor, ClipboardMonitor,
    BreachChecker, PrivacyScoreEngine, ThreatEvent
)
from core.brokers import DataBrokerManager
from core.ai_engine import AIEngine
from core.database import ShieldDB
from core.intelligence import (
    DNSCacheMonitor, TLSInspector, DLLAuditor,
    ConnectionBaseliner, VolumeMonitor, BreachCorrelator
)
from core.html_reporter import (
    full_assessment_report, network_report,
    broker_report, threat_brief, executive_summary
)

# ─────────────────────────────────────────────
# THEME — Palantir Aesthetic
# ─────────────────────────────────────────────
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

# Platform-safe font resolution
_IS_WIN  = sys.platform == "win32"
_MONO    = "Consolas"    if _IS_WIN else "Courier New"
_SANS    = "Segoe UI"    if _IS_WIN else "DejaVu Sans"
_EMOJI   = "Segoe UI Emoji" if _IS_WIN else "Noto Color Emoji"

C = {
    "bg":        "#04080F",
    "bg2":       "#080E18",
    "bg3":       "#0C1525",
    "bg4":       "#101E30",
    "border":    "#1A3050",
    "border2":   "#0D2040",
    "cyan":      "#00C8FF",
    "cyan_dim":  "#004D66",
    "green":     "#00FF88",
    "red":       "#FF2244",
    "amber":     "#FFAA00",
    "purple":    "#7755FF",
    "text":      "#C0D0E0",
    "text2":     "#8090A0",
    "dim":       "#405060",
    "white":     "#E8F0F8",
}

F = {
    "display":  (_MONO, 32, "bold"),
    "hero":     (_MONO, 22, "bold"),
    "title":    (_MONO, 17, "bold"),
    "header":   (_MONO, 14, "bold"),
    "section":  (_MONO, 13, "bold"),
    "mono":     (_MONO, 12),
    "mono_sm":  (_MONO, 11),
    "mono_xs":  (_MONO, 10),
    "body":     (_SANS,  13),
    "body_sm":  (_SANS,  12),
    "body_xs":  (_SANS,  11),
    "tab":      (_MONO, 12, "bold"),
}

SEV_COLOR   = {"critical": C["red"], "warning": C["amber"], "info": C["cyan"]}
CONFIG_FILE = os.path.join(os.path.expanduser("~"), ".privacy_shield_v2.json")
DB_PATH     = os.path.join(os.path.expanduser("~"), ".privacy_shield_v2.db")

# ─────────────────────────────────────────────
# QUICK GEO HELPER  (no network calls — instant)
# ─────────────────────────────────────────────
def _quick_geo(ip: str) -> str:
    """Instant IP owner hint from known prefix ranges. No HTTP calls."""
    if not ip or ip.startswith(("10.","172.1","172.2","172.3","192.168.","127.","::1")):
        return "Private"
    _CDN = [
        ("13.",   "AWS"),  ("52.",  "AWS"),  ("54.",  "AWS"),  ("3.",   "AWS"),
        ("34.",   "GCP"),  ("35.",  "GCP"),
        ("40.",   "Azure"),("20.",  "Azure"),("51.",  "Azure"),
        ("104.",  "CF/CDN"),("172.64.","CF"), ("172.65.","CF"),
        ("151.101.","Fastly"),("199.232.","Fastly"),
        ("185.199.","GitHub"),("140.82.","GitHub"),
        ("216.58.","Google"),("142.250.","Google"),("172.217.","Google"),
        ("31.13.", "Meta"), ("157.240.","Meta"),("69.171.","Meta"),
        ("204.79.","MSFT"), ("23.99.", "MSFT"),
        ("205.251.","Amzn"),("54.239.","Amzn"),
        ("17.",    "Apple"),("199.85.","OpenDNS"),
    ]
    for prefix, label in _CDN:
        if ip.startswith(prefix):
            return label
    return "—"

# ─────────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────────
def load_config() -> dict:
    d = {"api_key_openai": "", "api_key_anthropic": "",
         "api_key_hibp": "", "user_name": "", "user_email": ""}
    try:
        if os.path.exists(CONFIG_FILE):
            with open(CONFIG_FILE) as f:
                d.update(json.load(f))
    except Exception:
        pass
    return d


def _make_engine(config: dict) -> AIEngine:
    """Construct AIEngine from app config. Anthropic takes priority."""
    return AIEngine(
        openai_key=config.get("api_key_openai", ""),
        anthropic_key=config.get("api_key_anthropic", ""),
    )

def save_config(cfg: dict):
    try:
        with open(CONFIG_FILE, "w") as f:
            json.dump(cfg, f, indent=2)
    except Exception:
        pass

# ─────────────────────────────────────────────
# REUSABLE WIDGETS
# ─────────────────────────────────────────────
def _treeview(parent, cols_def: list, height=14) -> ttk.Treeview:
    style = ttk.Style()
    style.theme_use("clam")
    style.configure("PS.Treeview",
        background=C["bg2"], foreground=C["text"],
        fieldbackground=C["bg2"], rowheight=30,
        font=("Consolas", 11))
    style.configure("PS.Treeview.Heading",
        background=C["bg3"], foreground=C["cyan"],
        font=("Consolas", 10, "bold"), relief="flat",
        borderwidth=0)
    style.map("PS.Treeview",
        background=[("selected", C["bg4"])],
        foreground=[("selected", C["cyan"])])
    style.layout("PS.Treeview", [
        ("PS.Treeview.treearea", {"sticky": "nswe"})
    ])

    cols = [c[0] for c in cols_def]
    tv = ttk.Treeview(parent, columns=cols, show="headings",
                      style="PS.Treeview", selectmode="browse", height=height)
    for cid, width, label in cols_def:
        tv.heading(cid, text=label)
        tv.column(cid, width=width, minwidth=40, stretch=False)
    tv.tag_configure("critical", foreground=C["red"])
    tv.tag_configure("high",     foreground=C["amber"])
    tv.tag_configure("medium",   foreground=C["cyan"])
    tv.tag_configure("low",      foreground=C["dim"])
    tv.tag_configure("safe",     foreground=C["green"])
    tv.tag_configure("sent",     foreground=C["green"])
    return tv

def _card(parent, accent: str = None, **kw) -> ctk.CTkFrame:
    kw.setdefault("fg_color",     C["bg2"])
    kw.setdefault("border_color", C["border"])
    kw.setdefault("border_width", 1)
    kw.setdefault("corner_radius", 4)
    f = ctk.CTkFrame(parent, **kw)
    if accent:
        # Left accent bar (simulated with a narrow frame)
        bar = ctk.CTkFrame(f, fg_color=accent, width=3, corner_radius=0)
        bar.place(relx=0, rely=0, relheight=1, anchor="nw")
    return f

def _section_label(parent, text: str, color: str = None) -> ctk.CTkLabel:
    return ctk.CTkLabel(parent, text=text, font=F["section"],
                        text_color=color or C["cyan"])

def _divider(parent) -> ctk.CTkFrame:
    return ctk.CTkFrame(parent, fg_color=C["border"], height=1, corner_radius=0)

def _btn(parent, text: str, cmd, color: str = None, border: str = None,
         danger: bool = False, **kw) -> ctk.CTkButton:
    if danger:
        color  = "#1A0810"
        border = C["red"]
        kw.setdefault("text_color", C["red"])
    else:
        color  = color  or C["bg4"]
        border = border or C["cyan"]
        kw.setdefault("text_color", border)
    kw.setdefault("height",        36)
    kw.setdefault("corner_radius", 4)
    kw.setdefault("font",          F["body_sm"])
    return ctk.CTkButton(parent, text=text, command=cmd,
                         fg_color=color, hover_color=C["bg4"],
                         border_color=border, border_width=1, **kw)

class ScrollCard(ctk.CTkScrollableFrame):
    def __init__(self, parent, **kw):
        kw.setdefault("fg_color", C["bg2"])
        super().__init__(parent, **kw)
        self.grid_columnconfigure(0, weight=1)
    def clear(self):
        for w in self.winfo_children():
            w.destroy()

# ─────────────────────────────────────────────
# THREAT ROW WIDGET
# ─────────────────────────────────────────────
class ThreatRow(ctk.CTkFrame):
    def __init__(self, parent, evt: ThreatEvent, **kw):
        bg   = {"critical":"#110408","warning":"#110C02","info":"#021015"}.get(evt.severity, C["bg3"])
        bord = SEV_COLOR.get(evt.severity, C["border"])
        super().__init__(parent, fg_color=bg, border_color=bord,
                         border_width=1, corner_radius=4, **kw)
        self.grid_columnconfigure(1, weight=1)

        icon = {"critical":"🔴","warning":"🟡","info":"🔵"}.get(evt.severity,"⬡")
        ctk.CTkLabel(self, text=icon, font=("Segoe UI Emoji",14)).grid(
            row=0, column=0, padx=12, pady=10, sticky="nw")

        body = ctk.CTkFrame(self, fg_color="transparent")
        body.grid(row=0, column=1, sticky="ew", padx=4, pady=10)
        body.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(body, text=evt.title, font=F["body_sm"],
                     text_color=C["text"], anchor="w", wraplength=560).grid(
                     row=0, column=0, sticky="w")
        ctk.CTkLabel(body, text=f"[{evt.source}]  {evt.detail or ''}",
                     font=F["mono_xs"], text_color=C["dim"], anchor="w").grid(
                     row=1, column=0, sticky="w")

        ctk.CTkLabel(self, text=evt.timestamp.strftime("%H:%M:%S"),
                     font=F["mono_xs"], text_color=C["dim"]).grid(
                     row=0, column=2, padx=12, pady=10, sticky="ne")

# ─────────────────────────────────────────────
# DASHBOARD TAB
# ─────────────────────────────────────────────
class DashboardTab(ctk.CTkFrame):
    def __init__(self, parent, app, **kw):
        super().__init__(parent, fg_color=C["bg"], **kw)
        self.app = app
        self._feed_rows: list = []
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self._build()

    def _build(self):
        # ── Outer scrollable so nothing ever gets clipped ──
        outer = ctk.CTkScrollableFrame(self, fg_color=C["bg"],
                                       scrollbar_button_color=C["border"],
                                       scrollbar_button_hover_color=C["dim"])
        outer.grid(row=0, column=0, sticky="nsew")
        outer.grid_columnconfigure(0, weight=1)

        # ── Top row: Score + Breakdown + Stats ──
        top = ctk.CTkFrame(outer, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", pady=(0,12))
        top.grid_columnconfigure(1, weight=1)

        # Score card
        sc = _card(top)
        sc.grid(row=0, column=0, sticky="nsew", padx=(0,12))
        ctk.CTkLabel(sc, text="PRIVACY SCORE", font=F["mono_xs"],
                     text_color=C["dim"]).pack(padx=24, pady=(18,4))
        self.score_lbl = ctk.CTkLabel(sc, text="--",
                                      font=("Consolas",52,"bold"), text_color=C["cyan"])
        self.score_lbl.pack(padx=24)
        self.score_bar = ctk.CTkProgressBar(sc, height=6, progress_color=C["cyan"],
                                             fg_color=C["bg3"])
        self.score_bar.set(0.5)
        self.score_bar.pack(padx=24, fill="x", pady=6)
        self.score_status = ctk.CTkLabel(sc, text="SCANNING...",
                                         font=F["header"], text_color=C["dim"])
        self.score_status.pack(padx=24, pady=(0,18))

        # Score breakdown
        bc = _card(top)
        bc.grid(row=0, column=1, sticky="nsew", padx=(0,12))
        bc.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(bc, text="SCORE BREAKDOWN", font=F["mono_xs"],
                     text_color=C["dim"]).grid(row=0, column=0, columnspan=3,
                     padx=18, pady=(16,10), sticky="w")
        self._bars = {}
        for i, (lbl, key, col) in enumerate([
            ("Network Privacy",   "network_score", C["cyan"]),
            ("Process Security",  "process_score", C["amber"]),
            ("Breach Exposure",   "breach_score",  C["red"]),
            ("Broker Risk",       "broker_score",  C["purple"]),
        ], start=1):
            ctk.CTkLabel(bc, text=lbl, font=F["body_sm"], text_color=C["text2"],
                         width=150, anchor="w").grid(row=i, column=0, padx=18, pady=4, sticky="w")
            var = ctk.DoubleVar(value=0.5)
            pb  = ctk.CTkProgressBar(bc, variable=var, height=8,
                                     progress_color=col, fg_color=C["bg3"])
            pb.grid(row=i, column=1, padx=8, pady=4, sticky="ew")
            vl  = ctk.CTkLabel(bc, text="--", font=F["mono_sm"],
                               text_color=col, width=36, anchor="e")
            vl.grid(row=i, column=2, padx=14, pady=4)
            self._bars[key]          = var
            self._bars[key+"_label"] = vl

        # Stat cards (right column)
        sf = ctk.CTkFrame(top, fg_color="transparent")
        sf.grid(row=0, column=2, sticky="nsew")
        self._stats = {}
        for i, (k, icon, lbl, col) in enumerate([
            ("blocked",    "🛡️",  "THREATS BLOCKED",    C["cyan"]),
            ("suspicious", "⚠️",  "SUSPICIOUS CONNS",   C["amber"]),
            ("processes",  "🔑",  "HIGH-RISK PROCS",    C["red"]),
        ]):
            fc = _card(sf)
            fc.grid(row=i, column=0, sticky="ew", pady=(0 if i==0 else 8, 0))
            inner = ctk.CTkFrame(fc, fg_color="transparent")
            inner.pack(padx=18, pady=14)
            ctk.CTkLabel(inner, text=icon, font=("Segoe UI Emoji",18)).pack(anchor="w")
            vl = ctk.CTkLabel(inner, text="0", font=("Consolas",26,"bold"), text_color=col)
            vl.pack(anchor="w")
            ctk.CTkLabel(inner, text=lbl, font=F["mono_xs"], text_color=C["dim"]).pack(anchor="w")
            self._stats[k] = vl

        # ── Live feed ──
        ff = _card(outer)
        ff.grid(row=1, column=0, sticky="ew", pady=(0,12))
        ff.grid_columnconfigure(0, weight=1)
        hf = ctk.CTkFrame(ff, fg_color="transparent")
        hf.grid(row=0, column=0, sticky="ew", padx=18, pady=(14,8))
        hf.grid_columnconfigure(1, weight=1)
        _section_label(hf, "⚡  LIVE THREAT FEED").grid(row=0, column=0, sticky="w")
        self.live_dot = ctk.CTkLabel(hf, text="● LIVE", font=F["mono_sm"], text_color=C["green"])
        self.live_dot.grid(row=0, column=2, sticky="e")
        self.scan_time = ctk.CTkLabel(hf, text="", font=F["mono_xs"], text_color=C["dim"])
        self.scan_time.grid(row=0, column=1, padx=12, sticky="w")
        self.feed = ScrollCard(ff, height=280)
        self.feed.grid(row=1, column=0, sticky="ew", padx=8, pady=(0,10))
        ctk.CTkLabel(ff, text="● Monitoring: Network · Processes · Clipboard · Startup",
                     font=F["mono_xs"], text_color=C["dim"]).grid(
                     row=2, column=0, padx=18, pady=(0,12), sticky="w")

        # ── Quick actions ──
        af = _card(outer)
        af.grid(row=2, column=0, sticky="ew", pady=(0,8))
        af.grid_columnconfigure(0, weight=1)
        _section_label(af, "⚡  QUICK NAVIGATION").grid(
            row=0, column=0, padx=18, pady=(14,10), sticky="w")
        br = ctk.CTkFrame(af, fg_color="transparent")
        br.grid(row=1, column=0, padx=14, pady=(0,14), sticky="ew")
        for i, (txt, tab) in enumerate([
            ("🌐  NETWORK",      "network"),
            ("🗃️  BROKERS",      "brokers"),
            ("🕷️  BREACH",       "breach"),
            ("🔑  PROCESSES",    "permissions"),
            ("🚀  STARTUP",      "startup"),
            ("📡  PORTS",        "ports"),
            ("📶  WI-FI",        "wifi"),
            ("🔬  DNS INTEL",    "dns_intel"),
            ("🧠  AI ANALYSIS",  "ai"),
            ("📊  HISTORY",      "history"),
            ("📄  REPORTS",      "reports"),
        ]):
            _btn(br, txt, lambda t=tab: self.app.select_tab(t),
                 width=130, height=38, font=F["mono_xs"]).grid(row=0, column=i, padx=4)

        # ── AI Threat Narrative ──
        nf = _card(outer, fg_color=C["bg3"])
        nf.grid(row=3, column=0, sticky="ew", pady=(0,8))
        nf.grid_columnconfigure(0, weight=1)
        nh = ctk.CTkFrame(nf, fg_color="transparent")
        nh.grid(row=0, column=0, sticky="ew", padx=18, pady=(12,8))
        nh.grid_columnconfigure(1, weight=1)
        _section_label(nh, "🧠  AI THREAT NARRATIVE",
                        color=C["purple"]).grid(row=0, column=0, sticky="w")
        ctk.CTkLabel(nh, text=f"{MODEL_NAME} real-time threat briefing",
                     font=F["mono_xs"], text_color=C["dim"]).grid(
                     row=0, column=1, padx=12, sticky="w")
        self.narrative_btn = _btn(nh, "⚡  Generate Briefing",
                                   self._generate_narrative,
                                   border=C["purple"], text_color=C["purple"],
                                   width=180, height=32, font=F["mono_xs"])
        self.narrative_btn.grid(row=0, column=2, sticky="e")
        self.narrative_box = ctk.CTkTextbox(nf, height=130, font=("Consolas",11),
                                             fg_color=C["bg2"], border_color=C["border"],
                                             border_width=1, wrap="word")
        self.narrative_box.grid(row=1, column=0, padx=10, pady=(0,10), sticky="ew")
        self.narrative_box.insert("end",
            "Click 'Generate Briefing' for an AI-powered threat summary of all current scan data.\n"
            "Supports OpenAI (GPT-4.1-nano) or Anthropic Claude — configure in ⚙️ Settings.\n"
            "Anthropic takes priority when both keys are set.")
        self.narrative_box.configure(state="disabled")

        # Fire startup info events so feed isn't empty on launch
        self.after(800, self._fire_startup_events)

    def _generate_narrative(self):
        engine = _make_engine(self.app.config)
        try:
            provider = engine._provider()
        except RuntimeError:
            messagebox.showwarning("API Key Required",
                "No AI API key configured.\n\n"
                "Go to ⚙️ Settings and add either:\n"
                "  • OpenAI API key   (platform.openai.com)\n"
                "  • Anthropic API key  (console.anthropic.com)")
            return

        self.narrative_btn.configure(text="⏳  Generating...", state="disabled")
        self.narrative_box.configure(state="normal")
        self.narrative_box.delete("1.0","end")
        self.narrative_box.configure(state="disabled")

        conns   = self.app.last_conns   or []
        procs   = self.app.last_procs   or []
        threats = self.app.threat_log[-30:]
        score   = self.app.last_score.get("score", 0)
        susp    = [c for c in conns if c.is_suspicious]
        crit_p  = [p for p in procs if p.risk_level == "critical"]
        db_counts = self.app.db.get_threat_counts(days=1)

        susp_lines = "\n".join(
            f"  • {c.process} → {c.remote_host} [{c.threat_type}]" for c in susp[:8])
        crit_lines = "\n".join(
            f"  • {p.name}: {', '.join(p.permissions[:3])}" for p in crit_p[:5])
        evt_lines  = "\n".join(
            f"  • [{t.severity.upper()}] {t.title}" for t in threats[-8:])

        prompt = (
            f"You are the AI core of NEATLABS™ Windows Privacy Shield. Generate a concise "
            f"threat narrative for this Windows endpoint — like a security analyst briefing. "
            f"3-4 sentences maximum. Be specific. Distinguish real threats from normal activity.\n\n"
            f"CURRENT STATUS:\n"
            f"  Privacy Score: {score}/100\n"
            f"  Active connections: {len(conns)} total, {len(susp)} suspicious\n"
            f"  Critical processes: {len(crit_p)}\n"
            f"  Threats today: {db_counts.get('critical',0)} critical, "
            f"{db_counts.get('warning',0)} warnings\n\n"
            f"SUSPICIOUS CONNECTIONS:\n{susp_lines if susp_lines else '  None detected'}\n\n"
            f"CRITICAL PROCESSES:\n{crit_lines if crit_lines else '  None flagged'}\n\n"
            f"RECENT EVENTS:\n{evt_lines if evt_lines else '  None logged yet'}\n\n"
            f"Start with overall risk posture, call out 1-2 most important items, "
            f"end with one recommended immediate action."
        )

        def stream_cb(chunk):
            def append():
                try:
                    self.narrative_box.configure(state="normal")
                    self.narrative_box.insert("end", chunk)
                    self.narrative_box.see("end")
                    self.narrative_box.configure(state="disabled")
                except Exception:
                    pass
            self.app.ui_queue.put(append)

        def done_cb():
            self.app.ui_queue.put(lambda: self.narrative_btn.configure(
                text="⚡  Generate Briefing", state="normal"))

        def err_cb(err):
            def show():
                self.narrative_box.configure(state="normal")
                self.narrative_box.insert("end", f"\n⚠️ {err}")
                self.narrative_box.configure(state="disabled")
                self.narrative_btn.configure(text="⚡  Generate Briefing", state="normal")
            self.app.ui_queue.put(show)

        engine._stream(prompt, stream_cb, done_cb, err_cb)

    def _fire_startup_events(self):
        """Populate the feed with initial status events on first load."""
        startup_events = [
            ThreatEvent(id=1, severity="info", category="network",
                        title="Network monitor started — scanning active connections",
                        detail="Checking for trackers, data brokers, and suspicious endpoints",
                        source="Network Monitor"),
            ThreatEvent(id=2, severity="info", category="process",
                        title="Process auditor running — enumerating running processes",
                        detail="Checking permissions, network activity, and sensitive file access",
                        source="Process Monitor"),
            ThreatEvent(id=3, severity="info", category="startup",
                        title="Startup auditor scanning — reading registry Run keys",
                        detail="HKCU/HKLM Run keys + scheduled task enumeration",
                        source="Startup Monitor"),
            ThreatEvent(id=4, severity="info", category="clipboard",
                        title="Clipboard monitor active — watching for PII",
                        detail="Scanning for SSN, credit card numbers, API keys, passwords",
                        source="Clipboard Monitor"),
        ]
        for evt in startup_events:
            self.add_threat(evt)

    def add_threat(self, evt: ThreatEvent):
        row = ThreatRow(self.feed, evt)
        row.grid(row=len(self._feed_rows), column=0, sticky="ew", padx=4, pady=2)
        self._feed_rows.append(row)
        if len(self._feed_rows) > 50:
            self._feed_rows.pop(0).destroy()

    def update_score(self, sd: dict, trend: str = "new"):
        score = sd["score"]
        self.score_lbl.configure(text=str(score), text_color=sd["color"])
        self.score_bar.configure(progress_color=sd["color"])
        self.score_bar.set(score / 100.0)
        # Trend indicator
        trend_txt = {"up":"▲ IMPROVING","down":"▼ DECLINING","stable":"● STABLE","new":"SCANNING..."}.get(trend,"SCANNING...")
        trend_col = {"up":C["green"],"down":C["red"],"stable":C["amber"],"new":C["dim"]}.get(trend,C["dim"])
        self.score_status.configure(text=f"{sd['label']}  {trend_txt}", text_color=trend_col)
        self.scan_time.configure(text=f"Last scan: {datetime.now().strftime('%H:%M:%S')}")
        for key in ("network_score","process_score","breach_score","broker_score"):
            val = sd.get(key, 50)
            if key in self._bars:
                self._bars[key].set(val / 100.0)
            lk = key + "_label"
            if lk in self._bars:
                self._bars[lk].configure(text=str(val))

    def update_stats(self, blocked: int, suspicious: int, procs: int):
        self._stats["blocked"].configure(text=str(blocked))
        self._stats["suspicious"].configure(
            text=str(suspicious),
            text_color=C["red"] if suspicious > 3 else C["amber"])
        self._stats["processes"].configure(
            text=str(procs),
            text_color=C["red"] if procs > 0 else C["green"])

# ─────────────────────────────────────────────
# SHARED AI PANEL — embeds in any tab
# ─────────────────────────────────────────────
class _AIPanel(ctk.CTkFrame):
    """Collapsible streaming AI analysis panel. Drop into any tab."""

    def __init__(self, parent, app, label="🧠  AI ANALYSIS", **kw):
        kw.setdefault("fg_color", C["bg3"])
        kw.setdefault("border_color", C["purple"])
        kw.setdefault("border_width", 1)
        kw.setdefault("corner_radius", 4)
        super().__init__(parent, **kw)
        self.app   = app
        self._last = ""
        self.grid_columnconfigure(0, weight=1)

        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.grid(row=0, column=0, sticky="ew", padx=14, pady=(10,6))
        hdr.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(hdr, text=label, font=F["mono_xs"],
                     text_color=C["purple"]).grid(row=0, column=0, sticky="w")
        self._status = ctk.CTkLabel(hdr, text="", font=F["mono_xs"], text_color=C["dim"])
        self._status.grid(row=0, column=1, padx=12, sticky="w")
        _btn(hdr, "💾  Save HTML", self._save_html,
             border=C["purple"], text_color=C["purple"], width=110, height=28,
             font=F["mono_xs"]).grid(row=0, column=2, sticky="e")

        self._box = ctk.CTkTextbox(self, font=("Consolas",11), fg_color=C["bg2"],
                                    border_color=C["border"], border_width=1,
                                    wrap="word", height=180)
        self._box.grid(row=1, column=0, padx=10, pady=(0,10), sticky="ew")
        self._box.insert("end", "Click an  🧠 Analyze  button above to run AI analysis on this data.\n"
                                "Results stream in real-time. Requires OpenAI API key in ⚙️ Settings.")
        self._box.configure(state="disabled")

    def start(self, prompt_label: str = "Analyzing..."):
        self._last = ""
        self._status.configure(text=f"⟳  {prompt_label}", text_color=C["cyan"])
        self._box.configure(state="normal")
        self._box.delete("1.0", "end")
        self._box.configure(state="disabled")

    def append(self, chunk: str):
        self._last += chunk
        def _do():
            try:
                self._box.configure(state="normal")
                self._box.insert("end", chunk)
                self._box.see("end")
                self._box.configure(state="disabled")
            except Exception:
                pass
        self.app.ui_queue.put(_do)

    def done(self):
        self.app.ui_queue.put(lambda: self._status.configure(
            text="✓  Complete", text_color=C["green"]))

    def error(self, msg: str):
        def _show():
            self._box.configure(state="normal")
            self._box.insert("end", f"\n\n⚠️  Error: {msg}")
            self._box.configure(state="disabled")
            self._status.configure(text="⚠️  Error", text_color=C["red"])
        self.app.ui_queue.put(_show)

    def _save_html(self):
        if not self._last:
            return
        ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
        html = f"""<!DOCTYPE html><html><head><meta charset="UTF-8">
<title>PRIVACY SHIELD™ — AI Analysis</title>
<style>body{{background:#04080F;color:#C0D0E0;font-family:Consolas,monospace;
font-size:13px;max-width:960px;margin:40px auto;padding:0 24px;line-height:1.75}}
h1{{color:#E8F0F8;border-bottom:2px solid #7755FF;padding-bottom:10px;margin-bottom:20px}}
.meta{{color:#405060;font-size:11px;margin-bottom:20px}}
pre{{white-space:pre-wrap;background:#080E18;border:1px solid #1A3050;
padding:22px;border-radius:4px}}
.footer{{margin-top:36px;color:#405060;font-size:11px;border-top:1px solid #1A3050;padding-top:14px}}
</style></head><body>
<h1>🧠 NEATLABS™ Windows Privacy Shield — AI Analysis</h1>
<div class="meta">Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} · GPT-4.1-nano · NEATLABS™</div>
<pre>{self._last.replace('<','&lt;').replace('>','&gt;')}</pre>
<div class="footer">NEATLABS™ Windows Privacy Shield | AI-Powered Personal Privacy Firewall</div>
</body></html>"""
        path = filedialog.asksaveasfilename(
            defaultextension=".html", filetypes=[("HTML","*.html")],
            initialfile=f"ai_analysis_{ts}.html")
        if path:
            with open(path,"w",encoding="utf-8") as f:
                f.write(html)
            webbrowser.open(f"file:///{path.replace(os.sep,'/')}")

    def run_analysis(self, prompt: str, label: str = "Analyzing..."):
        """Run a fully custom prompt through the AI engine, streaming into this panel."""
        engine = _make_engine(self.app.config)
        try:
            engine._provider()
        except RuntimeError:
            messagebox.showwarning("API Key Required",
                "No AI API key configured.\n\n"
                "Go to ⚙️ Settings and add either:\n"
                "  • OpenAI API key   (platform.openai.com)\n"
                "  • Anthropic API key  (console.anthropic.com)")
            return
        self.start(label)
        engine._stream(
            prompt,
            callback=self.append,
            done_callback=self.done,
            error_callback=self.error,
        )


# ─────────────────────────────────────────────
# KNOWN PROCESS CONTEXT (enriches Processes tab)
# ─────────────────────────────────────────────
KNOWN_PROCESSES = {
    # Windows system
    "svchost.exe":    ("Windows", "Service Host — legitimate Windows process; verify signing"),
    "lsass.exe":      ("Windows", "Local Security Auth — targeted by credential dumpers (Mimikatz)"),
    "csrss.exe":      ("Windows", "Client/Server Runtime — fake versions are often malware"),
    "winlogon.exe":   ("Windows", "Windows Login — legitimate; spoofed by rootkits"),
    "explorer.exe":   ("Windows", "Windows Shell — spawning network connections is suspicious"),
    "taskhostw.exe":  ("Windows", "Task Host — runs scheduled tasks"),
    "spoolsv.exe":    ("Windows", "Print Spooler — PrintNightmare CVE target"),
    "wuauclt.exe":    ("Windows", "Windows Update — verify location is System32"),
    "dllhost.exe":    ("Windows", "COM Surrogate — verify signing; cloned by malware"),
    "rundll32.exe":   ("Windows", "DLL Runner — frequently abused for LOLBins/fileless malware"),
    "powershell.exe": ("Windows", "PowerShell — heavily used in attacks; network activity is suspicious"),
    "cmd.exe":        ("Windows", "Command Prompt — spawning network connections is a red flag"),
    "mshta.exe":      ("Windows", "HTML App Host — often abused for payload execution"),
    "wscript.exe":    ("Windows", "Windows Script — commonly abused to run malicious scripts"),
    "cscript.exe":    ("Windows", "Console Script — same abuse potential as wscript"),
    "regsvr32.exe":   ("Windows", "COM Registration — Squiblydoo technique bypasses AppLocker"),
    "certutil.exe":   ("Windows", "Certificate Utility — abused to decode/download payloads"),
    "bitsadmin.exe":  ("Windows", "BITS Admin — LOLBin used for persistence and C2 comms"),
    # Browsers
    "chrome.exe":     ("Browser",  "Google Chrome — tracks browsing, sends telemetry to Google"),
    "firefox.exe":    ("Browser",  "Mozilla Firefox — most privacy-respecting mainstream browser"),
    "msedge.exe":     ("Browser",  "Microsoft Edge — sends telemetry to Microsoft"),
    "opera.exe":      ("Browser",  "Opera — owned by a Chinese consortium since 2016"),
    "brave.exe":      ("Browser",  "Brave — privacy-focused, blocks trackers by default"),
    # Security
    "MsMpEng.exe":    ("Security", "Windows Defender — legitimate AV engine"),
    "avgnt.exe":      ("Security", "Avira Antivirus service"),
    "egui.exe":       ("Security", "ESET GUI process"),
    "bdagent.exe":    ("Security", "Bitdefender Agent"),
    # Remote access / comms
    "TeamViewer.exe": ("Remote",   "TeamViewer — remote access; legitimate but high-privilege"),
    "AnyDesk.exe":    ("Remote",   "AnyDesk — remote access; frequently used in social engineering scams"),
    "Zoom.exe":       ("Comms",    "Zoom — extensive data collection per their privacy policy"),
    "Slack.exe":      ("Comms",    "Slack — messages stored and scannable by Salesforce"),
    "Discord.exe":    ("Comms",    "Discord — collects device info, tracks game activity"),
    "telegram.exe":   ("Comms",    "Telegram — only Secret Chats are E2E encrypted"),
    # Cloud / sync
    "Dropbox.exe":    ("Cloud",    "Dropbox — can access file content for compliance scanning"),
    "OneDrive.exe":   ("Cloud",    "OneDrive — Microsoft can access files for safety scanning"),
    "googledrivefs.exe":("Cloud",  "Google Drive — Google scans for ToS violations"),
    # Dev
    "node.exe":       ("Dev",      "Node.js — if unexpected, investigate what script is running"),
    "python.exe":     ("Dev",      "Python — investigate what script; could be malware dropper"),
    "python3.exe":    ("Dev",      "Python3 — same as above"),
    "git.exe":        ("Dev",      "Git — investigate if making unexpected network calls"),
    # Ad/telemetry known bad actors
    "acrotray.exe":   ("Adobe",    "Adobe Acrobat tray — phone-home telemetry"),
    "adobeupd.exe":   ("Adobe",    "Adobe Updater — frequent network calls for updates/telemetry"),
    "CCXProcess.exe": ("Adobe",    "Adobe Creative Cloud — extensive telemetry"),
}

# ─────────────────────────────────────────────
# NETWORK TAB
# ─────────────────────────────────────────────
class NetworkTab(ctk.CTkFrame):
    def __init__(self, parent, app, **kw):
        super().__init__(parent, fg_color=C["bg"], **kw)
        self.app = app
        self._conns = []
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        self._build()

    def _build(self):
        hdr = _card(self)
        hdr.grid(row=0, column=0, sticky="ew", pady=(0,10))
        hdr.grid_columnconfigure(1, weight=1)
        _section_label(hdr, "🌐  LIVE NETWORK CONNECTIONS").grid(
            row=0, column=0, padx=18, pady=14, sticky="w")
        self.count_lbl = ctk.CTkLabel(hdr, text="", font=F["mono_sm"], text_color=C["dim"])
        self.count_lbl.grid(row=0, column=1, padx=18)
        bf = ctk.CTkFrame(hdr, fg_color="transparent")
        bf.grid(row=0, column=2, padx=16, pady=12)
        _btn(bf, "🔄  Refresh",       self.refresh,        width=110).pack(side="left", padx=(0,6))
        _btn(bf, "🧠  Analyze All",   self._ai_analyze_all,
             border=C["purple"], text_color=C["purple"], width=130).pack(side="left", padx=(0,6))
        _btn(bf, "📄  Export HTML",   self._export_html,   width=130).pack(side="left")

        # ── Connections table ──
        tf = _card(self)
        tf.grid(row=1, column=0, sticky="nsew")
        tf.grid_rowconfigure(0, weight=1)
        tf.grid_columnconfigure(0, weight=1)
        self.tree = _treeview(tf, [
            ("process",     140, "PROCESS"),
            ("remote_host", 230, "REMOTE HOST"),
            ("remote_addr", 155, "IP:PORT"),
            ("status",       85, "STATUS"),
            ("type",        100, "TYPE"),
            ("geo",         110, "GEO"),
            ("reason",      200, "DETAIL"),
        ], height=12)
        vsb = ttk.Scrollbar(tf, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew", padx=8, pady=8)
        vsb.grid(row=0, column=1, sticky="ns", pady=8)
        self.tree.bind("<Button-3>", self._right_click)
        self.tree.bind("<Double-1>", self._on_dbl)

        # ── DNS status bar ──
        df = _card(self)
        df.grid(row=2, column=0, sticky="ew", pady=(8,8))
        df.grid_columnconfigure(0, weight=1)
        self.dns_lbl = ctk.CTkLabel(df, text="DNS:  checking...",
                                    font=F["mono"], text_color=C["dim"])
        self.dns_lbl.grid(row=0, column=0, padx=18, pady=10, sticky="w")

        # ── AI panel ──
        self.ai_panel = _AIPanel(self, self.app, label="🧠  NETWORK AI ANALYSIS")
        self.ai_panel.grid(row=3, column=0, sticky="ew")

        self.refresh()

    def _right_click(self, event):
        iid = self.tree.identify_row(event.y)
        if not iid:
            return
        self.tree.selection_set(iid)
        vals = self.tree.item(iid, "values")
        proc, host, addr, status, typ, geo, reason = vals
        ip = addr.split(":")[0] if ":" in addr else addr

        menu = tk.Menu(self, tearoff=0, bg=C["bg3"], fg=C["text"],
                       activebackground=C["bg4"], activeforeground=C["cyan"],
                       font=("Consolas",11))
        menu.add_command(label=f"  🧠  AI: Explain this connection",
                         command=lambda: self._ai_explain_conn(proc, host, addr, typ, reason))
        if port == "443":
            menu.add_command(label=f"  🔐  Inspect TLS Certificate",
                             command=lambda: self._inspect_tls(proc, host, ip))
        menu.add_separator()
        menu.add_command(label=f"  📋  Copy IP:Port",
                         command=lambda: self._copy(addr))
        menu.add_command(label=f"  📋  Copy hostname",
                         command=lambda: self._copy(host))
        menu.add_separator()
        menu.add_command(label=f"  🌍  WHOIS lookup — {host[:35]}",
                         command=lambda: webbrowser.open(f"https://www.whois.com/whois/{host}"))
        menu.add_command(label=f"  🔍  VirusTotal — {ip}",
                         command=lambda: webbrowser.open(f"https://www.virustotal.com/gui/ip-address/{ip}"))
        menu.add_command(label=f"  🛡️  AbuseIPDB — {ip}",
                         command=lambda: webbrowser.open(f"https://www.abuseipdb.com/check/{ip}"))
        menu.add_command(label=f"  🔭  Shodan — {ip}",
                         command=lambda: webbrowser.open(f"https://www.shodan.io/host/{ip}"))
        menu.add_command(label=f"  📡  Censys — {ip}",
                         command=lambda: webbrowser.open(f"https://search.censys.io/hosts/{ip}"))
        menu.add_command(label=f"  🌐  IPinfo — {ip}",
                         command=lambda: webbrowser.open(f"https://ipinfo.io/{ip}"))
        menu.post(event.x_root, event.y_root)

    def _on_dbl(self, event):
        iid = self.tree.identify_row(event.y)
        if not iid:
            return
        vals = self.tree.item(iid, "values")
        proc, host, addr, status, typ, geo, reason = vals
        self._ai_explain_conn(proc, host, addr, typ, reason)

    def _inspect_tls(self, proc, host, ip):
        """Grab and display TLS cert for a connection."""
        def run():
            info = self.app.tls_inspector.inspect_connection(host, ip, proc, timeout=3.0)
            def show():
                if not info:
                    messagebox.showinfo("TLS Inspection",
                        f"Could not retrieve certificate for {host}:{ip}\n"
                        f"(Connection may have closed or host unreachable)")
                    return
                col = {"critical":C["red"],"high":C["amber"],
                       "medium":C["cyan"],"low":C["green"]}.get(info.risk_level, C["dim"])
                msg = (
                    f"TLS CERTIFICATE — {host}\n"
                    f"{'='*50}\n"
                    f"Subject:      {info.subject}\n"
                    f"Issuer:       {info.issuer}\n"
                    f"Issued:       {info.issued}\n"
                    f"Expires:      {info.expires}\n"
                    f"Days Left:    {info.days_left}\n"
                    f"Self-Signed:  {'YES ⚠️' if info.self_signed else 'No'}\n"
                    f"New Cert:     {'YES (< 30 days)' if info.recently_issued else 'No'}\n"
                    f"Risk Level:   {info.risk_level.upper()}\n"
                    f"Risk Reason:  {info.risk_reason or 'None'}\n"
                    f"Process:      {proc}"
                )
                # Show in AI panel for full context
                self.ai_panel.run_analysis(
                    f"Analyze this TLS certificate from a security perspective:\n\n{msg}\n\n"
                    f"Is this certificate legitimate? Any red flags?\n"
                    f"Is the issuer trustworthy? Any MITM indicators?\n"
                    f"Should the user trust this connection?",
                    f"Analyzing TLS cert: {host}..."
                )
            self.app.ui_queue.put(show)
        threading.Thread(target=run, daemon=True).start()

    def _ai_explain_conn(self, proc, host, addr, typ, reason):
        prompt = (
            f"Analyze this specific network connection from a privacy and security standpoint:\n\n"
            f"Process: {proc}\n"
            f"Remote Host: {host}\n"
            f"Remote Address: {addr}\n"
            f"Connection Type: {typ or 'Unknown'}\n"
            f"Detail: {reason or 'None flagged'}\n\n"
            f"Provide:\n"
            f"1. What is this connection? Is it expected for this process?\n"
            f"2. Privacy implications — what data could be transmitted?\n"
            f"3. Security risk level and why\n"
            f"4. Is the remote host/IP associated with known tracking, ads, or malicious activity?\n"
            f"5. Should the user block or investigate this connection? Exact steps.\n"
            f"6. How to block it if needed (Windows Firewall command or hosts file entry)"
        )
        self.ai_panel.run_analysis(prompt, f"Analyzing: {proc} → {host[:30]}...")

    def _ai_analyze_all(self):
        conns   = self._conns
        if not conns:
            messagebox.showinfo("No Data", "Run a refresh first.")
            return
        susp    = [c for c in conns if c.is_suspicious]
        trackers= [c for c in conns if c.threat_type in ("tracker","analytics","ad")]
        brokers = [c for c in conns if c.threat_type == "data-broker"]
        procs   = list({c.process for c in conns})
        prompt  = (
            f"Comprehensive analysis of this system's current network connections:\n\n"
            f"SUMMARY:\n"
            f"  Total connections: {len(conns)}\n"
            f"  Suspicious: {len(susp)}\n"
            f"  Active trackers/analytics: {len(trackers)}\n"
            f"  Data broker connections: {len(brokers)}\n"
            f"  Unique processes with network activity: {len(procs)}\n\n"
            f"SUSPICIOUS CONNECTIONS:\n" +
            "\n".join(f"  • {c.process} → {c.remote_host} [{c.threat_type}] {c.reason}" for c in susp[:15]) +
            f"\n\nALL ACTIVE PROCESSES WITH NETWORK ACTIVITY:\n" +
            "\n".join(f"  • {p}" for p in procs[:20]) +
            f"\n\nProvide:\n"
            f"1. Overall network privacy risk assessment\n"
            f"2. Top 3 most concerning connections and why\n"
            f"3. Which processes should NOT have network access\n"
            f"4. Specific Windows Firewall rules to add to block the worst offenders\n"
            f"5. DNS/hosts file entries to block trackers\n"
            f"6. Long-term network hardening recommendations"
        )
        self.ai_panel.run_analysis(prompt, "Analyzing all connections...")

    def _copy(self, text: str):
        self.clipboard_clear()
        self.clipboard_append(text)

    def refresh(self):
        threading.Thread(target=self._do_refresh, daemon=True).start()

    def _do_refresh(self):
        conns    = self.app.network_monitor.get_active_connections()
        dns_info = self.app.network_monitor.check_dns_config()
        self._conns = conns
        def update():
            try:
                self.tree.delete(*self.tree.get_children())
                susp = 0
                for c in conns:
                    tag  = "critical" if c.threat_type == "data-broker" else \
                           "high"     if c.is_suspicious else "low"
                    if c.is_suspicious: susp += 1
                    # Derive simple geo hint from IP ranges (public lookup enrichment)
                    geo = _quick_geo(c.remote_ip)
                    self.tree.insert("", "end", values=(
                        c.process, c.remote_host[:38], c.remote_addr,
                        c.status, c.threat_type or "—", geo, c.reason or "—"
                    ), tags=(tag,))
                self.count_lbl.configure(
                    text=f"{len(conns)} connections  ·  {susp} suspicious  ·  dbl-click for AI explain",
                    text_color=C["red"] if susp > 0 else C["green"])
                if dns_info:
                    parts  = [f"{d['ip']} ({d['name']})" for d in dns_info]
                    issues = [d for d in dns_info if d["risk"] in ("warning","critical")]
                    warn   = f"  ⚠️ {issues[0]['note']}" if issues else "  ✓ DNS private"
                    self.dns_lbl.configure(
                        text="DNS:  " + ", ".join(parts) + warn,
                        text_color=C["amber"] if issues else C["green"])
                else:
                    self.dns_lbl.configure(text="DNS:  Could not determine", text_color=C["dim"])
            except Exception:
                pass
        self.app.ui_queue.put(update)

    def _export_html(self):
        def run():
            conns    = self.app.network_monitor.get_active_connections()
            dns_info = self.app.network_monitor.check_dns_config()
            wifi     = self.app.network_monitor.get_wifi_profiles()
            ports    = self.app.network_monitor.get_listening_ports()
            html     = network_report(conns, dns_info, wifi, ports)
            def save():
                path = filedialog.asksaveasfilename(
                    defaultextension=".html", filetypes=[("HTML Report","*.html")],
                    initialfile=f"network_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html")
                if path:
                    with open(path,"w",encoding="utf-8") as f: f.write(html)
                    webbrowser.open(f"file:///{path.replace(os.sep,'/')}")
            self.app.ui_queue.put(save)
        threading.Thread(target=run, daemon=True).start()

# ─────────────────────────────────────────────
# BROKERS TAB
# ─────────────────────────────────────────────
class BrokersTab(ctk.CTkFrame):
    def __init__(self, parent, app, **kw):
        super().__init__(parent, fg_color=C["bg"], **kw)
        self.app = app
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        self._build()

    def _build(self):
        hdr = _card(self)
        hdr.grid(row=0, column=0, sticky="ew", pady=(0,10))
        hdr.grid_columnconfigure(1, weight=1)
        _section_label(hdr, "🗃️  DATA BROKER EXPOSURE & OPT-OUT CENTER").grid(
            row=0, column=0, padx=18, pady=14, sticky="w")
        self.status_lbl = ctk.CTkLabel(
            hdr, text=f"{len(self.app.broker_manager.get_all())} brokers tracked",
            font=F["mono_sm"], text_color=C["dim"])
        self.status_lbl.grid(row=0, column=1, padx=18)
        bf = ctk.CTkFrame(hdr, fg_color="transparent")
        bf.grid(row=0, column=2, padx=16, pady=12)
        _btn(bf, "📮  Send ALL Opt-Outs", self._optout_all,
             danger=True).pack(side="left", padx=(0,8))
        _btn(bf, "📄  HTML Report", self._export_html, width=140).pack(side="left")

        tf = _card(self)
        tf.grid(row=1, column=0, sticky="nsew")
        tf.grid_rowconfigure(0, weight=1)
        tf.grid_columnconfigure(0, weight=1)
        self.tree = _treeview(tf, [
            ("name",    160, "BROKER NAME"),
            ("risk",     85, "RISK"),
            ("data",    300, "DATA THEY HOLD"),
            ("law",     100, "LAWS"),
            ("status",  100, "STATUS"),
            ("url",     280, "OPT-OUT URL"),
        ], height=18)
        vsb = ttk.Scrollbar(tf, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew", padx=8, pady=8)
        vsb.grid(row=0, column=1, sticky="ns", pady=8)
        self.tree.bind("<Double-1>", self._on_dbl)

        ib = _card(self)
        ib.grid(row=2, column=0, sticky="ew", pady=(10,0))
        ctk.CTkLabel(ib, text="💡  Double-click any row to open the opt-out page.  "
                    "Opt-outs take 45–90 days under CCPA/GDPR.  Re-submit annually — brokers re-acquire data.",
                    font=F["body_xs"], text_color=C["dim"]).pack(padx=18, pady=10, anchor="w")
        self._populate()

    def _populate(self):
        self.tree.delete(*self.tree.get_children())
        for b in self.app.broker_manager.get_all():
            tag  = "sent" if b.optout_sent else b.risk_level
            data = ", ".join(b.data_types[:4])
            if len(b.data_types) > 4:
                data += f" +{len(b.data_types)-4}"
            self.tree.insert("", "end", values=(
                b.name, b.risk_level.upper(), data,
                ", ".join(b.compliance),
                "✅ Sent" if b.optout_sent else b.status.upper(),
                b.optout_url,
            ), tags=(tag,), iid=b.name)

    def _on_dbl(self, _):
        sel = self.tree.selection()
        if sel:
            for b in self.app.broker_manager.get_all():
                if b.name == sel[0]:
                    webbrowser.open(b.optout_url)
                    self.app.broker_manager.mark_optout_sent(b.name)
                    self._populate()
                    break

    def _optout_all(self):
        pending = [b for b in self.app.broker_manager.get_all() if not b.optout_sent]
        if not messagebox.askyesno("Send ALL Opt-Outs",
            f"Open opt-out pages for {len(pending)} brokers in your browser?\n\n"
            "This will open many browser tabs at once.", icon="warning"):
            return
        self.app.broker_manager.open_all_optouts()
        self.app.broker_manager.mark_all_sent()
        self._populate()
        self.status_lbl.configure(text="✅  All opt-out pages opened", text_color=C["green"])

    def _export_html(self):
        html = broker_report(
            self.app.broker_manager,
            self.app.config.get("user_name",""),
            self.app.config.get("user_email",""))
        path = filedialog.asksaveasfilename(
            defaultextension=".html",
            filetypes=[("HTML Report","*.html")],
            initialfile=f"broker_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html")
        if path:
            with open(path,"w",encoding="utf-8") as f:
                f.write(html)
            webbrowser.open(f"file:///{path.replace(os.sep,'/')}")

# ─────────────────────────────────────────────
# BREACH TAB
# ─────────────────────────────────────────────
class BreachTab(ctk.CTkFrame):
    def __init__(self, parent, app, **kw):
        super().__init__(parent, fg_color=C["bg"], **kw)
        self.app = app
        self._known_breaches = []   # populated after HIBP check
        self.grid_columnconfigure(0, weight=1)
        self._build()

    def _build(self):
        _section_label(self, "🕷️  DARK WEB & BREACH MONITOR").grid(
            row=0, column=0, pady=(0,12), sticky="w")

        # Email check
        ec = _card(self)
        ec.grid(row=1, column=0, sticky="ew", pady=(0,10))
        ec.grid_columnconfigure(1, weight=1)
        _section_label(ec, "CHECK EMAIL IN BREACH DATABASES — HaveIBeenPwned").grid(
            row=0, column=0, columnspan=3, padx=18, pady=(16,10), sticky="w")
        ctk.CTkLabel(ec, text="Email:", font=F["body_sm"],
                     text_color=C["text2"]).grid(row=1, column=0, padx=18, pady=10)
        self.email_ent = ctk.CTkEntry(ec, placeholder_text="your@email.com", height=38,
                                       font=F["mono"], fg_color=C["bg3"],
                                       border_color=C["border"])
        if self.app.config.get("user_email"):
            self.email_ent.insert(0, self.app.config["user_email"])
        self.email_ent.grid(row=1, column=1, padx=8, pady=10, sticky="ew")
        self.email_btn = _btn(ec, "🔍  Check Breaches", self._check_email, width=160)
        self.email_btn.grid(row=1, column=2, padx=18, pady=10)
        self.email_out = ctk.CTkTextbox(ec, height=110, font=F["mono"],
                                         fg_color=C["bg3"], border_color=C["border"],
                                         border_width=1)
        self.email_out.grid(row=2, column=0, columnspan=3, padx=18, pady=(0,16), sticky="ew")
        self.email_out.insert("end",
            "Enter email → Check Breaches.\n\nRequires HIBP API key (set in ⚙️ Settings).\n"
            "Password check below uses k-anonymity — your password never leaves this machine.")
        self.email_out.configure(state="disabled")

        # Password check
        pc = _card(self)
        pc.grid(row=2, column=0, sticky="ew", pady=(0,10))
        pc.grid_columnconfigure(1, weight=1)
        _section_label(pc, "PASSWORD PWNED CHECK — 10 BILLION+ LEAKED PASSWORDS").grid(
            row=0, column=0, columnspan=3, padx=18, pady=(16,6), sticky="w")
        ctk.CTkLabel(pc,
            text="🔒  Privacy: only first 5 chars of SHA-1 hash are sent — your password is NEVER transmitted",
            font=F["body_xs"], text_color=C["green"]).grid(
            row=1, column=0, columnspan=3, padx=18, pady=(0,10), sticky="w")
        ctk.CTkLabel(pc, text="Password:", font=F["body_sm"],
                     text_color=C["text2"]).grid(row=2, column=0, padx=18, pady=10)
        self.pw_ent = ctk.CTkEntry(pc, show="*", placeholder_text="Enter password to check",
                                    height=38, font=F["mono"], fg_color=C["bg3"],
                                    border_color=C["border"])
        self.pw_ent.grid(row=2, column=1, padx=8, pady=10, sticky="ew")
        self.pw_btn = _btn(pc, "🔍  Check Password", self._check_pw, width=160)
        self.pw_btn.grid(row=2, column=2, padx=18, pady=10)
        self.pw_lbl = ctk.CTkLabel(pc, text="", font=F["body_sm"], text_color=C["text"])
        self.pw_lbl.grid(row=3, column=0, columnspan=3, padx=18, pady=(0,14), sticky="w")

        # Known breaches
        kf = _card(self)
        kf.grid(row=3, column=0, sticky="ew")
        kf.grid_columnconfigure(0, weight=1)
        _section_label(kf, "📰  MAJOR DATA BREACHES 2024–2025").grid(
            row=0, column=0, padx=18, pady=(16,10), sticky="w")
        BREACHES = [
            ("National Public Data",  "Aug 2024","2.9B",   "CRITICAL","SSN, Full Name, Address, Relatives — nearly every US resident"),
            ("Change Healthcare",     "Feb 2024","190M",   "CRITICAL","Medical records, SSN, Health insurance data"),
            ("AT&T",                  "Mar 2024","73M",    "CRITICAL","Email, Phone, SSN hash, Passcode, Account data"),
            ("Ticketmaster",          "May 2024","560M",   "HIGH",    "Partial CC, Name, Address, Order history"),
            ("23andMe",               "Jan 2024","6.9M",   "CRITICAL","Genetic profile data, Health predispositions, Ancestry"),
            ("Snowflake clients",     "Jun 2024","100M+",  "CRITICAL","Santander, LendingTree, Advance Auto, QuoteWizard"),
            ("Dell",                  "May 2024","49M",    "HIGH",    "Name, Physical address, Hardware/service order info"),
            ("LinkedIn scrape",       "Jun 2024","700M",   "HIGH",    "Email, Phone, Location, Employment history"),
            ("Trello",                "Jan 2024","15M",    "MEDIUM",  "Email, Username, Full name, Public board data"),
            ("MOVEit (cumulative)",   "2023-24", "95M+",   "CRITICAL","Multiple agencies and companies — widely varied data"),
        ]
        # Header row
        hr = ctk.CTkFrame(kf, fg_color=C["bg3"])
        hr.grid(row=1, column=0, sticky="ew", padx=18, pady=(0,4))
        for ci, (txt, wid) in enumerate([
            ("ORGANIZATION",200),("DATE",70),("RECORDS",70),
            ("SEVERITY",85),("DATA EXPOSED",500)
        ]):
            ctk.CTkLabel(hr, text=txt, font=F["mono_xs"], text_color=C["cyan"],
                         width=wid, anchor="w").grid(row=0, column=ci, padx=8, pady=6, sticky="w")

        for i, (site, date, rec, sev, data) in enumerate(BREACHES):
            col  = C["red"] if sev=="CRITICAL" else C["amber"] if sev=="HIGH" else C["cyan"]
            bg   = C["bg3"] if i % 2 else "transparent"
            row  = ctk.CTkFrame(kf, fg_color=bg)
            row.grid(row=i+2, column=0, sticky="ew", padx=18, pady=1)
            for ci, (txt, wid, col2) in enumerate([
                (site,200,C["text"]), (date,70,C["dim"]),
                (rec,70,C["amber"]),  (sev,85,col),
                (data,500,C["text2"])
            ]):
                ctk.CTkLabel(row, text=txt, font=F["mono_sm"], text_color=col2,
                             width=wid, anchor="w").grid(row=0, column=ci, padx=8, pady=6, sticky="w")
        ctk.CTkLabel(kf, text="").grid(row=len(BREACHES)+2, column=0)

        # ── Breach → Active Connection Correlator ──
        cf = _card(self)
        cf.grid(row=4, column=0, sticky="ew", pady=(0,0))
        cf.grid_columnconfigure(0, weight=1)
        ch = ctk.CTkFrame(cf, fg_color="transparent")
        ch.grid(row=0, column=0, padx=18, pady=(14,8), sticky="ew")
        ch.grid_columnconfigure(0, weight=1)
        _section_label(ch, "🔗  BREACH ↔ ACTIVE CONNECTION CORRELATOR").grid(
            row=0, column=0, sticky="w")
        ctk.CTkLabel(ch,
            text="Checks whether you are currently connected to services you were breached in — "
                 "run email check first, then correlate.",
            font=F["body_xs"], text_color=C["text2"]).grid(
            row=1, column=0, sticky="w", pady=(2,0))
        _btn(ch, "🔗  Correlate Now", self.run_correlator,
             border=C["amber"], text_color=C["amber"], width=160,
             height=32, font=F["mono_xs"]).grid(row=0, column=1, rowspan=2,
             padx=(12,0), sticky="e")
        self.corr_box = ctk.CTkTextbox(cf, height=100, font=F["mono"],
                                        fg_color=C["bg3"], border_color=C["border"],
                                        border_width=1, wrap="word")
        self.corr_box.grid(row=1, column=0, padx=18, pady=(0,14), sticky="ew")
        self.corr_box.insert("end",
            "Run an email breach check above, then click 'Correlate Now'.\n"
            "The correlator cross-references your breached accounts with currently active "
            "network connections — surfaces 'you're still using a breached service' situations.")
        self.corr_box.configure(state="disabled")

    def _check_email(self):
        email = self.email_ent.get().strip()
        if not email:
            return
        checker = BreachChecker(self.app.config.get("api_key_hibp",""))
        self.email_btn.configure(text="Checking...", state="disabled")
        def run():
            result = checker.check_email(email)
            def update():
                try:
                    self.email_out.configure(state="normal")
                    self.email_out.delete("1.0","end")
                    if result.get("error"):
                        self.email_out.insert("end",
                            f"⚠️  {result['error']}\n\nGet an HIBP key at: haveibeenpwned.com/API/Key\n"
                            "Then add it in ⚙️ Settings.")
                    elif result.get("clean"):
                        self.email_out.insert("end",
                            f"✅  GOOD NEWS: {email} was NOT found in any known breach database.")
                    else:
                        breaches = result.get("breaches",[])
                        self.email_out.insert("end",
                            f"🔴  FOUND IN {len(breaches)} BREACH DATABASE(S):\n\n")
                        for b in breaches:
                            self.email_out.insert("end",
                                f"• {b.get('Name','?')} ({b.get('BreachDate','?')})\n"
                                f"  Data: {', '.join(b.get('DataClasses',[])[:6])}\n\n")
                        # Store breach names for correlator
                        self._known_breaches = [b.get("Name","") for b in breaches]
                    self.email_out.configure(state="disabled")
                    self.email_btn.configure(text="🔍  Check Breaches", state="normal")
                except Exception:
                    pass
            self.app.ui_queue.put(update)
        threading.Thread(target=run, daemon=True).start()

    def _check_pw(self):
        pw = self.pw_ent.get()
        if not pw:
            return
        self.pw_btn.configure(text="Checking...", state="disabled")
        def run():
            result = BreachChecker().check_password(pw)
            def update():
                try:
                    if result.get("error"):
                        msg, col = f"⚠️  {result['error']}", C["amber"]
                    elif result.get("pwned"):
                        msg = f"🔴  COMPROMISED — found in {result['count']:,} breach databases. Change it everywhere NOW."
                        col = C["red"]
                    else:
                        msg, col = "✅  SAFE — Not found in any known breach database.", C["green"]
                    self.pw_lbl.configure(text=msg, text_color=col)
                    self.pw_btn.configure(text="🔍  Check Password", state="normal")
                except Exception:
                    pass
            self.app.ui_queue.put(update)
        threading.Thread(target=run, daemon=True).start()

    def run_correlator(self):
        """Cross-reference known breached services with active connections."""
        breaches = getattr(self, "_known_breaches", [])
        if not breaches:
            messagebox.showinfo("No Breach Data",
                "Run an email breach check first.\n"
                "The correlator matches your breached services against active network connections.")
            return
        conns = self.app.last_conns or []
        hits  = self.app.breach_corr.correlate(conns, breaches)

        self.corr_box.configure(state="normal")
        self.corr_box.delete("1.0","end")
        if not hits:
            self.corr_box.insert("end",
                "✅  No active connections to your breached services detected.\n\n"
                "Your breached accounts are not currently in use on this machine.")
        else:
            self.corr_box.insert("end",
                f"⚠️  {len(hits)} ACTIVE CONNECTION(S) TO BREACHED SERVICES:\n\n")
            for h in hits:
                self.corr_box.insert("end",
                    f"🔴  {h['breach']}\n"
                    f"     Active connection to: {h['domain']}\n"
                    f"     Action: {h['message']}\n\n")
        self.corr_box.configure(state="disabled")

# ─────────────────────────────────────────────
# PERMISSIONS (PROCESSES) TAB
# ─────────────────────────────────────────────
class PermissionsTab(ctk.CTkFrame):
    def __init__(self, parent, app, **kw):
        super().__init__(parent, fg_color=C["bg"], **kw)
        self.app = app
        self._procs = []
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        self._build()

    def _build(self):
        hdr = _card(self)
        hdr.grid(row=0, column=0, sticky="ew", pady=(0,10))
        hdr.grid_columnconfigure(1, weight=1)
        _section_label(hdr, "🔑  APP PROCESS & PERMISSION AUDITOR").grid(
            row=0, column=0, padx=18, pady=14, sticky="w")
        self.count_lbl = ctk.CTkLabel(hdr, text="", font=F["mono_sm"], text_color=C["dim"])
        self.count_lbl.grid(row=0, column=1, padx=18)
        bf = ctk.CTkFrame(hdr, fg_color="transparent")
        bf.grid(row=0, column=2, padx=16, pady=12)
        _btn(bf, "🔄  Scan",          self._scan,            width=90).pack(side="left", padx=(0,6))
        _btn(bf, "🧠  Analyze All",   self._ai_analyze_all,
             border=C["purple"], text_color=C["purple"],     width=130).pack(side="left")

        # ── Process table ──
        tf = _card(self)
        tf.grid(row=1, column=0, sticky="nsew")
        tf.grid_rowconfigure(0, weight=1)
        tf.grid_columnconfigure(0, weight=1)
        self.tree = _treeview(tf, [
            ("name",    150, "PROCESS"),
            ("pid",      55, "PID"),
            ("risk",     80, "RISK"),
            ("category", 90, "CATEGORY"),
            ("context",  230,"KNOWN CONTEXT"),
            ("perms",    240,"PERMISSIONS"),
            ("conns",    70, "CONNS"),
            ("mem",      75, "MEM"),
            ("cpu",      65, "CPU%"),
        ], height=14)
        vsb = ttk.Scrollbar(tf, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew", padx=8, pady=8)
        vsb.grid(row=0, column=1, sticky="ns", pady=8)
        self.tree.bind("<Button-3>", self._right_click)
        self.tree.bind("<Double-1>", self._on_dbl)

        # ── AI panel ──
        self.ai_panel = _AIPanel(self, self.app, label="🧠  PROCESS AI ANALYSIS")
        self.ai_panel.grid(row=2, column=0, sticky="ew", pady=(8,0))

        self._scan()

    def _right_click(self, event):
        iid = self.tree.identify_row(event.y)
        if not iid:
            return
        self.tree.selection_set(iid)
        vals = self.tree.item(iid, "values")
        name = vals[0]
        pid  = vals[1]
        menu = tk.Menu(self, tearoff=0, bg=C["bg3"], fg=C["text"],
                       activebackground=C["bg4"], activeforeground=C["cyan"],
                       font=("Consolas",11))
        menu.add_command(label=f"  🧠  AI: Explain {name}",
                         command=lambda: self._ai_explain_proc(vals))
        menu.add_separator()
        menu.add_command(label=f"  📋  Copy process name",
                         command=lambda: self._copy(name))
        menu.add_separator()
        menu.add_command(label=f"  🔍  VirusTotal — search {name}",
                         command=lambda: webbrowser.open(
                             f"https://www.virustotal.com/gui/search/{name}"))
        menu.add_command(label=f"  📖  Process Library — {name}",
                         command=lambda: webbrowser.open(
                             f"https://www.processlibrary.com/en/search/?q={name}"))
        menu.add_command(label=f"  🌐  File.net — {name}",
                         command=lambda: webbrowser.open(
                             f"https://www.file.net/process/{name.lower()}.html"))
        menu.add_command(label=f"  🔬  Should I Block It — {name}",
                         command=lambda: webbrowser.open(
                             f"https://www.shouldiblockit.com/{name.lower().replace('.exe','')}"))
        menu.post(event.x_root, event.y_root)

    def _on_dbl(self, event):
        iid = self.tree.identify_row(event.y)
        if iid:
            self._ai_explain_proc(self.tree.item(iid, "values"))

    def _ai_explain_proc(self, vals):
        name, pid, risk, cat, context, perms, conns, mem, cpu = vals
        known = KNOWN_PROCESSES.get(name, (None, None))
        prompt = (
            f"Analyze this running Windows process. Be accurate — avoid false positives.\n\n"
            f"Process Name: {name}\n"
            f"PID: {pid}\n"
            f"Flagged Risk Level: {risk}\n"
            f"Category: {cat}\n"
            f"Known Context: {context}\n"
            f"Flagged Permissions/Behaviors: {perms}\n"
            f"Active Network Connections: {conns}\n"
            f"Memory: {mem}  ·  CPU: {cpu}\n"
            + (f"Additional Intel: {known[1]}\n" if known[1] else "") +
            f"\nIMPORTANT: If this is clearly a well-known legitimate program "
            f"(browser, Microsoft app, security tool, dev tool), say so clearly first "
            f"before discussing any privacy concerns. Do NOT treat legitimate software as malware.\n\n"
            f"Provide:\n"
            f"1. What this process is — legitimate, suspicious, or unknown?\n"
            f"2. Is the flagged risk level accurate, or is this a false positive?\n"
            f"3. Privacy concern (if real): what data can it access/transmit?\n"
            f"4. Security concern (if real): is this an actual attack vector?\n"
            f"5. Are {conns} network connection(s) normal for this process?\n"
            f"6. Concrete action: leave it, investigate further, or disable/remove?"
        )
        self.ai_panel.run_analysis(prompt, f"Analyzing process: {name}...")

    def _ai_analyze_all(self):
        if not self._procs:
            messagebox.showinfo("No Data", "Run a scan first.")
            return
        critical = [p for p in self._procs if p.risk_level == "critical"]
        high     = [p for p in self._procs if p.risk_level == "high"]
        all_net  = [p for p in self._procs if p.conn_count > 0]
        prompt   = (
            f"Comprehensive process security and privacy audit:\n\n"
            f"SUMMARY:\n"
            f"  Total processes monitored: {len(self._procs)}\n"
            f"  Critical risk: {len(critical)}\n"
            f"  High risk: {len(high)}\n"
            f"  Processes with network connections: {len(all_net)}\n\n"
            f"CRITICAL/HIGH RISK PROCESSES:\n" +
            "\n".join(f"  • {p.name} (PID {p.pid}) — {', '.join(p.permissions[:4])} — {p.conn_count} net conns"
                      for p in (critical+high)[:15]) +
            f"\n\nPROCESSES WITH UNEXPECTED NETWORK ACTIVITY:\n" +
            "\n".join(f"  • {p.name} — {p.conn_count} connections, {p.memory_mb:.0f}MB"
                      for p in all_net[:12]) +
            f"\n\nProvide:\n"
            f"1. Overall process risk assessment\n"
            f"2. Top 5 processes that are the biggest privacy/security concern\n"
            f"3. Which processes definitely should NOT have network access\n"
            f"4. Any signs of credential theft, data exfiltration, or C2 behavior\n"
            f"5. Windows Defender / firewall rules to add\n"
            f"6. Processes safe to terminate right now"
        )
        self.ai_panel.run_analysis(prompt, "Analyzing all processes...")

    def _copy(self, text):
        self.clipboard_clear()
        self.clipboard_append(text)

    def _scan(self):
        threading.Thread(target=self._do_scan, daemon=True).start()

    def _do_scan(self):
        procs = self.app.process_monitor.get_processes_with_permissions()
        self._procs = procs
        def update():
            try:
                self.tree.delete(*self.tree.get_children())
                counts = {"critical":0,"high":0,"medium":0}
                for p in sorted(procs, key=lambda x:
                        {"critical":0,"high":1,"medium":2,"low":3}.get(x.risk_level,4)):
                    if p.risk_level in counts:
                        counts[p.risk_level] += 1
                    known   = KNOWN_PROCESSES.get(p.name, ("Unknown","—"))
                    cat     = known[0] or "Unknown"
                    context = known[1] or "—"
                    self.tree.insert("", "end", values=(
                        p.name, p.pid, p.risk_level.upper(),
                        cat, context[:40],
                        ", ".join(p.permissions[:3]) or "—",
                        p.conn_count,
                        f"{p.memory_mb:.0f}MB",
                        f"{p.cpu_percent:.1f}%",
                    ), tags=(p.risk_level,))
                self.count_lbl.configure(
                    text=f"{len(procs)} processes  ·  {counts['critical']} critical  ·  {counts['high']} high  ·  dbl-click = AI explain",
                    text_color=C["red"] if counts["critical"] else C["dim"])
            except Exception:
                pass
        self.app.ui_queue.put(update)
# ─────────────────────────────────────────────
# STARTUP TAB
# ─────────────────────────────────────────────
class StartupTab(ctk.CTkFrame):
    def __init__(self, parent, app, **kw):
        super().__init__(parent, fg_color=C["bg"], **kw)
        self.app = app
        self._items  = []
        self._tasks  = []
        self._wmi    = []
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        self._build()

    def _build(self):
        hdr = _card(self)
        hdr.grid(row=0, column=0, sticky="ew", pady=(0,10))
        hdr.grid_columnconfigure(1, weight=1)
        _section_label(hdr, "🚀  STARTUP & PERSISTENCE AUDITOR").grid(
            row=0, column=0, padx=18, pady=14, sticky="w")
        self.status_lbl = ctk.CTkLabel(hdr, text="", font=F["mono_sm"], text_color=C["dim"])
        self.status_lbl.grid(row=0, column=1, padx=18)
        bf = ctk.CTkFrame(hdr, fg_color="transparent")
        bf.grid(row=0, column=2, padx=16, pady=12)
        _btn(bf, "🔄  Scan Now",    self._scan,           width=110).pack(side="left", padx=(0,6))
        _btn(bf, "🧠  Analyze All", self._ai_analyze_all,
             border=C["purple"], text_color=C["purple"], width=130).pack(side="left")

        # ── Registry Run keys ──
        rf = _card(self)
        rf.grid(row=1, column=0, sticky="nsew", pady=(0,8))
        rf.grid_rowconfigure(1, weight=1)
        rf.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(rf, text="REGISTRY RUN KEYS  ·  right-click for AI explain + lookups",
                     font=F["mono_xs"], text_color=C["dim"]).grid(
                     row=0, column=0, padx=18, pady=(12,4), sticky="w")
        self.reg_tree = _treeview(rf, [
            ("name",   160, "NAME"),
            ("hive",   120, "REGISTRY HIVE"),
            ("risk",    80, "RISK"),
            ("reason", 230, "FLAG REASON"),
            ("path",   400, "EXECUTABLE PATH"),
        ], height=8)
        vsb = ttk.Scrollbar(rf, orient="vertical", command=self.reg_tree.yview)
        self.reg_tree.configure(yscrollcommand=vsb.set)
        self.reg_tree.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0,8))
        vsb.grid(row=1, column=1, sticky="ns", pady=8)
        self.reg_tree.bind("<Button-3>", self._right_click_reg)
        self.reg_tree.bind("<Double-1>", lambda e: self._ai_from_tree(e, self.reg_tree, "startup"))

        # ── Scheduled tasks ──
        tf2 = _card(self)
        tf2.grid(row=2, column=0, sticky="ew", pady=(0,8))
        tf2.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(tf2, text="SUSPICIOUS SCHEDULED TASKS", font=F["mono_xs"],
                     text_color=C["dim"]).grid(row=0, column=0, padx=18, pady=(12,4), sticky="w")
        self.task_box = ctk.CTkTextbox(tf2, height=110, font=F["mono"],
                                       fg_color=C["bg3"], border_color=C["border"], border_width=1)
        self.task_box.grid(row=1, column=0, padx=8, pady=(0,8), sticky="ew")
        self.task_box.insert("end", "Click 'Scan Now' to audit startup entries and scheduled tasks...")
        self.task_box.configure(state="disabled")

        # ── WMI Persistence (new) ──
        wf = _card(self)
        wf.grid(row=3, column=0, sticky="ew", pady=(0,8))
        wf.grid_columnconfigure(0, weight=1)
        wh = ctk.CTkFrame(wf, fg_color="transparent")
        wh.grid(row=0, column=0, padx=18, pady=(12,4), sticky="ew")
        wh.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(wh, text="WMI PERSISTENCE & ADVANCED REGISTRY HIJACKS",
                     font=F["mono_xs"], text_color=C["dim"]).grid(row=0, column=0, sticky="w")
        ctk.CTkLabel(wh,
            text="WMI event subscriptions survive reboots and most AV — used by APTs and ransomware.",
            font=F["body_xs"], text_color=C["amber"]).grid(row=1, column=0, sticky="w", pady=(2,0))
        self.wmi_tree = _treeview(wf, [
            ("name",   180, "NAME"),
            ("type",   140, "PERSISTENCE TYPE"),
            ("risk",    80, "RISK"),
            ("reason", 240, "REASON"),
            ("detail", 340, "DETAIL / QUERY"),
        ], height=5)
        vsb2 = ttk.Scrollbar(wf, orient="vertical", command=self.wmi_tree.yview)
        self.wmi_tree.configure(yscrollcommand=vsb2.set)
        self.wmi_tree.grid(row=1, column=0, sticky="ew", padx=8, pady=(0,8))
        vsb2.grid(row=1, column=1, sticky="ns", pady=8)
        self.wmi_tree.bind("<Double-1>", self._on_wmi_dbl)

        # ── AI panel ──
        self.ai_panel = _AIPanel(self, self.app, label="🧠  STARTUP / PERSISTENCE AI ANALYSIS")
        self.ai_panel.grid(row=4, column=0, sticky="ew")

        self._scan()

    # ── Right-click registry ──────────────────────────────────────────────────
    def _right_click_reg(self, event):
        iid = self.reg_tree.identify_row(event.y)
        if not iid:
            return
        self.reg_tree.selection_set(iid)
        vals = self.reg_tree.item(iid, "values")
        name, hive, risk, reason, path = vals
        exe = os.path.basename(path).lower() if path else name.lower()
        menu = tk.Menu(self, tearoff=0, bg=C["bg3"], fg=C["text"],
                       activebackground=C["bg4"], activeforeground=C["cyan"],
                       font=("Consolas",11))
        menu.add_command(label="  🧠  AI: Explain this entry",
                         command=lambda: self._ai_explain_startup(name, hive, risk, reason, path))
        menu.add_separator()
        menu.add_command(label="  📋  Copy path", command=lambda: self._copy(path))
        menu.add_separator()
        menu.add_command(label=f"  🔍  VirusTotal — {exe}",
                         command=lambda: webbrowser.open(
                             f"https://www.virustotal.com/gui/search/{exe}"))
        menu.add_command(label=f"  📖  Process Library — {exe}",
                         command=lambda: webbrowser.open(
                             f"https://www.processlibrary.com/en/search/?q={exe}"))
        menu.add_command(label=f"  🔬  ShouldIBlockIt — {exe}",
                         command=lambda: webbrowser.open(
                             f"https://www.shouldiblockit.com/{exe.replace('.exe','')}"))
        menu.add_separator()
        menu.add_command(label="  📝  Open Registry Editor",
                         command=lambda: os.system("regedit"))
        menu.post(event.x_root, event.y_root)

    def _on_wmi_dbl(self, event):
        iid = self.wmi_tree.identify_row(event.y)
        if not iid:
            return
        vals = self.wmi_tree.item(iid, "values")
        if len(vals) >= 5:
            name, typ, risk, reason, detail = vals
            prompt = (
                f"Analyze this Windows persistence mechanism:\n\n"
                f"Name: {name}\n"
                f"Type: {typ}\n"
                f"Risk: {risk}\n"
                f"Reason: {reason}\n"
                f"Detail: {detail}\n\n"
                f"Provide:\n"
                f"1. Is this a known legitimate mechanism or a threat indicator?\n"
                f"2. What malware families use this exact technique?\n"
                f"3. Exact PowerShell command to investigate further\n"
                f"4. Exact PowerShell command to safely remove it if malicious\n"
                f"5. How to prevent WMI persistence in future (hardening steps)"
            )
            self.ai_panel.run_analysis(prompt, f"Analyzing persistence: {name}...")

    def _ai_from_tree(self, event, tree, mode):
        iid = tree.identify_row(event.y)
        if iid:
            vals = tree.item(iid, "values")
            if mode == "startup" and len(vals) >= 5:
                self._ai_explain_startup(*vals[:5])

    def _ai_explain_startup(self, name, hive, risk, reason, path):
        exe = os.path.basename(path) if path else name
        prompt = (
            f"Analyze this Windows startup registry entry. Avoid false positives.\n\n"
            f"Name: {name}\n"
            f"Hive: {hive}\nRisk: {risk}\nReason: {reason or 'None'}\n"
            f"Path: {path}\nExe: {exe}\n\n"
            f"If this is well-known legitimate software, say so clearly first.\n"
            f"1. Legitimate, suspicious, or unknown?\n"
            f"2. Why does it run at startup?\n"
            f"3. Privacy impact of background execution\n"
            f"4. Safe to disable? What breaks?\n"
            f"5. Exact disable command (Task Manager / reg delete / sc config)"
        )
        self.ai_panel.run_analysis(prompt, f"Analyzing: {name}...")

    def _ai_analyze_all(self):
        if not self._items and not self._wmi:
            messagebox.showinfo("No Data", "Run a scan first.")
            return
        risky = [i for i in self._items if i.risk_level in ("critical","high","medium")]
        wmi_critical = [w for w in self._wmi if w.get("risk") in ("critical","high")]
        prompt = (
            f"Comprehensive Windows startup and persistence audit:\n\n"
            f"REGISTRY RUN KEYS: {len(self._items)} total, {len(risky)} flagged\n"
            f"SCHEDULED TASKS: {len(self._tasks)} suspicious\n"
            f"WMI/ADVANCED PERSISTENCE: {len(self._wmi)} entries ({len(wmi_critical)} high-risk)\n\n"
            f"FLAGGED RUN KEYS:\n" +
            "\n".join(f"  • [{i.risk_level.upper()}] {i.name} — {i.reason or 'flagged'} — {i.path[:60]}"
                      for i in risky[:12]) +
            (f"\n\nWMI PERSISTENCE:\n" +
             "\n".join(f"  • [{w['risk'].upper()}] {w['name']} [{w['type']}] — {w['reason']}"
                       for w in self._wmi[:8])
             if self._wmi else "") +
            (f"\n\nSCHEDULED TASKS:\n" +
             "\n".join(f"  • [{t['risk'].upper()}] {t['name']} — {t['reason']}"
                       for t in self._tasks[:8])
             if self._tasks else "") +
            f"\n\nProvide:\n"
            f"1. Overall persistence hygiene — is this system clean?\n"
            f"2. Definitively malicious entries — what to remove NOW\n"
            f"3. Signs of APT-level persistence vs commodity malware\n"
            f"4. Any WMI entries that are genuine red flags\n"
            f"5. Complete cleanup commands (PowerShell + reg delete)\n"
            f"6. Windows hardening steps to prevent future persistence"
        )
        self.ai_panel.run_analysis(prompt, "Analyzing full persistence landscape...")

    def _copy(self, text):
        self.clipboard_clear()
        self.clipboard_append(text)

    def _scan(self):
        threading.Thread(target=self._do_scan, daemon=True).start()

    def _do_scan(self):
        items = self.app.process_monitor.get_startup_items()
        tasks = self.app.process_monitor.get_scheduled_tasks()
        wmi   = self.app.process_monitor.get_wmi_persistence()
        self._items = items
        self._tasks = tasks
        self._wmi   = wmi

        # Push WMI findings to threat log
        for w in wmi:
            if w.get("risk") in ("critical", "high"):
                eid = hash(f"wmi_{w['name']}_{w['type']}")
                evt = ThreatEvent(
                    id=eid, severity="critical" if w["risk"]=="critical" else "warning",
                    category="startup",
                    title=f"WMI Persistence: {w['name']} [{w['type']}]",
                    detail=w.get("reason",""),
                    source="Startup Auditor",
                    raw_data=w
                )
                self.app.ui_queue.put(lambda e=evt: self.app._add_threat(e))

        def update():
            try:
                # Registry tree
                self.reg_tree.delete(*self.reg_tree.get_children())
                risky = 0
                for item in sorted(items, key=lambda x:
                        {"critical":0,"high":1,"medium":2,"low":3}.get(x.risk_level,4)):
                    if item.risk_level != "low": risky += 1
                    self.reg_tree.insert("", "end", values=(
                        item.name, item.hive, item.risk_level.upper(),
                        item.reason or "—", item.path
                    ), tags=(item.risk_level,))

                self.status_lbl.configure(
                    text=(f"{len(items)} reg entries  ·  {risky} flagged  ·  "
                          f"{len(tasks)} tasks  ·  {len(wmi)} WMI"),
                    text_color=C["red"] if risky or wmi else C["green"])

                # Scheduled tasks
                self.task_box.configure(state="normal")
                self.task_box.delete("1.0","end")
                if tasks:
                    for t in tasks:
                        self.task_box.insert("end",
                            f"[{t['risk'].upper()}]  {t['name']}\n"
                            f"  Reason: {t['reason']}\n"
                            f"  Action: {t['action'][:120]}\n\n")
                else:
                    self.task_box.insert("end", "✅  No suspicious scheduled tasks found.")
                self.task_box.configure(state="disabled")

                # WMI tree
                self.wmi_tree.delete(*self.wmi_tree.get_children())
                if wmi:
                    for w in wmi:
                        tag = "critical" if w["risk"]=="critical" else "high"
                        self.wmi_tree.insert("", "end", values=(
                            w["name"], w.get("type","WMI"),
                            w["risk"].upper(), w["reason"],
                            w.get("query","")[:60],
                        ), tags=(tag,))
                else:
                    self.wmi_tree.insert("", "end", values=(
                        "✅ No WMI persistence found", "—", "CLEAN", "No suspicious subscriptions", "—"
                    ), tags=("safe",))
            except Exception:
                pass
        self.app.ui_queue.put(update)

    def _build(self):
        hdr = _card(self)
        hdr.grid(row=0, column=0, sticky="ew", pady=(0,10))
        hdr.grid_columnconfigure(1, weight=1)
        _section_label(hdr, "🚀  STARTUP & PERSISTENCE AUDITOR").grid(
            row=0, column=0, padx=18, pady=14, sticky="w")
        self.status_lbl = ctk.CTkLabel(hdr, text="", font=F["mono_sm"], text_color=C["dim"])
        self.status_lbl.grid(row=0, column=1, padx=18)
        bf = ctk.CTkFrame(hdr, fg_color="transparent")
        bf.grid(row=0, column=2, padx=16, pady=12)
        _btn(bf, "🔄  Scan Now",      self._scan,             width=110).pack(side="left", padx=(0,6))
        _btn(bf, "🧠  Analyze All",   self._ai_analyze_all,
             border=C["purple"], text_color=C["purple"],      width=130).pack(side="left")

        # Registry Run keys
        rf = _card(self)
        rf.grid(row=1, column=0, sticky="nsew", pady=(0,8))
        rf.grid_rowconfigure(1, weight=1)
        rf.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(rf, text="REGISTRY RUN KEYS  ·  right-click for AI explain + lookups",
                     font=F["mono_xs"], text_color=C["dim"]).grid(
                     row=0, column=0, padx=18, pady=(12,4), sticky="w")
        self.reg_tree = _treeview(rf, [
            ("name",   160, "NAME"),
            ("hive",   120, "REGISTRY HIVE"),
            ("risk",    80, "RISK"),
            ("reason", 230, "FLAG REASON"),
            ("path",   400, "EXECUTABLE PATH"),
        ], height=9)
        vsb = ttk.Scrollbar(rf, orient="vertical", command=self.reg_tree.yview)
        self.reg_tree.configure(yscrollcommand=vsb.set)
        self.reg_tree.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0,8))
        vsb.grid(row=1, column=1, sticky="ns", pady=8)
        self.reg_tree.bind("<Button-3>", self._right_click_reg)
        self.reg_tree.bind("<Double-1>", lambda e: self._ai_from_tree(e, self.reg_tree, "startup"))

        # Scheduled tasks
        tf2 = _card(self)
        tf2.grid(row=2, column=0, sticky="ew", pady=(0,8))
        tf2.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(tf2, text="SUSPICIOUS SCHEDULED TASKS", font=F["mono_xs"],
                     text_color=C["dim"]).grid(row=0, column=0, padx=18, pady=(12,4), sticky="w")
        self.task_box = ctk.CTkTextbox(tf2, height=130, font=F["mono"],
                                       fg_color=C["bg3"], border_color=C["border"], border_width=1)
        self.task_box.grid(row=1, column=0, padx=8, pady=(0,8), sticky="ew")
        self.task_box.insert("end","Click 'Scan Now' to audit startup entries and scheduled tasks...")
        self.task_box.configure(state="disabled")

        # AI panel
        self.ai_panel = _AIPanel(self, self.app, label="🧠  STARTUP AI ANALYSIS")
        self.ai_panel.grid(row=3, column=0, sticky="ew")

        self._scan()

    def _right_click_reg(self, event):
        iid = self.reg_tree.identify_row(event.y)
        if not iid:
            return
        self.reg_tree.selection_set(iid)
        vals = self.reg_tree.item(iid, "values")
        name, hive, risk, reason, path = vals
        exe = os.path.basename(path).lower() if path else name.lower()
        menu = tk.Menu(self, tearoff=0, bg=C["bg3"], fg=C["text"],
                       activebackground=C["bg4"], activeforeground=C["cyan"],
                       font=("Consolas",11))
        menu.add_command(label=f"  🧠  AI: Explain this startup entry",
                         command=lambda: self._ai_explain_startup(name, hive, risk, reason, path))
        menu.add_separator()
        menu.add_command(label=f"  📋  Copy path", command=lambda: self._copy(path))
        menu.add_separator()
        menu.add_command(label=f"  🔍  VirusTotal — {exe}",
                         command=lambda: webbrowser.open(
                             f"https://www.virustotal.com/gui/search/{exe}"))
        menu.add_command(label=f"  📖  Process Library — {exe}",
                         command=lambda: webbrowser.open(
                             f"https://www.processlibrary.com/en/search/?q={exe}"))
        menu.add_command(label=f"  🔬  ShouldIBlockIt — {exe}",
                         command=lambda: webbrowser.open(
                             f"https://www.shouldiblockit.com/{exe.replace('.exe','')}"))
        menu.add_separator()
        menu.add_command(label="  📝  How to remove: open Registry Editor",
                         command=lambda: os.system("regedit"))
        menu.post(event.x_root, event.y_root)

    def _ai_from_tree(self, event, tree, mode):
        iid = tree.identify_row(event.y)
        if iid:
            vals = tree.item(iid, "values")
            if mode == "startup" and len(vals) >= 5:
                self._ai_explain_startup(*vals[:5])

    def _ai_explain_startup(self, name, hive, risk, reason, path):
        exe = os.path.basename(path) if path else name
        prompt = (
            f"Analyze this Windows startup registry entry. Be accurate — many startup entries "
            f"are legitimate software. Avoid false positives.\n\n"
            f"Name: {name}\n"
            f"Registry Hive: {hive}\n"
            f"Flagged Risk: {risk}\n"
            f"Flag Reason: {reason or 'None specified'}\n"
            f"Full Path: {path}\n"
            f"Executable: {exe}\n\n"
            f"IMPORTANT: If this is a well-known legitimate program (browser, security software, "
            f"hardware driver, Microsoft component, cloud sync), clearly say so. "
            f"Only flag as malicious if there is a specific, concrete reason.\n\n"
            f"Provide:\n"
            f"1. Is this a known legitimate program, potentially unwanted, or actually suspicious?\n"
            f"2. Why does it run at startup — is that justified for this software?\n"
            f"3. Privacy impact of it running at startup vs. on-demand\n"
            f"4. Safe to disable? What breaks if you do?\n"
            f"5. If suspicious: exact indicators of compromise to look for\n"
            f"6. Exact command to disable or remove (Task Manager / reg delete / sc config)"
        )
        self.ai_panel.run_analysis(prompt, f"Analyzing startup: {name}...")

    def _ai_analyze_all(self):
        if not self._items:
            messagebox.showinfo("No Data","Run a scan first.")
            return
        risky = [i for i in self._items if i.risk_level in ("critical","high","medium")]
        prompt = (
            f"Comprehensive Windows startup and persistence audit:\n\n"
            f"SUMMARY:\n"
            f"  Total startup entries: {len(self._items)}\n"
            f"  Flagged entries: {len(risky)}\n"
            f"  Suspicious scheduled tasks: {len(self._tasks)}\n\n"
            f"FLAGGED STARTUP ENTRIES:\n" +
            "\n".join(f"  • [{i.risk_level.upper()}] {i.name} [{i.hive}] — {i.reason or 'flagged'} — {i.path[:60]}"
                      for i in risky[:15]) +
            (f"\n\nSUSPICIOUS SCHEDULED TASKS:\n" +
             "\n".join(f"  • [{t['risk'].upper()}] {t['name']} — {t['reason']}" for t in self._tasks[:10])
             if self._tasks else "") +
            f"\n\nProvide:\n"
            f"1. Overall startup hygiene assessment\n"
            f"2. Entries that are definitively malicious or unnecessary\n"
            f"3. Entries that appear legitimate but warrant investigation\n"
            f"4. Signs of persistence mechanisms (RATs, stealers, ransomware pre-staging)\n"
            f"5. Batch commands to clean the worst offenders\n"
            f"6. Recommended startup hardening for Windows"
        )
        self.ai_panel.run_analysis(prompt, "Analyzing startup configuration...")

    def _copy(self, text):
        self.clipboard_clear()
        self.clipboard_append(text)

    def _scan(self):
        threading.Thread(target=self._do_scan, daemon=True).start()

    def _do_scan(self):
        items = self.app.process_monitor.get_startup_items()
        tasks = self.app.process_monitor.get_scheduled_tasks()
        self._items = items
        self._tasks = tasks
        def update():
            try:
                self.reg_tree.delete(*self.reg_tree.get_children())
                risky = 0
                for item in sorted(items, key=lambda x:
                        {"critical":0,"high":1,"medium":2,"low":3}.get(x.risk_level,4)):
                    if item.risk_level != "low":
                        risky += 1
                    self.reg_tree.insert("", "end", values=(
                        item.name, item.hive, item.risk_level.upper(),
                        item.reason or "—", item.path
                    ), tags=(item.risk_level,))
                self.status_lbl.configure(
                    text=f"{len(items)} entries  ·  {risky} flagged  ·  {len(tasks)} susp. tasks",
                    text_color=C["red"] if risky else C["green"])
                self.task_box.configure(state="normal")
                self.task_box.delete("1.0","end")
                if tasks:
                    for t in tasks:
                        self.task_box.insert("end",
                            f"[{t['risk'].upper()}]  {t['name']}\n"
                            f"  Reason: {t['reason']}\n"
                            f"  Action: {t['action'][:120]}\n\n")
                else:
                    self.task_box.insert("end","✅  No suspicious scheduled tasks found.")
                self.task_box.configure(state="disabled")
            except Exception:
                pass
        self.app.ui_queue.put(update)

# ─────────────────────────────────────────────
# OPEN PORTS TAB
# ─────────────────────────────────────────────
class OpenPortsTab(ctk.CTkFrame):
    def __init__(self, parent, app, **kw):
        super().__init__(parent, fg_color=C["bg"], **kw)
        self.app = app
        self._ports = []
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        self._build()

    PORT_NOTES = {
        21:    ("FTP",         "Unencrypted file transfer — credentials sent in plaintext"),
        22:    ("SSH",         "Secure remote shell — ensure key auth only, no password auth"),
        23:    ("Telnet",      "⚠️ UNENCRYPTED remote access — replace with SSH immediately"),
        25:    ("SMTP",        "Email relay — verify authentication required"),
        80:    ("HTTP",        "Unencrypted web server — upgrade to HTTPS"),
        135:   ("RPC",         "Windows RPC — used by DCOM; attack surface for lateral movement"),
        139:   ("NetBIOS",     "Legacy Windows file sharing — disable if unused"),
        443:   ("HTTPS",       "Encrypted web server — verify TLS certificate"),
        445:   ("SMB",         "⚠️ EternalBlue / WannaCry target — block at firewall if not needed"),
        1433:  ("SQL Server",  "Database port — ensure auth required; never expose to internet"),
        3306:  ("MySQL",       "Database port — ensure auth required; bind to 127.0.0.1"),
        3389:  ("RDP",         "⚠️ Remote Desktop — prime ransomware entry point; use VPN instead"),
        5432:  ("PostgreSQL",  "Database port — bind to localhost unless remote access needed"),
        5900:  ("VNC",         "⚠️ Remote desktop often unencrypted — use SSH tunnel"),
        6379:  ("Redis",       "⚠️ Often no auth by default — exposed Redis is frequently exploited"),
        8080:  ("HTTP Alt",    "Alternate web port — ensure not exposing dev server"),
        8443:  ("HTTPS Alt",   "Alternate HTTPS port"),
        27017: ("MongoDB",     "⚠️ Often no auth by default — check authentication is enforced"),
        5985:  ("WinRM HTTP",  "Windows Remote Management — attack vector for lateral movement"),
        5986:  ("WinRM HTTPS", "Windows Remote Management over HTTPS"),
        4444:  ("Metasploit",  "🔴 Default Metasploit listener port — investigate immediately"),
        1080:  ("SOCKS Proxy", "Proxy port — verify legitimate software"),
        9050:  ("Tor SOCKS",   "Tor network proxy — verify legitimate use"),
        6667:  ("IRC",         "Legacy chat protocol — sometimes used for C2 botnet communication"),
    }
    HIGH_RISK = {23, 445, 3389, 5900, 6379, 27017, 4444, 5985, 5986}
    MEDIUM_RISK = {21, 135, 139, 1433, 3306, 5432, 6379, 8080, 1080, 9050, 6667}

    def _build(self):
        hdr = _card(self)
        hdr.grid(row=0, column=0, sticky="ew", pady=(0,10))
        hdr.grid_columnconfigure(1, weight=1)
        _section_label(hdr, "📡  OPEN PORTS & ATTACK SURFACE ANALYSIS").grid(
            row=0, column=0, padx=18, pady=14, sticky="w")
        self.info_lbl = ctk.CTkLabel(hdr, text="", font=F["mono_sm"], text_color=C["dim"])
        self.info_lbl.grid(row=0, column=1, padx=18)
        bf = ctk.CTkFrame(hdr, fg_color="transparent")
        bf.grid(row=0, column=2, padx=16, pady=12)
        _btn(bf, "🔄  Refresh",     self._scan,            width=100).pack(side="left", padx=(0,6))
        _btn(bf, "🧠  Analyze All", self._ai_analyze_all,
             border=C["purple"], text_color=C["purple"],   width=130).pack(side="left")

        tf = _card(self)
        tf.grid(row=1, column=0, sticky="nsew")
        tf.grid_rowconfigure(0, weight=1)
        tf.grid_columnconfigure(0, weight=1)
        self.tree = _treeview(tf, [
            ("port",     75, "PORT"),
            ("service",  90, "SERVICE"),
            ("ip",      130, "BOUND IP"),
            ("process", 160, "PROCESS"),
            ("pid",      55, "PID"),
            ("risk",     80, "RISK"),
            ("note",    360, "SECURITY NOTE"),
        ], height=14)
        vsb = ttk.Scrollbar(tf, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew", padx=8, pady=8)
        vsb.grid(row=0, column=1, sticky="ns", pady=8)
        self.tree.bind("<Button-3>", self._right_click)
        self.tree.bind("<Double-1>", self._on_dbl)

        warn = _card(self)
        warn.grid(row=2, column=0, sticky="ew", pady=(8,8))
        ctk.CTkLabel(warn,
            text="⚠️  Ports bound to 0.0.0.0 are exposed to ALL interfaces.  "
                 "Right-click any row for AI explanation, CVE lookup, and hardening commands.  "
                 "Double-click for instant AI analysis.",
            font=F["body_xs"], text_color=C["amber"]).pack(padx=18, pady=10, anchor="w")

        self.ai_panel = _AIPanel(self, self.app, label="🧠  PORT ATTACK SURFACE AI ANALYSIS")
        self.ai_panel.grid(row=3, column=0, sticky="ew")

        self._scan()

    def _right_click(self, event):
        iid = self.tree.identify_row(event.y)
        if not iid:
            return
        self.tree.selection_set(iid)
        vals = self.tree.item(iid, "values")
        port, svc, ip, proc, pid, risk, note = vals
        menu = tk.Menu(self, tearoff=0, bg=C["bg3"], fg=C["text"],
                       activebackground=C["bg4"], activeforeground=C["cyan"],
                       font=("Consolas",11))
        menu.add_command(label=f"  🧠  AI: Explain port {port} risk",
                         command=lambda: self._ai_explain_port(port, svc, ip, proc, note))
        menu.add_separator()
        menu.add_command(label=f"  🔴  BLOCK port {port} now (Windows Firewall)",
                         command=lambda: self._block_port_now(int(port), svc, proc))
        menu.add_command(label=f"  📋  Copy firewall block command",
                         command=lambda: self._copy(
                             f'netsh advfirewall firewall add rule name="BLOCK_{port}" '
                             f'dir=in action=block protocol=TCP localport={port}'))
        menu.add_separator()
        menu.add_command(label=f"  📋  Copy port number",
                         command=lambda: self._copy(str(port)))
        menu.add_separator()
        menu.add_command(label=f"  🔍  CVE search — port {port}",
                         command=lambda: webbrowser.open(
                             f"https://cve.mitre.org/cgi-bin/cvekey.cgi?keyword={svc}"))
        menu.add_command(label=f"  📖  SpeedGuide — port {port}",
                         command=lambda: webbrowser.open(
                             f"https://www.speedguide.net/port.php?port={port}"))
        menu.add_command(label=f"  🌐  IANA port registry",
                         command=lambda: webbrowser.open(
                             f"https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml?search={port}"))
        menu.add_separator()
        menu.add_command(label=f"  🛡️  Block with Windows Firewall (copy command)",
                         command=lambda: self._copy(
                             f'netsh advfirewall firewall add rule name="Block Port {port}" '
                             f'dir=in action=block protocol=TCP localport={port}'))
        menu.post(event.x_root, event.y_root)

    def _on_dbl(self, event):
        iid = self.tree.identify_row(event.y)
        if iid:
            vals = self.tree.item(iid, "values")
            self._ai_explain_port(*vals[:5])

    def _ai_explain_port(self, port, svc, ip, proc, note):
        prompt = (
            f"Analyze this open listening port from a security and privacy perspective:\n\n"
            f"Port: {port}\n"
            f"Service/Protocol: {svc}\n"
            f"Bound IP: {ip}  ({'exposed to all interfaces' if ip == '0.0.0.0' else 'local only'})\n"
            f"Owning Process: {proc}\n"
            f"Security Note: {note}\n\n"
            f"Provide:\n"
            f"1. What service runs on this port and is it expected for {proc}?\n"
            f"2. What's the attack surface — what can an attacker do with this port?\n"
            f"3. Known CVEs or exploits for this service/port\n"
            f"4. Privacy risk — what data could be exposed?\n"
            f"5. Is binding to {'0.0.0.0' if ip=='0.0.0.0' else ip} appropriate or dangerous?\n"
            f"6. Exact Windows commands to close or restrict this port\n"
            f"7. Recommended firewall rule (netsh command ready to paste)"
        )
        self.ai_panel.run_analysis(prompt, f"Analyzing port {port} ({svc})...")

    def _ai_analyze_all(self):
        if not self._ports:
            messagebox.showinfo("No Data", "Run a scan first.")
            return
        high  = [p for p in self._ports if p["port"] in self.HIGH_RISK]
        med   = [p for p in self._ports if p["port"] in self.MEDIUM_RISK]
        ext   = [p for p in self._ports if p["ip"] == "0.0.0.0"]
        prompt= (
            f"Full attack surface analysis of this system's listening ports:\n\n"
            f"SUMMARY:\n"
            f"  Total listening ports: {len(self._ports)}\n"
            f"  High-risk ports: {len(high)}\n"
            f"  Medium-risk ports: {len(med)}\n"
            f"  Ports exposed to all interfaces (0.0.0.0): {len(ext)}\n\n"
            f"HIGH-RISK PORTS:\n" +
            "\n".join(f"  • Port {p['port']} ({self.PORT_NOTES.get(p['port'],('?',''))[0]}) "
                      f"— {p['process']} — bound to {p['ip']}"
                      for p in high) +
            f"\n\nALL EXTERNAL-FACING PORTS (0.0.0.0):\n" +
            "\n".join(f"  • Port {p['port']} — {p['process']}" for p in ext) +
            f"\n\nProvide:\n"
            f"1. Overall attack surface rating\n"
            f"2. Ports that MUST be closed immediately\n"
            f"3. Ports that should be restricted to localhost\n"
            f"4. Any combination of ports that together suggest a specific threat\n"
            f"5. Complete Windows Firewall ruleset to paste into PowerShell\n"
            f"6. Services to disable via 'sc stop' or 'services.msc'"
        )
        self.ai_panel.run_analysis(prompt, "Analyzing full attack surface...")

    def _copy(self, text):
        self.clipboard_clear()
        self.clipboard_append(text)

    def _block_port_now(self, port, svc, process):
        """Actually apply Windows Firewall rule — runs netsh as current user."""
        rule_name = f"PRIVACY_SHIELD_BLOCK_{port}_{svc}"
        cmd = (f'netsh advfirewall firewall add rule name="{rule_name}" '
               f'dir=in action=block protocol=TCP localport={port}')
        if not messagebox.askyesno("Apply Firewall Rule",
            f"Block inbound TCP port {port} ({svc}) now?\n\n"
            f"Command:\n{cmd}\n\n"
            f"This will add a Windows Firewall rule immediately.\n"
            f"You can remove it later via Windows Firewall → Inbound Rules.",
            icon="warning"):
            return
        def run():
            try:
                result = subprocess.run(
                    cmd, shell=True, capture_output=True, text=True, timeout=15)
                success = result.returncode == 0
                self.app.db.log_firewall_rule(port, process, cmd, applied=success)
                def show():
                    if success:
                        messagebox.showinfo("✅ Rule Applied",
                            f"Port {port} ({svc}) is now blocked.\n\n"
                            f"Rule name: {rule_name}\n"
                            f"Remove via: Windows Defender Firewall → Inbound Rules")
                    else:
                        # Non-admin: copy to clipboard instead
                        self.clipboard_clear()
                        self.clipboard_append(cmd)
                        messagebox.showwarning("Admin Required",
                            f"Firewall changes require administrator privileges.\n\n"
                            f"Command copied to clipboard — paste into an elevated terminal:\n\n{cmd}")
                self.app.ui_queue.put(show)
            except Exception as e:
                self.app.ui_queue.put(lambda: messagebox.showerror(
                    "Error", f"Could not apply rule:\n{e}"))
        threading.Thread(target=run, daemon=True).start()

    def _scan(self):
        threading.Thread(target=self._do_scan, daemon=True).start()

    def _do_scan(self):
        ports = self.app.network_monitor.get_listening_ports()
        self._ports = ports
        def update():
            try:
                self.tree.delete(*self.tree.get_children())
                high = 0
                for p in sorted(ports, key=lambda x: (
                        0 if x["port"] in self.HIGH_RISK else
                        1 if x["port"] in self.MEDIUM_RISK else 2)):
                    info = self.PORT_NOTES.get(p["port"], ("Unknown",""))
                    svc  = info[0]
                    note = info[1]
                    risk = "critical" if p["port"] in self.HIGH_RISK else \
                           "high"     if p["port"] in self.MEDIUM_RISK or p["ip"]=="0.0.0.0" else "low"
                    if risk in ("critical","high"): high += 1
                    if not note:
                        note = "Exposed to all interfaces — bind to 127.0.0.1" \
                               if p["ip"]=="0.0.0.0" else "Local only"
                    self.tree.insert("", "end", values=(
                        p["port"], svc, p["ip"], p["process"], p["pid"],
                        risk.upper(), note,
                    ), tags=("critical" if risk=="critical" else "high" if risk=="high" else "low",))
                self.info_lbl.configure(
                    text=f"{len(ports)} listening  ·  {high} high-risk  ·  right-click = block",
                    text_color=C["red"] if high else C["dim"])
            except Exception:
                pass
        self.app.ui_queue.put(update)
# ─────────────────────────────────────────────
# WI-FI / DNS TAB
# ─────────────────────────────────────────────
# ─────────────────────────────────────────────
# DNS INTELLIGENCE TAB
# ─────────────────────────────────────────────
class DNSIntelTab(ctk.CTkFrame):
    """Live DNS cache monitor with threat scoring and AI analysis."""

    def __init__(self, parent, app, **kw):
        super().__init__(parent, fg_color=C["bg"], **kw)
        self.app   = app
        self._data = []
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        self._build()

    def _build(self):
        hdr = _card(self)
        hdr.grid(row=0, column=0, sticky="ew", pady=(0,10))
        hdr.grid_columnconfigure(1, weight=1)
        _section_label(hdr, "🔬  DNS INTELLIGENCE — LIVE QUERY CACHE ANALYSIS").grid(
            row=0, column=0, padx=18, pady=14, sticky="w")
        self.count_lbl = ctk.CTkLabel(hdr, text="", font=F["mono_sm"], text_color=C["dim"])
        self.count_lbl.grid(row=0, column=1, padx=18)
        bf = ctk.CTkFrame(hdr, fg_color="transparent")
        bf.grid(row=0, column=2, padx=16, pady=12)
        _btn(bf, "🔄  Scan Cache",    self._scan,        width=120).pack(side="left", padx=(0,6))
        _btn(bf, "🧠  AI Analyze",    self._ai_analyze,
             border=C["purple"], text_color=C["purple"], width=130).pack(side="left")

        # Info banner
        info = _card(self, fg_color=C["bg3"])
        info.grid(row=1, column=0, sticky="ew", pady=(0,8))
        ctk.CTkLabel(info,
            text="💡  Reads Windows DNS client cache (ipconfig /displaydns) — every hostname your machine has resolved. "
                 "Flags suspicious TLDs, high-entropy subdomains (DGA indicators), fast-flux TTLs, "
                 "and first-time-seen domains. Right-click any row for threat intel lookups.",
            font=F["body_xs"], text_color=C["dim"], wraplength=1100, justify="left"
        ).pack(padx=16, pady=8, anchor="w")

        # Table
        tf = _card(self)
        tf.grid(row=2, column=0, sticky="nsew")
        tf.grid_rowconfigure(0, weight=1)
        tf.grid_columnconfigure(0, weight=1)
        self.tree = _treeview(tf, [
            ("hostname",  300, "RESOLVED HOSTNAME"),
            ("ip",        130, "RESOLVED IP"),
            ("ttl",        65, "TTL"),
            ("risk",       75, "RISK"),
            ("new",        60, "NEW"),
            ("reason",    380, "INTEL NOTE"),
        ], height=14)
        vsb = ttk.Scrollbar(tf, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew", padx=8, pady=8)
        vsb.grid(row=0, column=1, sticky="ns", pady=8)
        self.tree.bind("<Button-3>", self._right_click)

        # AI panel
        self.ai_panel = _AIPanel(self, self.app, label="🧠  DNS INTELLIGENCE AI ANALYSIS")
        self.ai_panel.grid(row=3, column=0, sticky="ew", pady=(8,0))

        self._scan()

    def _right_click(self, event):
        iid = self.tree.identify_row(event.y)
        if not iid:
            return
        self.tree.selection_set(iid)
        vals = self.tree.item(iid, "values")
        host, ip = vals[0], vals[1]
        menu = tk.Menu(self, tearoff=0, bg=C["bg3"], fg=C["text"],
                       activebackground=C["bg4"], activeforeground=C["cyan"],
                       font=("Consolas",11))
        menu.add_command(label=f"  🧠  AI: Explain {host[:40]}",
                         command=lambda: self._ai_explain(host, ip, vals[3], vals[5]))
        menu.add_separator()
        menu.add_command(label="  🔍  VirusTotal",
                         command=lambda: webbrowser.open(
                             f"https://www.virustotal.com/gui/domain/{host}"))
        menu.add_command(label="  🌍  WHOIS",
                         command=lambda: webbrowser.open(
                             f"https://www.whois.com/whois/{host}"))
        menu.add_command(label="  🛡️  URLVoid",
                         command=lambda: webbrowser.open(
                             f"https://www.urlvoid.com/scan/{host}"))
        menu.add_command(label="  🔭  Shodan — IP",
                         command=lambda: webbrowser.open(
                             f"https://www.shodan.io/host/{ip}"))
        menu.add_command(label="  📡  Censys — IP",
                         command=lambda: webbrowser.open(
                             f"https://search.censys.io/hosts/{ip}"))
        menu.add_command(label="  🕵️  ThreatFox",
                         command=lambda: webbrowser.open(
                             f"https://threatfox.abuse.ch/browse/?ioc={host}"))
        menu.add_separator()
        menu.add_command(label="  📋  Copy hostname",
                         command=lambda: self._copy(host))
        menu.add_command(label="  📋  Copy IP",
                         command=lambda: self._copy(ip))
        menu.post(event.x_root, event.y_root)

    def _ai_explain(self, host, ip, risk, reason):
        prompt = (
            f"Analyze this DNS resolution from a security/privacy perspective:\n\n"
            f"Hostname: {host}\n"
            f"Resolved IP: {ip}\n"
            f"Risk Level: {risk}\n"
            f"Detection Reason: {reason}\n\n"
            f"Provide:\n"
            f"1. What is this domain? Legitimate service, suspicious, or unknown?\n"
            f"2. Is the detection reason a true positive or likely false alarm?\n"
            f"3. What type of service/organization owns this domain?\n"
            f"4. Privacy implications — is this domain tracking you?\n"
            f"5. If suspicious: what specific threat does this represent?\n"
            f"6. Should you block it? Exact Windows hosts file or firewall entry."
        )
        self.ai_panel.run_analysis(prompt, f"Analyzing: {host}...")

    def _ai_analyze(self):
        if not self._data:
            messagebox.showinfo("No Data", "Run a cache scan first.")
            return
        risky   = [e for e in self._data if e.risk_score >= 50]
        new_dom = [e for e in self._data if e.is_new]
        susp_tld= [e for e in self._data if e.threat_type == "suspicious-tld"]
        dga     = [e for e in self._data if e.threat_type == "dga-indicator"]

        prompt = (
            f"Comprehensive DNS cache threat analysis for this Windows machine:\n\n"
            f"SUMMARY:\n"
            f"  Total cached DNS entries: {len(self._data)}\n"
            f"  High-risk entries (score >= 50): {len(risky)}\n"
            f"  New/first-time-seen domains: {len(new_dom)}\n"
            f"  Suspicious TLDs: {len(susp_tld)}\n"
            f"  Possible DGA domains: {len(dga)}\n\n"
            f"HIGH-RISK ENTRIES:\n" +
            "\n".join(f"  • {e.hostname} → {e.ip}  [{e.risk_reason}]"
                       for e in risky[:15]) +
            f"\n\nNEWLY SEEN DOMAINS (first time):\n" +
            "\n".join(f"  • {e.hostname} → {e.ip}"
                       for e in new_dom[:10]) +
            f"\n\nProvide:\n"
            f"1. Overall DNS health assessment\n"
            f"2. Any entries consistent with C2 beaconing or malware communication\n"
            f"3. Any DGA patterns that suggest infection\n"
            f"4. Privacy-invasive trackers to block\n"
            f"5. Specific hosts file entries to add\n"
            f"6. Whether any patterns suggest a compromised machine"
        )
        self.ai_panel.run_analysis(prompt, "Analyzing DNS cache intelligence...")

    def _copy(self, text):
        self.clipboard_clear()
        self.clipboard_append(text)

    def _scan(self):
        threading.Thread(target=self._do_scan, daemon=True).start()

    def _do_scan(self):
        entries = self.app.dns_monitor.get_dns_cache()
        self.app.dns_monitor.mark_loaded()
        self._data = entries

        def update():
            try:
                self.tree.delete(*self.tree.get_children())
                flagged = 0
                for e in sorted(entries, key=lambda x: -x.risk_score):
                    risk = ("CRITICAL" if e.risk_score >= 75 else
                            "HIGH"     if e.risk_score >= 50 else
                            "MEDIUM"   if e.risk_score >= 25 else "LOW")
                    tag  = ("critical" if e.risk_score >= 75 else
                            "high"     if e.risk_score >= 50 else
                            "medium"   if e.risk_score >= 25 else "low")
                    if e.risk_score >= 25:
                        flagged += 1
                    self.tree.insert("", "end", values=(
                        e.hostname[:50], e.ip,
                        str(e.ttl) if e.ttl > 0 else "—",
                        risk,
                        "🆕 YES" if e.is_new else "—",
                        e.risk_reason[:60],
                    ), tags=(tag,))
                self.count_lbl.configure(
                    text=f"{len(entries)} cached domains  ·  {flagged} flagged  ·  right-click = lookups",
                    text_color=C["red"] if flagged else C["green"])
            except Exception:
                pass
        self.app.ui_queue.put(update)


class WiFiTab(ctk.CTkFrame):
    def __init__(self, parent, app, **kw):
        super().__init__(parent, fg_color=C["bg"], **kw)
        self.app = app
        self._dns_info   = []
        self._wifi_profs = []
        self.grid_columnconfigure(0, weight=1)
        self._build()

    def _fmt_bytes(self, b):
        if b >= 1_073_741_824: return f"{b/1_073_741_824:.1f} GB"
        if b >= 1_048_576:     return f"{b/1_048_576:.1f} MB"
        if b >= 1024:          return f"{b/1024:.1f} KB"
        return f"{b:.0f} B"

    def _fmt_rate(self, bps):
        if bps >= 1_048_576: return f"{bps/1_048_576:.1f} MB/s"
        if bps >= 1024:      return f"{bps/1024:.1f} KB/s"
        return f"{bps:.0f} B/s"

    def _build(self):
        hdr = _card(self)
        hdr.grid(row=0, column=0, sticky="ew", pady=(0,10))
        hdr.grid_columnconfigure(1, weight=1)
        _section_label(hdr, "📶  WI-FI SECURITY & DNS PRIVACY ANALYSIS").grid(
            row=0, column=0, padx=18, pady=14, sticky="w")
        bf = ctk.CTkFrame(hdr, fg_color="transparent")
        bf.grid(row=0, column=2, padx=16, pady=12)
        _btn(bf, "🔄  Scan",           self._scan,           width=90).pack(side="left", padx=(0,6))
        _btn(bf, "🧠  Analyze Network", self._ai_analyze,
             border=C["purple"], text_color=C["purple"],     width=160).pack(side="left")

        # DNS card
        dc = _card(self)
        dc.grid(row=1, column=0, sticky="ew", pady=(0,10))
        dc.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(dc, text="DNS PRIVACY CHECK  ·  inline WHOIS & AbuseIPDB lookup buttons",
                     font=F["mono_xs"], text_color=C["dim"]).grid(
                     row=0, column=0, padx=18, pady=(12,8), sticky="w")
        self.dns_frame = ScrollCard(dc, height=140)
        self.dns_frame.grid(row=1, column=0, sticky="ew", padx=8, pady=(0,4))
        tip = ctk.CTkFrame(dc, fg_color=C["bg3"], corner_radius=4)
        tip.grid(row=2, column=0, padx=16, pady=(0,12), sticky="ew")
        ctk.CTkLabel(tip,
            text="💡  BEST DNS: 1.1.1.1 (Cloudflare — no-log)  ·  9.9.9.9 (Quad9 — blocks malware)  ·  "
                 "208.67.222.222 (OpenDNS — filtering)  ·  AVOID: 8.8.8.8 (Google logs all queries)",
            font=F["body_xs"], text_color=C["green"]).pack(padx=12, pady=(8,3), anchor="w")
        ctk.CTkLabel(tip,
            text="Set DNS: Win Settings → Network & Internet → Wi-Fi → Hardware Properties → DNS server  |  "
                 "Or configure DNS-over-HTTPS (DoH) for encrypted queries",
            font=F["body_xs"], text_color=C["dim"]).pack(padx=12, pady=(0,8), anchor="w")

        # Wi-Fi card
        wc = _card(self)
        wc.grid(row=2, column=0, sticky="ew", pady=(0,10))
        wc.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(wc, text="SAVED WI-FI PROFILES  ·  Delete Profile button copies netsh command to clipboard",
                     font=F["mono_xs"], text_color=C["dim"]).grid(
                     row=0, column=0, padx=18, pady=(12,8), sticky="w")
        self.wifi_frame = ScrollCard(wc, height=190)
        self.wifi_frame.grid(row=1, column=0, sticky="ew", padx=8, pady=(0,4))
        warn = ctk.CTkFrame(wc, fg_color="#110408", corner_radius=4)
        warn.grid(row=2, column=0, padx=16, pady=(0,12), sticky="ew")
        ctk.CTkLabel(warn,
            text="⚠️  Saved Wi-Fi passwords readable by any admin-level process.  "
                 "WEP/Open = unencrypted — visible to anyone nearby.  "
                 "Use WPA3 or WPA2-AES minimum.",
            font=F["body_xs"], text_color=C["amber"], justify="left").pack(padx=12, pady=10, anchor="w")

        # Throughput
        tc = _card(self)
        tc.grid(row=3, column=0, sticky="ew", pady=(0,10))
        tc.grid_columnconfigure((0,1,2,3), weight=1)
        _section_label(tc, "REAL-TIME NETWORK I/O").grid(
            row=0, column=0, columnspan=4, padx=18, pady=(14,10), sticky="w")
        self._tp = {}
        for i, (k, lbl, col) in enumerate([
            ("sent_rate",  "UPLOAD RATE",    C["amber"]),
            ("recv_rate",  "DOWNLOAD RATE",  C["green"]),
            ("total_sent", "TOTAL SENT",     C["text2"]),
            ("total_recv", "TOTAL RECEIVED", C["text2"]),
        ]):
            fc = ctk.CTkFrame(tc, fg_color="transparent")
            fc.grid(row=1, column=i, padx=22, pady=(0,18))
            vl = ctk.CTkLabel(fc, text="--", font=("Consolas",20,"bold"), text_color=col)
            vl.pack()
            ctk.CTkLabel(fc, text=lbl, font=F["mono_xs"], text_color=C["dim"]).pack()
            self._tp[k] = vl

        self.ai_panel = _AIPanel(self, self.app, label="🧠  WI-FI / DNS AI SECURITY ANALYSIS")
        self.ai_panel.grid(row=4, column=0, sticky="ew")

        self._scan()
        self._start_tp_loop()

    def _scan(self):
        threading.Thread(target=self._do_scan, daemon=True).start()

    def _do_scan(self):
        dns_info = self.app.network_monitor.check_dns_config()
        wifi     = self.app.network_monitor.get_wifi_profiles()
        self._dns_info   = dns_info
        self._wifi_profs = wifi
        def update():
            try:
                self.dns_frame.clear()
                for i, d in enumerate(dns_info):
                    col = {"info":C["green"],"warning":C["amber"],"critical":C["red"]}.get(d["risk"],C["dim"])
                    row = _card(self.dns_frame, fg_color=C["bg3"], border_color=col)
                    row.grid(row=i, column=0, sticky="ew", padx=4, pady=3)
                    row.grid_columnconfigure(1, weight=1)
                    icon = "✅" if d["risk"]=="info" else "⚠️" if d["risk"]=="warning" else "🔴"
                    ctk.CTkLabel(row, text=f"{icon}  {d['ip']}", font=F["mono"],
                                 text_color=col, width=150, anchor="w").grid(
                                 row=0, column=0, padx=14, pady=10)
                    ctk.CTkLabel(row, text=f"{d['name']} — {d['note']}",
                                 font=F["body_sm"], text_color=C["text"], anchor="w").grid(
                                 row=0, column=1, padx=8, pady=10, sticky="w")
                    ip = d["ip"]
                    _btn(row, "WHOIS", lambda i=ip: webbrowser.open(f"https://www.whois.com/whois/{i}"),
                         width=70, height=26, font=F["mono_xs"]).grid(row=0, column=2, padx=4)
                    _btn(row, "AbuseIPDB", lambda i=ip: webbrowser.open(f"https://www.abuseipdb.com/check/{i}"),
                         width=90, height=26, font=F["mono_xs"]).grid(row=0, column=3, padx=(0,10))
                if not dns_info:
                    ctk.CTkLabel(self.dns_frame, text="Could not read DNS configuration.",
                                 font=F["body_sm"], text_color=C["dim"]).grid(row=0, column=0, padx=16, pady=8)

                self.wifi_frame.clear()
                for i, p in enumerate(wifi):
                    col = {"critical":C["red"],"warning":C["amber"],"low":C["green"]}.get(p["risk"],C["dim"])
                    row = _card(self.wifi_frame, fg_color=C["bg3"], border_color=col)
                    row.grid(row=i, column=0, sticky="ew", padx=4, pady=3)
                    row.grid_columnconfigure(1, weight=1)
                    icon = "🔴" if p["risk"]=="critical" else "⚠️" if p["risk"]=="warning" else "✅"
                    ctk.CTkLabel(row, text=f"{icon}  {p['ssid']}", font=F["body_sm"],
                                 text_color=col, width=210, anchor="w").grid(row=0, column=0, padx=14, pady=10)
                    detail = f"Auth: {p['auth']}  ·  Cipher: {p['cipher']}"
                    if p.get("password_visible"):
                        detail += "  ·  ⚠️ Password readable"
                    ctk.CTkLabel(row, text=detail, font=F["mono_sm"],
                                 text_color=C["text2"], anchor="w").grid(row=0, column=1, padx=8, pady=10, sticky="w")
                    ssid = p["ssid"]
                    _btn(row, "📋 Delete cmd",
                         lambda s=ssid: self._copy_cmd(f'netsh wlan delete profile name="{s}"'),
                         width=115, height=26, font=F["mono_xs"],
                         border=C["red"], text_color=C["red"]).grid(row=0, column=2, padx=(0,10))
                if not wifi:
                    ctk.CTkLabel(self.wifi_frame, text="No Wi-Fi profiles found.",
                                 font=F["body_sm"], text_color=C["dim"]).grid(row=0, column=0, padx=16, pady=8)
            except Exception:
                pass
        self.app.ui_queue.put(update)

    def _ai_analyze(self):
        dns_summary  = "\n".join(
            f"  • {d['ip']} ({d['name']}) — Risk: {d['risk']} — {d['note']}"
            for d in self._dns_info) or "  No DNS data"
        wifi_summary = "\n".join(
            f"  • SSID: {p['ssid']} — Auth: {p['auth']} — Cipher: {p['cipher']} — Risk: {p['risk']}"
            for p in self._wifi_profs) or "  No Wi-Fi profiles"
        prompt = (
            f"Comprehensive Wi-Fi and DNS privacy/security analysis:\n\n"
            f"CURRENT DNS SERVERS:\n{dns_summary}\n\n"
            f"SAVED WI-FI PROFILES:\n{wifi_summary}\n\n"
            f"Provide:\n"
            f"1. DNS Privacy Assessment — which servers log queries? Who owns them?\n"
            f"2. Which DNS to switch to and exact Windows configuration steps\n"
            f"3. How to enable DNS-over-HTTPS (DoH) on Windows 11 — exact steps\n"
            f"4. Wi-Fi profile security — any WEP, WPA1, or Open networks?\n"
            f"5. Which Wi-Fi profiles to delete and exact netsh commands\n"
            f"6. How to detect rogue/evil-twin access points\n"
            f"7. VPN recommendations — which providers are trustworthy, which to avoid\n"
            f"8. Any combination of weak DNS + weak Wi-Fi that creates compounding risk\n"
            f"9. Complete hardening checklist for this system's network configuration"
        )
        self.ai_panel.run_analysis(prompt, "Analyzing Wi-Fi & DNS security...")

    def _copy_cmd(self, cmd):
        self.clipboard_clear()
        self.clipboard_append(cmd)
        messagebox.showinfo("Copied to Clipboard", f"Paste this command in an elevated terminal:\n\n{cmd}")

    def _start_tp_loop(self):
        def loop():
            while True:
                try:
                    tp = self.app.network_monitor.get_network_throughput()
                    def update(t=tp):
                        try:
                            self._tp["sent_rate"].configure(text=self._fmt_rate(t.get("sent_rate",0)))
                            self._tp["recv_rate"].configure(text=self._fmt_rate(t.get("recv_rate",0)))
                            self._tp["total_sent"].configure(text=self._fmt_bytes(t.get("total_sent",0)))
                            self._tp["total_recv"].configure(text=self._fmt_bytes(t.get("total_recv",0)))
                        except Exception:
                            pass
                    self.app.ui_queue.put(update)
                except Exception:
                    pass
                time.sleep(2)
        threading.Thread(target=loop, daemon=True).start()

# ─────────────────────────────────────────────
# HISTORY TAB  — persistent threat log + score trend
# ─────────────────────────────────────────────
class HistoryTab(ctk.CTkFrame):
    def __init__(self, parent, app, **kw):
        super().__init__(parent, fg_color=C["bg"], **kw)
        self.app = app
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)
        self._build()

    def _build(self):
        _section_label(self, "📊  THREAT HISTORY & PRIVACY SCORE TREND").grid(
            row=0, column=0, pady=(0,12), sticky="w")

        # ── Lifetime stats row ──
        self.stats_frame = ctk.CTkFrame(self, fg_color="transparent")
        self.stats_frame.grid(row=1, column=0, sticky="ew", pady=(0,12))
        self._stat_lbls = {}
        for i, (k, lbl, col) in enumerate([
            ("days_monitored",  "DAYS MONITORED",  C["cyan"]),
            ("total_threats",   "TOTAL THREATS",   C["amber"]),
            ("critical_threats","CRITICAL EVENTS",  C["red"]),
            ("avg_score",       "AVG SCORE",        C["green"]),
            ("best_score",      "BEST SCORE",       C["green"]),
            ("worst_score",     "WORST SCORE",      C["red"]),
        ]):
            fc = _card(self.stats_frame)
            fc.grid(row=0, column=i, padx=(0 if i==0 else 8, 0), sticky="ew")
            self.stats_frame.grid_columnconfigure(i, weight=1)
            vl = ctk.CTkLabel(fc, text="--", font=("Consolas",22,"bold"), text_color=col)
            vl.pack(padx=16, pady=(14,2))
            ctk.CTkLabel(fc, text=lbl, font=F["mono_xs"], text_color=C["dim"]).pack(
                padx=16, pady=(0,14))
            self._stat_lbls[k] = vl

        # ── Tabs: Score Trend | Threat Log ──
        nb_frame = _card(self)
        nb_frame.grid(row=2, column=0, sticky="nsew")
        nb_frame.grid_rowconfigure(1, weight=1)
        nb_frame.grid_columnconfigure(0, weight=1)

        # Sub-tab bar
        tb = ctk.CTkFrame(nb_frame, fg_color=C["bg3"], corner_radius=0)
        tb.grid(row=0, column=0, sticky="ew")
        self._sub_btns = {}
        self._sub_frames = {}
        for key, lbl in [("score","📈  Score Trend"),("threats","⚡  Threat Log"),
                          ("firewall","🛡️  Firewall Rules")]:
            btn = ctk.CTkButton(tb, text=lbl,
                command=lambda k=key: self._show_sub(k),
                fg_color="transparent", hover_color=C["bg4"],
                text_color=C["dim"], font=F["mono_sm"],
                height=36, corner_radius=0, border_width=0)
            btn.pack(side="left", padx=2, pady=4)
            self._sub_btns[key] = btn

        content = ctk.CTkFrame(nb_frame, fg_color="transparent")
        content.grid(row=1, column=0, sticky="nsew", padx=8, pady=8)
        content.grid_rowconfigure(0, weight=1)
        content.grid_columnconfigure(0, weight=1)

        # Score trend frame
        sf = ctk.CTkFrame(content, fg_color="transparent")
        sf.grid(row=0, column=0, sticky="nsew")
        sf.grid_rowconfigure(1, weight=1)
        sf.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(sf, text="PRIVACY SCORE — LAST 30 DAYS",
                     font=F["mono_xs"], text_color=C["dim"]).grid(
                     row=0, column=0, padx=8, pady=(4,4), sticky="w")
        self.score_canvas = tk.Canvas(sf, bg=C["bg2"], highlightthickness=0, height=220)
        self.score_canvas.grid(row=1, column=0, sticky="nsew", padx=4, pady=4)
        self._sub_frames["score"] = sf

        # Threat log frame
        tf2 = ctk.CTkFrame(content, fg_color="transparent")
        tf2.grid(row=0, column=0, sticky="nsew")
        tf2.grid_rowconfigure(1, weight=1)
        tf2.grid_columnconfigure(0, weight=1)

        # Filter bar
        fb = ctk.CTkFrame(tf2, fg_color="transparent")
        fb.grid(row=0, column=0, sticky="ew", pady=(0,6))
        ctk.CTkLabel(fb, text="Filter:", font=F["mono_sm"], text_color=C["dim"]).pack(side="left", padx=(0,8))
        self._sev_filter = ctk.StringVar(value="all")
        for val, lbl, col in [("all","ALL",C["text"]),("critical","CRITICAL",C["red"]),
                               ("warning","WARNING",C["amber"]),("info","INFO",C["cyan"])]:
            ctk.CTkRadioButton(fb, text=lbl, variable=self._sev_filter, value=val,
                command=self._refresh_threat_log,
                text_color=col, font=F["mono_xs"],
                fg_color=col, hover_color=col).pack(side="left", padx=8)
        self._days_var = ctk.StringVar(value="7")
        ctk.CTkLabel(fb, text="Days:", font=F["mono_sm"], text_color=C["dim"]).pack(side="left", padx=(16,4))
        ctk.CTkOptionMenu(fb, values=["1","7","14","30","90"],
            variable=self._days_var, command=lambda _: self._refresh_threat_log(),
            fg_color=C["bg3"], button_color=C["bg4"], text_color=C["text"],
            font=F["mono_sm"], width=70, height=28).pack(side="left")
        _btn(fb, "🗑️  Clear History", self._confirm_clear,
             border=C["red"], text_color=C["red"], width=130, height=28,
             font=F["mono_xs"]).pack(side="right", padx=4)
        _btn(fb, "🔄  Refresh", self.refresh, width=90, height=28,
             font=F["mono_xs"]).pack(side="right", padx=4)

        self.threat_tree = _treeview(tf2, [
            ("ts",       130, "TIMESTAMP"),
            ("severity",  80, "SEVERITY"),
            ("category",  90, "CATEGORY"),
            ("title",    380, "THREAT TITLE"),
            ("detail",   280, "DETAIL"),
            ("source",   110, "SOURCE"),
        ], height=14)
        vsb = ttk.Scrollbar(tf2, orient="vertical", command=self.threat_tree.yview)
        self.threat_tree.configure(yscrollcommand=vsb.set)
        self.threat_tree.grid(row=1, column=0, sticky="nsew")
        vsb.grid(row=1, column=1, sticky="ns")
        self._sub_frames["threats"] = tf2

        # Firewall rules frame
        ff = ctk.CTkFrame(content, fg_color="transparent")
        ff.grid(row=0, column=0, sticky="nsew")
        ff.grid_rowconfigure(0, weight=1)
        ff.grid_columnconfigure(0, weight=1)
        self.fw_tree = _treeview(ff, [
            ("ts",      130, "APPLIED"),
            ("port",     60, "PORT"),
            ("process", 160, "PROCESS"),
            ("status",   80, "STATUS"),
            ("cmd",     480, "COMMAND"),
        ], height=16)
        vsb2 = ttk.Scrollbar(ff, orient="vertical", command=self.fw_tree.yview)
        self.fw_tree.configure(yscrollcommand=vsb2.set)
        self.fw_tree.grid(row=0, column=0, sticky="nsew", padx=4, pady=4)
        vsb2.grid(row=0, column=1, sticky="ns", pady=4)
        self._sub_frames["firewall"] = ff

        self._show_sub("score")
        self.after(500, self.refresh)

    def _show_sub(self, key: str):
        for k, btn in self._sub_btns.items():
            btn.configure(fg_color=C["bg4"] if k==key else "transparent",
                          text_color=C["cyan"] if k==key else C["dim"])
        for k, f in self._sub_frames.items():
            if k == key:
                f.tkraise()

    def refresh(self):
        threading.Thread(target=self._do_refresh, daemon=True).start()

    def _do_refresh(self):
        stats    = self.app.db.get_summary_stats()
        scores   = self.app.db.get_score_history(days=30)
        threats  = self.app.db.get_threats(
            days=int(self._days_var.get()),
            severity=None if self._sev_filter.get()=="all" else self._sev_filter.get())
        fw_rules = self.app.db.get_firewall_rules()

        def update():
            try:
                # Stats row
                for k, v in stats.items():
                    if k in self._stat_lbls:
                        self._stat_lbls[k].configure(text=str(v))

                # Score trend chart
                self._draw_score_chart(scores)

                # Threat log
                self._populate_threat_tree(threats)

                # Firewall rules
                self.fw_tree.delete(*self.fw_tree.get_children())
                for r in fw_rules:
                    ts   = r["ts"][:16].replace("T"," ")
                    stat = "✅ Applied" if r["applied"] else "📋 Copied"
                    tag  = "safe" if r["applied"] else "medium"
                    self.fw_tree.insert("", "end", values=(
                        ts, r["port"] or "—", r["process"] or "—", stat,
                        r["rule_cmd"][:80],
                    ), tags=(tag,))
            except Exception:
                pass
        self.app.ui_queue.put(update)

    def _refresh_threat_log(self):
        threading.Thread(target=lambda: self.app.ui_queue.put(
            lambda: self._populate_threat_tree(
                self.app.db.get_threats(
                    days=int(self._days_var.get()),
                    severity=None if self._sev_filter.get()=="all"
                             else self._sev_filter.get())
            )), daemon=True).start()

    def _populate_threat_tree(self, threats):
        self.threat_tree.delete(*self.threat_tree.get_children())
        for t in threats:
            ts  = t["ts"][:19].replace("T"," ")
            sev = t["severity"]
            tag = "critical" if sev=="critical" else "high" if sev=="warning" else "medium"
            self.threat_tree.insert("", "end", values=(
                ts, sev.upper(), t["category"],
                t["title"][:55], t["detail"][:38] or "—", t["source"],
            ), tags=(tag,))

    def _draw_score_chart(self, scores):
        c = self.score_canvas
        c.delete("all")
        W = c.winfo_width() or 900
        H = c.winfo_height() or 220
        PAD = 48

        if not scores:
            c.create_text(W//2, H//2, text="No score history yet — data builds up as the shield runs.",
                         fill=C["dim"], font=("Consolas",11))
            return

        vals = [s["score"] for s in scores]
        n    = len(vals)

        # Grid lines
        for v in [0,25,50,75,100]:
            y = PAD + (100-v)/100*(H-PAD*2)
            c.create_line(PAD, y, W-PAD, y, fill=C["border"], dash=(3,6))
            c.create_text(PAD-6, y, text=str(v), fill=C["dim"], anchor="e",
                         font=("Consolas",9))

        # Color bands
        c.create_rectangle(PAD, PAD+(100-50)/100*(H-PAD*2),
                           W-PAD, H-PAD, fill="#0A1505", outline="")
        c.create_rectangle(PAD, PAD+(100-75)/100*(H-PAD*2),
                           W-PAD, PAD+(100-50)/100*(H-PAD*2), fill="#0A1008", outline="")
        c.create_rectangle(PAD, PAD,
                           W-PAD, PAD+(100-75)/100*(H-PAD*2), fill="#08100A", outline="")

        # Score line
        xs = [PAD + i/(max(n-1,1))*(W-PAD*2) for i in range(n)]
        ys = [PAD + (100-v)/100*(H-PAD*2) for v in vals]
        pts = []
        for x,y in zip(xs,ys):
            pts += [x,y]
        if len(pts) >= 4:
            c.create_line(*pts, fill=C["cyan"], width=2, smooth=True)

        # Dots + hover labels for last point
        for i,(x,y,v) in enumerate(zip(xs,ys,vals)):
            col = C["red"] if v<50 else C["amber"] if v<70 else C["green"]
            r = 5 if i==n-1 else 3
            c.create_oval(x-r, y-r, x+r, y+r, fill=col, outline="")
            if i == n-1:
                c.create_text(x+8, y-10, text=f"{v}", fill=col,
                             font=("Consolas",10,"bold"), anchor="w")

        # X-axis date labels (first, middle, last)
        for i in [0, n//2, n-1]:
            if i < len(scores):
                ts = scores[i]["ts"][:10]
                c.create_text(xs[i], H-PAD+14, text=ts, fill=C["dim"],
                             font=("Consolas",8), anchor="center")

        # Title
        trend = self.app.db.get_score_trend()
        arrow = {"up":"▲","down":"▼","stable":"●","new":"·"}.get(trend,"·")
        c.create_text(W-PAD, PAD-20, text=f"{arrow} {len(scores)} data points",
                     fill=C["dim"], font=("Consolas",9), anchor="e")

    def _confirm_clear(self):
        if messagebox.askyesno("Clear Threat History",
            "Delete all stored threat events from the database?\n\n"
            "Score history will be preserved. This cannot be undone.",
            icon="warning"):
            threading.Thread(daemon=True, target=lambda: (
                self.app.db.purge_old_records(keep_days=0),
                self.app.ui_queue.put(self.refresh)
            ), daemon=True).start()


# ─────────────────────────────────────────────
class AITab(ctk.CTkFrame):
    def __init__(self, parent, app, **kw):
        super().__init__(parent, fg_color=C["bg"], **kw)
        self.app = app
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)
        self._last_output = ""
        self._build()

    def _build(self):
        _section_label(self, "🧠  AI PRIVACY ANALYZER — GPT-4.1-NANO · NEATLABS™").grid(
            row=0, column=0, pady=(0,12), sticky="w")

        inp = _card(self)
        inp.grid(row=1, column=0, sticky="ew", pady=(0,10))
        inp.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(inp,
            text="Paste a Privacy Policy / Terms of Service  ·  OR  ·  Type a company/app name for a quick risk check",
            font=F["body_sm"], text_color=C["text2"]).grid(
            row=0, column=0, padx=18, pady=(14,6), sticky="w")
        self.input_box = ctk.CTkTextbox(inp, height=120, font=F["mono"],
                                         fg_color=C["bg3"], border_color=C["border"], border_width=1)
        self.input_box.grid(row=1, column=0, padx=18, pady=8, sticky="ew")
        br = ctk.CTkFrame(inp, fg_color="transparent")
        br.grid(row=2, column=0, padx=18, pady=(0,14), sticky="w")
        _btn(br, "🧠  Analyze Privacy Policy", lambda: self._run("tos"),
             width=200).pack(side="left", padx=(0,8))
        _btn(br, "🔍  Quick Site Risk Check",  lambda: self._run("site"),
             border=C["amber"], text_color=C["amber"], width=190).pack(side="left", padx=(0,8))
        _btn(br, "⚡  Analyze My Threats",     self._run_threats,
             danger=True, width=180).pack(side="left", padx=(0,8))
        _btn(br, "💾  Save as HTML",           self._save_html,
             border=C["green"], text_color=C["green"], width=150).pack(side="left", padx=(0,8))
        _btn(br, "🗑️  Clear", self._clear, border=C["border"],
             text_color=C["dim"], width=90).pack(side="left")
        self.api_status = ctk.CTkLabel(br, text="", font=F["mono_sm"], text_color=C["dim"])
        self.api_status.pack(side="left", padx=16)

        out = _card(self)
        out.grid(row=2, column=0, sticky="nsew")
        out.grid_rowconfigure(1, weight=1)
        out.grid_columnconfigure(0, weight=1)
        hdr2 = ctk.CTkFrame(out, fg_color="transparent")
        hdr2.grid(row=0, column=0, sticky="ew", padx=18, pady=(14,6))
        hdr2.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(hdr2, text="AI ANALYSIS OUTPUT", font=F["mono_xs"],
                     text_color=C["dim"]).grid(row=0, column=0, sticky="w")
        ctk.CTkLabel(hdr2, text="Powered by OpenAI GPT-4.1-nano",
                     font=F["mono_xs"], text_color=C["cyan"]).grid(
                     row=0, column=2, sticky="e")
        self.output_box = ctk.CTkTextbox(out, font=F["mono"], fg_color=C["bg3"],
                                          border_color=C["border"], border_width=1, wrap="word")
        self.output_box.grid(row=1, column=0, padx=18, pady=(0,18), sticky="nsew")
        self.output_box.insert("end",
            "Ready for analysis.\n\n"
            "  • Paste a Privacy Policy or Terms of Service text\n"
            "  • Type a company name (e.g. 'Facebook', 'TikTok', 'Grammarly', 'Discord')\n"
            "  • Click 'Analyze My Threats' to get AI triage of your current scan results\n\n"
            "Requires an AI API key — set in ⚙️ Settings.\n"
            "Supports: OpenAI (platform.openai.com)  or  Anthropic Claude (console.anthropic.com)\n"
            "Anthropic takes priority when both are set.")
        self.output_box.configure(state="disabled")

    def _get_engine(self) -> Optional[AIEngine]:
        engine = _make_engine(self.app.config)
        try:
            engine._provider()
            return engine
        except RuntimeError:
            messagebox.showwarning("API Key Required",
                "No AI API key configured.\n\n"
                "Go to ⚙️ Settings and add either:\n"
                "  • OpenAI API key   (platform.openai.com)\n"
                "  • Anthropic API key  (console.anthropic.com)\n\n"
                "Anthropic takes priority when both are set.")
            return None

    def _run(self, mode: str):
        engine = self._get_engine()
        if not engine: return
        text = self.input_box.get("1.0","end").strip()
        if not text:
            messagebox.showwarning("No Input","Paste some text or type a site/app name.")
            return
        self._start_output()
        self._last_output = ""
        def stream_cb(chunk):
            self._last_output += chunk
            def append():
                try:
                    self.output_box.configure(state="normal")
                    self.output_box.insert("end", chunk)
                    self.output_box.see("end")
                    self.output_box.configure(state="disabled")
                except Exception: pass
            self.app.ui_queue.put(append)
        def done_cb():
            self.app.ui_queue.put(lambda: self.api_status.configure(
                text="✓ Complete", text_color=C["green"]))
        def err_cb(err):
            def show():
                try:
                    self.output_box.configure(state="normal")
                    self.output_box.insert("end", f"\n\n⚠️ Error: {err}")
                    self.output_box.configure(state="disabled")
                    self.api_status.configure(text="⚠️ Error", text_color=C["red"])
                except Exception: pass
            self.app.ui_queue.put(show)
        if mode == "tos":
            engine.analyze_tos(text, stream_cb, done_cb, err_cb)
        else:
            engine.assess_site(text, stream_cb, done_cb, err_cb)

    def _run_threats(self):
        engine = self._get_engine()
        if not engine: return
        if not self.app.threat_log:
            messagebox.showinfo("No Threats","No threats logged yet. Run a scan first.")
            return
        self._start_output()
        self._last_output = ""
        def stream_cb(chunk):
            self._last_output += chunk
            def append():
                try:
                    self.output_box.configure(state="normal")
                    self.output_box.insert("end", chunk)
                    self.output_box.see("end")
                    self.output_box.configure(state="disabled")
                except Exception: pass
            self.app.ui_queue.put(append)
        def done_cb():
            self.app.ui_queue.put(lambda: self.api_status.configure(
                text="✓ Done", text_color=C["green"]))
        engine.analyze_threats(self.app.threat_log[-20:], stream_cb, done_cb)

    def _start_output(self):
        self.output_box.configure(state="normal")
        self.output_box.delete("1.0","end")
        self.output_box.configure(state="disabled")
        self.api_status.configure(text="⟳ Analyzing...", text_color=C["cyan"])

    def _save_html(self):
        if not self._last_output:
            messagebox.showwarning("No Output","Run an analysis first.")
            return
        html = f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8">
<title>PRIVACY SHIELD™ — AI Analysis</title>
<style>
body{{background:#04080F;color:#C0D0E0;font-family:Consolas,monospace;
     font-size:13px;max-width:900px;margin:40px auto;padding:0 24px;line-height:1.7}}
h1{{color:#E8F0F8;font-size:18px;border-bottom:2px solid #00C8FF;padding-bottom:12px;margin-bottom:24px}}
.date{{color:#405060;font-size:11px;margin-bottom:24px}}
pre{{white-space:pre-wrap;background:#080E18;border:1px solid #1A3050;
     padding:24px;border-radius:4px;color:#C0D0E0}}
.footer{{margin-top:40px;color:#405060;font-size:11px;border-top:1px solid #1A3050;padding-top:16px}}
</style></head><body>
<h1>🧠 NEATLABS™ Windows Privacy Shield — AI Privacy Analysis</h1>
<div class="date">Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} · OpenAI GPT-4.1-nano · NEATLABS™</div>
<pre>{self._last_output.replace('<','&lt;').replace('>','&gt;')}</pre>
<div class="footer">NEATLABS™ Windows Privacy Shield | AI-Powered Personal Privacy Firewall</div>
</body></html>"""
        path = filedialog.asksaveasfilename(
            defaultextension=".html",
            filetypes=[("HTML File","*.html")],
            initialfile=f"ai_analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html")
        if path:
            with open(path,"w",encoding="utf-8") as f:
                f.write(html)
            webbrowser.open(f"file:///{path.replace(os.sep,'/')}")

    def _clear(self):
        self.input_box.delete("1.0","end")
        self.output_box.configure(state="normal")
        self.output_box.delete("1.0","end")
        self.output_box.configure(state="disabled")
        self.api_status.configure(text="")
        self._last_output = ""

# ─────────────────────────────────────────────
# REPORTS TAB  (new)
# ─────────────────────────────────────────────
class ReportsTab(ctk.CTkFrame):
    def __init__(self, parent, app, **kw):
        super().__init__(parent, fg_color=C["bg"], **kw)
        self.app = app
        self.grid_columnconfigure(0, weight=1)
        self._build()

    def _build(self):
        _section_label(self, "📄  HTML REPORT CENTER — NEATLABS™ Windows Privacy Shield").grid(
            row=0, column=0, pady=(0,12), sticky="w")
        ctk.CTkLabel(self, text="Generate feature-rich, styled HTML reports from live scan data. "
                     "Reports auto-save to your Downloads folder and open instantly in your browser.",
                     font=F["body_sm"], text_color=C["text2"]).grid(
                     row=1, column=0, pady=(0,16), sticky="w")

        REPORTS = [
            ("🛡️",  "FULL PRIVACY ASSESSMENT",   "full",
             "The complete report: Privacy Score with breakdown, all threats, suspicious network "
             "connections, high-risk processes, startup items, and data broker exposure summary.",
             C["cyan"],   self._full_assessment,   "📄  Generate FULL Report"),

            ("⚡",  "THREAT INTELLIGENCE BRIEF",  "threat",
             "Formatted like a real TI report: TLP:WHITE header, event timeline, severity breakdown "
             "by category, all critical/warning/info events with source attribution.",
             C["red"],    self._threat_brief,      "📄  Generate THREAT Brief"),

            ("🌐",  "NETWORK INTELLIGENCE REPORT","network",
             "Deep-dive network analysis: all active connections, DNS privacy assessment, "
             "listening ports with attack surface notes, and saved Wi-Fi security status.",
             C["amber"],  self._network_report,    "📄  Generate NETWORK Report"),

            ("🗃️",  "DATA BROKER EXPOSURE REPORT","broker",
             "All 47 tracked data brokers with risk levels, data they hold, privacy laws "
             "(CCPA/GDPR), opt-out status, and direct opt-out links.",
             C["purple"], self._broker_report,     "📄  Generate BROKER Report"),

            ("📋",  "EXECUTIVE SUMMARY",          "exec",
             "One-page overview: Privacy Score ring, risk posture statement, top issues, "
             "and score breakdown. Designed for non-technical audiences.",
             "#8090A0",   self._executive_summary, "📄  Generate EXECUTIVE Report"),
        ]

        self._report_btns = {}
        for i, (icon, title, key, desc, color, cmd, btn_lbl) in enumerate(REPORTS):
            card = _card(self, fg_color=C["bg2"])
            card.grid(row=i+2, column=0, sticky="ew", pady=(0,12))
            card.grid_columnconfigure(1, weight=1)

            bar = ctk.CTkFrame(card, fg_color=color, width=4, corner_radius=0)
            bar.place(relx=0, rely=0, relheight=1, anchor="nw")

            ctk.CTkLabel(card, text=icon, font=("Segoe UI Emoji",28)).grid(
                row=0, column=0, rowspan=2, padx=(18,12), pady=20, sticky="n")

            ctk.CTkLabel(card, text=title, font=F["header"],
                         text_color=color, anchor="w").grid(
                         row=0, column=1, padx=4, pady=(18,4), sticky="w")
            ctk.CTkLabel(card, text=desc, font=F["body_sm"],
                         text_color=C["text2"], anchor="w", wraplength=900,
                         justify="left").grid(row=1, column=1, padx=4, pady=(0,18), sticky="w")

            btn = _btn(card, btn_lbl, cmd, border=color, text_color=color, width=230, height=38)
            btn.grid(row=0, column=2, rowspan=2, padx=22, pady=20)
            self._report_btns[key] = btn

        # Footer
        note = _card(self, fg_color=C["bg3"])
        note.grid(row=len(REPORTS)+2, column=0, sticky="ew", pady=(4,0))
        ctk.CTkLabel(note,
            text="💡  Reports auto-save to ~/Downloads and open in your browser immediately. "
                 "Data comes from the last background scan — no extra wait. "
                 "All processing is local. Nothing is transmitted.",
            font=F["body_xs"], text_color=C["dim"]).pack(padx=18, pady=12, anchor="w")

    def _run_in_bg(self, generator_fn, filename_prefix: str, btn=None, btn_label: str = ""):
        """Generate report using cached scan data — auto-saves to Downloads, opens instantly."""
        if btn:
            btn.configure(text="⏳  Generating...", state="disabled")
        def run():
            try:
                html = generator_fn()
                def save():
                    downloads = os.path.join(os.path.expanduser("~"), "Downloads")
                    os.makedirs(downloads, exist_ok=True)
                    fname = f"{filename_prefix}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
                    path  = os.path.join(downloads, fname)
                    with open(path, "w", encoding="utf-8") as f:
                        f.write(html)
                    webbrowser.open(f"file:///{path.replace(os.sep, '/')}")
                    if btn:
                        btn.configure(text=btn_label, state="normal")
                self.app.ui_queue.put(save)
            except Exception as e:
                def show_err():
                    if btn:
                        btn.configure(text=btn_label, state="normal")
                    messagebox.showerror("Report Error", f"Could not generate report:\n{e}")
                self.app.ui_queue.put(show_err)
        threading.Thread(target=run, daemon=True).start()

    def _full_assessment(self):
        btn = self._report_btns.get("full")
        def gen():
            return full_assessment_report(
                self.app.last_score,
                self.app.last_conns   or [],
                self.app.last_procs   or [],
                self.app.last_startup or [],
                self.app.threat_log,
                self.app.broker_manager,
                user_name=self.app.config.get("user_name",""))
        self._run_in_bg(gen, "privacy_assessment", btn, "📄  Generate FULL Report")

    def _threat_brief(self):
        btn = self._report_btns.get("threat")
        def gen():
            if not self.app.threat_log:
                raise RuntimeError("No threats logged yet. Let the shield run for ~30 seconds first.")
            return threat_brief(self.app.threat_log, self.app.last_score.get("score", 0))
        self._run_in_bg(gen, "threat_brief", btn, "📄  Generate THREAT Brief")

    def _network_report(self):
        btn = self._report_btns.get("network")
        def gen():
            dns   = self.app.network_monitor.check_dns_config()
            wifi  = self.app.network_monitor.get_wifi_profiles()
            ports = self.app.network_monitor.get_listening_ports()
            return network_report(self.app.last_conns or [], dns, wifi, ports)
        self._run_in_bg(gen, "network_report", btn, "📄  Generate NETWORK Report")

    def _broker_report(self):
        btn = self._report_btns.get("broker")
        def gen():
            return broker_report(
                self.app.broker_manager,
                self.app.config.get("user_name",""),
                self.app.config.get("user_email",""))
        self._run_in_bg(gen, "broker_report", btn, "📄  Generate BROKER Report")

    def _executive_summary(self):
        btn = self._report_btns.get("exec")
        def gen():
            return executive_summary(
                self.app.last_score,
                self.app.threat_log,
                self.app.last_conns or [],
                self.app.broker_manager,
                self.app.config.get("user_name",""))
        self._run_in_bg(gen, "executive_summary", btn, "📄  Generate EXECUTIVE Report")

# ─────────────────────────────────────────────
# SETTINGS TAB
# ─────────────────────────────────────────────
class SettingsTab(ctk.CTkFrame):
    def __init__(self, parent, app, **kw):
        super().__init__(parent, fg_color=C["bg"], **kw)
        self.app = app
        self.grid_columnconfigure(0, weight=1)
        self._build()

    def _build(self):
        _section_label(self, "⚙️  SETTINGS & API CONFIGURATION").grid(
            row=0, column=0, pady=(0,14), sticky="w")

        fc = _card(self)
        fc.grid(row=1, column=0, sticky="ew")
        fc.grid_columnconfigure(1, weight=1)

        FIELDS = [
            ("Your Name:",         "user_name",          False,
             "Used in opt-out reports and HTML report headers"),
            ("Your Email:",        "user_email",          False,
             "Pre-fills breach check — stored locally only"),
            ("OpenAI API Key:",    "api_key_openai",      True,
             "platform.openai.com → API Keys  ·  GPT-4.1-nano  ·  ~$0.001/analysis"),
            ("Anthropic API Key:", "api_key_anthropic",   True,
             "console.anthropic.com → API Keys  ·  claude-sonnet-4-5  ·  takes priority over OpenAI"),
            ("HIBP API Key:",      "api_key_hibp",        True,
             "haveibeenpwned.com/API/Key  ·  ~$3.50/mo  ·  enables email breach checks"),
        ]
        self.entries = {}
        for i, (label, key, secret, hint) in enumerate(FIELDS):
            ctk.CTkLabel(fc, text=label, font=F["body_sm"], text_color=C["text"],
                         anchor="e", width=160).grid(
                         row=i*2, column=0, padx=18, pady=(16,0), sticky="e")
            e = ctk.CTkEntry(fc, height=38, font=F["mono"], fg_color=C["bg3"],
                             border_color=C["border"], show="*" if secret else "")
            if self.app.config.get(key):
                e.insert(0, self.app.config[key])
            e.grid(row=i*2, column=1, padx=18, pady=(16,0), sticky="ew")
            ctk.CTkLabel(fc, text=hint, font=F["body_xs"],
                         text_color=C["dim"]).grid(
                         row=i*2+1, column=1, padx=18, pady=(3,0), sticky="w")
            self.entries[key] = e

        # Active provider status row
        pf = ctk.CTkFrame(fc, fg_color="transparent")
        pf.grid(row=len(FIELDS)*2, column=0, columnspan=2, padx=18, pady=(12,0), sticky="w")
        ctk.CTkLabel(pf, text="Active AI provider:",
                     font=F["mono_xs"], text_color=C["dim"]).pack(side="left", padx=(0,8))
        self._provider_lbl = ctk.CTkLabel(pf, text=self._provider_str(),
                                           font=F["mono_sm"], text_color=C["cyan"])
        self._provider_lbl.pack(side="left")

        _btn(fc, "💾  Save Settings", self._save, width=180).grid(
            row=len(FIELDS)*2+1, column=0, columnspan=2, padx=18, pady=(16,8))
        self.save_lbl = ctk.CTkLabel(fc, text="", font=F["body_sm"], text_color=C["green"])
        self.save_lbl.grid(row=len(FIELDS)*2+2, column=0, columnspan=2, padx=18, pady=(0,18))

        # About
        ab = _card(self)
        ab.grid(row=2, column=0, sticky="ew", pady=(16,0))
        ctk.CTkLabel(ab, text="NEATLABS™ Windows Privacy Shield  v2.0",
                     font=F["header"], text_color=C["white"]).pack(padx=18, pady=(16,4))
        ctk.CTkLabel(ab, text="AI-Powered Personal Privacy Firewall for Windows",
                     font=F["mono_sm"], text_color=C["cyan"]).pack(padx=18, pady=(0,4))
        ctk.CTkLabel(ab,
            text="Python 3.8+  ·  customtkinter  ·  psutil  ·  SQLite WAL  ·  "
                 "OpenAI GPT-4.1-nano  or  Anthropic Claude  ·  HaveIBeenPwned  ·  "
                 "Windows 10 1607+  ·  100% local  ·  MIT License",
            font=F["body_xs"], text_color=C["dim"], wraplength=900).pack(padx=18, pady=(0,16))

    def _provider_str(self) -> str:
        engine = _make_engine(self.app.config)
        return engine.provider_label()

    def _save(self):
        for key, entry in self.entries.items():
            self.app.config[key] = entry.get().strip()
        save_config(self.app.config)
        self._provider_lbl.configure(text=self._provider_str())
        self.save_lbl.configure(text="✅  Settings saved")
        self.after(3000, lambda: self.save_lbl.configure(text=""))

# ─────────────────────────────────────────────
# MAIN APPLICATION
# ─────────────────────────────────────────────
class PrivacyShieldApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1540x980")
        self.minsize(1200, 760)
        self.configure(fg_color=C["bg"])

        self.ui_queue: queue.Queue = queue.Queue()
        self.config       = load_config()
        self.threat_log:  List[ThreatEvent] = []
        self.shield_active = True
        self._scan_lock   = threading.Lock()

        # ── Persistent database ──
        self.db = ShieldDB()
        self.db.purge_old_records(keep_days=90)

        # ── Intelligence engines ──
        self.dns_monitor  = DNSCacheMonitor()
        self.tls_inspector = TLSInspector()
        self.dll_auditor  = DLLAuditor()
        self.baseliner    = ConnectionBaseliner(self.db)
        self.vol_monitor  = VolumeMonitor(self.db)
        self.breach_corr  = BreachCorrelator()
        self._breached_services: List[str] = []  # populated when user runs breach check  # keep DB lean on startup

        # ── Cached scan data — reports and tabs read from here ──
        self.last_conns   = []
        self.last_procs   = []
        self.last_startup = []
        self.last_score   = {"score":0,"label":"SCANNING...","color":C["amber"],
                              "network_score":50,"process_score":50,
                              "breach_score":50,"broker_score":50,"deductions":[]}

        self.network_monitor   = NetworkMonitor()
        self.process_monitor   = ProcessMonitor()
        self.broker_manager    = DataBrokerManager()
        self.score_engine      = PrivacyScoreEngine()
        self.clipboard_monitor = ClipboardMonitor(self._on_clip_threat)

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        self._build_header()
        self._build_sidebar_and_content()
        self._build_statusbar()

        self.clipboard_monitor.start()
        self._start_background_scan()
        self._drain_ui_queue()
        # Push a baseline score immediately so the dashboard isn't stuck on SCANNING
        self.after(300, self._push_baseline_score)

    def _push_baseline_score(self):
        """Show a neutral baseline score immediately while first real scan runs."""
        baseline = {
            "score": 70, "label": "SCANNING...", "color": C["amber"],
            "network_score": 70, "process_score": 70,
            "breach_score": 70,  "broker_score": 70,
            "deductions": [], "suspicious_connections": 0, "critical_processes": 0,
        }
        try:
            self.tabs["dashboard"].update_score(baseline)
            self.hdr_stats["score"].configure(text="…", text_color=C["amber"])
        except Exception:
            pass

    # ── UI Queue drainer (main thread only) ──────────────────────────────
    def _drain_ui_queue(self):
        try:
            while not self.ui_queue.empty():
                fn = self.ui_queue.get_nowait()
                try:
                    fn()
                except Exception:
                    pass
        except Exception:
            pass
        self.after(50, self._drain_ui_queue)

    # ── HEADER ───────────────────────────────────────────────────────────
    def _build_header(self):
        hdr = ctk.CTkFrame(self, fg_color=C["bg2"], corner_radius=0,
                           border_color=C["border"], border_width=1)
        hdr.grid(row=0, column=0, sticky="ew")
        hdr.grid_columnconfigure(1, weight=1)

        # Logo
        logo = ctk.CTkFrame(hdr, fg_color="transparent")
        logo.grid(row=0, column=0, padx=22, pady=12, sticky="w")
        ctk.CTkLabel(logo, text="🛡️",
                     font=(_EMOJI,30)).grid(row=0, column=0, rowspan=2, padx=(0,12))
        ctk.CTkLabel(logo, text="NEATLABS™ Windows Privacy Shield",
                     font=(_MONO,20,"bold"), text_color=C["white"]).grid(
                     row=0, column=1, sticky="w")
        ctk.CTkLabel(logo, text="AI-POWERED PERSONAL PRIVACY FIREWALL  ·  NEATLABS™  ·  v2.0",
                     font=F["mono_xs"], text_color=C["cyan"]).grid(row=1, column=1, sticky="w")

        # Header stats
        stats = ctk.CTkFrame(hdr, fg_color="transparent")
        stats.grid(row=0, column=1, pady=12)
        self.hdr_stats: dict = {}
        for i, (k, lbl, col) in enumerate([
            ("blocked",  "BLOCKED TODAY",    C["cyan"]),
            ("threats",  "ACTIVE THREATS",   C["red"]),
            ("brokers",  "BROKER RISKS",     C["amber"]),
            ("score",    "PRIVACY SCORE",    C["green"]),
        ]):
            fc = ctk.CTkFrame(stats, fg_color="transparent")
            fc.grid(row=0, column=i, padx=26)
            vl = ctk.CTkLabel(fc, text="--", font=("Consolas",24,"bold"), text_color=col)
            vl.pack()
            ctk.CTkLabel(fc, text=lbl, font=F["mono_xs"], text_color=C["dim"]).pack()
            self.hdr_stats[k] = vl

        # Shield toggle
        self.shield_btn = ctk.CTkButton(hdr, text="  🛡️  SHIELD ACTIVE  ",
            command=self._toggle_shield,
            fg_color=C["cyan_dim"], hover_color=C["bg4"],
            border_color=C["cyan"], border_width=1,
            text_color=C["cyan"], font=("Consolas",13,"bold"),
            height=46, corner_radius=4)
        self.shield_btn.grid(row=0, column=2, padx=22, pady=12)

    # ── SIDEBAR + CONTENT ────────────────────────────────────────────────
    def _build_sidebar_and_content(self):
        container = ctk.CTkFrame(self, fg_color=C["bg"], corner_radius=0)
        container.grid(row=1, column=0, sticky="nsew")
        container.grid_columnconfigure(1, weight=1)
        container.grid_rowconfigure(0, weight=1)

        # ── Sidebar tab navigation ──
        sidebar = ctk.CTkFrame(container, fg_color=C["bg2"], corner_radius=0,
                               border_color=C["border"], border_width=1, width=192)
        sidebar.grid(row=0, column=0, sticky="nsew")
        sidebar.grid_propagate(False)
        sidebar.grid_rowconfigure(999, weight=1)  # push items to top

        TABS = [
            ("⬡",  "Dashboard",     "dashboard"),
            ("🌐", "Network",        "network"),
            ("🗃️", "Data Brokers",   "brokers"),
            ("🕷️", "Breach Monitor", "breach"),
            ("🔑", "Processes",      "permissions"),
            ("🚀", "Startup",        "startup"),
            ("📡", "Open Ports",     "ports"),
            ("📶", "Wi-Fi / DNS",    "wifi"),
            ("🔬", "DNS Intel",      "dns_intel"),
            ("🧠", "AI Analyzer",    "ai"),
            ("📊", "History",        "history"),
            ("📄", "Reports",        "reports"),
            ("⚙️", "Settings",       "settings"),
        ]
        self.tab_btns: dict = {}
        for i, (icon, label, key) in enumerate(TABS):
            btn = ctk.CTkButton(
                sidebar,
                text=f"  {icon}  {label}",
                command=lambda k=key: self.select_tab(k),
                anchor="w",
                fg_color="transparent",
                hover_color=C["bg4"],
                text_color=C["text2"],
                font=("Consolas",12,"bold"),
                height=46,
                corner_radius=0,
                border_width=0,
            )
            btn.grid(row=i, column=0, sticky="ew", padx=0, pady=1)
            self.tab_btns[key] = btn

        # Sidebar footer branding
        ctk.CTkLabel(sidebar, text="NEATLABS™", font=F["mono_xs"],
                     text_color=C["dim"]).grid(row=100, column=0, pady=(0,14))

        # ── Content area ──
        content = ctk.CTkFrame(container, fg_color=C["bg"], corner_radius=0)
        content.grid(row=0, column=1, sticky="nsew", padx=0, pady=0)
        content.grid_columnconfigure(0, weight=1)
        content.grid_rowconfigure(0, weight=1)

        inner = ctk.CTkFrame(content, fg_color=C["bg"], corner_radius=0)
        inner.grid(row=0, column=0, sticky="nsew", padx=22, pady=20)
        inner.grid_columnconfigure(0, weight=1)
        inner.grid_rowconfigure(0, weight=1)

        self.tabs = {
            "dashboard":   DashboardTab(inner, self),
            "network":     NetworkTab(inner, self),
            "brokers":     BrokersTab(inner, self),
            "breach":      BreachTab(inner, self),
            "permissions": PermissionsTab(inner, self),
            "startup":     StartupTab(inner, self),
            "ports":       OpenPortsTab(inner, self),
            "wifi":        WiFiTab(inner, self),
            "dns_intel":   DNSIntelTab(inner, self),
            "ai":          AITab(inner, self),
            "history":     HistoryTab(inner, self),
            "reports":     ReportsTab(inner, self),
            "settings":    SettingsTab(inner, self),
        }
        for tab in self.tabs.values():
            tab.grid(row=0, column=0, sticky="nsew")

        self.select_tab("dashboard")

    # ── STATUS BAR ───────────────────────────────────────────────────────
    def _build_statusbar(self):
        sb = ctk.CTkFrame(self, fg_color=C["bg2"], corner_radius=0,
                          border_color=C["border"], border_width=1, height=30)
        sb.grid(row=2, column=0, sticky="ew")
        sb.grid_propagate(False)
        self.status_lbl = ctk.CTkLabel(sb, text="● PRIVACY SHIELD ACTIVE  ·  Initializing...",
                                       font=F["mono_xs"], text_color=C["green"])
        self.status_lbl.pack(side="left", padx=18)
        ctk.CTkLabel(sb,
            text=f"Platform: Windows  ·  NEATLABS™  ·  {datetime.now().strftime('%Y-%m-%d')}",
            font=F["mono_xs"], text_color=C["dim"]).pack(side="right", padx=18)

    # ── Tab selection ─────────────────────────────────────────────────────
    def select_tab(self, tab_id: str):
        for k, btn in self.tab_btns.items():
            if k == tab_id:
                btn.configure(fg_color=C["bg4"], text_color=C["cyan"])
            else:
                btn.configure(fg_color="transparent", text_color=C["text2"])
        self.tabs[tab_id].tkraise()

    def _toggle_shield(self):
        self.shield_active = not self.shield_active
        if self.shield_active:
            self.shield_btn.configure(text="  🛡️  SHIELD ACTIVE  ",
                fg_color=C["cyan_dim"], border_color=C["cyan"], text_color=C["cyan"])
            self.status_lbl.configure(text="● PRIVACY SHIELD ACTIVE", text_color=C["green"])
        else:
            self.shield_btn.configure(text="  ⚠️  SHIELD OFFLINE  ",
                fg_color="#1A0810", border_color=C["red"], text_color=C["red"])
            self.status_lbl.configure(text="⚠️  SHIELD OFFLINE — monitoring paused", text_color=C["red"])

    def _on_clip_threat(self, evt: ThreatEvent):
        self.ui_queue.put(lambda e=evt: self._add_threat(e))

    def _add_threat(self, evt: ThreatEvent):
        self.threat_log.append(evt)
        # Cap in-memory list to 1,000 events — older events still live in SQLite
        if len(self.threat_log) > 1000:
            self.threat_log = self.threat_log[-1000:]
        self.tabs["dashboard"].add_threat(evt)
        # Persist to SQLite (deduplicated by event hash)
        threading.Thread(daemon=True, target=lambda: self.db.insert_threat(
            str(evt.id), evt.severity, evt.category,
            evt.title, evt.detail or "", evt.source
        )).start()
        critical = sum(1 for t in self.threat_log if t.severity == "critical")
        self.hdr_stats["threats"].configure(text=str(critical))
        self.status_lbl.configure(
            text=f"⚡  New threat: {evt.title[:60]}",
            text_color=SEV_COLOR.get(evt.severity, C["cyan"]))

    def _start_background_scan(self):
        """
        Staggered background scan — avoids hammering the system:
          Network:   every 30s  (DNS cache warms up quickly)
          Processes: every 60s  (slower, less volatile)
          Startup:   once at launch, then every 5 min
        All results cached in self.last_* for reports to consume instantly.
        """
        def network_loop():
            _tls_cache: set = set()   # avoid re-scanning same host this session
            while True:
                if not self.shield_active:
                    time.sleep(30)
                    continue
                try:
                    conns = self.network_monitor.get_active_connections()
                    self.last_conns = conns

                    # ── Record connections for baselining ──
                    threading.Thread(daemon=True, 
                        target=lambda c=conns: self.baseliner.record_connections(c),
                        daemon=True).start()

                    existing_ids = {t.id for t in self.threat_log}

                    # ── Tracker/broker threats ──
                    for c in conns:
                        if c.is_suspicious:
                            eid = hash(f"{c.remote_host}{c.process}{c.threat_type}")
                            if eid not in existing_ids:
                                existing_ids.add(eid)
                                evt = ThreatEvent(
                                    id=eid, severity="warning", category="network",
                                    title=f"Suspicious: {c.process} → {c.remote_host}",
                                    detail=c.reason, source="Network Monitor",
                                    raw_data={"process": c.process, "host": c.remote_host}
                                )
                                self.ui_queue.put(lambda e=evt: self._add_threat(e))

                    # ── Connection baseline anomalies ──
                    anomalies = self.baseliner.get_anomalies(conns)
                    for a in anomalies[:5]:   # cap to avoid spam
                        eid = hash(f"baseline_{a.process}_{a.remote_ip}_{a.port}")
                        if eid not in existing_ids:
                            existing_ids.add(eid)
                            evt = ThreatEvent(
                                id=eid, severity="warning", category="network",
                                title=f"Anomalous connection: {a.process} → {a.remote_host}:{a.port}",
                                detail=a.anomaly_reason,
                                source="Connection Baseliner",
                                raw_data={"process": a.process, "ip": a.remote_ip}
                            )
                            self.ui_queue.put(lambda e=evt: self._add_threat(e))

                    # ── TLS cert check on suspicious HTTPS connections ──
                    susp_https = [c for c in conns
                                  if c.is_suspicious and c.remote_port == 443
                                  and c.remote_host not in _tls_cache][:4]
                    if susp_https:
                        def _tls_scan(targets=susp_https):
                            for c in targets:
                                _tls_cache.add(c.remote_host)
                                info = self.tls_inspector.inspect_connection(
                                    c.remote_host, c.remote_ip, c.process, timeout=2.0)
                                if info and info.risk_level in ("critical","high"):
                                    eid2 = hash(f"tls_{c.remote_host}")
                                    evt2 = ThreatEvent(
                                        id=eid2, severity="warning", category="network",
                                        title=f"TLS Issue: {c.remote_host} — {info.risk_reason}",
                                        detail=(f"Issuer: {info.issuer}  ·  "
                                                f"Expires: {info.expires}  ·  "
                                                f"Self-signed: {info.self_signed}"),
                                        source="TLS Inspector",
                                        raw_data={"host": c.remote_host, "risk": info.risk_level}
                                    )
                                    self.ui_queue.put(lambda e=evt2: self._add_threat(e))
                        threading.Thread(target=_tls_scan, daemon=True).start()

                    # ── Score ──
                    sd = self.score_engine.calculate(
                        connections=conns,
                        processes=self.last_procs,
                        broker_exposures=len(self.broker_manager.get_critical()),
                        startup_items=self.last_startup,
                    )
                    self.last_score = sd

                    threading.Thread(daemon=True, target=lambda s=sd, tc=len(conns): self.db.insert_score(
                        s["score"], s.get("network_score",50), s.get("process_score",50),
                        s.get("breach_score",50), s.get("broker_score",50), tc
                    ), daemon=True).start()

                    trend = self.db.get_score_trend()

                    def update_net(sd=sd, conns=conns, trend=trend):
                        try:
                            self.tabs["dashboard"].update_score(sd, trend)
                            susp = sum(1 for c in conns if c.is_suspicious)
                            hp   = sum(1 for p in self.last_procs if p.risk_level in ("critical","high"))
                            self.tabs["dashboard"].update_stats(
                                self.network_monitor.blocked_count, susp, hp)
                            self.hdr_stats["blocked"].configure(
                                text=str(self.network_monitor.blocked_count))
                            self.hdr_stats["score"].configure(
                                text=str(sd["score"]), text_color=sd["color"])
                            self.hdr_stats["brokers"].configure(
                                text=str(len(self.broker_manager.get_critical())))
                            self.status_lbl.configure(
                                text=f"● SHIELD ACTIVE  ·  Score: {sd['score']}/100  ·  "
                                     f"Net scan: {datetime.now().strftime('%H:%M:%S')}",
                                text_color=C["green"])
                        except Exception:
                            pass
                    self.ui_queue.put(update_net)
                except Exception:
                    pass
                time.sleep(30)

        def process_loop():
            time.sleep(5)
            while True:
                if not self.shield_active:
                    time.sleep(60)
                    continue
                try:
                    procs = self.process_monitor.get_processes_with_permissions()
                    self.last_procs = procs

                    # ── Volume anomaly detection ──
                    vol_anomalies = self.vol_monitor.snapshot()
                    existing_ids  = {t.id for t in self.threat_log}
                    for va in vol_anomalies[:3]:
                        eid = hash(f"vol_{va.process}_{va.pid}")
                        if eid not in existing_ids:
                            evt = ThreatEvent(
                                id=eid, severity="warning", category="network",
                                title=f"Data Volume Anomaly: {va.process}",
                                detail=va.reason,
                                source="Volume Monitor",
                                raw_data={"process": va.process, "pid": va.pid,
                                          "bytes_sent": va.bytes_sent}
                            )
                            self.ui_queue.put(lambda e=evt: self._add_threat(e))
                except Exception:
                    pass
                time.sleep(60)

        def startup_loop():
            time.sleep(10)
            while True:
                try:
                    self.last_startup = self.process_monitor.get_startup_items()
                except Exception:
                    pass
                time.sleep(300)

        threading.Thread(target=network_loop, daemon=True).start()
        threading.Thread(target=process_loop, daemon=True).start()
        threading.Thread(target=startup_loop, daemon=True).start()


# ─────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────
def main():
    app = PrivacyShieldApp()
    app.mainloop()

if __name__ == "__main__":
    main()
