# 🛡️ NEATLABS™ Windows Privacy Shield

**AI-Powered Personal Privacy Firewall for Windows**

[![License: MIT](https://img.shields.io/badge/License-MIT-cyan.svg)](https://opensource.org/licenses/MIT)
[![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/downloads/)
[![Windows 10+](https://img.shields.io/badge/Windows-10%201607%2B-0078D6.svg)](https://www.microsoft.com/windows)
[![OpenAI](https://img.shields.io/badge/AI-OpenAI%20GPT--4.1--nano-412991.svg)](https://platform.openai.com)
[![Anthropic](https://img.shields.io/badge/AI-Anthropic%20Claude-CC785C.svg)](https://console.anthropic.com)
[![NEATLABS™](https://img.shields.io/badge/Built%20by-NEATLABS™-00C8FF.svg)](https://neatlabs.com)

Built by a Service-Disabled Veteran with 28+ years of federal cybersecurity experience. Practitioner-built, not vendor-pitched. Runs 100% locally — no cloud dependency, no telemetry, no subscription.

---

## What It Does

Windows Privacy Shield monitors your machine in real time across **12 threat surfaces simultaneously**, giving you visibility that most people never have into what their computer is actually doing.

On a typical first run you'll find:
- Active connections to tracker and data broker domains you never authorized
- Saved Wi-Fi profiles with weak auth still on your machine
- 30–50 data brokers holding your personal info with zero opt-outs ever sent
- DNS servers quietly logging every domain you visit to your ISP

None of that is malware. It's just modern computing — and most people have no idea.

---

## AI Providers

Privacy Shield supports **two AI providers**. You can use either — or both, with Anthropic taking priority.

| Provider | Model | Priority | Get Key |
|----------|-------|----------|---------|
| **Anthropic Claude** | `claude-sonnet-4-5` | **First** (if key set) | [console.anthropic.com](https://console.anthropic.com) |
| **OpenAI** | `gpt-4.1-nano` | Fallback | [platform.openai.com](https://platform.openai.com) |

Set your key(s) in **⚙️ Settings**. The active provider is shown live in the Settings tab. No AI key is required to run the app — only AI features (narrative generation, tab analysis) are disabled without one.

---

## Features

### 🌐 Network Intelligence
Real-time TCP connection monitoring with tracker/data broker/session replay classification. Every connection shows the owning process, remote host, threat type, and CDN/cloud provider. Right-click any connection for instant **VirusTotal · Shodan · AbuseIPDB · Censys · IPinfo · WHOIS** lookup. Double-click for AI explanation of that connection.

### 🔬 DNS Intelligence
Parses your Windows DNS cache (`ipconfig /displaydns`) and scores every resolved domain. Flags:
- High-entropy subdomains (DGA / domain generation algorithm indicators)
- Suspicious TLDs (`.tk`, `.xyz`, `.ru`, `.cn` etc.)
- Fast-flux patterns (very low TTLs) used by C2 infrastructure
- Newly-seen domains your machine has never resolved before

### 🔒 TLS Certificate Inspector
Auto-inspects TLS certificates on suspicious HTTPS connections. Flags self-signed certs, expired certs, certs issued <7 days ago, and Let's Encrypt certs on unknown domains. No traffic decryption — handshake metadata only.

### 🔑 Process Auditor
50+ pre-mapped processes with known risk context. Detects system processes running from non-standard paths (e.g. `lsass.exe` outside System32 = immediate critical). Right-click for **VirusTotal · ProcessLibrary · File.net · ShouldIBlockIt**. Double-click for AI analysis.

### 🚀 Startup & Persistence Auditor
- Registry Run keys (HKCU + HKLM Run/RunOnce)
- Scheduled tasks via `schtasks`
- **WMI event subscriptions** via `Get-CimInstance` — APT-level persistence that survives reboots and most AV
- Winlogon hijacks (Userinit/Shell registry values)
- IFEO debugger entries (Image File Execution Options)

### 📡 Open Ports & Attack Surface
Every listening port with service name, owning process, and bound interface. Right-click to **actually apply a Windows Firewall block rule** via `netsh advfirewall` — not just copy a command, execute it. Falls back gracefully without elevation.

### 📶 Wi-Fi & DNS Privacy
Saved Wi-Fi profiles audited for weak auth (WEP/Open). DNS servers checked against known privacy-respecting resolvers. Inline WHOIS and AbuseIPDB buttons on every DNS entry.

### 📋 Clipboard Monitor + Process Ownership
Scans clipboard for SSN · Credit Card · API Keys · AWS Keys · JWT Tokens · Private Keys · Passwords. Tracks **which process wrote to clipboard** and at what frequency. Fires critical alert if an unknown process writes clipboard 8+ times in 30 seconds — clipper malware signature.

### 🕷️ Breach Monitor + Active Correlator
- HaveIBeenPwned email check (HIBP API key required)
- Password check via k-anonymity — password never transmitted
- **Breach ↔ Connection Correlator** — cross-references your breached services against active connections. If you're breached in Ticketmaster and connected to `ticketmaster.com` right now, it surfaces that explicitly.

### 🗃️ Data Broker Exposure Center
47 real brokers tracked with risk levels and data categories. One click sends all opt-outs simultaneously. Exports a CCPA/GDPR-formatted opt-out report.

### 🧠 AI Threat Narrative
One button generates a 3–4 sentence analyst-style plain-English briefing of your current threat posture — powered by your configured AI provider (Anthropic Claude or OpenAI GPT-4.1-nano).

### 📊 History & Score Trending
SQLite-backed persistent threat log. Score charted over 30 days with color-banded zones. Score trend: **▲ IMPROVING · ▼ DECLINING · ● STABLE**. Lifetime stats: days monitored, total threats, best/worst score.

### 📄 5 Export-Ready HTML Reports
Full Privacy Assessment · Threat Intelligence Brief (TLP:WHITE) · Network Intelligence Report · Data Broker Exposure Report · Executive Summary. Auto-save to `~/Downloads`.

---

## Requirements

| Requirement | Version |
|-------------|---------|
| **Windows** | 10 1607+ (recommended: 10 21H1 or 11) |
| **Python**  | 3.8+ |
| **Disk**    | ~10 MB |

> WMI persistence scanning uses `Get-CimInstance` (PowerShell 3.0+, included in Windows 8.1+). Some features require elevation for full data — the app runs without it but some scans may be incomplete.

---

## Quick Start

### Option 1: Double-click launcher (Windows)
```
1. Download and EXTRACT the ZIP (do not run from inside the ZIP)
2. Double-click launch.bat
```

### Option 2: Manual
```bash
pip install customtkinter psutil requests Pillow "openai==0.28" anthropic pyperclip dnspython packaging
python main.py
```

### Option 3: pip
```bash
# OpenAI only
pip install neatlabs-privacy-shield

# With Anthropic Claude support
pip install neatlabs-privacy-shield[anthropic]

privacy-shield
```

---

## API Keys

### AI Analysis — OpenAI or Anthropic (at least one recommended)

| Provider | Where to get | Cost | Priority |
|----------|-------------|------|----------|
| **Anthropic** | [console.anthropic.com](https://console.anthropic.com) → API Keys | ~$0.003/analysis | **First** |
| **OpenAI** | [platform.openai.com](https://platform.openai.com) → API Keys | ~$0.001/analysis | Fallback |

Set in **⚙️ Settings**. The active provider label updates live when you save. If both keys are set, Anthropic is used. Neither key is required to run the app.

### HaveIBeenPwned — email breach checks (optional)
- Get at: [haveibeenpwned.com/API/Key](https://haveibeenpwned.com/API/Key) — ~$3.50/month
- Set in: **⚙️ Settings → HIBP API Key**

> All keys are stored in `~/.privacy_shield_v2.json` on your local machine only. They are never transmitted anywhere except directly to their respective APIs.

---

## Architecture

```
privacy_shield_v2/
├── main.py                  # App entry point + full UI (customtkinter, ~3,700 lines)
├── core/
│   ├── __init__.py          # Package exports
│   ├── monitor.py           # Network, Process, Clipboard, Startup monitors
│   ├── intelligence.py      # DNS cache, TLS, DLL, Baseline, Volume, Breach correlator
│   ├── database.py          # SQLite WAL persistence (threat log, scores, firewall rules)
│   ├── ai_engine.py         # Dual-provider AI: OpenAI GPT-4.1-nano + Anthropic Claude
│   ├── brokers.py           # Data broker database + opt-out manager (47 brokers)
│   └── html_reporter.py     # HTML report generators (5 report types)
├── launch.bat               # Windows one-click launcher
├── setup.py                 # pip packaging
├── requirements.txt
├── LICENSE                  # MIT
└── .gitignore
```

### AI Engine — Dual Provider

```python
# Anthropic takes priority when both keys are set
engine = AIEngine(
    openai_key="sk-...",       # optional
    anthropic_key="sk-ant-..."  # optional, takes priority
)
engine.provider_label()  # → "Anthropic claude-sonnet-4-5"  or  "OpenAI gpt-4.1-nano"
```

All streaming calls are thread-safe — keys are passed per-call, never mutated globally.

### Threading Model
All background threads push callables onto `app.ui_queue`. The main thread drains every 50ms. No background thread ever touches tkinter widgets directly.

### Scan Intervals
| Scanner | Interval |
|---------|----------|
| Network connections | 30s |
| Process permissions | 60s |
| Startup/persistence | 5 min |
| Clipboard | 0.5s |

### Data Storage
- **Config** (`~/.privacy_shield_v2.json`): API keys, name/email — **never commit this file**
- **Database** (`~/.privacy_shield_v2.db`): Threat log, score history, firewall rules, connection baseline — SQLite WAL, auto-purges records >90 days

---

## Privacy

- All processing is local. No data sent to NEATLABS servers.
- AI calls are explicit — only when you use AI features does any text reach OpenAI/Anthropic.
- Password checks use k-anonymity. Only the first 5 SHA-1 hex chars are sent to HIBP.
- Email breach checks only fire when you manually enter an email and click Check.

---

## Who Is This For

- Defense contractors & cleared personnel managing endpoint privacy
- CMMC-scoped DIB organizations
- Security practitioners who want practitioner-built tools
- Privacy-conscious professionals tired of flying blind on their own machines
- Anyone who has ever wondered: *what is my computer actually doing right now?*

---

## Known Limitations

- **Windows-primary.** Most backend features (DNS, WMI, registry, clipboard ownership) are Windows-only. The UI launches on any platform but non-Windows scans return empty results gracefully.
- **`openai==0.28` is pinned intentionally.** Do not upgrade to `openai>=1.0` without a full migration — the API signatures are completely different.
- **Python 3.8+** required (one walrus operator `:=` in the PII scanner).
- **Full data requires elevation.** WMI scanning, firewall rules, and reading all process connections work best as Administrator. The app runs without elevation but some scans may be partial.

---

## Built By

**NEATLABS™** — practitioner-built tools for people who take security seriously.

Service-Disabled Veteran-Owned Small Business (SDVOSB) · 28+ years federal cybersecurity · CMMC consulting · vCISO services

---

## License

MIT License — see [LICENSE](LICENSE). Free to use, modify, and distribute. Attribution appreciated.
