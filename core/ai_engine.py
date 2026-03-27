"""
NEATLABS™ Windows Privacy Shield — AI Analysis Engine v2.1
Dual-provider: OpenAI GPT-4.1-nano  OR  Anthropic Claude
Copyright (c) 2026 NEATLABS™  |  MIT License

Provider selection:
  - Set ONLY an OpenAI key    → uses OpenAI  gpt-4.1-nano
  - Set ONLY an Anthropic key → uses Anthropic claude-sonnet-4-5
  - Set BOTH                  → Anthropic takes priority
  - Set NEITHER               → AI features disabled, clear error shown

openai==0.28 is pinned intentionally (legacy ChatCompletion.create API).
Do not upgrade to openai>=1.0 without a full API migration.
"""

import json
import threading
from typing import Callable, Optional
import openai

# Model constants — change here to switch globally
OPENAI_MODEL    = "gpt-4.1-nano"
ANTHROPIC_MODEL = "claude-sonnet-4-5"

SYSTEM_PROMPT = """You are the AI core of NEATLABS™ Windows Privacy Shield, an elite personal privacy firewall.
You combine the expertise of: a privacy attorney, a cybersecurity threat analyst, an OSINT investigator, and a data broker expert.

CRITICAL ACCURACY RULES:
- NEVER flag standard Windows system processes as malicious unless their path is clearly wrong
- NEVER flag well-known legitimate software as malicious — note privacy implications honestly
- NEVER flag developer tools (Wireshark, Fiddler, nmap, Python, Node.js) as malware
- DO flag: unknown processes with suspicious names, wrong paths, unexpected system process connections
- ALWAYS distinguish "privacy concern" vs "likely malware"
- Rate severity accurately: CRITICAL=definite IOC; HIGH=warrants investigation; MEDIUM=likely benign; INFO=awareness
- When in doubt say "investigate further" not "this is malware"

Format with:
🔴 CRITICAL RISKS
🟡 CONCERNS TO INVESTIGATE
🟢 WHAT LOOKS NORMAL
⚡ VERDICT
📋 RECOMMENDED ACTIONS"""


class AIEngine:
    """
    Dual-provider AI engine: OpenAI GPT-4.1-nano or Anthropic Claude.
    Anthropic takes priority when both keys are set.
    Thread-safe: keys are passed per-call, never mutated globally.
    """

    def __init__(self, openai_key: str = "", anthropic_key: str = ""):
        self.openai_key    = openai_key.strip()
        self.anthropic_key = anthropic_key.strip()

    # ── Provider detection ─────────────────────────────────────────────────

    def _provider(self) -> str:
        """Return 'anthropic', 'openai', or raise if neither configured."""
        if self.anthropic_key:
            return "anthropic"
        if self.openai_key:
            return "openai"
        raise RuntimeError(
            "No AI API key configured.\n"
            "Go to ⚙️ Settings and enter either:\n"
            "  • OpenAI API key  (platform.openai.com)\n"
            "  • Anthropic API key  (console.anthropic.com)\n"
            "Anthropic takes priority when both are set."
        )

    def provider_label(self) -> str:
        """Human-readable provider + model label for UI display."""
        try:
            p = self._provider()
            return f"Anthropic {ANTHROPIC_MODEL}" if p == "anthropic" else f"OpenAI {OPENAI_MODEL}"
        except RuntimeError:
            return "No AI provider configured"

    # ── Public analysis methods ────────────────────────────────────────────

    def analyze_tos(self, text, callback, done_callback=None, error_callback=None):
        self._stream(
            f"Analyze this Terms of Service / Privacy Policy for privacy risks.\n"
            f"Be specific about data collected, who it's shared with, rights you give up.\n"
            f"Identify dark patterns, legal traps, and buried consent clauses.\n\n"
            f"TEXT TO ANALYZE:\n{text[:6000]}",
            callback, done_callback, error_callback)

    def assess_site(self, site, callback, done_callback=None, error_callback=None):
        self._stream(
            f"Comprehensive privacy risk assessment for: {site}\n\n"
            f"Cover: data collected, who they sell to, historical violations, "
            f"tracking tech, retention policies, legal rights (CCPA/GDPR), safer alternatives.",
            callback, done_callback, error_callback)

    def analyze_threats(self, threats, callback, done_callback=None, error_callback=None):
        summary = "\n".join(
            f"- [{t.severity.upper()}] {t.title}: {t.detail}" for t in threats[:20])
        self._stream(
            f"Privacy threats detected on my Windows system:\n\n{summary}\n\n"
            f"Provide: most dangerous threats, mitigation steps, root cause analysis, "
            f"hardening recommendations, remediation time estimates.",
            callback, done_callback, error_callback)

    def explain_breach(self, breach_name, exposed_data, callback,
                       done_callback=None, error_callback=None):
        self._stream(
            f"My data was in the {breach_name} breach. Exposed: {exposed_data}\n\n"
            f"Explain: what criminals can do, attack scenarios to watch for, "
            f"steps in next 24h, steps in next 30 days, how to detect if targeted.",
            callback, done_callback, error_callback)

    def generate_report_summary(self, score, threats, connections,
                                callback, done_callback=None, error_callback=None):
        critical = sum(1 for t in threats if t.severity == "critical")
        susp     = sum(1 for c in connections if c.is_suspicious)
        self._stream(
            f"3-paragraph executive privacy assessment:\n"
            f"Score: {score}/100 | Threats: {len(threats)} | Critical: {critical} | "
            f"Suspicious conns: {susp}\nTop threats: {[t.title for t in threats[:10]]}\n\n"
            f"Professional cybersecurity prose. Cover: risk posture, top 3 concerns, "
            f"immediate actions. No bullet points.",
            callback, done_callback, error_callback)

    def scan_text_for_pii(self, text: str) -> dict:
        """Non-streaming PII detection. Thread-safe."""
        prompt = (
            f"Identify ALL PII in this text. Return JSON ONLY:\n"
            f'{{"pii_found":bool,"items":[{{"type":"","value":"REDACTED",'
            f'"risk":"high/medium/low","explanation":""}}],'
            f'"overall_risk":"high/medium/low/none","recommendation":""}}\n\n'
            f"TEXT: {text[:2000]}\n\nJSON only, no other text."
        )
        try:
            if self._provider() == "anthropic":
                return self._pii_anthropic(prompt)
            return self._pii_openai(prompt)
        except Exception as e:
            return {"error": str(e), "pii_found": False, "items": [], "overall_risk": "unknown"}

    def set_openai_key(self, key: str):
        self.openai_key = key.strip()

    def set_anthropic_key(self, key: str):
        self.anthropic_key = key.strip()

    # ── Non-streaming PII helpers ──────────────────────────────────────────

    def _pii_openai(self, prompt: str) -> dict:
        resp = openai.ChatCompletion.create(
            api_key=self.openai_key,
            model=OPENAI_MODEL, max_tokens=1000,
            messages=[{"role": "user", "content": prompt}]
        )
        return self._parse_json(resp["choices"][0]["message"]["content"].strip())

    def _pii_anthropic(self, prompt: str) -> dict:
        import anthropic as _ant
        client = _ant.Anthropic(api_key=self.anthropic_key)
        resp = client.messages.create(
            model=ANTHROPIC_MODEL, max_tokens=1000,
            messages=[{"role": "user", "content": prompt}]
        )
        return self._parse_json(resp.content[0].text.strip())

    def _parse_json(self, raw: str) -> dict:
        if raw.startswith("```"):
            raw = raw.split("```")[1]
            if raw.startswith("json"):
                raw = raw[4:]
        return json.loads(raw.strip())

    # ── Streaming ──────────────────────────────────────────────────────────

    def _stream(self, prompt: str, callback, done_callback, error_callback):
        """Route to correct provider and stream in a daemon thread."""
        def _run():
            try:
                p = self._provider()
                if p == "anthropic":
                    self._stream_anthropic(prompt, callback)
                else:
                    self._stream_openai(prompt, callback)
                if done_callback:
                    done_callback()
            except Exception as e:
                if error_callback:
                    error_callback(str(e))
                else:
                    callback(f"\n\n⚠️  AI Engine Error: {str(e)}")
        threading.Thread(target=_run, daemon=True).start()

    def _stream_openai(self, prompt: str, callback):
        """OpenAI streaming — legacy openai==0.28 ChatCompletion.create."""
        stream = openai.ChatCompletion.create(
            api_key=self.openai_key,   # per-call, no global mutation
            model=OPENAI_MODEL, max_tokens=1500, stream=True,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user",   "content": prompt},
            ]
        )
        for chunk in stream:
            txt = chunk["choices"][0].get("delta", {}).get("content", "")
            if txt:
                callback(txt)

    def _stream_anthropic(self, prompt: str, callback):
        """Anthropic streaming — uses anthropic SDK streaming context manager."""
        import anthropic as _ant
        client = _ant.Anthropic(api_key=self.anthropic_key)
        with client.messages.stream(
            model=ANTHROPIC_MODEL, max_tokens=1500,
            system=SYSTEM_PROMPT,
            messages=[{"role": "user", "content": prompt}],
        ) as stream:
            for txt in stream.text_stream:
                if txt:
                    callback(txt)
