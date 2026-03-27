"""
NEATLABS™ Windows Privacy Shield — Core Package
Copyright (c) 2026 NEATLABS™  |  MIT License
"""

from .monitor      import (NetworkMonitor, ProcessMonitor, ClipboardMonitor,
                            BreachChecker, PrivacyScoreEngine, ThreatEvent,
                            NetworkConnection, ProcessPermission, StartupItem)
from .database     import ShieldDB
from .ai_engine    import AIEngine, OPENAI_MODEL, ANTHROPIC_MODEL
from .brokers      import DataBrokerManager, DataBroker
from .intelligence import (DNSCacheMonitor, TLSInspector, DLLAuditor,
                            ConnectionBaseliner, VolumeMonitor, BreachCorrelator)

__version__ = "2.0"
__author__  = "NEATLABS™"
__license__ = "MIT"
