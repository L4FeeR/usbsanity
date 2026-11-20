"""M4/M5/M6 -- cage a device, read what it typed, read what it carries."""

from .decoder import (
    PATTERNS, Step, Timing, decode, intent_findings, timeline,
    timing_findings, timing_of, transcribe,
)
from .hostkeys import Shortcut, builtin_shortcuts
from .hostkeys import load as load_shortcuts
from .deobfuscate import Layer, unwrap
from .hid import KeystrokeCage, assess, event_nodes
from .filescan import ScanResult, ScannedFile, scan_tree
from .intel import Ioc, Target, extract_iocs, infer_target
from .storage import StorageCage, assess_storage, block_nodes

__all__ = [
    "KeystrokeCage", "event_nodes", "assess",
    "unwrap", "Layer", "extract_iocs", "infer_target", "Ioc", "Target",
    "StorageCage", "assess_storage", "block_nodes",
    "scan_tree", "ScanResult", "ScannedFile",
    "decode", "transcribe", "timing_of", "Timing", "timeline", "Step",
    "intent_findings", "timing_findings", "PATTERNS",
    "Shortcut", "builtin_shortcuts", "load_shortcuts",
]
