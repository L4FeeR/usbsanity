"""M3 -- analyzer: score a profiled device and propose a verdict."""

from .analyzer import Analyzer, analyze, decide, BLOCK_AT, INSPECT_AT, PROMPT_AT
from .rules import RULES, Rule

__all__ = [
    "Analyzer", "analyze", "decide",
    "BLOCK_AT", "INSPECT_AT", "PROMPT_AT",
    "RULES", "Rule",
]
