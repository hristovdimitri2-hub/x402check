"""x402check — check whether an x402 endpoint is actually payable.

Read-only. Never signs, never pays. It only asks for the 402 and reads it.
"""

from .checker import check, Finding, Report, SEVERITY
from .catalog import load_targets

__version__ = "0.1.0"
__all__ = ["check", "Finding", "Report", "SEVERITY", "load_targets"]
