"""env-preflight: Pre-flight OS environment reconnaissance & shadow verification for coding agents."""
from .probe import PreflightReport, Finding, scan_environment, render_compact, render_markdown
from .shadow import ShadowReport, shadow_verify

__all__ = [
    "PreflightReport",
    "Finding",
    "ShadowReport",
    "scan_environment",
    "render_compact",
    "render_markdown",
    "shadow_verify",
]
__version__ = "0.1.0"
