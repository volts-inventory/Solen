"""Top-level config shim.

The real implementation lives in `solen_agent.runtime.config` (now backed by
pydantic-settings). This shim is kept so external imports of
`solen_agent.config.load_config` keep working.
"""

from .runtime.config import load_config

__all__ = ['load_config']
