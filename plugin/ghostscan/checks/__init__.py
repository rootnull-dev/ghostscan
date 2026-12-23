"""Built-in engines: Python standard library only, always available."""
from __future__ import annotations

from typing import List

from ..engine import Engine


def load() -> List[Engine]:
    from .agent import AgentCheck
    from .code import CodeCheck
    from .deps import DependencyCheck
    from .install import InstallCheck
    from .integrity import IntegrityCheck
    from .mcp import McpCheck
    from .models import ModelFileCheck

    return [InstallCheck(), CodeCheck(), DependencyCheck(), AgentCheck(), McpCheck(),
            IntegrityCheck(), ModelFileCheck()]
