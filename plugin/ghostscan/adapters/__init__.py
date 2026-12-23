"""Adapters to scanners the user already installed. GhostScan never installs one."""
from __future__ import annotations

from typing import List

from ..engine import Engine


def load() -> List[Engine]:
    from .guarddog import GuardDog
    from .modelscan import ModelScan
    from .osv import OsvScanner
    from .skill_scanner import SkillScanner
    return [OsvScanner(), GuardDog(), SkillScanner(), ModelScan()]
