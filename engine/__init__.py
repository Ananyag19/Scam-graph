"""Scam infrastructure pivoting and campaign clustering engine."""

from __future__ import annotations

from typing import Any

__all__ = [
    "STRENGTH_CONFIDENCE",
    "evaluate_bcubed",
    "pivot_from_seed",
    "unmask_campaigns",
]


def __getattr__(name: str) -> Any:
    if name in ("STRENGTH_CONFIDENCE", "pivot_from_seed"):
        from engine import pivot

        return getattr(pivot, name)
    if name in ("evaluate_bcubed", "unmask_campaigns"):
        from engine import campaigns

        return getattr(campaigns, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
