"""Hybrid Textual TUI observability dashboard package for minusgateway."""

from __future__ import annotations

from minusgateway.tui.app import MinusGatewayTuiApp
from minusgateway.tui.client import GatewayTuiClient
from minusgateway.tui.state import (
    AccountSlotRow,
    DegradedNote,
    EventRow,
    LatencyStats,
    ModelPoolRow,
    TuiSnapshot,
    snapshot_from_api,
    snapshot_from_sqlite,
    tick_cooldowns,
)

__all__ = [
    "AccountSlotRow",
    "DegradedNote",
    "EventRow",
    "GatewayTuiClient",
    "LatencyStats",
    "MinusGatewayTuiApp",
    "ModelPoolRow",
    "TuiSnapshot",
    "snapshot_from_api",
    "snapshot_from_sqlite",
    "tick_cooldowns",
]
