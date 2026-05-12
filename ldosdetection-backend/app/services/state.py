from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any, Dict, Optional


@dataclass
class LatestSnapshot:
    kind: str
    payload: Dict[str, Any]


_lock = threading.Lock()
_latest: Optional[LatestSnapshot] = None
_latest_by_kind: Dict[str, Dict[str, Any]] = {}


def set_latest(kind: str, payload: Dict[str, Any]) -> None:
    global _latest
    with _lock:
        _latest = LatestSnapshot(kind=kind, payload=payload)
        _latest_by_kind[kind] = payload


def get_latest() -> Optional[LatestSnapshot]:
    with _lock:
        return _latest


def get_latest_by_kind(kind: str) -> Optional[Dict[str, Any]]:
    with _lock:
        return _latest_by_kind.get(kind)


def get_all_latest() -> Dict[str, Dict[str, Any]]:
    with _lock:
        return dict(_latest_by_kind)

