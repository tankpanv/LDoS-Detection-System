from __future__ import annotations

import time
from collections import deque
from typing import Any, Dict, Deque, Tuple


_series: Deque[Dict[str, Any]] = deque(maxlen=180)
_last_total: Tuple[int, int, float] | None = None


def _read_net_totals() -> tuple[int, int]:
    rx = 0
    tx = 0
    try:
        with open("/proc/net/dev", "r", encoding="utf-8") as f:
            for line in f.readlines()[2:]:
                if ":" not in line:
                    continue
                iface, data = line.split(":", 1)
                iface = iface.strip()
                if iface == "lo":
                    continue
                cols = data.split()
                if len(cols) >= 9:
                    rx += int(cols[0])
                    tx += int(cols[8])
    except Exception:
        pass
    return rx, tx


def _read_tcp_conn_count() -> int:
    try:
        with open("/proc/net/tcp", "r", encoding="utf-8") as f:
            # skip header
            return max(0, len(f.readlines()) - 1)
    except Exception:
        return 0


def sample() -> Dict[str, Any]:
    global _last_total
    now = time.time()
    rx_total, tx_total = _read_net_totals()
    tcp_conn = _read_tcp_conn_count()

    rx_bps = 0.0
    tx_bps = 0.0
    if _last_total is not None:
        prev_rx, prev_tx, prev_t = _last_total
        dt = max(1e-6, now - prev_t)
        rx_bps = max(0.0, (rx_total - prev_rx) / dt)
        tx_bps = max(0.0, (tx_total - prev_tx) / dt)
    _last_total = (rx_total, tx_total, now)

    point = {
        "ts": now,
        "rx_bps": rx_bps,
        "tx_bps": tx_bps,
        "tcp_conn": tcp_conn,
    }
    _series.append(point)
    return point


def snapshot() -> Dict[str, Any]:
    return {
        "latest": _series[-1] if _series else None,
        "series": list(_series),
    }

