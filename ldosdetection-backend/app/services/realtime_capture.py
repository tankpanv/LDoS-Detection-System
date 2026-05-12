from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import asdict, dataclass
from typing import Deque, Optional

from scapy.all import AsyncSniffer, IP, TCP  # type: ignore

from app.services.pcap import PacketPoint


@dataclass
class CaptureStatus:
    running: bool
    source: str
    message: str
    iface: str
    bpf_filter: str
    points: int
    started_at: float | None
    last_packet_ts: float | None


class RealtimeCapture:
    def __init__(self, max_points: int = 5000) -> None:
        self._max_points = max(100, int(max_points))
        self._points: Deque[PacketPoint] = deque(maxlen=self._max_points)
        self._lock = threading.Lock()
        self._sniffer: Optional[AsyncSniffer] = None
        self._status = CaptureStatus(
            running=False,
            source="init",
            message="not started",
            iface="",
            bpf_filter="tcp",
            points=0,
            started_at=None,
            last_packet_ts=None,
        )

    def _on_packet(self, pkt) -> None:
        try:
            if IP not in pkt or TCP not in pkt:
                return
            ip = pkt[IP]
            tcp = pkt[TCP]
            pt = PacketPoint(
                ts=float(getattr(pkt, "time", time.time())),
                length=int(len(pkt)),
                src=str(ip.src),
                dst=str(ip.dst),
                sport=int(tcp.sport),
                dport=int(tcp.dport),
            )
            with self._lock:
                self._points.append(pt)
                self._status.points = len(self._points)
                self._status.last_packet_ts = pt.ts
        except Exception:
            # keep capture resilient
            return

    def start(self, iface: str = "", bpf_filter: str = "tcp") -> None:
        with self._lock:
            if self._sniffer is not None:
                return
            self._status = CaptureStatus(
                running=False,
                source="live_capture",
                message="starting",
                iface=iface,
                bpf_filter=bpf_filter,
                points=len(self._points),
                started_at=time.time(),
                last_packet_ts=self._status.last_packet_ts,
            )
        try:
            kwargs = {"prn": self._on_packet, "store": False, "filter": bpf_filter}
            if iface:
                kwargs["iface"] = iface
            sniffer = AsyncSniffer(**kwargs)
            sniffer.start()
            with self._lock:
                self._sniffer = sniffer
                self._status.running = True
                self._status.message = "running"
        except Exception as e:
            with self._lock:
                self._sniffer = None
                self._status.running = False
                self._status.message = f"start_failed: {e}"

    def restart(self, iface: str = "", bpf_filter: str = "tcp") -> None:
        self.stop()
        self.start(iface=iface, bpf_filter=bpf_filter)

    def stop(self) -> None:
        with self._lock:
            sn = self._sniffer
            self._sniffer = None
        if sn is not None:
            try:
                sn.stop()
            except Exception:
                pass
        with self._lock:
            self._status.running = False
            self._status.message = "stopped"

    def points(self) -> list[PacketPoint]:
        with self._lock:
            return list(self._points)

    def status(self) -> dict:
        with self._lock:
            s = CaptureStatus(
                running=self._status.running,
                source=self._status.source,
                message=self._status.message,
                iface=self._status.iface,
                bpf_filter=self._status.bpf_filter,
                points=len(self._points),
                started_at=self._status.started_at,
                last_packet_ts=self._status.last_packet_ts,
            )
        return asdict(s)

    def interfaces(self) -> list[str]:
        try:
            import os

            ifaces = [x for x in os.listdir("/sys/class/net") if x]
            ifaces.sort()
            return ifaces
        except Exception:
            return []


capture = RealtimeCapture()

