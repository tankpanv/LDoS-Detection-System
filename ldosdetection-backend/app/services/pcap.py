from __future__ import annotations

from dataclasses import dataclass
from collections import Counter
from typing import Iterable, Optional

from scapy.all import IP, TCP, rdpcap  # type: ignore


@dataclass(frozen=True)
class PacketPoint:
    ts: float
    length: int
    src: str
    dst: str
    sport: int
    dport: int


def read_pcap_tcp_points(pcap_path: str, limit: Optional[int] = None) -> tuple[list[PacketPoint], int, int]:
    packets = rdpcap(pcap_path)
    total = 0
    tcp_total = 0
    points: list[PacketPoint] = []

    for pkt in packets:
        total += 1
        if IP in pkt and TCP in pkt:
            tcp_total += 1
            ip = pkt[IP]
            tcp = pkt[TCP]
            points.append(
                PacketPoint(
                    ts=float(getattr(pkt, "time", 0.0)),
                    length=int(len(pkt)),
                    src=str(ip.src),
                    dst=str(ip.dst),
                    sport=int(tcp.sport),
                    dport=int(tcp.dport),
                )
            )
        if limit is not None and total >= limit:
            break

    points.sort(key=lambda p: p.ts)
    return points, total, tcp_total


def infer_flow_key(points: Iterable[PacketPoint]) -> Optional[str]:
    first = next(iter(points), None)
    if not first:
        return None
    return f"{first.src}:{first.sport}->{first.dst}:{first.dport}"


def infer_attack_trace(points: Iterable[PacketPoint]) -> Optional[dict[str, object]]:
    pts = list(points)
    if not pts:
        return None
    flow_counts: Counter[tuple[str, int, str, int]] = Counter((p.src, p.sport, p.dst, p.dport) for p in pts)
    (src, sport, dst, dport), packets = flow_counts.most_common(1)[0]
    total = len(pts)
    confidence = float(packets / max(1, total))
    return {
        "src_ip": src,
        "src_port": sport,
        "dst_ip": dst,
        "dst_port": dport,
        "packets": int(packets),
        "confidence": confidence,
    }

