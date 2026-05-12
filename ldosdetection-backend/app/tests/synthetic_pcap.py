from __future__ import annotations

import os
import random
from dataclasses import dataclass
from typing import List, Optional, Tuple

from scapy.all import IP, TCP, Raw, wrpcap  # type: ignore


@dataclass(frozen=True)
class SyntheticCase:
    case_id: str
    title: str
    description: str
    expected_alarm: Optional[bool]
    pcap_path: str


def _tcp_pkt(src: str, dst: str, sport: int, dport: int, payload_len: int) -> object:
    payload = bytes([0x42]) * max(0, int(payload_len))
    return IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="PA") / Raw(load=payload)


def _write_pcap(path: str, packets_with_ts: List[Tuple[object, float]]) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    pkts = []
    for pkt, ts in packets_with_ts:
        try:
            pkt.time = float(ts)
        except Exception:
            pass
        pkts.append(pkt)
    wrpcap(path, pkts)
    return path


def _make_flow(
    *,
    src: str,
    dst: str,
    sport: int,
    dport: int,
    start_ts: float,
    iats: List[float],
    payload_lens: List[int],
) -> List[Tuple[object, float]]:
    out: List[Tuple[object, float]] = []
    t = start_ts
    for i, iat in enumerate(iats):
        t += float(iat)
        plen = payload_lens[i % len(payload_lens)]
        out.append((_tcp_pkt(src, dst, sport, dport, plen), t))
    return out


def _repeat_pattern(pattern: List[float], n: int) -> List[float]:
    if not pattern:
        return [0.01] * n
    out: List[float] = []
    while len(out) < n:
        out.extend(pattern)
    return out[:n]


def build_synthetic_suite(out_dir: str = "data/testcases") -> List[SyntheticCase]:
    """
    Build a suite of synthetic PCAPs covering:
    - Normal traffic (stable IAT, stable length)
    - LDoS-like periodic bursts (low-rate but disruptive rhythm)
    - Variable inter-arrival (IAT variance high)
    - Variable packet length (length CV high)
    - Mixed normal + attack phases
    - Multi-flow background noise
    - Small/edge cases
    """
    random.seed(7)
    os.makedirs(out_dir, exist_ok=True)

    src = "10.0.0.10"
    dst = "10.0.0.20"
    sport = 12345
    dport = 80
    base_ts = 1710000000.0

    cases: List[SyntheticCase] = []

    # 1) Normal: constant IAT, constant length
    iats = [0.05] * 1200
    lens = [200] * 1200
    p1 = _write_pcap(os.path.join(out_dir, "normal_constant.pcap"), _make_flow(
        src=src, dst=dst, sport=sport, dport=dport, start_ts=base_ts, iats=iats, payload_lens=lens
    ))
    cases.append(SyntheticCase(
        case_id="normal_constant",
        title="Normal / constant IAT & length",
        description="稳定包间隔与包长，三特征应整体较低（归一化后无明显异常段）",
        expected_alarm=False,
        pcap_path=p1,
    ))

    # 2) Attack: periodic bursts (short IAT burst then long idle) -> high UTR in windows hitting bursts
    pattern = [0.001] * 50 + [0.4]  # 50-packet micro-burst then idle
    iats2 = _repeat_pattern(pattern, 1800)
    lens2 = [180] * 1800
    p2 = _write_pcap(os.path.join(out_dir, "attack_periodic_bursts.pcap"), _make_flow(
        src=src, dst=dst, sport=sport, dport=dport, start_ts=base_ts, iats=iats2, payload_lens=lens2
    ))
    cases.append(SyntheticCase(
        case_id="attack_periodic_bursts",
        title="Attack / periodic micro-bursts",
        description="典型LDoS节奏：短时密集+长空闲；窗口内UTR与IAT方差会出现周期性高点",
        expected_alarm=True,
        pcap_path=p2,
    ))

    # 3) Attack-ish: high IAT variance (jittery arrival)
    iats3 = [random.choice([0.001, 0.002, 0.2, 0.25, 0.3]) for _ in range(1600)]
    lens3 = [160] * 1600
    p3 = _write_pcap(os.path.join(out_dir, "attack_high_iat_variance.pcap"), _make_flow(
        src=src, dst=dst, sport=sport, dport=dport, start_ts=base_ts, iats=iats3, payload_lens=lens3
    ))
    cases.append(SyntheticCase(
        case_id="attack_high_iat_variance",
        title="Attack-ish / high IAT variance",
        description="包间隔抖动显著，IAT方差特征应在多个窗口显著抬高",
        expected_alarm=True,
        pcap_path=p3,
    ))

    # 4) Attack-ish: high packet length CV (alternating small/large)
    iats4 = [0.03] * 1600
    lens4 = [60, 1500, 80, 1200, 100, 1400]
    p4 = _write_pcap(os.path.join(out_dir, "attack_high_len_cv.pcap"), _make_flow(
        src=src, dst=dst, sport=sport, dport=dport, start_ts=base_ts, iats=iats4, payload_lens=lens4
    ))
    cases.append(SyntheticCase(
        case_id="attack_high_len_cv",
        title="Attack-ish / high length CV",
        description="包长分布两极化，长度变异系数在多数窗口偏高",
        expected_alarm=True,
        pcap_path=p4,
    ))

    # 5) Mixed: normal phase then attack phase
    iats5 = ([0.05] * 800) + _repeat_pattern([0.001] * 40 + [0.35], 1400)
    lens5 = ([220] * 800) + ([180] * 1400)
    p5 = _write_pcap(os.path.join(out_dir, "mixed_normal_then_attack.pcap"), _make_flow(
        src=src, dst=dst, sport=sport, dport=dport, start_ts=base_ts, iats=iats5, payload_lens=lens5
    ))
    cases.append(SyntheticCase(
        case_id="mixed_normal_then_attack",
        title="Mixed / normal -> attack",
        description="前半正常、后半进入周期性突发；应能看到告警从中后段开始出现",
        expected_alarm=True,
        pcap_path=p5,
    ))

    # 6) Background noise: add second flow with low rate, stable
    flow_a = _make_flow(
        src=src, dst=dst, sport=sport, dport=dport,
        start_ts=base_ts, iats=_repeat_pattern([0.001] * 50 + [0.45], 1200), payload_lens=[200] * 1200
    )
    flow_b = _make_flow(
        src="10.0.0.30", dst="10.0.0.40", sport=23456, dport=443,
        start_ts=base_ts, iats=[0.12] * 600, payload_lens=[300] * 600
    )
    merged = sorted(flow_a + flow_b, key=lambda x: x[1])
    p6 = _write_pcap(os.path.join(out_dir, "attack_with_background_flow.pcap"), merged)
    cases.append(SyntheticCase(
        case_id="attack_with_background_flow",
        title="Attack + background flow",
        description="攻击流叠加低速背景流，验证解析与窗口特征对主导行为的敏感性",
        expected_alarm=True,
        pcap_path=p6,
    ))

    # 7) Edge: very small sample (should not crash; may produce zero windows)
    p7 = _write_pcap(os.path.join(out_dir, "edge_too_few_packets.pcap"), _make_flow(
        src=src, dst=dst, sport=sport, dport=dport, start_ts=base_ts, iats=[0.1] * 10, payload_lens=[100] * 10
    ))
    cases.append(SyntheticCase(
        case_id="edge_too_few_packets",
        title="Edge / too few packets",
        description="包数量不足以形成窗口，后端应返回 windows=[] 且不崩溃",
        expected_alarm=None,
        pcap_path=p7,
    ))

    return cases

