from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    postgres: bool
    redis: bool


class FeatureWindow(BaseModel):
    index: int
    start_ts: float
    end_ts: float
    utr: float = Field(description="Approx useful transmission rate proxy")
    iat_var: float = Field(description="Variance of inter-arrival time")
    len_cv: float = Field(description="Coefficient of variation of packet length")


class DetectionWindowResult(BaseModel):
    window: FeatureWindow
    score: float
    is_attack: bool


class AttackTrace(BaseModel):
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    packets: int
    confidence: float


class DetectPcapResponse(BaseModel):
    flow_key: Optional[str] = None
    total_packets: int
    total_tcp_packets: int
    windows: list[DetectionWindowResult]
    alarm: bool
    alarm_at_window: Optional[int] = None
    plot_path: Optional[str] = None
    verdict: str = "正常流量"
    attack_trace: Optional[AttackTrace] = None


class TestSuiteCaseResult(BaseModel):
    case_id: str
    title: str
    description: str
    expected_alarm: Optional[bool] = None
    alarm: bool
    alarm_at_window: Optional[int] = None
    windows_count: int
    plot_path: Optional[str] = None
    pass_expected: Optional[bool] = None
    explain: Optional[dict] = None
    flow_key: Optional[str] = None
    attack_trace: Optional[AttackTrace] = None
    verdict: Optional[str] = None


class TestSuiteResponse(BaseModel):
    total: int
    passed: int
    failed: int
    skipped: int
    results: list[TestSuiteCaseResult]


class EvalItemResult(BaseModel):
    pcap_path: str
    label: str
    predicted_alarm: bool
    alarm_at_window: Optional[int] = None
    windows_count: int
    flow_key: Optional[str] = None
    detection_ms: float
    plot_path: Optional[str] = None
    title: str = ""
    description: str = ""


class EvalMetrics(BaseModel):
    total: int
    tp: int
    tn: int
    fp: int
    fn: int
    accuracy: float
    recall: float
    false_positive_rate: float
    avg_detection_ms: float


class EvalResponse(BaseModel):
    manifest_path: str
    metrics: EvalMetrics
    results: list[EvalItemResult]
    error_analysis: Optional[dict] = None

