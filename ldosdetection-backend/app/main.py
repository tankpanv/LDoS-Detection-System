from __future__ import annotations

import asyncio
import logging
import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from app.api.routes import router as api_router
from app.core.config import settings
from app.core.logging import configure_logging
from app.domain.schemas import HealthResponse
from app.detection.weighted_vote import detect_windows
from app.features.extractor import compute_features, normalize_feature_windows
from app.services.pcap import infer_attack_trace, infer_flow_key, read_pcap_tcp_points
from app.services.realtime_capture import capture
from app.services.state import set_latest
from app.services.telemetry import sample, snapshot
from app.tests.synthetic_pcap import build_synthetic_suite
from app.storage.db import db_ping
from app.storage.es_sink import es_full_status
from app.storage.redis_client import redis_ping


configure_logging()
_logger = logging.getLogger(__name__)

app = FastAPI(title="LDoS Detection Backend", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

_DATA_DIR = "data"
os.makedirs(os.path.join(_DATA_DIR, "plots"), exist_ok=True)
os.makedirs(os.path.join(_DATA_DIR, "logs"), exist_ok=True)
os.makedirs(os.path.join(_DATA_DIR, "alarms"), exist_ok=True)
app.mount("/static", StaticFiles(directory=_DATA_DIR), name="static")

_telemetry_task: asyncio.Task | None = None
_detect_live_task: asyncio.Task | None = None


async def _telemetry_loop() -> None:
    # seed once immediately
    sample()
    set_latest("telemetry", {"ts": sample()["ts"], "telemetry": snapshot()})
    while True:
        p = sample()
        set_latest("telemetry", {"ts": p["ts"], "telemetry": snapshot()})
        await asyncio.sleep(1.0)


def _build_detect_live_seed() -> dict | None:
    """
    Use synthetic attack case as live seed so realtime detect chart is never empty.
    """
    try:
        cases = build_synthetic_suite(out_dir="data/testcases")
        picked = next((c for c in cases if c.case_id == "mixed_normal_then_attack"), None)
        if picked is None:
            return None
        points, total_packets, total_tcp_packets = read_pcap_tcp_points(picked.pcap_path)
        flow_key = infer_flow_key(points)
        attack_trace = infer_attack_trace(points)
        windows = normalize_feature_windows(
            compute_features(points, window_size=settings.window_size, step=settings.window_step)
        )
        return {
            "windows": windows,
            "flow_key": flow_key,
            "attack_trace": attack_trace,
            "total_packets": total_packets,
            "total_tcp_packets": total_tcp_packets,
        }
    except Exception:
        return None


async def _detect_live_loop() -> None:
    seed = _build_detect_live_seed()
    windows_seed = [] if not seed else seed["windows"]
    cursor = 1
    step = 2
    n = len(windows_seed) if windows_seed else 0

    if settings.realtime_capture_enabled:
        capture.start(iface=settings.realtime_capture_iface, bpf_filter=settings.realtime_capture_bpf)

    while True:
        source = "synthetic_fallback"
        flow_key = seed["flow_key"] if seed else None
        total_packets = seed["total_packets"] if seed else 0
        total_tcp_packets = seed["total_tcp_packets"] if seed else 0
        cur_windows = []

        live_points = capture.points() if settings.realtime_capture_enabled else []
        attack_trace = seed.get("attack_trace") if seed else None
        if len(live_points) >= settings.window_size:
            source = "live_capture"
            flow_key = infer_flow_key(live_points)
            attack_trace = infer_attack_trace(live_points)
            total_packets = len(live_points)
            total_tcp_packets = len(live_points)
            cur_windows = normalize_feature_windows(
                compute_features(live_points, window_size=settings.window_size, step=settings.window_step)
            )
        elif n > 0:
            cur_windows = windows_seed[: max(1, min(cursor, n))]
            cursor += step
            if cursor > n:
                cursor = 1

        det_results, alarm, alarm_at = detect_windows(cur_windows)
        verdict = "疑似LDoS攻击" if alarm else "正常流量"
        payload = {
            "ts": sample()["ts"],
            "response": {
                "flow_key": flow_key,
                "verdict": verdict,
                "attack_trace": attack_trace,
                "total_packets": total_packets,
                "total_tcp_packets": total_tcp_packets,
                "source": source,
                "capture_status": capture.status(),
                "windows": [
                    {
                        "window": {
                            "index": r.window.index,
                            "start_ts": r.window.start_ts,
                            "end_ts": r.window.end_ts,
                            "utr": r.window.utr,
                            "iat_var": r.window.iat_var,
                            "len_cv": r.window.len_cv,
                        },
                        "score": r.score,
                        "is_attack": r.is_attack,
                    }
                    for r in det_results
                ],
                "alarm": alarm,
                "alarm_at_window": alarm_at,
                "plot_path": None,
            },
        }
        set_latest("detect_live", payload)
        await asyncio.sleep(1.0)


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    pg = db_ping()
    rd = redis_ping()
    status = "ok" if (pg and rd) else "degraded"
    return HealthResponse(status=status, postgres=pg, redis=rd)


app.include_router(api_router)


@app.on_event("startup")
async def _startup() -> None:
    global _telemetry_task, _detect_live_task
    summary = es_full_status()
    if not summary.get("enabled"):
        _logger.info(
            "Elasticsearch sink 未启用（ES_ENABLED=false）。对接说明：docs/KIBANA_SETUP.md"
        )
        for step in summary.get("next_steps") or []:
            _logger.info("  → %s", step)
    elif summary.get("ok"):
        _logger.info(
            "Elasticsearch 已连通 cluster=%s status=%s",
            summary.get("cluster_name"),
            summary.get("status"),
        )
        for h in summary.get("hints") or []:
            _logger.info("  [hint] %s", h)
        for step in summary.get("next_steps") or []:
            _logger.info("  [next] %s", step)
    else:
        _logger.warning(
            "Elasticsearch 未连通：%s（事件仍会写入本地 JSONL，不影响主流程）",
            summary.get("detail"),
        )
        for h in summary.get("hints") or []:
            _logger.warning("  [hint] %s", h)
        for step in summary.get("next_steps") or []:
            _logger.warning("  [next] %s", step)

    _telemetry_task = asyncio.create_task(_telemetry_loop())
    _detect_live_task = asyncio.create_task(_detect_live_loop())


@app.on_event("shutdown")
async def _shutdown() -> None:
    global _telemetry_task, _detect_live_task
    if _telemetry_task is not None:
        _telemetry_task.cancel()
        _telemetry_task = None
    if _detect_live_task is not None:
        _detect_live_task.cancel()
        _detect_live_task = None
    capture.stop()


def run() -> None:
    import uvicorn

    uvicorn.run("app.main:app", host=settings.app_host, port=settings.app_port, reload=settings.app_env == "dev")


if __name__ == "__main__":
    run()

