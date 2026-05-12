from __future__ import annotations

import os
import tempfile
import base64
from datetime import datetime
from typing import Annotated, Any, Optional

from fastapi import APIRouter, File, HTTPException, UploadFile
from fastapi.responses import StreamingResponse
import json
import time
from typing import Dict

from app.core.config import settings
from app.detection.weighted_vote import detect_windows
from app.domain.schemas import (
    DetectPcapResponse,
    DetectionWindowResult,
    FeatureWindow as FeatureWindowSchema,
    TestSuiteResponse,
    TestSuiteCaseResult,
    EvalResponse,
)
from app.features.extractor import compute_features, normalize_feature_windows
from app.services.logs import append_jsonl, utc_now_iso
from app.services.params import DetectionParams, get_override_dict, get_params, set_override
from app.services.realtime_capture import capture
from app.services.state import get_all_latest, get_latest, get_latest_by_kind, set_latest
from app.services.telemetry import snapshot as telemetry_snapshot
from app.services.pcap import infer_attack_trace, infer_flow_key, read_pcap_tcp_points
from app.tests.run_suite import run_suite
from app.tests.tuner import tune_on_synthetic
from app.visualization.plots import save_detection_plot
from app.eval.bootstrap import ensure_default_manifest
from app.eval.cicids_import import build_manifest_from_cicids
from app.eval.runner import run_eval
from app.tests.synthetic_pcap import build_synthetic_suite
from app.services.telemetry import sample as telemetry_sample
from app.storage.es_sink import emit_event, es_health
import platform
import sys
import socket


router = APIRouter()


def _emit_es(event_type: str, payload: dict[str, Any]) -> None:
    try:
        emit_event(event_type, payload)
    except Exception:
        # ES is optional; never block primary flow.
        return


def _save_alarm_snapshot(payload: dict[str, Any]) -> dict[str, Any]:
    os.makedirs("data/alarms", exist_ok=True)
    ts = payload.get("ts") or utc_now_iso()
    safe_ts = ts.replace(":", "").replace(".", "").replace("+", "").replace("Z", "Z")
    rid = datetime.utcnow().strftime("%Y%m%d%H%M%S") + "_" + safe_ts[-6:]

    img_data_url = payload.get("screenshot_data_url")
    img_path: Optional[str] = None
    if isinstance(img_data_url, str) and img_data_url.startswith("data:image/png;base64,"):
        b64 = img_data_url.split(",", 1)[1]
        raw = base64.b64decode(b64.encode("utf-8"))
        img_filename = f"alarm_{rid}.png"
        img_fs = os.path.join("data/alarms", img_filename)
        with open(img_fs, "wb") as f:
            f.write(raw)
        img_path = f"/static/alarms/{img_filename}"

    meta_filename = f"alarm_{rid}.json"
    meta_fs = os.path.join("data/alarms", meta_filename)
    meta = dict(payload)
    meta["saved_at"] = utc_now_iso()
    meta["image_path"] = img_path
    with open(meta_fs, "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)

    append_jsonl("data/logs/alarms.jsonl", {"ts": ts, "meta": f"/static/alarms/{meta_filename}", "image": img_path})
    return {"id": rid, "meta_path": f"/static/alarms/{meta_filename}", "image_path": img_path}



@router.post("/detect/pcap", response_model=DetectPcapResponse)
async def detect_pcap(
    file: Annotated[UploadFile, File(description="PCAP file")],
    limit_packets: Optional[int] = None,
) -> DetectPcapResponse:
    if not file.filename:
        raise HTTPException(status_code=400, detail="Missing filename")
    if not file.filename.lower().endswith(".pcap") and not file.filename.lower().endswith(".pcapng"):
        raise HTTPException(status_code=400, detail="File must be .pcap or .pcapng")

    suffix = os.path.splitext(file.filename)[1]
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        tmp_path = tmp.name
        content = await file.read()
        tmp.write(content)

    try:
        points, total_packets, total_tcp_packets = read_pcap_tcp_points(tmp_path, limit=limit_packets)
        flow_key = infer_flow_key(points)
        trace = infer_attack_trace(points)

        raw_windows = compute_features(points, window_size=settings.window_size, step=settings.window_step)
        windows = normalize_feature_windows(raw_windows)
        det_results, alarm, alarm_at = detect_windows(windows)

        plot_path = save_detection_plot(det_results, out_dir="data/plots")

        payload: dict[str, Any] = {
            "ts": utc_now_iso(),
            "flow_key": flow_key,
            "verdict": "疑似LDoS攻击" if alarm else "正常流量",
            "attack_trace": trace,
            "total_packets": total_packets,
            "total_tcp_packets": total_tcp_packets,
            "window_size": settings.window_size,
            "window_step": settings.window_step,
            "alarm": alarm,
            "alarm_at_window": alarm_at,
            "plot_path": plot_path,
        }
        append_jsonl("data/logs/detections.jsonl", payload)
        _emit_es("detect_pcap", payload)
        set_latest("detect_pcap", {"ts": payload["ts"], "response": DetectPcapResponse(
            flow_key=flow_key,
            verdict=payload["verdict"],
            attack_trace=payload["attack_trace"],
            total_packets=total_packets,
            total_tcp_packets=total_tcp_packets,
            windows=[
                DetectionWindowResult(
                    window=FeatureWindowSchema(
                        index=r.window.index,
                        start_ts=r.window.start_ts,
                        end_ts=r.window.end_ts,
                        utr=r.window.utr,
                        iat_var=r.window.iat_var,
                        len_cv=r.window.len_cv,
                    ),
                    score=r.score,
                    is_attack=r.is_attack,
                )
                for r in det_results
            ],
            alarm=alarm,
            alarm_at_window=alarm_at,
            plot_path=plot_path,
        ).model_dump()})

        return DetectPcapResponse(
            flow_key=flow_key,
            verdict=payload["verdict"],
            attack_trace=payload["attack_trace"],
            total_packets=total_packets,
            total_tcp_packets=total_tcp_packets,
            windows=[
                DetectionWindowResult(
                    window=FeatureWindowSchema(
                        index=r.window.index,
                        start_ts=r.window.start_ts,
                        end_ts=r.window.end_ts,
                        utr=r.window.utr,
                        iat_var=r.window.iat_var,
                        len_cv=r.window.len_cv,
                    ),
                    score=r.score,
                    is_attack=r.is_attack,
                )
                for r in det_results
            ],
            alarm=alarm,
            alarm_at_window=alarm_at,
            plot_path=plot_path,
        )
    finally:
        try:
            os.unlink(tmp_path)
        except Exception:
            pass


@router.post("/test/run", response_model=TestSuiteResponse)
def run_test_suite() -> TestSuiteResponse:
    summary = run_suite(out_dir="data/testcases", params=get_params())
    results = [
        TestSuiteCaseResult(
            case_id=r["case"]["case_id"],
            title=r["case"]["title"],
            description=r["case"]["description"],
            expected_alarm=r.get("expected_alarm"),
            alarm=bool(r["alarm"]),
            alarm_at_window=r.get("alarm_at_window"),
            windows_count=int(r["windows_count"]),
            plot_path=r.get("plot_path"),
            pass_expected=r.get("pass_expected"),
            explain=r.get("explain"),
            flow_key=r.get("flow_key"),
            attack_trace=r.get("attack_trace"),
            verdict=r.get("verdict"),
        )
        for r in summary["results"]
    ]
    resp = TestSuiteResponse(
        total=int(summary["total"]),
        passed=int(summary["passed"]),
        failed=int(summary["failed"]),
        skipped=int(summary["skipped"]),
        results=results,
    )
    set_latest("test_suite", {"ts": utc_now_iso(), "response": resp.model_dump()})
    _emit_es(
        "test_suite",
        {
            "total": resp.total,
            "passed": resp.passed,
            "failed": resp.failed,
            "skipped": resp.skipped,
        },
    )
    return resp


@router.get("/config/params")
def config_params() -> dict[str, Any]:
    return {"params": get_params().to_env(), "override": get_override_dict()}


@router.post("/config/override")
def config_override(payload: dict[str, Any]) -> dict[str, Any]:
    """
    Body:
      { "override": null } to clear
      or { "override": { WEIGHT_UTR:..., THRESH_UTR:..., CONTINUOUS_ATTACK_WINDOWS:... } }
    """
    ov = payload.get("override")
    if ov is None:
        set_override(None)
        set_latest("config", {"ts": utc_now_iso(), "override": None})
        return {"ok": True, "override": None}

    try:
        params = DetectionParams(
            weight_utr=float(ov["WEIGHT_UTR"]),
            weight_iat_var=float(ov["WEIGHT_IAT_VAR"]),
            weight_len_cv=float(ov["WEIGHT_LEN_CV"]),
            thresh_utr=float(ov["THRESH_UTR"]),
            thresh_iat_var=float(ov["THRESH_IAT_VAR"]),
            thresh_len_cv=float(ov["THRESH_LEN_CV"]),
            continuous_attack_windows=int(ov["CONTINUOUS_ATTACK_WINDOWS"]),
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid override: {e}")

    set_override(params)
    set_latest("config", {"ts": utc_now_iso(), "override": params.to_env()})
    return {"ok": True, "override": params.to_env()}


@router.post("/tune/run")
def tune_run() -> dict[str, Any]:
    tuned = tune_on_synthetic(out_dir="data/testcases")
    best = tuned.get("best")
    set_latest("tune", {"ts": utc_now_iso(), "best": best})
    _emit_es("tune", {"best": best})
    return tuned


@router.post("/eval/run", response_model=EvalResponse)
def eval_run(payload: Optional[Dict[str, Any]] = None) -> EvalResponse:
    manifest_path = (payload or {}).get("manifest_path") if payload else None
    if not manifest_path:
        manifest_path = ensure_default_manifest()
    report = run_eval(manifest_path=str(manifest_path))
    set_latest("eval", {"ts": utc_now_iso(), "report": report})
    _emit_es("eval", {"manifest_path": report.get("manifest_path"), "metrics": report.get("metrics"), "error_analysis": report.get("error_analysis")})
    return EvalResponse(**report)


@router.post("/eval/import/cicids")
def eval_import_cicids(payload: Optional[Dict[str, Any]] = None) -> dict[str, Any]:
    """
    Import CICIDS2017 pcaps into a jsonl manifest for /eval/run.
    Body:
      {
        "dataset_dir": "/abs/path/to/CICIDS2017",
        "manifest_path": "data/eval/manifest.cicids2017.jsonl"  # optional
      }
    """
    body = payload or {}
    dataset_dir = str(body.get("dataset_dir") or "").strip()
    if not dataset_dir:
        raise HTTPException(status_code=400, detail="dataset_dir is required")
    manifest_path = str(body.get("manifest_path") or "data/eval/manifest.cicids2017.jsonl")

    summary = build_manifest_from_cicids(dataset_dir=dataset_dir, out_path=manifest_path)
    set_latest("eval_import", {"ts": utc_now_iso(), "summary": summary})
    _emit_es("eval_import", summary)
    return summary


@router.get("/integrations/es/status")
def integrations_es_status() -> dict[str, Any]:
    try:
        return es_health()
    except Exception as e:
        return {"enabled": settings.es_enabled, "ok": False, "detail": str(e)}


@router.post("/integrations/es/test")
def integrations_es_test() -> dict[str, Any]:
    payload = {"ts": utc_now_iso(), "message": "es test event from ldos backend"}
    try:
        resp = emit_event("integration_test", payload)
        return {"ok": True, "response": resp}
    except Exception as e:
        return {"ok": False, "detail": str(e)}


@router.get("/monitor/latest")
def monitor_latest() -> dict[str, Any]:
    snap = get_latest()
    # Always provide telemetry block so frontend has realtime data.
    telemetry = get_latest_by_kind("telemetry")
    if telemetry is None:
        telemetry = {"ts": utc_now_iso(), "telemetry": telemetry_snapshot()}
    return {
        "latest": None if snap is None else {"kind": snap.kind, "payload": snap.payload},
        "kinds": get_all_latest(),
        "telemetry": telemetry,
    }


@router.get("/monitor/realtime")
def monitor_realtime() -> dict[str, Any]:
    telemetry = get_latest_by_kind("telemetry")
    if telemetry is None:
        telemetry = {"ts": utc_now_iso(), "telemetry": telemetry_snapshot()}
    detect = get_latest_by_kind("detect_live") or get_latest_by_kind("detect_pcap")
    return {"telemetry": telemetry, "detect": detect, "capture_status": capture.status()}


@router.get("/monitor/capture/interfaces")
def monitor_capture_interfaces() -> dict[str, Any]:
    return {"interfaces": capture.interfaces()}


@router.get("/monitor/capture/status")
def monitor_capture_status() -> dict[str, Any]:
    return {"status": capture.status()}


@router.post("/monitor/capture/restart")
def monitor_capture_restart(payload: Optional[Dict[str, Any]] = None) -> dict[str, Any]:
    iface = ""
    bpf_filter = "tcp"
    if payload:
        iface = str(payload.get("iface") or "")
        bpf_filter = str(payload.get("bpf_filter") or "tcp")
    capture.restart(iface=iface, bpf_filter=bpf_filter)
    status = capture.status()
    set_latest("capture", {"ts": utc_now_iso(), "status": status})
    return {"ok": True, "status": status}


@router.post("/monitor/capture/stop")
def monitor_capture_stop() -> dict[str, Any]:
    capture.stop()
    status = capture.status()
    set_latest("capture", {"ts": utc_now_iso(), "status": status})
    return {"ok": True, "status": status}


def _read_iface_bytes() -> dict[str, int]:
    out: dict[str, int] = {}
    try:
        with open("/proc/net/dev", "r", encoding="utf-8") as f:
            for line in f.readlines()[2:]:
                if ":" not in line:
                    continue
                iface, data = line.split(":", 1)
                iface = iface.strip()
                cols = data.split()
                if len(cols) >= 9:
                    rx = int(cols[0])
                    tx = int(cols[8])
                    out[iface] = rx + tx
    except Exception:
        return {}
    return out


def _read_proc_status_caps() -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as f:
            for line in f:
                if ":" not in line:
                    continue
                k, v = line.split(":", 1)
                if k.strip() in {"CapInh", "CapPrm", "CapEff", "CapBnd", "Uid", "Gid"}:
                    out[k.strip()] = v.strip()
    except Exception:
        pass
    return out


@router.post("/monitor/capture/autoselect")
def monitor_capture_autoselect(payload: Optional[Dict[str, Any]] = None) -> dict[str, Any]:
    """
    Select the most active interface by short traffic delta, then restart capture.
    Body optional:
      { "bpf_filter": "tcp", "exclude": ["lo"] }
    """
    bpf_filter = "tcp"
    exclude = {"lo"}
    if payload:
        if payload.get("bpf_filter"):
            bpf_filter = str(payload.get("bpf_filter"))
        if isinstance(payload.get("exclude"), list):
            exclude = {str(x) for x in payload.get("exclude")}

    a = _read_iface_bytes()
    time.sleep(0.8)
    b = _read_iface_bytes()
    best_iface = ""
    best_delta = -1
    for iface in sorted(set(a.keys()) | set(b.keys())):
        if iface in exclude:
            continue
        delta = max(0, b.get(iface, 0) - a.get(iface, 0))
        if delta > best_delta:
            best_delta = delta
            best_iface = iface

    # fallback: first non-lo interface
    if not best_iface:
        cand = [x for x in capture.interfaces() if x not in exclude]
        if cand:
            best_iface = cand[0]

    if not best_iface:
        raise HTTPException(status_code=400, detail="No available interface to select")

    capture.restart(iface=best_iface, bpf_filter=bpf_filter)
    status = capture.status()
    set_latest("capture", {"ts": utc_now_iso(), "status": status, "auto_selected_iface": best_iface, "delta_bytes": best_delta})
    return {"ok": True, "selected_iface": best_iface, "delta_bytes": best_delta, "status": status}


@router.get("/monitor/capture/diagnose")
def monitor_capture_diagnose() -> dict[str, Any]:
    ifaces = capture.interfaces()
    status = capture.status()
    proc_caps = _read_proc_status_caps()
    uid = os.geteuid() if hasattr(os, "geteuid") else -1
    is_root = uid == 0

    hints: list[str] = []
    if not is_root:
        hints.append("当前不是 root 用户；某些环境下抓包需要 root 或 CAP_NET_RAW/CAP_NET_ADMIN。")
    if not ifaces:
        hints.append("未发现可用网卡接口。")
    if status.get("running") and int(status.get("points") or 0) == 0:
        hints.append("抓包已运行但 points=0：请确认选中的网卡确实有 TCP 流量。")
        hints.append("可尝试切换网卡后重启抓包，或在本机执行 curl/下载等动作制造 TCP 流量。")
    if "start_failed" in str(status.get("message") or ""):
        hints.append("抓包启动失败，请检查权限与 libpcap/filter 环境。")

    py_exec = sys.executable
    suggested_commands = [
        f"sudo setcap cap_net_raw,cap_net_admin=eip {py_exec}",
        f"getcap {py_exec}",
        "sudo sysctl -w net.ipv4.ip_forward=1  # (optional, if your topology needs forwarding)",
        "# then restart backend service",
    ]

    return {
        "system": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "python_executable": py_exec,
            "uid": uid,
            "is_root": is_root,
            "proc_status_caps": proc_caps,
        },
        "capture_status": status,
        "interfaces": ifaces,
        "hints": hints,
        "suggested_commands": suggested_commands,
    }


@router.post("/monitor/capture/probe")
def monitor_capture_probe() -> dict[str, Any]:
    """
    Create outbound TCP traffic to help validate capture pipeline.
    """
    targets = [
        ("1.1.1.1", 80),
        ("8.8.8.8", 80),
        ("www.baidu.com", 80),
        ("example.com", 80),
    ]
    attempts: list[dict[str, Any]] = []
    success = 0
    for host, port in targets:
        ok = False
        err = ""
        try:
            s = socket.create_connection((host, port), timeout=1.5)
            req = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("utf-8")
            s.sendall(req)
            _ = s.recv(64)
            s.close()
            ok = True
            success += 1
        except Exception as e:
            err = str(e)
        attempts.append({"host": host, "port": port, "ok": ok, "error": err})
    status = capture.status()
    set_latest("capture", {"ts": utc_now_iso(), "status": status, "probe": {"success": success, "attempts": attempts}})
    return {"ok": True, "success": success, "attempts": attempts, "status": status}


@router.post("/monitor/capture/verify")
def monitor_capture_verify(payload: Optional[Dict[str, Any]] = None) -> dict[str, Any]:
    """
    One-click capture verification:
      1) optional restart capture on iface
      2) send traffic probe
      3) wait briefly
      4) compare points delta
    """
    iface = ""
    bpf_filter = "tcp"
    wait_ms = 2000
    if payload:
        iface = str(payload.get("iface") or "")
        bpf_filter = str(payload.get("bpf_filter") or "tcp")
        wait_ms = int(payload.get("wait_ms") or 2000)
    wait_ms = max(300, min(6000, wait_ms))

    if iface:
        capture.restart(iface=iface, bpf_filter=bpf_filter)
        # allow sniffer thread to warm up
        time.sleep(0.25)

    before = capture.status()
    before_points = int(before.get("points") or 0)
    probe = monitor_capture_probe()
    time.sleep(wait_ms / 1000.0)
    after = capture.status()
    after_points = int(after.get("points") or 0)
    delta = max(0, after_points - before_points)

    diagnosis = "ok" if delta > 0 else "no_packets_captured"
    hints: list[str] = []
    if diagnosis != "ok":
        hints.append("探针后 points 未增长，请先尝试“自动选活跃网卡”并重启抓包。")
        hints.append("若仍为 0，请执行权限自检中的 setcap 命令后重启后端。")
        hints.append("若运行在容器/受限环境，可能需 root 或 CAP_NET_RAW/CAP_NET_ADMIN。")

    result = {
        "ok": True,
        "diagnosis": diagnosis,
        "before_points": before_points,
        "after_points": after_points,
        "delta_points": delta,
        "wait_ms": wait_ms,
        "probe": probe,
        "status": after,
        "hints": hints,
    }
    set_latest("capture", {"ts": utc_now_iso(), "status": after, "verify": result})
    return result


@router.get("/monitor/stream")
def monitor_stream() -> StreamingResponse:
    def gen():
        last_sent: str | None = None
        while True:
            snap = get_latest()
            if snap is not None:
                body = json.dumps({"kind": snap.kind, "payload": snap.payload}, ensure_ascii=False)
                if body != last_sent:
                    last_sent = body
                    yield f"event: snapshot\ndata: {body}\n\n"
            yield "event: tick\ndata: {}\n\n"
            time.sleep(1.0)

    return StreamingResponse(gen(), media_type="text/event-stream")


@router.post("/monitor/demo", response_model=DetectPcapResponse)
def monitor_demo(case_id: str = "attack_periodic_bursts", with_plot: bool = False) -> DetectPcapResponse:
    """
    Generate a demo detect snapshot from synthetic PCAPs and publish it to SSE.
    Useful for frontend realtime chart without uploading PCAP.
    """
    cases = build_synthetic_suite(out_dir="data/testcases")
    picked = next((c for c in cases if c.case_id == case_id), None)
    if picked is None:
        raise HTTPException(status_code=404, detail=f"Unknown case_id: {case_id}")

    points, total_packets, total_tcp_packets = read_pcap_tcp_points(picked.pcap_path)
    flow_key = infer_flow_key(points)
    trace = infer_attack_trace(points)
    raw_windows = compute_features(points, window_size=settings.window_size, step=settings.window_step)
    windows = normalize_feature_windows(raw_windows)
    det_results, alarm, alarm_at = detect_windows(windows)
    plot_path = save_detection_plot(det_results, out_dir="data/plots") if with_plot else None

    resp = DetectPcapResponse(
        flow_key=flow_key,
        verdict="疑似LDoS攻击" if alarm else "正常流量",
        attack_trace=trace,
        total_packets=total_packets,
        total_tcp_packets=total_tcp_packets,
        windows=[
            DetectionWindowResult(
                window=FeatureWindowSchema(
                    index=r.window.index,
                    start_ts=r.window.start_ts,
                    end_ts=r.window.end_ts,
                    utr=r.window.utr,
                    iat_var=r.window.iat_var,
                    len_cv=r.window.len_cv,
                ),
                score=r.score,
                is_attack=r.is_attack,
            )
            for r in det_results
        ],
        alarm=alarm,
        alarm_at_window=alarm_at,
        plot_path=plot_path,
    )
    set_latest("detect_pcap", {"ts": utc_now_iso(), "response": resp.model_dump()})
    return resp


@router.post("/alarms/snapshot")
def alarms_snapshot(payload: dict[str, Any]) -> dict[str, Any]:
    """
    Save an alarm snapshot from frontend:
      {
        ts: ISO string,
        flow_key, alarm, alarm_at_window,
        params: { ... },
        live: { DetectPcapResponse-like object },
        screenshot_data_url: "data:image/png;base64,..."
      }
    """
    if not payload.get("alarm"):
        raise HTTPException(status_code=400, detail="payload.alarm must be true to save snapshot")
    saved = _save_alarm_snapshot(payload)
    set_latest("alarm", {"ts": utc_now_iso(), "saved": saved})
    _emit_es("alarm", {"saved": saved, "alarm_payload": payload})
    return saved


@router.get("/alarms/list")
def alarms_list(limit: int = 50) -> dict[str, Any]:
    """
    List latest saved alarms from jsonl.
    """
    path = "data/logs/alarms.jsonl"
    if not os.path.exists(path):
        return {"alarms": []}
    alarms: list[dict[str, Any]] = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                alarms.append(json.loads(line))
            except Exception:
                continue
    alarms = alarms[-max(1, min(200, limit)) :]
    alarms.reverse()
    return {"alarms": alarms}

