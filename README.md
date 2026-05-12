## LDoS Detection System

### Overview
- **Backend**: `ldosdetection-backend/` (FastAPI, port **8034**)  
- **Admin frontend**: `admin-frontend/` (Vite + shadcn/ui, port **3034**)

The backend implements the minimal end-to-end pipeline described in `notice.md`:
PCAP parse (Scapy) → single sliding window features (UTR/IAT variance/length CV) → weighted-vote detection + continuous-window alarm → Matplotlib plots + JSONL logs.

### Backend (FastAPI) quick start

```bash
cd ldosdetection-backend
cp .env.example .env
python3.10 -m venv .venv
./run.sh
```

Healthcheck:

```bash
curl -s http://localhost:8034/health | jq .
```

Detect PCAP:

```bash
curl -s -F "file=@/path/to/sample.pcap" http://localhost:8034/detect/pcap | jq .
```

Outputs:
- `ldosdetection-backend/data/logs/detections.jsonl`
- `ldosdetection-backend/data/plots/*.png`

### Kibana / Elasticsearch integration

The backend supports optional ES event sink for Kibana dashboards.

- Full setup guide: `docs/KIBANA_SETUP.md`
- 5-minute acceptance checklist: `docs/KIBANA_ACCEPTANCE_CHECKLIST.md`
- Health check endpoint: `GET /integrations/es/status` (includes `hints` and `next_steps` when ES is enabled)
- Test event endpoint: `POST /integrations/es/test`

### Defense hook & desktop alarm (课题防御联动)

- **轮询检测结果并联动自定义命令**（默认仅打印，相当于 dry-run）：
  - `scripts/defense_link.sh --api http://127.0.0.1:8034 --once`
  - 真实执行示例：`scripts/defense_link.sh --execute --hook 'echo "$LDOS_ALARM_JSON" >> /tmp/ldos-alarm.log'`
- **Tkinter 桌面弹窗**（需图形界面与 `python3-tk`）：
  - `scripts/tkinter_alarm_client.sh --api http://127.0.0.1:8034`

### CICIDS2017：导入 manifest 并跑评测（一键）

```bash
scripts/ldos_cicids_eval_all.sh --dataset /abs/path/to/your/CICIDS2017/pcaps-root
```

详见仓库内 `NOTICE_REQUIREMENTS_TODO.md` 中的剩余环境侧待办。

