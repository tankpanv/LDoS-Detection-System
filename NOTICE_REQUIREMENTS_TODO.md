# LDoS 课题需求拆分与实现状态（基于 `notice.md`）

本文档将 `notice.md` 的研究内容拆分为可执行需求，并结合当前仓库实现情况标注：

- `已实现`：主流程可用
- `部分实现`：有骨架或替代实现，但未完全满足课题描述
- `待实现`：当前代码中尚无对应功能或验证闭环

---

## 1. 需求拆分（来自 `notice.md`）

### A. 流量采集端
1. 支持实时捕获（本地网卡）
2. 支持离线解析（PCAP）
3. 从 TCP 包提取到达时间、长度等字段
4. 过滤无效流

### B. 特征提取端
5. 单滑动窗口分片（窗口长度/步长可调）
6. 计算三类特征：UTR、TCP 包间隔方差、包长度变异系数
7. 特征标准化输出

### C. 攻击检测端
8. 加权投票多特征融合判定
9. 连续攻击窗口告警机制
10. 权重与阈值可调优

### D. 可视化端
11. Matplotlib 特征趋势图/攻击判定曲线
12. 实时监控面板（前端实时图表）
13. 告警记录（时间、数据、截图）
14. Kibana 仪表盘对接（课题原文提到）

### E. 性能验证与优化
15. 基于数据集和本地流量的测试用例体系
16. 输出准确率/检出率/误报率/平均检测时间
17. 通过窗口参数、阈值、权值优化指标

### F. 防御联动
18. 轻量防护脚本读取检测结果
19. Tkinter 告警提醒与快速阻断联动

---

## 2. 当前实现状态矩阵

| 编号 | 需求 | 状态 | 当前实现证据 | 备注 |
|---|---|---|---|---|
| 1 | 实时捕获（本地网卡） | 已实现 | `app/services/realtime_capture.py`, `app/main.py::_detect_live_loop`, `/monitor/capture/*` | 已支持 Scapy 抓包 -> 滑窗特征 -> `detect_live` 连续输出（受权限/网卡选择影响） |
| 2 | 离线解析（PCAP） | 已实现 | `ldosdetection-backend/app/services/pcap.py`, `POST /detect/pcap` | 支持 `.pcap/.pcapng` 上传解析 |
| 3 | TCP 字段提取 | 已实现 | `PacketPoint(ts,length,src,dst,sport,dport)` | 满足时间和长度提取需求 |
| 4 | 无效流过滤 | 部分实现 | `IP in pkt and TCP in pkt` 基础过滤 | 还未做“业务无效流规则”与黑白名单策略 |
| 5 | 单滑窗分片 | 已实现 | `ldosdetection-backend/app/features/extractor.py` | `window_size/window_step` 可配 |
| 6 | 三特征计算 | 已实现 | `compute_features()` | UTR/IAT Var/Len CV 已计算 |
| 7 | 特征标准化 | 已实现 | `normalize_feature_windows()` | min-max 标准化 |
| 8 | 加权投票判定 | 已实现 | `ldosdetection-backend/app/detection/weighted_vote.py` | 规则明确可运行 |
| 9 | 连续窗口告警 | 已实现 | `continuous_attack_windows` + `alarm_at` | 可配置 |
| 10 | 权重阈值调优 | 已实现 | `/tune/run`, `/config/override` | 支持自动调参与运行时覆盖 |
| 11 | Matplotlib 曲线 | 已实现 | `ldosdetection-backend/app/visualization/plots.py` | 输出到 `data/plots` |
| 12 | 前端实时图表 | 已实现 | `admin-frontend` + Chart.js | 检测特征图 + 网络实时图 |
| 13 | 告警时间/数据/截图 | 已实现 | `/alarms/snapshot`, `/alarms/list`, `data/alarms` | 告警历史可查 |
| 14 | Kibana 仪表盘 | 部分实现 | `app/storage/es_sink.py`, `app/main.py` 启动 ES 自检日志, `kibana/ldos_dashboard.ndjson`, `scripts/kibana_import_dashboard.sh`, `docs/KIBANA_SETUP.md`, `docs/KIBANA_ACCEPTANCE_CHECKLIST.md` | **工程侧已交付**；需在部署环境完成 ES/Kibana 与清单验收才有可视化闭环 |
| 15 | 数据集/本地流量测试体系 | 已实现 | `/test/run`, synthetic suite | 合成 PCAP 案例已覆盖多场景 |
| 16 | 评测指标输出 | 已实现 | `/eval/run`, `data/logs/eval_report.json` | Accuracy/Recall/FPR/Avg time + FP/FN 分析 |
| 17 | 参数优化闭环 | 已实现 | `/tune/run` + override + 评测重跑 | 具备可重复调参流程 |
| 18 | 防护脚本联动 | 已实现 | `scripts/defense_link.py`, `scripts/defense_link.sh` | 轮询 `/monitor/latest`；默认仅打印（dry-run）；`--execute --hook` 对接本机 iptables/脚本（默认不内置封禁以防误伤） |
| 19 | Tkinter 告警联动 | 已实现 | `scripts/tkinter_alarm_client.py`, `scripts/tkinter_alarm_client.sh` | 轮询检测告警上升沿弹窗；可展示最近告警截图 URL（`/alarms/list`） |

---

## 3. 关键差距（对照课题原文）

1. **Kibana 仪表盘：运维/环境侧收尾**  
   写入 ES、Dashboard ndjson、导入脚本与验收清单已在仓库内齐备；需在目标机部署 ES+Kibana 并按 `docs/KIBANA_ACCEPTANCE_CHECKLIST.md` 勾选验证。

2. **CICIDS2017：数据与标签侧收尾**  
   已支持目录扫描生成 manifest（`POST /eval/import/cicids`、`scripts/ldos_import_cicids.sh`）及一键评测（`scripts/ldos_cicids_eval_all.sh`）；仍需自备数据集路径，并按实际目录核对/修正标签推断规则后产出最终四项指标。

3. **无效流与业务过滤（增强项）**  
   需求矩阵第 4 条仍为部分实现（仅 TCP/IP 基础过滤）；若课题要求黑白名单、业务流剔除，需另行扩展规则。

---

## 4. TODO 清单（建议执行顺序）

## P0（优先）
- [x] **实时抓包检测主链路**
  - 目标：实现 Scapy sniff 实时输入，周期性生成 `detect_live`
  - 验收：无需上传 PCAP，`detect_live` 连续输出并可触发告警（已支持）
  - 已补充：`/monitor/capture/diagnose`、`/monitor/capture/probe`、`/monitor/capture/verify` + 前端“一键链路自检”

- [ ] **CICIDS2017 导入与实数评测验收**
  - 目标：在真实 CICIDS2017（或子集）路径上生成 manifest 并跑通 `/eval/run`，输出准确率/召回率/误报率/平均检测时间
  - 验收：四项指标写入响应与 `data/logs/eval_report.json`，必要时人工核对 manifest 标签
  - 当前进展：`POST /eval/import/cicids`、`scripts/ldos_import_cicids.sh`、**一键导入+评测** `scripts/ldos_cicids_eval_all.sh`

## P1（中优先）
- [ ] **Kibana 对接（工程已完成，待环境验收）**
  - 目标：将检测日志写入 ES，Kibana 形成实时仪表盘
  - 验收：在目标环境按 `docs/KIBANA_ACCEPTANCE_CHECKLIST.md` 全部打勾（含 Dashboard 有数据）
  - 当前进展：后端 ES sink + 启动自检日志 + `/integrations/es/status`（hints/next_steps）+ Dashboard 模板 `kibana/ldos_dashboard.ndjson` + `scripts/kibana_import_dashboard.sh`；安装说明见 `docs/KIBANA_SETUP.md`

- [x] **误报/漏报分析报告模板**
  - 目标：自动按 case 输出 FP/FN 明细和原因
  - 验收：`eval_report` 增加错误样本解释字段（`error_analysis.fp_cases/fn_cases`）

## P2（可选增强）
- [x] **防御联动脚本**
  - 目标：告警后触发本地脚本（如防火墙规则、限速）
  - 验收：支持 dry-run 与真实执行模式（默认不执行封禁；`--execute --hook` 对接自定义命令）
  - 实现：`scripts/defense_link.py` / `scripts/defense_link.sh`

- [x] **Tkinter 告警客户端**
  - 目标：实现课题描述中的桌面弹窗提醒
  - 验收：轮询后端告警上升沿并弹窗；可附带最近告警截图链接
  - 实现：`scripts/tkinter_alarm_client.py` / `scripts/tkinter_alarm_client.sh`（依赖图形环境与 `python3-tk`）

---

## 5. 当前结论

仓库内已实现 `notice.md` 描述的 **检测与可视化主链路**（含实时抓包侧）、**评测与误报漏报分析**、**Kibana/ES 工程对接与仪表盘模板**、**防御脚本与 Tkinter 告警客户端**。  
与课题表述完全对齐仍依赖 **环境侧两项收尾**：在真实机器上完成 **Kibana 验收清单**，以及在有 **CICIDS2017 数据路径** 的前提下完成 **实数评测**。可选增强为需求矩阵第 **4** 条的业务级无效流过滤。

---

## 6. 剩余待办对齐表（谁来做 / 做什么）

| 优先级 | 条目 | 类型 | 动作 |
|--------|------|------|------|
| P0 | CICIDS2017 实数评测 | 数据 + 一次命令 | 准备数据集目录 → `scripts/ldos_cicids_eval_all.sh --dataset <路径>` → 核对 `eval_report` 与标签是否合理 |
| P1 | Kibana 可视化闭环 | 运维 | 启动 ES/Kibana → 配置 `.env` → 执行 `docs/KIBANA_ACCEPTANCE_CHECKLIST.md` → 导入 `kibana/ldos_dashboard.ndjson` |
| P3 | 无效流/策略过滤 | 研发增强 | 扩展 `pcap`/实时抓包过滤规则或 manifest 侧剔除策略（对应矩阵第 4 条） |
