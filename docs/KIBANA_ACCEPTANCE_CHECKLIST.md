# Kibana / Elasticsearch 五分钟验收清单

按顺序执行；全部打勾即表示「写入 ES + Kibana 可看」闭环可用。

## 前置（约 2 分钟）

- [ ] ES + Kibana 已启动（推荐：`scripts/kibana_stack.sh start`）
- [ ] 浏览器可打开 Kibana：`http://127.0.0.1:5601`（或你的主机 IP + 端口）

## 后端（约 1 分钟）

- [ ] `ldosdetection-backend/.env` 中 `ES_ENABLED=true`，且 `ES_URL` / `ES_USERNAME` / `ES_PASSWORD` 与集群一致
- [ ] 重启后端后，日志中出现 **「Elasticsearch 已连通」** 或根据提示修正连接（启动自检见 `app/main.py`）
- [ ] 调用：

```bash
curl -s http://127.0.0.1:8034/integrations/es/status | jq .
```

期望：`ok: true`，且响应中含 `hints`、`next_steps`

## 写入验证（约 1 分钟）

- [ ] 发送测试事件：

```bash
curl -s -X POST http://127.0.0.1:8034/integrations/es/test | jq .
```

期望：`response` 非 `disabled`，且无报错详情

- [ ] （可选）触发业务写入：上传 PCAP `/detect/pcap` 或 `/eval/run`

- [ ] 确认索引存在（把 `9200` 换成你的 ES 端口）：

```bash
curl -s "http://127.0.0.1:9200/_cat/indices/ldos-*?v"
```

## Kibana（约 1 分钟）

- [ ] 导入仪表盘模板：

```bash
cd /path/to/LDoS-Detection-System
KIBANA_URL=http://127.0.0.1:5601 KIBANA_USER=elastic KIBANA_PASSWORD=changeme scripts/kibana_import_dashboard.sh
```

- [ ] Kibana → **Dashboards** → 打开 **「LDoS Overview」**
- [ ] 右上角时间范围选 **Last 15 minutes**（或包含你测试时间的区间）
- [ ] 能看到 **告警趋势** 或 **评测指标** 图中有数据（先有 `integration_test` / `eval` / `alarm` 等事件更易看到）

## 失败时优先核对

| 现象 | 处理 |
|------|------|
| `/integrations/es/status` 中 `ok: false` | 查 ES 是否监听、`ES_URL`、账号密码、`docs/KIBANA_SETUP.md` 第 8 节 |
| 索引为空 | 确认 `ES_ENABLED=true` 且已调用 `/integrations/es/test` 或业务接口 |
| Dashboard 无数据 | 调整时间范围；确认 Data View / 索引前缀为 `ldos-*` |

更完整的安装与配置说明见：`docs/KIBANA_SETUP.md`。
