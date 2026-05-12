# Kibana 对接：完整安装、启动、配置、使用

本文档用于把本项目检测日志接入 Elasticsearch + Kibana，实现课题中的仪表盘能力。

**快速验收**：按顺序完成 `docs/KIBANA_ACCEPTANCE_CHECKLIST.md`（约 5 分钟）。

## 1) 方案说明

- 后端已支持可选 ES 写入（开关：`ES_ENABLED`）
- 写入事件类型：`detect_pcap`、`alarm`、`eval`、`test_suite`、`tune`、`eval_import`
- 索引命名规则：`<ES_INDEX_PREFIX>-<event_type>-YYYY.MM.DD`
  - 示例：`ldos-detect_pcap-2026.05.01`

---

## 2) 一键启动（推荐，Docker）

前提：已安装 Docker。

### 2.1 启动 ES + Kibana

```bash
cd /home/ubuntu/go/src/github.com/LDoS-Detection-System
chmod +x scripts/kibana_stack.sh
ES_PASSWORD=changeme scripts/kibana_stack.sh start
```

默认地址：

- Elasticsearch: [http://127.0.0.1:9200](http://127.0.0.1:9200)
- Kibana: [http://127.0.0.1:5601](http://127.0.0.1:5601)

### 2.2 查看状态/日志

```bash
scripts/kibana_stack.sh status
scripts/kibana_stack.sh logs
```

### 2.3 停止

```bash
scripts/kibana_stack.sh stop
```

---

## 3) 后端配置 ES 输出

编辑 `ldosdetection-backend/.env`：

```env
ES_ENABLED=true
ES_URL=http://127.0.0.1:9200
ES_INDEX_PREFIX=ldos
ES_USERNAME=elastic
ES_PASSWORD=changeme
ES_VERIFY_TLS=true
ES_TIMEOUT_SEC=3
```

重启后端：

```bash
cd /home/ubuntu/go/src/github.com/LDoS-Detection-System
bash scripts/ldos_services.sh restart backend
```

---

## 4) 连通性验证

### 4.1 查看 ES 健康

```bash
curl -s http://127.0.0.1:8034/integrations/es/status | jq .
```

期望：`"ok": true`

### 4.2 发送测试事件

```bash
curl -s -X POST http://127.0.0.1:8034/integrations/es/test | jq .
```

### 4.3 触发真实业务日志

任选其一：

- 上传 PCAP 调用 `/detect/pcap`
- 运行 `/eval/run`
- 触发告警并调用 `/alarms/snapshot`

然后在 ES 查看索引：

```bash
curl -s "http://127.0.0.1:9200/_cat/indices/ldos-*?v"
```

---

## 5) Kibana 配置（首次）

1. 打开 [http://127.0.0.1:5601](http://127.0.0.1:5601)
2. 用 `elastic / changeme` 登录（若你用的是文档默认密码）
3. 进入 **Stack Management -> Data Views**
4. 新建 Data View：
   - Name: `ldos-*`
   - Index pattern: `ldos-*`
   - Timestamp field: `@timestamp`
5. 保存

---

## 6) Kibana 使用建议（按课题指标）

## 6.0 一键导入 Dashboard 模板（ndjson）

仓库已提供模板：`kibana/ldos_dashboard.ndjson`

导入脚本：

```bash
cd /home/ubuntu/go/src/github.com/LDoS-Detection-System
chmod +x scripts/kibana_import_dashboard.sh
KIBANA_URL=http://127.0.0.1:5601 KIBANA_USER=elastic KIBANA_PASSWORD=changeme scripts/kibana_import_dashboard.sh
```

导入后在 Kibana 打开：

- **Dashboards -> LDoS Overview**

模板包含：

- `ldos-*` Data View（`@timestamp`）
- `LDoS Alarm Trend`（告警趋势）
- `LDoS Eval Metrics`（accuracy/recall/fpr 趋势）

## 6.1 Discover 快速排查

- Data view 选 `ldos-*`
- 常用过滤：
  - `event_type : "detect_pcap"`
  - `event_type : "alarm"`
  - `event_type : "eval"`
- 常用字段展开：
  - `payload.flow_key`
  - `payload.alarm`
  - `payload.metrics.accuracy`
  - `payload.metrics.recall`
  - `payload.metrics.false_positive_rate`

## 6.2 Dashboard 图表建议

建议建立以下可视化：

1. **告警趋势**  
   - 条件：`event_type:alarm`
   - 指标：Count
   - X 轴：`@timestamp`（date histogram）

2. **检测请求量**  
   - 条件：`event_type:detect_pcap`
   - 指标：Count
   - X 轴：`@timestamp`

3. **评测指标时间序列**  
   - 条件：`event_type:eval`
   - 指标：
     - avg(`payload.metrics.accuracy`)
     - avg(`payload.metrics.recall`)
     - avg(`payload.metrics.false_positive_rate`)
   - X 轴：`@timestamp`

4. **误报漏报总览**  
   - 条件：`event_type:eval`
   - 指标：
     - avg(`payload.metrics.fp`)
     - avg(`payload.metrics.fn`)

---

## 7) 非 Docker 安装（Ubuntu APT，8.x）

如需本机服务安装，可按 Elastic 官方仓库流程：

```bash
sudo apt-get update
sudo apt-get install -y apt-transport-https gnupg
wget -qO - https://artifacts.elastic.co/GPG-KEY-elasticsearch | sudo gpg --dearmor -o /usr/share/keyrings/elastic-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/elastic-keyring.gpg] https://artifacts.elastic.co/packages/8.x/apt stable main" | sudo tee /etc/apt/sources.list.d/elastic-8.x.list
sudo apt-get update
sudo apt-get install -y elasticsearch kibana
```

启动：

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now elasticsearch
sudo systemctl enable --now kibana
```

查看状态：

```bash
systemctl status elasticsearch --no-pager
systemctl status kibana --no-pager
```

> 说明：8.x 默认启用安全特性。若采用 systemd 安装，请以实际生成的密码/令牌为准，并同步填写后端 `.env` 的 `ES_USERNAME/ES_PASSWORD`。

---

## 8) 常见问题

- **`/integrations/es/status` 返回 `ES_ENABLED=false`**  
  未开启 ES 输出，检查 `.env`。

- **返回认证失败 401**  
  用户名或密码不匹配，检查 `ES_USERNAME/ES_PASSWORD`。

- **Kibana 看不到数据**  
  先确认 `_cat/indices/ldos-*` 有结果；再检查 Data View 是否用 `@timestamp`。

- **HTTPS 证书报错**  
  自签名环境可临时设 `ES_VERIFY_TLS=false`（仅开发环境）。

