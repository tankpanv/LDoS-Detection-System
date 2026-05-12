import { useEffect, useMemo, useState, useRef } from "react"
import { BookOpen } from "lucide-react"
import { BrowserRouter, Link, Route, Routes } from "react-router-dom"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { LiveChart } from "@/components/LiveChart"
import { NetworkRealtimeChart, type NetPoint } from "@/components/NetworkRealtimeChart"
import MetricsDocsPage from "@/pages/MetricsDocsPage"

type AttackTrace = {
  src_ip: string
  src_port: number
  dst_ip: string
  dst_port: number
  packets: number
  confidence: number
}

type TestSuiteCaseResult = {
  case_id: string
  title: string
  description: string
  expected_alarm?: boolean | null
  alarm: boolean
  alarm_at_window?: number | null
  windows_count: number
  plot_path?: string | null
  pass_expected?: boolean | null
  flow_key?: string | null
  attack_trace?: AttackTrace | null
  verdict?: string | null
  explain?: {
    attack_windows_count?: number
    attack_windows?: Array<{ index: number; score: number; reasons: string[] }>
  } | null
}

type TestSuiteResponse = {
  total: number
  passed: number
  failed: number
  skipped: number
  results: TestSuiteCaseResult[]
}

type TuneBest = {
  score: number
  env: Record<string, number>
  summary: { total: number; passed: number; failed: number; skipped: number }
}

type TuneResponse = {
  best?: TuneBest | null
}

type EvalItemResult = {
  pcap_path: string
  label: string
  predicted_alarm: boolean
  alarm_at_window?: number | null
  windows_count: number
  flow_key?: string | null
  detection_ms: number
  plot_path?: string | null
  title?: string
  description?: string
}

type EvalMetrics = {
  total: number
  tp: number
  tn: number
  fp: number
  fn: number
  accuracy: number
  recall: number
  false_positive_rate: number
  avg_detection_ms: number
}

type EvalResponse = {
  manifest_path: string
  metrics: EvalMetrics
  results: EvalItemResult[]
  error_analysis?: {
    fp_count: number
    fn_count: number
    fp_cases: Array<{
      pcap_path: string
      title?: string
      flow_key?: string
      alarm_at_window?: number | null
      reason?: string
      attack_windows_count?: number
      attack_windows?: Array<{ index: number; score: number; reasons: string[] }>
    }>
    fn_cases: Array<{
      pcap_path: string
      title?: string
      flow_key?: string
      reason?: string
      top_windows?: Array<{ index: number; score: number; reasons: string[] }>
    }>
  }
}

type DetectPcapResponse = {
  flow_key?: string | null
  verdict?: string
  attack_trace?: AttackTrace | null
  total_packets: number
  total_tcp_packets: number
  alarm: boolean
  alarm_at_window?: number | null
  plot_path?: string | null
  windows: Array<{
    window: {
      index: number
      start_ts: number
      end_ts: number
      utr: number
      iat_var: number
      len_cv: number
    }
    score: number
    is_attack: boolean
  }>
  source?: string
  capture_status?: {
    running?: boolean
    source?: string
    message?: string
    points?: number
    started_at?: number | null
    last_packet_ts?: number | null
  }
}

type CaptureStatus = {
  running?: boolean
  source?: string
  message?: string
  iface?: string
  bpf_filter?: string
  points?: number
  started_at?: number | null
  last_packet_ts?: number | null
}

type CaptureDiagnose = {
  system?: {
    platform?: string
    python?: string
    uid?: number
    is_root?: boolean
    proc_status_caps?: Record<string, string>
  }
  capture_status?: CaptureStatus
  interfaces?: string[]
  hints?: string[]
  suggested_commands?: string[]
}

type CaptureVerify = {
  diagnosis: "ok" | "no_packets_captured" | string
  before_points: number
  after_points: number
  delta_points: number
  wait_ms: number
  hints?: string[]
}

function formatAttackTraceLine(trace: AttackTrace | null | undefined, alarm?: boolean) {
  if (!trace) return "暂无（当前缓冲内无足够 TCP 包或未解析到五元组）"
  const role = alarm ? "攻击溯源（主导流）" : "主导流（溯源参考）"
  return `${role}：${trace.src_ip}:${trace.src_port} → ${trace.dst_ip}:${trace.dst_port}（packets=${trace.packets}，占比=${(trace.confidence * 100).toFixed(1)}%）`
}

function Dashboard() {
  const [file, setFile] = useState<File | null>(null)
  const [limitPackets, setLimitPackets] = useState<string>("")
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<DetectPcapResponse | null>(null)
  const [suite, setSuite] = useState<TestSuiteResponse | null>(null)
  const [suiteRunning, setSuiteRunning] = useState(false)
  const [evalReport, setEvalReport] = useState<EvalResponse | null>(null)
  const [evalRunning, setEvalRunning] = useState(false)
  const [tuneRunning, setTuneRunning] = useState(false)
  const [tune, setTune] = useState<TuneResponse | null>(null)
  const [params, setParams] = useState<Record<string, number> | null>(null)
  const [overrideActive, setOverrideActive] = useState(false)
  const [live, setLive] = useState<DetectPcapResponse | null>(null)
  const [sseStatus, setSseStatus] = useState<"connected" | "disconnected">("disconnected")
  const [alarmHistory, setAlarmHistory] = useState<Array<{ ts: string; meta?: string; image?: string }>>([])
  const [liveUpdatedAt, setLiveUpdatedAt] = useState<string | null>(null)
  const [telemetryPoints, setTelemetryPoints] = useState<NetPoint[]>([])
  const [captureStatus, setCaptureStatus] = useState<CaptureStatus | null>(null)
  const [ifaces, setIfaces] = useState<string[]>([])
  const [selectedIface, setSelectedIface] = useState<string>("")
  const [captureDiagnose, setCaptureDiagnose] = useState<CaptureDiagnose | null>(null)
  const [probeResult, setProbeResult] = useState<{ success: number; attempts: Array<{ host: string; port: number; ok: boolean; error?: string }> } | null>(null)
  const [verifyResult, setVerifyResult] = useState<CaptureVerify | null>(null)
  const [plotPreviewOpen, setPlotPreviewOpen] = useState(false)

  const chartRef = useRef<any>(null)
  const lastAlarmRef = useRef<boolean>(false)

  const apiBase =
    import.meta.env.VITE_API_BASE ??
    `http://${window.location.hostname}:8034`

  const plotUrl = useMemo(() => {
    if (!result?.plot_path) return null
    if (result.plot_path.startsWith("http")) return result.plot_path
    return `${apiBase}${result.plot_path}`
  }, [apiBase, result?.plot_path])

  useEffect(() => {
    ;(async () => {
      try {
        const resp = await fetch(`${apiBase}/config/params`)
        if (resp.ok) {
          const d = (await resp.json()) as { params: Record<string, number>; override: any }
          setParams(d.params)
          setOverrideActive(Boolean(d.override))
        }
      } catch {
        // ignore
      }
    })()

    ;(async () => {
      try {
        const r = await fetch(`${apiBase}/alarms/list`)
        if (r.ok) {
          const d = (await r.json()) as { alarms: Array<{ ts: string; meta?: string; image?: string }> }
          setAlarmHistory(d.alarms)
        }
      } catch {
        // ignore
      }
    })()

    ;(async () => {
      try {
        const [ifaceResp, statusResp] = await Promise.all([
          fetch(`${apiBase}/monitor/capture/interfaces`),
          fetch(`${apiBase}/monitor/capture/status`),
        ])
        if (ifaceResp.ok) {
          const d = (await ifaceResp.json()) as { interfaces: string[] }
          setIfaces(d.interfaces || [])
          if (!selectedIface && (d.interfaces || []).length > 0) {
            const nonLo = (d.interfaces || []).find((x) => x !== "lo")
            setSelectedIface(nonLo ?? d.interfaces[0])
          }
        }
        if (statusResp.ok) {
          const d = (await statusResp.json()) as { status: CaptureStatus }
          setCaptureStatus(d.status)
        }
      } catch {
        // ignore
      }
    })()

    const url = `${apiBase}/monitor/stream`
    const es = new EventSource(url)
    setSseStatus("connected")
    es.addEventListener("snapshot", (evt) => {
      try {
        const msg = JSON.parse((evt as MessageEvent).data) as { kind: string; payload: any }
        if (msg.kind === "detect_pcap") {
          const resp = msg.payload?.response as DetectPcapResponse | undefined
          if (resp) {
            setLive(resp)
            setLiveUpdatedAt(new Date().toISOString())
          }
        }
        if (msg.kind === "detect_live") {
          const resp = msg.payload?.response as DetectPcapResponse | undefined
          if (resp) {
            setLive(resp)
            setLiveUpdatedAt(new Date().toISOString())
            if (resp.capture_status) setCaptureStatus(resp.capture_status)
          }
        }
        if (msg.kind === "telemetry") {
          const series = msg.payload?.telemetry?.series as NetPoint[] | undefined
          if (series) setTelemetryPoints(series)
        }
        if (msg.kind === "test_suite") {
          const resp = msg.payload?.response as TestSuiteResponse | undefined
          if (resp) setSuite(resp)
        }
        if (msg.kind === "tune") {
          const best = msg.payload?.best as TuneBest | undefined
          if (best) setTune({ best })
        }
        if (msg.kind === "config") {
          const ov = msg.payload?.override
          setOverrideActive(Boolean(ov))
        }
        if (msg.kind === "eval") {
          const rep = msg.payload?.report as EvalResponse | undefined
          if (rep) setEvalReport(rep)
        }
        if (msg.kind === "alarm") {
          // refresh history on saved alarm
          fetch(`${apiBase}/alarms/list`)
            .then((r) => (r.ok ? r.json() : null))
            .then((d) => d && setAlarmHistory(d.alarms || []))
            .catch(() => {})
        }
        if (msg.kind === "capture") {
          const status = msg.payload?.status as CaptureStatus | undefined
          if (status) setCaptureStatus(status)
        }
      } catch {
        // ignore
      }
    })
    es.addEventListener("tick", () => {
      // If user refreshes mid-run, SSE may not resend last snapshot.
      // Poll latest snapshot lightly on tick to keep UI populated.
      fetch(`${apiBase}/monitor/latest`)
        .then((r) => (r.ok ? r.json() : null))
        .then((d) => {
          const latest = d?.latest
          if (latest?.kind === "detect_pcap" && latest?.payload?.response) {
            setLive(latest.payload.response as DetectPcapResponse)
          }
          if (latest?.kind === "detect_live" && latest?.payload?.response) {
            setLive(latest.payload.response as DetectPcapResponse)
          }
          if (latest?.kind === "test_suite" && latest?.payload?.response) {
            setSuite(latest.payload.response as TestSuiteResponse)
          }
          const liveByKind = d?.kinds?.detect_live?.response as DetectPcapResponse | undefined
          if (liveByKind) setLive(liveByKind)
          const series = d?.telemetry?.telemetry?.series as NetPoint[] | undefined
          if (series) setTelemetryPoints(series)
          const cap = d?.kinds?.capture?.status as CaptureStatus | undefined
          if (cap) setCaptureStatus(cap)
        })
        .catch(() => {})
    })
    es.onerror = () => setSseStatus("disconnected")
    return () => es.close()
  }, [apiBase])

  useEffect(() => {
    if (!live) return
    const prev = lastAlarmRef.current
    const now = Boolean(live.alarm)
    lastAlarmRef.current = now
    if (!prev && now) {
      // alarm rising edge -> snapshot
      try {
        const chart = chartRef.current
        const dataUrl: string | undefined = chart?.toBase64Image?.()
        fetch(`${apiBase}/config/params`)
          .then((r) => (r.ok ? r.json() : null))
          .then((cfg) => {
            const payload = {
              ts: new Date().toISOString(),
              alarm: true,
              flow_key: live.flow_key,
              alarm_at_window: live.alarm_at_window,
              params: cfg?.params ?? null,
              live,
              screenshot_data_url: dataUrl ?? null,
            }
            return fetch(`${apiBase}/alarms/snapshot`, {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify(payload),
            })
          })
          .catch(() => {})
      } catch {
        // ignore
      }
    }
  }, [apiBase, live])

  async function onSubmit() {
    setError(null)
    setResult(null)
    setSuite(null)
    if (!file) {
      setError("请选择一个 .pcap / .pcapng 文件")
      return
    }

    const form = new FormData()
    form.append("file", file)

    const url = new URL(`${apiBase}/detect/pcap`)
    const trimmed = limitPackets.trim()
    if (trimmed) url.searchParams.set("limit_packets", trimmed)

    setLoading(true)
    try {
      const resp = await fetch(url.toString(), { method: "POST", body: form })
      if (!resp.ok) {
        const text = await resp.text()
        throw new Error(text || `HTTP ${resp.status}`)
      }
      const data = (await resp.json()) as DetectPcapResponse
      setResult(data)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setLoading(false)
    }
  }

  async function onRunSuite() {
    setError(null)
    setSuite(null)
    setEvalReport(null)
    setSuiteRunning(true)
    try {
      const resp = await fetch(`${apiBase}/test/run`, { method: "POST" })
      if (!resp.ok) {
        const text = await resp.text()
        throw new Error(text || `HTTP ${resp.status}`)
      }
      const data = (await resp.json()) as TestSuiteResponse
      setSuite(data)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setSuiteRunning(false)
    }
  }

  async function onRunEval() {
    setError(null)
    setEvalReport(null)
    setEvalRunning(true)
    try {
      const resp = await fetch(`${apiBase}/eval/run`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" })
      if (!resp.ok) {
        const text = await resp.text()
        throw new Error(text || `HTTP ${resp.status}`)
      }
      const data = (await resp.json()) as EvalResponse
      setEvalReport(data)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setEvalRunning(false)
    }
  }

  async function onTune() {
    setError(null)
    setTune(null)
    setTuneRunning(true)
    try {
      const resp = await fetch(`${apiBase}/tune/run`, { method: "POST" })
      if (!resp.ok) {
        const text = await resp.text()
        throw new Error(text || `HTTP ${resp.status}`)
      }
      const data = (await resp.json()) as TuneResponse
      setTune(data)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setTuneRunning(false)
    }
  }

  async function applyOverride(env: Record<string, number> | null) {
    const resp = await fetch(`${apiBase}/config/override`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ override: env }),
    })
    if (!resp.ok) throw new Error(await resp.text())
    const d = (await resp.json()) as { override: Record<string, number> | null }
    setOverrideActive(Boolean(d.override))
    // refresh params
    const p = await fetch(`${apiBase}/config/params`)
    if (p.ok) {
      const pd = (await p.json()) as { params: Record<string, number>; override: any }
      setParams(pd.params)
      setOverrideActive(Boolean(pd.override))
    }
  }

  async function onDemoLive() {
    setError(null)
    try {
      const resp = await fetch(`${apiBase}/monitor/demo?case_id=mixed_normal_then_attack&with_plot=false`, { method: "POST" })
      if (!resp.ok) throw new Error(await resp.text())
      const data = (await resp.json()) as DetectPcapResponse
      setLive(data)
      setLiveUpdatedAt(new Date().toISOString())
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    }
  }

  async function onRestartCapture() {
    setError(null)
    try {
      const resp = await fetch(`${apiBase}/monitor/capture/restart`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ iface: selectedIface, bpf_filter: "tcp" }),
      })
      if (!resp.ok) throw new Error(await resp.text())
      const d = (await resp.json()) as { status: CaptureStatus }
      setCaptureStatus(d.status)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    }
  }

  async function onStopCapture() {
    setError(null)
    try {
      const resp = await fetch(`${apiBase}/monitor/capture/stop`, { method: "POST" })
      if (!resp.ok) throw new Error(await resp.text())
      const d = (await resp.json()) as { status: CaptureStatus }
      setCaptureStatus(d.status)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    }
  }

  async function onDiagnoseCapture() {
    setError(null)
    try {
      const resp = await fetch(`${apiBase}/monitor/capture/diagnose`)
      if (!resp.ok) throw new Error(await resp.text())
      const d = (await resp.json()) as CaptureDiagnose
      setCaptureDiagnose(d)
      if (d.capture_status) setCaptureStatus(d.capture_status)
      if (d.interfaces) setIfaces(d.interfaces)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    }
  }

  async function onProbeCapture() {
    setError(null)
    try {
      const resp = await fetch(`${apiBase}/monitor/capture/probe`, { method: "POST" })
      if (!resp.ok) throw new Error(await resp.text())
      const d = (await resp.json()) as {
        success: number
        attempts: Array<{ host: string; port: number; ok: boolean; error?: string }>
        status?: CaptureStatus
      }
      setProbeResult({ success: d.success, attempts: d.attempts })
      if (d.status) setCaptureStatus(d.status)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    }
  }

  async function onAutoSelectCapture() {
    setError(null)
    try {
      const resp = await fetch(`${apiBase}/monitor/capture/autoselect`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ bpf_filter: "tcp", exclude: ["lo"] }),
      })
      if (!resp.ok) throw new Error(await resp.text())
      const d = (await resp.json()) as { selected_iface?: string; status?: CaptureStatus }
      if (d.selected_iface) setSelectedIface(d.selected_iface)
      if (d.status) setCaptureStatus(d.status)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    }
  }

  async function onVerifyCapture() {
    setError(null)
    try {
      const resp = await fetch(`${apiBase}/monitor/capture/verify`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ iface: selectedIface, bpf_filter: "tcp", wait_ms: 2000 }),
      })
      if (!resp.ok) throw new Error(await resp.text())
      const d = (await resp.json()) as CaptureVerify & { status?: CaptureStatus }
      setVerifyResult({
        diagnosis: d.diagnosis,
        before_points: d.before_points,
        after_points: d.after_points,
        delta_points: d.delta_points,
        wait_ms: d.wait_ms,
        hints: d.hints,
      })
      if (d.status) setCaptureStatus(d.status)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    }
  }

  return (
    <div className="min-h-screen bg-background text-foreground">
      <div className="mx-auto max-w-6xl p-6 space-y-6">
        <header className="space-y-1">
          <div className="flex items-center justify-between gap-4">
            <h1 className="text-2xl font-semibold tracking-tight">LDoS 检测管理台</h1>
            <div className="flex items-center gap-2">
              <Button variant="outline" size="sm" asChild>
                <Link to="/metrics-docs" className="inline-flex items-center gap-1.5">
                  <BookOpen className="size-4" aria-hidden />
                  指标说明
                </Link>
              </Button>
              <Badge variant="secondary">Admin</Badge>
            </div>
          </div>
          <p className="text-sm text-muted-foreground">
            后端接口：<code className="rounded bg-muted px-1 py-0.5">{apiBase}</code>
          </p>
        </header>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center justify-between gap-4">
              <span>PCAP 检测</span>
              <Badge variant={sseStatus === "connected" ? "secondary" : "destructive"}>SSE: {sseStatus}</Badge>
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex flex-wrap items-center gap-3">
              <Button onClick={onSubmit} disabled={loading}>
                {loading ? "检测中…" : "开始检测"}
              </Button>
              <Button variant="secondary" onClick={onRunSuite} disabled={suiteRunning}>
                {suiteRunning ? "测试用例运行中…" : "一键运行测试用例"}
              </Button>
              <Button variant="secondary" onClick={onRunEval} disabled={evalRunning}>
                {evalRunning ? "评测中…" : "一键运行评测"}
              </Button>
              <Button variant="secondary" onClick={onTune} disabled={tuneRunning}>
                {tuneRunning ? "参数推荐计算中…" : "参数设置（智能推荐）"}
              </Button>
              {tune?.best?.env ? (
                <Button
                  variant="secondary"
                  onClick={() => applyOverride(tune.best!.env)}
                  disabled={tuneRunning}
                >
                  应用推荐参数
                </Button>
              ) : null}
              {overrideActive ? (
                <Button variant="outline" onClick={() => applyOverride(null)} disabled={tuneRunning}>
                  清除覆盖
                </Button>
              ) : null}
              {file ? (
                <span className="text-sm text-muted-foreground">
                  已选择：<span className="font-medium text-foreground">{file.name}</span>
                </span>
              ) : null}
            </div>

            <div className="grid gap-4 md:grid-cols-3">
              <div className="space-y-2 md:col-span-2">
                <Label htmlFor="pcap">PCAP 文件</Label>
                <Input
                  id="pcap"
                  type="file"
                  accept=".pcap,.pcapng"
                  onChange={(e) => setFile(e.target.files?.[0] ?? null)}
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="limit">Limit packets（可选）</Label>
                <Input
                  id="limit"
                  inputMode="numeric"
                  placeholder="例如 5000"
                  value={limitPackets}
                  onChange={(e) => setLimitPackets(e.target.value)}
                />
              </div>
            </div>

            {error ? (
              <Alert variant="destructive">
                <AlertTitle>请求失败</AlertTitle>
                <AlertDescription className="break-all">{error}</AlertDescription>
              </Alert>
            ) : null}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center justify-between gap-4">
              <span>实时监控（检测状态与特征曲线）</span>
              {live?.alarm ? <Badge variant="destructive">ALARM</Badge> : <Badge variant="secondary">OK</Badge>}
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <LiveChart
              ref={chartRef}
              title="UTR / IAT Var / Len CV / Score（0~1），红点=attack window"
              points={
                live?.windows?.map((w) => ({
                  index: w.window.index,
                  utr: w.window.utr,
                  iat_var: w.window.iat_var,
                  len_cv: w.window.len_cv,
                  score: w.score,
                  is_attack: w.is_attack,
                })) ?? []
              }
            />
            <div className="text-xs text-muted-foreground">
              points={live?.windows?.length ?? 0} {liveUpdatedAt ? `updated_at=${liveUpdatedAt}` : ""}
              {live?.source ? ` source=${live.source}` : ""}
              {live?.capture_status ? ` capture=${live.capture_status.running ? "running" : "not-running"}(${live.capture_status.message ?? ""})` : ""}
            </div>
            {live ? (
              <div className="rounded-md border bg-muted/30 p-3 text-sm">
                <div className="font-medium text-foreground">
                  {live.verdict ?? (live.alarm ? "疑似LDoS攻击" : "正常流量")}
                  {live.flow_key ? (
                    <span className="ml-2 text-xs font-normal text-muted-foreground">Flow: {live.flow_key}</span>
                  ) : null}
                </div>
                <div className="mt-1 text-xs text-muted-foreground">{formatAttackTraceLine(live.attack_trace, live.alarm)}</div>
              </div>
            ) : null}
            {!live ? (
              <div className="text-sm text-muted-foreground">
                还没有收到监控数据。你可以先执行一次 “开始检测”（上传 PCAP），或点击下面按钮生成演示数据。
                <div className="mt-3">
                  <Button variant="secondary" onClick={onDemoLive}>
                    生成演示监控快照
                  </Button>
                </div>
              </div>
            ) : (
              <div className="text-sm text-muted-foreground">
                - <span className="font-medium text-foreground">红点</span>：该窗口被判定为攻击窗口（加权投票得分≥0.5）<br />
                - <span className="font-medium text-foreground">ALARM</span>：连续攻击窗口数达到阈值（`CONTINUOUS_ATTACK_WINDOWS`）
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>网络实时监控（吞吐/连接数）</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <NetworkRealtimeChart points={telemetryPoints} />
            <div className="text-xs text-muted-foreground">net_points={telemetryPoints.length}</div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>实时抓包控制（Scapy）</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex items-center gap-2">
              <Label htmlFor="iface">网卡</Label>
              <select
                id="iface"
                className="h-9 rounded-md border bg-background px-2 text-sm"
                value={selectedIface}
                onChange={(e) => setSelectedIface(e.target.value)}
              >
                {ifaces.map((x) => (
                  <option key={x} value={x}>
                    {x}
                  </option>
                ))}
              </select>
              <Button variant="secondary" onClick={onRestartCapture}>
                重启抓包
              </Button>
              <Button variant="secondary" onClick={onAutoSelectCapture}>
                自动选活跃网卡
              </Button>
              <Button variant="secondary" onClick={onDiagnoseCapture}>
                权限自检
              </Button>
              <Button variant="secondary" onClick={onProbeCapture}>
                发送流量探针
              </Button>
              <Button variant="secondary" onClick={onVerifyCapture}>
                一键链路自检
              </Button>
              <Button variant="outline" onClick={onStopCapture}>
                停止抓包
              </Button>
            </div>
            <div className="text-xs text-muted-foreground">
              status={captureStatus?.running ? "running" : "stopped"} iface={captureStatus?.iface || "-"} filter=
              {captureStatus?.bpf_filter || "-"} points={captureStatus?.points ?? 0} message={captureStatus?.message || "-"}
            </div>
            {captureDiagnose ? (
              <div className="rounded-md border p-3 text-xs text-muted-foreground space-y-1">
                <div>
                  system: {captureDiagnose.system?.platform || "-"} | python {captureDiagnose.system?.python || "-"} | uid=
                  {captureDiagnose.system?.uid ?? "-"} | is_root={String(captureDiagnose.system?.is_root)}
                </div>
                <div>caps: {JSON.stringify(captureDiagnose.system?.proc_status_caps || {})}</div>
                {(captureDiagnose.hints || []).length > 0 ? (
                  <ul className="list-disc pl-4 space-y-0.5">
                    {(captureDiagnose.hints || []).map((h, i) => (
                      <li key={i}>{h}</li>
                    ))}
                  </ul>
                ) : (
                  <div>未发现明显权限问题。</div>
                )}
                {(captureDiagnose.suggested_commands || []).length > 0 ? (
                  <div className="pt-1">
                    <div className="font-medium text-foreground">建议命令：</div>
                    <pre className="mt-1 overflow-auto rounded bg-muted p-2">
{(captureDiagnose.suggested_commands || []).join("\n")}
                    </pre>
                  </div>
                ) : null}
              </div>
            ) : null}
            {probeResult ? (
              <div className="rounded-md border p-3 text-xs text-muted-foreground">
                probe_success={probeResult.success}/{probeResult.attempts.length}
                <div className="mt-1 space-y-0.5">
                  {probeResult.attempts.map((a, i) => (
                    <div key={i}>
                      {a.host}:{a.port} {"->"} {a.ok ? "ok" : "fail (" + (a.error || "-") + ")"}
                    </div>
                  ))}
                </div>
              </div>
            ) : null}
            {verifyResult ? (
              <div className="rounded-md border p-3 text-xs text-muted-foreground">
                <div>
                  verify={verifyResult.diagnosis} delta_points={verifyResult.delta_points} (
                  {verifyResult.before_points} -&gt; {verifyResult.after_points}, wait={verifyResult.wait_ms}ms)
                </div>
                {(verifyResult.hints || []).length > 0 ? (
                  <ul className="mt-1 list-disc pl-4 space-y-0.5">
                    {(verifyResult.hints || []).map((h, i) => (
                      <li key={i}>{h}</li>
                    ))}
                  </ul>
                ) : null}
              </div>
            ) : null}
          </CardContent>
        </Card>

        {alarmHistory.length ? (
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center justify-between gap-4">
                <span>告警历史（已保存时间/数据/截图）</span>
                <Badge variant="secondary">{alarmHistory.length}</Badge>
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="rounded-md border">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-[220px]">Time</TableHead>
                      <TableHead className="w-[160px]">Meta</TableHead>
                      <TableHead>Image</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {alarmHistory.map((a, idx) => (
                      <TableRow key={`${a.ts}-${idx}`}>
                        <TableCell className="font-medium">{a.ts}</TableCell>
                        <TableCell>
                          {a.meta ? (
                            <a className="text-primary underline" href={`${apiBase}${a.meta}`} target="_blank" rel="noreferrer">
                              JSON
                            </a>
                          ) : (
                            "-"
                          )}
                        </TableCell>
                        <TableCell>
                          {a.image ? (
                            <a className="text-primary underline" href={`${apiBase}${a.image}`} target="_blank" rel="noreferrer">
                              PNG
                            </a>
                          ) : (
                            "-"
                          )}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            </CardContent>
          </Card>
        ) : null}

        {suite ? (
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center justify-between gap-4">
                <span>测试用例结果</span>
                <div className="flex items-center gap-2">
                  <Badge variant="secondary">passed {suite.passed}</Badge>
                  <Badge variant={suite.failed ? "destructive" : "secondary"}>failed {suite.failed}</Badge>
                  <Badge variant="secondary">skipped {suite.skipped}</Badge>
                </div>
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="rounded-md border">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-[220px]">Case</TableHead>
                      <TableHead className="min-w-[200px]">来源→目标</TableHead>
                      <TableHead>Expected</TableHead>
                      <TableHead>Actual</TableHead>
                      <TableHead className="w-[110px]">AlarmAt</TableHead>
                      <TableHead className="w-[110px]">Windows</TableHead>
                      <TableHead className="w-[120px]">Status</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {suite.results.map((r) => {
                      const ok = r.pass_expected === true
                      const bad = r.pass_expected === false
                      const plot = r.plot_path ? `${apiBase}${r.plot_path}` : null
                      const explain =
                        r.explain?.attack_windows_count && r.explain.attack_windows_count > 0
                          ? `触发窗口数=${r.explain.attack_windows_count}，示例原因：${
                              r.explain.attack_windows?.[0]?.reasons?.join(", ") ?? "-"
                            }`
                          : "未触发攻击窗口（或样本太少）"
                      return (
                        <TableRow key={r.case_id}>
                          <TableCell className="align-top">
                            <div className="font-medium">{r.title}</div>
                            <div className="mt-1 text-xs text-muted-foreground">{r.description}</div>
                            <div className="mt-1 text-xs text-muted-foreground">{explain}</div>
                            {plot ? (
                              <a className="mt-1 block text-xs text-primary underline" href={plot} target="_blank" rel="noreferrer">
                                打开曲线图
                              </a>
                            ) : null}
                          </TableCell>
                          <TableCell className="align-top text-xs">
                            {r.attack_trace ? (
                              <span className="break-all">
                                {r.attack_trace.src_ip}:{r.attack_trace.src_port}
                                <br />
                                → {r.attack_trace.dst_ip}:{r.attack_trace.dst_port}
                                <br />
                                <span className="text-muted-foreground">
                                  pkts={r.attack_trace.packets} ({(r.attack_trace.confidence * 100).toFixed(0)}%)
                                </span>
                              </span>
                            ) : (
                              <span className="text-muted-foreground">{r.flow_key ?? "-"}</span>
                            )}
                          </TableCell>
                          <TableCell>{r.expected_alarm == null ? "-" : r.expected_alarm ? "ALARM" : "OK"}</TableCell>
                          <TableCell>{r.alarm ? "ALARM" : "OK"}</TableCell>
                          <TableCell>{r.alarm_at_window ?? "-"}</TableCell>
                          <TableCell>{r.windows_count}</TableCell>
                          <TableCell>
                            {ok ? (
                              <Badge variant="secondary">PASS</Badge>
                            ) : bad ? (
                              <Badge variant="destructive">FAIL</Badge>
                            ) : (
                              <Badge variant="secondary">SKIP</Badge>
                            )}
                          </TableCell>
                        </TableRow>
                      )
                    })}
                  </TableBody>
                </Table>
              </div>
            </CardContent>
          </Card>
        ) : null}

        {evalReport ? (
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center justify-between gap-4">
                <span>性能评测（manifest 批量 PCAP）</span>
                <Badge variant="secondary">{overrideActive ? "override=ON" : "override=OFF"}</Badge>
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="text-xs text-muted-foreground">
                manifest: <code className="rounded bg-muted px-1 py-0.5">{evalReport.manifest_path}</code>
              </div>
              <div className="grid gap-3 md:grid-cols-4">
                <div className="rounded-md border p-3">
                  <div className="text-xs text-muted-foreground">Accuracy</div>
                  <div className="mt-1 text-lg font-semibold">{(evalReport.metrics.accuracy * 100).toFixed(1)}%</div>
                </div>
                <div className="rounded-md border p-3">
                  <div className="text-xs text-muted-foreground">Recall (Detection rate)</div>
                  <div className="mt-1 text-lg font-semibold">{(evalReport.metrics.recall * 100).toFixed(1)}%</div>
                </div>
                <div className="rounded-md border p-3">
                  <div className="text-xs text-muted-foreground">False positive rate</div>
                  <div className="mt-1 text-lg font-semibold">{(evalReport.metrics.false_positive_rate * 100).toFixed(1)}%</div>
                </div>
                <div className="rounded-md border p-3">
                  <div className="text-xs text-muted-foreground">Avg detection time</div>
                  <div className="mt-1 text-lg font-semibold">{evalReport.metrics.avg_detection_ms.toFixed(1)} ms</div>
                </div>
              </div>

              <div className="rounded-md border">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-[220px]">PCAP</TableHead>
                      <TableHead className="w-[90px]">Label</TableHead>
                      <TableHead className="w-[90px]">Pred</TableHead>
                      <TableHead className="w-[90px]">AlarmAt</TableHead>
                      <TableHead className="w-[90px]">Windows</TableHead>
                      <TableHead className="w-[120px]">Time</TableHead>
                      <TableHead>Flow</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {evalReport.results.map((r, idx) => {
                      const plot = r.plot_path ? `${apiBase}${r.plot_path}` : null
                      return (
                        <TableRow key={`${r.pcap_path}-${idx}`}>
                          <TableCell className="align-top">
                            <div className="font-medium break-all">{r.title || r.pcap_path}</div>
                            {r.description ? <div className="mt-1 text-xs text-muted-foreground">{r.description}</div> : null}
                            {plot ? (
                              <a className="mt-1 block text-xs text-primary underline" href={plot} target="_blank" rel="noreferrer">
                                打开曲线图
                              </a>
                            ) : null}
                          </TableCell>
                          <TableCell>{r.label}</TableCell>
                          <TableCell>{r.predicted_alarm ? <Badge variant="destructive">ALARM</Badge> : <Badge variant="secondary">OK</Badge>}</TableCell>
                          <TableCell>{r.alarm_at_window ?? "-"}</TableCell>
                          <TableCell>{r.windows_count}</TableCell>
                          <TableCell>{r.detection_ms.toFixed(1)} ms</TableCell>
                          <TableCell className="break-all">{r.flow_key ?? "-"}</TableCell>
                        </TableRow>
                      )
                    })}
                  </TableBody>
                </Table>
              </div>
              <div className="text-xs text-muted-foreground">
                混淆矩阵：tp={evalReport.metrics.tp} tn={evalReport.metrics.tn} fp={evalReport.metrics.fp} fn={evalReport.metrics.fn}（total={evalReport.metrics.total}）
              </div>
              {evalReport.error_analysis ? (
                <div className="rounded-md border p-3 text-xs text-muted-foreground space-y-2">
                  <div className="font-medium text-foreground">
                    误报/漏报分析：FP={evalReport.error_analysis.fp_count}，FN={evalReport.error_analysis.fn_count}
                  </div>
                  {evalReport.error_analysis.fp_cases.length > 0 ? (
                    <div>
                      <div className="font-medium text-foreground">FP 明细（前 5 窗口原因）</div>
                      <div className="mt-1 space-y-1">
                        {evalReport.error_analysis.fp_cases.map((c, i) => (
                          <div key={`${c.pcap_path}-fp-${i}`} className="rounded border p-2">
                            <div>{c.title || c.pcap_path}</div>
                            <div>reason={c.reason || "-"} alarm_at={c.alarm_at_window ?? "-"}</div>
                            <div>attack_windows_count={c.attack_windows_count ?? 0}</div>
                          </div>
                        ))}
                      </div>
                    </div>
                  ) : null}
                  {evalReport.error_analysis.fn_cases.length > 0 ? (
                    <div>
                      <div className="font-medium text-foreground">FN 明细（Top Score 窗口）</div>
                      <div className="mt-1 space-y-1">
                        {evalReport.error_analysis.fn_cases.map((c, i) => (
                          <div key={`${c.pcap_path}-fn-${i}`} className="rounded border p-2">
                            <div>{c.title || c.pcap_path}</div>
                            <div>reason={c.reason || "-"}</div>
                            <div>
                              top_windows=
                              {(c.top_windows || [])
                                .map((w) => `#${w.index}:${w.score.toFixed(3)}[${(w.reasons || []).join("|")}]`)
                                .join(", ")}
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  ) : null}
                </div>
              ) : null}
            </CardContent>
          </Card>
        ) : null}

        {tune?.best ? (
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center justify-between gap-4">
                <span>参数设置（智能推荐）</span>
                <Badge variant="secondary">score {tune.best.score.toFixed(3)}</Badge>
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="text-sm text-muted-foreground">
                在当前评测样本上搜索得到的推荐参数（可通过“应用推荐参数”让后端进程内立即生效）。
              </div>
              <div className="grid gap-3 md:grid-cols-2">
                <div className="rounded-md border p-3">
                  <div className="text-xs text-muted-foreground">Suite summary</div>
                  <div className="mt-1 text-sm">
                    total={tune.best.summary.total} passed={tune.best.summary.passed} failed={tune.best.summary.failed} skipped={tune.best.summary.skipped}
                  </div>
                </div>
                <div className="rounded-md border p-3">
                  <div className="text-xs text-muted-foreground">Current override</div>
                  <div className="mt-1 text-sm">{overrideActive ? "ON" : "OFF"}</div>
                </div>
              </div>
              <div className="rounded-md border p-3">
                <div className="text-xs text-muted-foreground">Recommended env</div>
                <pre className="mt-2 overflow-auto rounded bg-muted p-3 text-xs">
                  {Object.entries(tune.best.env)
                    .map(([k, v]) => `${k}=${v}`)
                    .join("\n")}
                </pre>
              </div>
            </CardContent>
          </Card>
        ) : null}

        {params ? (
          <Card>
            <CardHeader>
              <CardTitle>参数设置（当前生效）</CardTitle>
            </CardHeader>
            <CardContent>
              <pre className="overflow-auto rounded bg-muted p-3 text-xs">
                {Object.entries(params)
                  .map(([k, v]) => `${k}=${v}`)
                  .join("\n")}
              </pre>
            </CardContent>
          </Card>
        ) : null}

        {result ? (
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center justify-between gap-4">
                <span>检测结果</span>
                {result.alarm ? <Badge variant="destructive">疑似 LDoS 攻击</Badge> : <Badge variant="secondary">正常流量</Badge>}
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <Alert variant={result.alarm ? "destructive" : "default"}>
                <AlertTitle>最终判定：{result.verdict ?? (result.alarm ? "疑似LDoS攻击" : "正常流量")}</AlertTitle>
                <AlertDescription>
                  {result.alarm
                    ? `检测到连续攻击窗口（alarm_at_window=${result.alarm_at_window ?? "-"})，建议立即复核并采取限流/阻断策略。`
                    : "未检测到连续攻击窗口，当前流量判定为正常。"}
                </AlertDescription>
              </Alert>

              <div className="grid gap-3 md:grid-cols-4">
                <div className="rounded-md border p-3">
                  <div className="text-xs text-muted-foreground">Flow</div>
                  <div className="mt-1 text-sm font-medium break-all">{result.flow_key ?? "-"}</div>
                </div>
                <div className="rounded-md border p-3">
                  <div className="text-xs text-muted-foreground">Total packets</div>
                  <div className="mt-1 text-sm font-medium">{result.total_packets}</div>
                </div>
                <div className="rounded-md border p-3">
                  <div className="text-xs text-muted-foreground">TCP packets</div>
                  <div className="mt-1 text-sm font-medium">{result.total_tcp_packets}</div>
                </div>
                <div className="rounded-md border p-3">
                  <div className="text-xs text-muted-foreground">Alarm window</div>
                  <div className="mt-1 text-sm font-medium">{result.alarm_at_window ?? "-"}</div>
                </div>
              </div>

              {result.attack_trace ? (
                <div className="rounded-md border p-3">
                  <div className="text-sm font-medium">{result.alarm ? "攻击 IP 溯源（主导流）" : "流量主导来源（溯源参考）"}</div>
                  <div className="mt-2 text-sm">
                    来源：<span className="font-medium">{result.attack_trace.src_ip}:{result.attack_trace.src_port}</span>
                    {"  ->  "}
                    目标：<span className="font-medium">{result.attack_trace.dst_ip}:{result.attack_trace.dst_port}</span>
                  </div>
                  <div className="mt-1 text-xs text-muted-foreground">
                    packets={result.attack_trace.packets} confidence={(result.attack_trace.confidence * 100).toFixed(1)}%
                  </div>
                </div>
              ) : null}

              {plotUrl ? (
                <div className="space-y-2">
                  <div className="text-sm font-medium">检测曲线</div>
                  <div className="rounded-md border p-2">
                    <button
                      type="button"
                      className="block w-full cursor-zoom-in"
                      onClick={() => setPlotPreviewOpen(true)}
                      title="点击放大查看"
                    >
                      <img
                        src={plotUrl}
                        alt="检测曲线预览"
                        className="max-h-72 w-full rounded object-contain"
                        loading="lazy"
                      />
                    </button>
                  </div>
                  <div className="text-xs text-muted-foreground">
                    点击图片可放大查看；也可
                    <a className="ml-1 text-primary underline" href={plotUrl} target="_blank" rel="noreferrer">
                      在新窗口打开原图
                    </a>
                  </div>
                </div>
              ) : null}

              <div className="rounded-md border">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-[90px]">Window</TableHead>
                      <TableHead>UTR</TableHead>
                      <TableHead>IAT Var</TableHead>
                      <TableHead>Len CV</TableHead>
                      <TableHead className="w-[110px]">Score</TableHead>
                      <TableHead className="w-[90px]">Attack</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {result.windows.map((w) => (
                      <TableRow key={w.window.index}>
                        <TableCell className="font-medium">{w.window.index}</TableCell>
                        <TableCell>{w.window.utr.toFixed(4)}</TableCell>
                        <TableCell>{w.window.iat_var.toFixed(4)}</TableCell>
                        <TableCell>{w.window.len_cv.toFixed(4)}</TableCell>
                        <TableCell>{w.score.toFixed(3)}</TableCell>
                        <TableCell>
                          {w.is_attack ? <Badge variant="destructive">Yes</Badge> : <Badge variant="secondary">No</Badge>}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            </CardContent>
          </Card>
        ) : null}
      </div>

      {plotPreviewOpen && plotUrl ? (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4"
          onClick={() => setPlotPreviewOpen(false)}
          role="dialog"
          aria-modal="true"
        >
          <div className="relative w-full max-w-6xl" onClick={(e) => e.stopPropagation()}>
            <button
              type="button"
              className="absolute right-2 top-2 rounded bg-background/90 px-2 py-1 text-sm"
              onClick={() => setPlotPreviewOpen(false)}
            >
              关闭
            </button>
            <img src={plotUrl} alt="检测曲线大图" className="max-h-[90vh] w-full rounded object-contain" />
          </div>
        </div>
      ) : null}
    </div>
  )
}

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Dashboard />} />
        <Route path="/metrics-docs" element={<MetricsDocsPage />} />
      </Routes>
    </BrowserRouter>
  )
}
