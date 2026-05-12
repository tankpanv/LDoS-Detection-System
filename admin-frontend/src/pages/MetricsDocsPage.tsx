import type { ReactNode } from "react"
import { Link } from "react-router-dom"
import { ArrowLeft, BookOpen } from "lucide-react"

import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-lg">{title}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-sm leading-relaxed text-muted-foreground [&_strong]:text-foreground">
        {children}
      </CardContent>
    </Card>
  )
}

export default function MetricsDocsPage() {
  return (
    <div className="min-h-screen bg-background text-foreground">
      <div className="mx-auto max-w-3xl space-y-6 p-6">
        <header className="flex flex-wrap items-center justify-between gap-4 border-b pb-4">
          <div className="flex items-center gap-3">
            <BookOpen className="size-8 text-primary" aria-hidden />
            <div>
              <h1 className="text-2xl font-semibold tracking-tight">指标与参数说明</h1>
              <p className="mt-1 text-sm text-muted-foreground">
                对照课题说明（notice.md）中流量采集、特征提取、攻击检测与可视化等部分
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <Button variant="outline" size="sm" asChild>
              <Link to="/">
                <ArrowLeft className="size-4" />
                返回管理台
              </Link>
            </Button>
            <Badge variant="secondary">只读文档</Badge>
          </div>
        </header>

        <Section title="一、实时监控图中的曲线（归一化后多为 0~1）">
          <p>
            三个特征在进入<strong>加权投票</strong>前会做 <strong>min-max 归一化</strong>，便于与统一阈值比较；对应课题「<strong>规范化特征数据</strong>」。
          </p>
          <ul className="list-disc space-y-2 pl-5">
            <li>
              <strong>UTR（蓝线）</strong>：工程上为 <strong>UTR 近似</strong>——当前滑动窗口内「包数量 ÷
              窗口时间跨度（秒）」再归一化，刻画发包节奏/强度。对应 <strong>特征提取端</strong>「每窗口 UTR 近似值」；依赖采集端提供的<strong>到达时间</strong>序列。
            </li>
            <li>
              <strong>IAT Var（橙线）</strong>：<strong>TCP 包间到达间隔的方差</strong>，刻画间隔是否稳定；LDoS 周期性突发时常使该值阶段性升高。对应 <strong>特征提取端</strong>「TCP
              包间间隔方差」。
            </li>
            <li>
              <strong>Len CV（绿线）</strong>：<strong>包长变异系数</strong>（标准差/均值），刻画包长分布是否两极化或过于均匀。对应 <strong>特征提取端</strong>「包长度变异系数」；与采集的<strong>包长度</strong>字段直接相关。
            </li>
            <li>
              <strong>Score（粉线）</strong>：<strong>加权投票融合得分</strong>。每个窗口内，若某归一化特征不低于对应阈值，则把该特征权重计入分子；Score =
              已触发权重之和 ÷ 权重总和。通常 <strong>Score ≥ 0.5</strong> 时该窗口判为攻击倾向窗口（图中红点）。对应 <strong>攻击检测端</strong>「加权投票判定、权重与阈值」。
            </li>
          </ul>
        </Section>

        <Section title="二、ALARM 与连续攻击窗口">
          <p>
            <strong>红点</strong>：单窗口判定为攻击倾向（由 Score 与 0.5 比较得到）。
          </p>
          <p>
            <strong>ALARM 徽章</strong>：当<strong>连续</strong>多个窗口均被判定为攻击窗口，且达到参数{" "}
            <code className="rounded bg-muted px-1">CONTINUOUS_ATTACK_WINDOWS</code> 时触发系统告警，用于抑制单窗口误判。对应 <strong>攻击检测端</strong>「连续攻击窗口告警机制」。
          </p>
        </Section>

        <Section title="三、「当前生效参数」各字段含义">
          <ul className="list-disc space-y-2 pl-5">
            <li>
              <code className="rounded bg-muted px-1">WEIGHT_UTR</code> /{" "}
              <code className="rounded bg-muted px-1">WEIGHT_IAT_VAR</code> /{" "}
              <code className="rounded bg-muted px-1">WEIGHT_LEN_CV</code>：三特征在加权投票中的<strong>权重</strong>。对应课题「权衡三类特征优劣的权值」及调参优化部分。
            </li>
            <li>
              <code className="rounded bg-muted px-1">THRESH_UTR</code> /{" "}
              <code className="rounded bg-muted px-1">THRESH_IAT_VAR</code> /{" "}
              <code className="rounded bg-muted px-1">THRESH_LEN_CV</code>：各特征归一化后的<strong>判定阈值</strong>。对应「控制变量法调试固定阈值」与检测端阈值设定。
            </li>
            <li>
              <code className="rounded bg-muted px-1">CONTINUOUS_ATTACK_WINDOWS</code>：触发 ALARM 所需的<strong>连续攻击窗口个数</strong>。
            </li>
            <li>
              <code className="rounded bg-muted px-1">WINDOW_SIZE</code> /{" "}
              <code className="rounded bg-muted px-1">WINDOW_STEP</code>（若在后端配置中）：滑动窗口<strong>长度</strong>与<strong>步长</strong>。对应特征提取端「单滑动窗口分片」。
            </li>
          </ul>
        </Section>

        <Section title="四、图表脚注（source / capture）">
          <ul className="list-disc space-y-2 pl-5">
            <li>
              <strong>source=synthetic_fallback</strong>：实时检测当前窗口数据来自<strong>合成/回放类种子</strong>时的标记，用于保证监控曲线不断流；与性能验证中的模拟流量思想相近，不等同于仅用 CICIDS2017。
            </li>
            <li>
              <strong>capture=…</strong>：与 <strong>Scapy 实时抓包</strong>子系统状态相关，对应流量采集端「实时捕获（本地网卡）」。
            </li>
          </ul>
        </Section>

        <Section title="五、与 notice.md 模块的对应关系（速查）">
          <div className="overflow-x-auto rounded-md border">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b bg-muted/50">
                  <th className="p-2 font-medium">界面元素</th>
                  <th className="p-2 font-medium">课题模块（notice.md）</th>
                </tr>
              </thead>
              <tbody className="text-muted-foreground">
                <tr className="border-b">
                  <td className="p-2">UTR / IAT Var / Len CV</td>
                  <td className="p-2">特征提取端（三类特征 + 规范化）</td>
                </tr>
                <tr className="border-b">
                  <td className="p-2">Score、红点</td>
                  <td className="p-2">攻击检测端（加权投票、阈值）</td>
                </tr>
                <tr className="border-b">
                  <td className="p-2">ALARM、连续窗口</td>
                  <td className="p-2">攻击检测端（连续窗口告警）</td>
                </tr>
                <tr className="border-b">
                  <td className="p-2">WEIGHT_* / THRESH_*</td>
                  <td className="p-2">权值与阈值设定、系统性能验证与优化（调参）</td>
                </tr>
                <tr className="border-b">
                  <td className="p-2">实时抓包状态</td>
                  <td className="p-2">流量采集端（Scapy 实时捕获）</td>
                </tr>
                <tr>
                  <td className="p-2">曲线图 / Matplotlib 导出</td>
                  <td className="p-2">可视化端（趋势与判定曲线；管理台为 Web 实时展示）</td>
                </tr>
              </tbody>
            </table>
          </div>
        </Section>

        <p className="text-center text-xs text-muted-foreground">
          实现细节以仓库内 <code className="rounded bg-muted px-1">extractor.py</code>、
          <code className="rounded bg-muted px-1">weighted_vote.py</code> 为准。
        </p>
      </div>
    </div>
  )
}
