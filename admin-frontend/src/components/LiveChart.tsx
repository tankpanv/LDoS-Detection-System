import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  Tooltip,
  Legend,
  Filler,
} from "chart.js"
import { forwardRef, useMemo } from "react"
import { Line } from "react-chartjs-2"

ChartJS.register(CategoryScale, LinearScale, PointElement, LineElement, Tooltip, Legend, Filler)

export type LivePoint = {
  index: number
  utr: number
  iat_var: number
  len_cv: number
  score: number
  is_attack: boolean
}

function clamp01(x: number) {
  if (Number.isNaN(x)) return 0
  return Math.max(0, Math.min(1, x))
}

export const LiveChart = forwardRef<any, { points: LivePoint[]; title?: string }>(function LiveChart(
  { points, title },
  ref
) {
  const labels = useMemo(() => points.map((p) => String(p.index)), [points])
  const utr = useMemo(() => points.map((p) => clamp01(p.utr)), [points])
  const iat = useMemo(() => points.map((p) => clamp01(p.iat_var)), [points])
  const cv = useMemo(() => points.map((p) => clamp01(p.len_cv)), [points])
  const score = useMemo(() => points.map((p) => clamp01(p.score)), [points])

  const data = useMemo(
    () => ({
      labels,
      datasets: [
        {
          label: "UTR",
          data: utr,
          borderColor: "#0ea5e9",
          backgroundColor: "rgba(14,165,233,0.10)",
          tension: 0.25,
          pointRadius: 0,
        },
        {
          label: "IAT Var",
          data: iat,
          borderColor: "#f59e0b",
          backgroundColor: "rgba(245,158,11,0.10)",
          tension: 0.25,
          pointRadius: 0,
        },
        {
          label: "Len CV",
          data: cv,
          borderColor: "#10b981",
          backgroundColor: "rgba(16,185,129,0.10)",
          tension: 0.25,
          pointRadius: 0,
        },
        {
          label: "Score",
          data: score,
          borderColor: "#d946ef",
          backgroundColor: "rgba(217,70,239,0.06)",
          borderWidth: 2,
          tension: 0.2,
          pointRadius: (ctx: any) => (points[ctx.dataIndex]?.is_attack ? 3 : 0),
          pointBackgroundColor: (ctx: any) => (points[ctx.dataIndex]?.is_attack ? "#dc2626" : "#d946ef"),
        },
      ],
    }),
    [labels, utr, iat, cv, score, points]
  )

  const options = useMemo(
    () => ({
      responsive: true,
      maintainAspectRatio: false,
      animation: false as const,
      plugins: {
        legend: {
          display: true,
          labels: { boxWidth: 10, boxHeight: 10 },
        },
        tooltip: {
          intersect: false,
          mode: "index" as const,
        },
        title: title ? { display: true, text: title } : { display: false },
      },
      scales: {
        y: {
          min: 0,
          max: 1,
          grid: { color: "rgba(120,120,120,0.15)" },
          ticks: { stepSize: 0.25 },
        },
        x: {
          grid: { color: "rgba(120,120,120,0.08)" },
        },
      },
    }),
    [title]
  )

  return (
    <div className="h-[260px] w-full">
      <Line ref={ref} data={data} options={options} />
    </div>
  )
})

