import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  Tooltip,
  Legend,
} from "chart.js"
import { Line } from "react-chartjs-2"
import { useMemo } from "react"

ChartJS.register(CategoryScale, LinearScale, PointElement, LineElement, Tooltip, Legend)

export type NetPoint = {
  ts: number
  rx_bps: number
  tx_bps: number
  tcp_conn: number
}

function fmtMbps(v: number) {
  return v / 1024 / 1024
}

export function NetworkRealtimeChart({ points }: { points: NetPoint[] }) {
  const labels = useMemo(
    () =>
      points.map((p) => {
        const d = new Date(p.ts * 1000)
        return `${d.getHours().toString().padStart(2, "0")}:${d.getMinutes().toString().padStart(2, "0")}:${d
          .getSeconds()
          .toString()
          .padStart(2, "0")}`
      }),
    [points]
  )

  const data = useMemo(
    () => ({
      labels,
      datasets: [
        {
          label: "RX (MB/s)",
          data: points.map((p) => fmtMbps(p.rx_bps)),
          borderColor: "#2563eb",
          pointRadius: 0,
          tension: 0.25,
        },
        {
          label: "TX (MB/s)",
          data: points.map((p) => fmtMbps(p.tx_bps)),
          borderColor: "#16a34a",
          pointRadius: 0,
          tension: 0.25,
        },
        {
          label: "TCP Conn",
          data: points.map((p) => p.tcp_conn),
          borderColor: "#f97316",
          yAxisID: "y1",
          pointRadius: 0,
          tension: 0.25,
        },
      ],
    }),
    [labels, points]
  )

  const options = useMemo(
    () => ({
      responsive: true,
      maintainAspectRatio: false,
      animation: false as const,
      plugins: {
        legend: { display: true },
      },
      scales: {
        y: {
          type: "linear" as const,
          position: "left" as const,
          title: { display: true, text: "MB/s" },
        },
        y1: {
          type: "linear" as const,
          position: "right" as const,
          grid: { drawOnChartArea: false },
          title: { display: true, text: "Connections" },
        },
      },
    }),
    []
  )

  return (
    <div className="h-[260px] w-full">
      <Line data={data} options={options} />
    </div>
  )
}

