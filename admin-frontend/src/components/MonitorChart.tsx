import { useMemo } from "react"

type WindowPoint = {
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

function polyline(points: Array<{ x: number; y: number }>) {
  return points.map((p) => `${p.x.toFixed(2)},${p.y.toFixed(2)}`).join(" ")
}

export function MonitorChart({
  points,
  height = 220,
  title,
}: {
  points: WindowPoint[]
  height?: number
  title: string
}) {
  const width = 900
  const pad = 24
  const innerW = width - pad * 2
  const innerH = height - pad * 2

  const xs = useMemo(() => points.map((p) => p.index), [points])
  const minX = xs.length ? Math.min(...xs) : 0
  const maxX = xs.length ? Math.max(...xs) : 1

  const xOf = (idx: number) => {
    const denom = maxX - minX || 1
    return pad + ((idx - minX) / denom) * innerW
  }

  const yOf = (v: number) => {
    const vv = clamp01(v)
    return pad + (1 - vv) * innerH
  }

  const lines = useMemo(() => {
    const toPts = (key: keyof WindowPoint) =>
      points.map((p) => ({ x: xOf(p.index), y: yOf(p[key] as number) }))
    return {
      utr: polyline(toPts("utr")),
      iat: polyline(toPts("iat_var")),
      cv: polyline(toPts("len_cv")),
      score: polyline(toPts("score")),
      attacks: points.filter((p) => p.is_attack).map((p) => ({ x: xOf(p.index), y: yOf(p.score) })),
    }
  }, [points, minX, maxX])

  return (
    <div className="space-y-2">
      <div className="flex items-end justify-between gap-4">
        <div className="text-sm font-medium">{title}</div>
        <div className="flex flex-wrap items-center gap-3 text-xs text-muted-foreground">
          <span className="inline-flex items-center gap-1">
            <span className="h-2 w-2 rounded-full bg-sky-500" /> UTR
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="h-2 w-2 rounded-full bg-amber-500" /> IAT Var
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="h-2 w-2 rounded-full bg-emerald-500" /> Len CV
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="h-2 w-2 rounded-full bg-fuchsia-500" /> Score
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="h-2 w-2 rounded-full bg-red-600" /> Attack window
          </span>
        </div>
      </div>

      <div className="rounded-md border bg-background p-3">
        <svg viewBox={`0 0 ${width} ${height}`} className="h-[220px] w-full">
          <defs>
            <linearGradient id="gridFade" x1="0" x2="0" y1="0" y2="1">
              <stop offset="0%" stopColor="hsl(var(--muted))" stopOpacity="0.35" />
              <stop offset="100%" stopColor="hsl(var(--muted))" stopOpacity="0.1" />
            </linearGradient>
          </defs>

          {/* grid */}
          {Array.from({ length: 5 }).map((_, i) => {
            const y = pad + (innerH * i) / 4
            return <line key={i} x1={pad} x2={width - pad} y1={y} y2={y} stroke="url(#gridFade)" strokeWidth="1" />
          })}
          <line x1={pad} x2={width - pad} y1={yOf(0.5)} y2={yOf(0.5)} stroke="hsl(var(--muted-foreground))" strokeDasharray="6 6" strokeWidth="1" />

          {/* lines */}
          <polyline fill="none" stroke="#0ea5e9" strokeWidth="2" points={lines.utr} />
          <polyline fill="none" stroke="#f59e0b" strokeWidth="2" points={lines.iat} />
          <polyline fill="none" stroke="#10b981" strokeWidth="2" points={lines.cv} />
          <polyline fill="none" stroke="#d946ef" strokeWidth="2.2" points={lines.score} />

          {/* attack markers */}
          {lines.attacks.map((p, i) => (
            <circle key={i} cx={p.x} cy={p.y} r="4" fill="#dc2626" />
          ))}
        </svg>
      </div>
    </div>
  )
}

