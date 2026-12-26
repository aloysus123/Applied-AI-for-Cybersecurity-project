import { useMemo, useState } from "react"
import {
  RiArrowRightSLine,
  RiDeleteBinLine,
  RiFileCodeLine,
  RiFolderLine,
  RiRadarLine,
  RiSearchLine,
  RiShieldCheckLine,
  RiSparklingLine,
} from "@remixicon/react"
import { ScrollReveal } from "@/components/ScrollReveal"
import type { DashboardMetrics, Profile, ScanSummary, SeverityFilter, TimeRange } from "@/types"

interface OverviewViewProps {
  profile: Profile
  range: TimeRange
  metrics: DashboardMetrics | null
  loading: boolean
  isScanning: boolean
  onChangeRange: (range: TimeRange) => void
  onNavigateSource: () => void
  onNavigateLoading: () => void
  onNavigateResults: (severity?: SeverityFilter) => void
  onOpenScan: (scanId: number) => void
  onDeleteScan: (scanId: number) => Promise<void>
  onOpenChat: () => void
}

function severityBadgeClass(sev: string): string {
  const s = sev.toLowerCase()
  if (s === "critical") return "border-red-500/35 bg-red-500/15 text-red-300"
  if (s === "high") return "border-orange-500/35 bg-orange-500/15 text-orange-300"
  if (s === "medium") return "border-amber-500/35 bg-amber-500/15 text-amber-300"
  if (s === "low") return "border-sky-500/35 bg-sky-500/15 text-sky-300"
  return "border-emerald-500/35 bg-emerald-500/15 text-emerald-300"
}

function formatShortDate(iso: string): string {
  try {
    const d = new Date(iso)
    if (Number.isNaN(d.getTime())) return iso
    return d.toLocaleDateString(undefined, { month: "short", day: "numeric" })
  } catch {
    return iso
  }
}

function formatDateTime(iso: string): string {
  try {
    const d = new Date(iso)
    if (Number.isNaN(d.getTime())) return iso
    return d.toLocaleString(undefined, {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    })
  } catch {
    return iso
  }
}

const rangeLabelMap: Record<TimeRange, string> = {
  "7d": "Last 7 days",
  "30d": "Last 30 days",
  "90d": "Last 90 days",
}

export function OverviewView({
  profile,
  range,
  metrics,
  loading,
  isScanning,
  onChangeRange,
  onNavigateSource,
  onNavigateLoading,
  onNavigateResults,
  onOpenScan,
  onDeleteScan,
  onOpenChat,
}: OverviewViewProps) {
  const [search, setSearch] = useState("")
  const [activePointIdx, setActivePointIdx] = useState<number | null>(null)
  const [deletingId, setDeletingId] = useState<number | null>(null)

  const recentScans: ScanSummary[] = useMemo(() => metrics?.recent_scans ?? [], [metrics])
  const trend = useMemo(() => metrics?.findings_trend ?? [], [metrics])

  const posture = metrics?.security_posture_score ?? 100
  const totalScans = metrics?.total_scans ?? 0
  const circumference = 251.33
  const dashOffset = circumference * (1 - Math.max(0, Math.min(100, posture)) / 100)

  const filteredScans = useMemo(() => {
    const q = search.trim().toLowerCase()
    if (!q) return recentScans
    return recentScans.filter(
      (s) =>
        s.target_name.toLowerCase().includes(q) ||
        s.highest_severity.toLowerCase().includes(q) ||
        s.model.toLowerCase().includes(q)
    )
  }, [recentScans, search])

  const riskRows = useMemo(() => {
    const rd = metrics?.risk_distribution ?? { Critical: 0, High: 0, Medium: 0, Low: 0 }
    const total = Math.max(1, rd.Critical + rd.High + rd.Medium + rd.Low)
    return [
      {
        label: "Critical",
        count: rd.Critical,
        width: rd.Critical > 0 ? `${Math.max(8, Math.round((rd.Critical / total) * 100))}%` : "0%",
        color: "bg-red-500",
        sev: "critical" as SeverityFilter,
      },
      {
        label: "High",
        count: rd.High,
        width: rd.High > 0 ? `${Math.max(8, Math.round((rd.High / total) * 100))}%` : "0%",
        color: "bg-orange-500",
        sev: "high" as SeverityFilter,
      },
      {
        label: "Medium",
        count: rd.Medium,
        width: rd.Medium > 0 ? `${Math.max(8, Math.round((rd.Medium / total) * 100))}%` : "0%",
        color: "bg-amber-500",
        sev: "medium" as SeverityFilter,
      },
      {
        label: "Low",
        count: rd.Low,
        width: rd.Low > 0 ? `${Math.max(8, Math.round((rd.Low / total) * 100))}%` : "0%",
        color: "bg-sky-400",
        sev: "low" as SeverityFilter,
      },
    ]
  }, [metrics])

  const chartW = 640
  const chartH = 190
  const padX = 28
  const padY = 18
  const tpSeries = trend.map((p) => p.true_positives)
  const fpSeries = trend.map((p) => p.false_positives)
  const maxVal = Math.max(...tpSeries, ...fpSeries, 4)
  const ptsCount = trend.length

  const mapPoint = (val: number, idx: number) => {
    const x =
      ptsCount <= 1
        ? chartW / 2
        : padX + (idx / Math.max(1, ptsCount - 1)) * (chartW - padX * 2)
    const y = chartH - padY - (val / (maxVal * 1.15)) * (chartH - padY * 2)
    return { x, y }
  }

  const tpPoints = tpSeries.map(mapPoint)
  const supPoints = fpSeries.map(mapPoint)
  const toPath = (pts: { x: number; y: number }[]) =>
    pts.map((p, i) => `${i === 0 ? "M" : "L"}${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ")
  const tpArea =
    tpPoints.length > 1
      ? `${toPath(tpPoints)} L${tpPoints[tpPoints.length - 1].x.toFixed(1)},${chartH - padY} L${tpPoints[0].x.toFixed(1)},${chartH - padY} Z`
      : ""

  const scanBarValues = trend.map((t) => Math.max(1, t.grouped_findings || t.total_findings || 0))
  const maxScanBar = Math.max(...scanBarValues, 1)

  const fpRateSeries = trend.map((t) => {
    const denom = t.true_positives + t.false_positives + t.needs_review
    return denom > 0 ? Math.round((t.false_positives / denom) * 100) : 0
  })

  return (
    <div className="density-stack">
      <section className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
        <div>
          <p className="font-mono text-[11px] font-semibold tracking-[0.14em] text-zinc-400 uppercase">
            <span className="text-white">Operations Dashboard</span> · {rangeLabelMap[range]}
          </p>
          <h1 className="mt-1.5 text-3xl font-bold tracking-tight text-white">Security overview</h1>
          <p className="mt-1 text-sm text-zinc-400">
            Monitor Python vulnerability posture, inspect persisted scan history, or launch a local
            hybrid scan.
          </p>
        </div>

        <button
          type="button"
          onClick={isScanning ? onNavigateLoading : onNavigateSource}
          className="glass-card flex min-h-14 cursor-pointer items-center gap-3 rounded-xl px-4 py-2.5 text-left transition hover:border-white/40 hover:bg-white/10"
        >
          <span className="grid size-9 shrink-0 place-items-center rounded-lg bg-white text-black">
            <RiRadarLine className="size-5" aria-hidden="true" />
          </span>
          <span className="min-w-0 flex-1">
            <strong className="block text-sm font-semibold text-white">
              {isScanning ? "View scan progress" : "New hybrid scan"}
            </strong>
            <small className="block text-xs text-zinc-400">Bandit + ChromaDB + Ollama</small>
          </span>
          <RiArrowRightSLine className="size-4 text-zinc-400" aria-hidden="true" />
        </button>
      </section>

      <section className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
        <ScrollReveal delayMs={0} className="flex">
        <article className="glass-card density-card flex w-full flex-col justify-between rounded-2xl">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[11px] font-semibold tracking-wider text-zinc-300 uppercase">
              Security Posture
            </span>
            <div
              className="inline-flex rounded-lg border border-white/15 bg-black/45 p-0.5"
              role="group"
              aria-label="Timeframe range"
            >
              {(["7d", "30d", "90d"] as const).map((r) => (
                <button
                  key={r}
                  type="button"
                  aria-pressed={range === r}
                  onClick={() => {
                    onChangeRange(r)
                    setActivePointIdx(null)
                  }}
                  className={`min-h-11 cursor-pointer rounded-md px-3 font-mono text-[11px] font-semibold uppercase transition ${
                    range === r
                      ? "bg-white/15 text-white ring-1 ring-white/30"
                      : "text-zinc-400 hover:text-white"
                  }`}
                >
                  {r}
                </button>
              ))}
            </div>
          </div>

          <div className="mt-4 flex items-center gap-5">
            <div
              className="relative grid size-24 shrink-0 place-items-center"
              role="img"
              aria-label={
                totalScans > 0
                  ? `Security posture score ${posture} out of 100`
                  : "No scans recorded in this period"
              }
            >
              <svg viewBox="0 0 96 96" className="size-24 -rotate-90" aria-hidden="true">
                <circle
                  cx="48"
                  cy="48"
                  r="40"
                  fill="none"
                  stroke="rgba(255,255,255,0.12)"
                  strokeWidth="8"
                />
                <circle
                  cx="48"
                  cy="48"
                  r="40"
                  fill="none"
                  stroke="#ffffff"
                  strokeWidth="8"
                  strokeLinecap="round"
                  strokeDasharray="251.33"
                  strokeDashoffset={totalScans > 0 ? dashOffset : circumference}
                  className="transition-all duration-500 drop-shadow-[0_0_8px_rgba(255,255,255,0.45)]"
                />
              </svg>
              <div className="absolute inset-0 flex items-center justify-center">
                <strong className="tabular-nums font-mono text-2xl font-bold text-white">
                  {totalScans > 0 ? posture : "—"}
                </strong>
              </div>
            </div>
            <div>
              <strong className="tabular-nums font-mono text-lg font-bold text-white">
                {loading
                  ? "Updating…"
                  : totalScans > 0
                    ? `${metrics?.patches_verified ?? 0} verified`
                    : "No scans yet"}
              </strong>
              <p className="text-sm font-medium text-white">Posture score</p>
              <small className="mt-1 block text-xs leading-relaxed text-zinc-400">
                {totalScans > 0
                  ? `Computed from ${totalScans} persisted ${totalScans === 1 ? "scan" : "scans"} in ${rangeLabelMap[range].toLowerCase()}.`
                  : "Run a hybrid scan to calculate your security posture."}
              </small>
            </div>
          </div>

          <div className="mt-4 flex flex-wrap gap-4 border-t border-white/10 pt-3 text-xs text-zinc-300">
            <span className="inline-flex items-center gap-1.5">
              <i className="size-2 rounded-full bg-emerald-400" aria-hidden="true" />
              <b className="tabular-nums text-white">{metrics?.patches_verified ?? 0}</b> verified
              patches
            </span>
            <span className="inline-flex items-center gap-1.5">
              <i className="size-2 rounded-full bg-amber-400" aria-hidden="true" />
              <b className="tabular-nums text-white">{metrics?.true_positives ?? 0}</b> true
              positives
            </span>
            <span className="inline-flex items-center gap-1.5">
              <i className="size-2 rounded-full bg-red-400" aria-hidden="true" />
              <b className="tabular-nums text-white">{metrics?.risk_distribution.Critical ?? 0}</b>{" "}
              critical
            </span>
          </div>
        </article>
        </ScrollReveal>

        <ScrollReveal delayMs={60} className="flex">
        <article className="glass-card density-card flex w-full flex-col justify-between gap-4 rounded-2xl">
          <div className="flex items-start gap-3.5">
            <span className="grid size-9 shrink-0 place-items-center rounded-lg border border-white/15 bg-white/10 text-white">
              <RiRadarLine className="size-4" aria-hidden="true" />
            </span>
            <div>
              <small className="font-mono text-[11px] font-semibold tracking-wider text-zinc-400 uppercase">
                Scans Run
              </small>
              <strong className="tabular-nums mt-1 block font-mono text-3xl font-bold text-white">
                {totalScans}
              </strong>
              <p className="mt-1 text-xs text-zinc-400">
                <b className="tabular-nums text-white">{metrics?.grouped_findings ?? 0}</b> grouped
                findings ({metrics?.total_findings ?? 0} raw)
              </p>
            </div>
          </div>
          {scanBarValues.length > 0 ? (
            <div
              role="img"
              aria-label={`Findings per recent scan (${rangeLabelMap[range]}): ${scanBarValues.join(", ")}`}
              className="flex h-12 items-end gap-1.5"
            >
              {scanBarValues.map((val, idx) => (
                <div
                  key={trend[idx]?.scan_id ?? idx}
                  title={`${trend[idx]?.target_name ?? "Scan"}: ${val} finding(s)`}
                  className="flex-1 rounded-t bg-white/55 transition-all hover:bg-white"
                  style={{ height: `${Math.max(14, Math.round((val / maxScanBar) * 100))}%` }}
                />
              ))}
            </div>
          ) : (
            <div className="flex h-12 items-center justify-center rounded-lg border border-dashed border-white/10 font-mono text-[11px] text-zinc-500">
              Awaiting first scan
            </div>
          )}
        </article>
        </ScrollReveal>

        <ScrollReveal delayMs={120} className="flex md:col-span-2 xl:col-span-1">
        <article className="glass-card density-card flex w-full flex-col justify-between gap-4 rounded-2xl">
          <div className="flex items-start gap-3.5">
            <span className="grid size-9 shrink-0 place-items-center rounded-lg border border-white/15 bg-white/10 text-white">
              <RiShieldCheckLine className="size-4" aria-hidden="true" />
            </span>
            <div>
              <small className="font-mono text-[11px] font-semibold tracking-wider text-zinc-400 uppercase">
                False Positives
              </small>
              <strong className="tabular-nums mt-1 block font-mono text-3xl font-bold text-white">
                {(metrics?.false_positive_rate ?? 0).toFixed(1)}%
              </strong>
              <p className="mt-1 text-xs text-zinc-400">
                <b className="tabular-nums text-white">{metrics?.false_positives ?? 0}</b>{" "}
                suppressed · <b className="tabular-nums text-white">{metrics?.needs_review ?? 0}</b>{" "}
                needs review
              </p>
            </div>
          </div>
          {fpRateSeries.length > 1 ? (
            <svg
              viewBox="0 0 240 48"
              role="img"
              aria-label={`False positive rate across recent scans: ${fpRateSeries.join("%, ")}%`}
              className="h-12 w-full overflow-visible"
            >
              <path
                d={fpRateSeries
                  .map((v, i) => {
                    const x = (i / Math.max(1, fpRateSeries.length - 1)) * 240
                    const y = 44 - (Math.min(100, Math.max(0, v)) / 100) * 38
                    return `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`
                  })
                  .join(" ")}
                fill="none"
                stroke="#ffffff"
                strokeWidth="2"
                strokeLinecap="round"
              />
            </svg>
          ) : (
            <div className="flex h-12 items-center justify-center rounded-lg border border-dashed border-white/10 font-mono text-[11px] text-zinc-500">
              {fpRateSeries.length === 1 ? "Run 2+ scans to plot trend" : "No triage history yet"}
            </div>
          )}
        </article>
        </ScrollReveal>

        <ScrollReveal delayMs={80} className="md:col-span-2">
        <article className="glass-card density-card h-full rounded-2xl">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <span className="block font-mono text-[11px] font-semibold tracking-wider text-zinc-400 uppercase">
                Vulnerability Trend
              </span>
              <strong className="text-base font-semibold text-white">Findings per scan</strong>
            </div>
            <div className="flex items-center gap-4 text-xs text-zinc-300">
              <span className="inline-flex items-center gap-2">
                <span className="h-0.5 w-4 bg-white" aria-hidden="true" />
                True positive
              </span>
              <span className="inline-flex items-center gap-2">
                <span
                  className="h-0 w-4 border-t-2 border-dashed border-zinc-400"
                  aria-hidden="true"
                />
                Suppressed
              </span>
            </div>
          </div>

          {trend.length === 0 ? (
            <div className="mt-4 flex h-52 flex-col items-center justify-center gap-3 rounded-xl border border-dashed border-white/15 bg-black/30 px-4 text-center">
              <p className="text-sm text-zinc-300">No scan history in {rangeLabelMap[range]}.</p>
              <button
                type="button"
                onClick={onNavigateSource}
                className="min-h-10 cursor-pointer rounded-lg border border-white/25 bg-white/10 px-4 text-xs font-semibold text-white transition hover:bg-white/15"
              >
                Run your first scan
              </button>
            </div>
          ) : (
            <div className="relative mt-4 h-52 w-full">
              <svg
                viewBox={`0 0 ${chartW} ${chartH}`}
                role="group"
                aria-label={`Vulnerability trend over ${rangeLabelMap[range]}. Focus or hover points to inspect counts.`}
                className="h-full w-full overflow-visible"
              >
                <defs>
                  <linearGradient id="bwAreaGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#ffffff" stopOpacity="0.22" />
                    <stop offset="100%" stopColor="#ffffff" stopOpacity="0" />
                  </linearGradient>
                </defs>
                {[0.25, 0.5, 0.75, 1].map((t) => {
                  const y = padY + t * (chartH - padY * 2)
                  return (
                    <line
                      key={t}
                      x1={padX}
                      x2={chartW - padX}
                      y1={y}
                      y2={y}
                      stroke="rgba(255,255,255,0.08)"
                      strokeWidth="1"
                    />
                  )
                })}
                {tpArea && <path d={tpArea} fill="url(#bwAreaGrad)" />}
                {supPoints.length > 1 && (
                  <path
                    d={toPath(supPoints)}
                    fill="none"
                    stroke="#a1a1aa"
                    strokeWidth="2"
                    strokeDasharray="6 4"
                  />
                )}
                {tpPoints.length > 1 && (
                  <path d={toPath(tpPoints)} fill="none" stroke="#ffffff" strokeWidth="2.4" />
                )}
                {tpPoints.map((pt, i) => {
                  const focused = activePointIdx === i
                  const item = trend[i]
                  const shortLbl = formatShortDate(item.created_at)
                  const label = `${item.target_name} (${shortLbl}): ${item.true_positives} true positives, ${item.false_positives} suppressed`
                  return (
                    <g
                      key={item.scan_id}
                      role="button"
                      tabIndex={0}
                      aria-label={label}
                      className="cursor-pointer outline-none"
                      onClick={() => onOpenScan(item.scan_id)}
                      onMouseEnter={() => setActivePointIdx(i)}
                      onMouseLeave={() => setActivePointIdx(null)}
                      onFocus={() => setActivePointIdx(i)}
                      onBlur={() => setActivePointIdx(null)}
                    >
                      <circle
                        cx={supPoints[i].x}
                        cy={supPoints[i].y}
                        r={focused ? 5 : 3.5}
                        fill="#050507"
                        stroke="#a1a1aa"
                        strokeWidth="2"
                      />
                      <circle
                        cx={pt.x}
                        cy={pt.y}
                        r={focused ? 6 : 4}
                        fill="#050507"
                        stroke="#ffffff"
                        strokeWidth={focused ? 2.8 : 2.2}
                      />
                      <text
                        x={pt.x}
                        y={chartH - 2}
                        textAnchor="middle"
                        className="fill-zinc-400 font-mono text-[11px]"
                      >
                        {shortLbl}
                      </text>
                      <rect x={pt.x - 24} y={0} width={48} height={chartH} fill="transparent" />
                    </g>
                  )
                })}
              </svg>

              {activePointIdx !== null && trend[activePointIdx] && (
                <div
                  aria-live="polite"
                  className="glass-surface pointer-events-none absolute top-2 right-3 rounded-lg px-3 py-2 font-mono text-xs text-white shadow-xl"
                >
                  <div className="font-semibold text-zinc-200">
                    {trend[activePointIdx].target_name}
                  </div>
                  <div>True positive: {trend[activePointIdx].true_positives}</div>
                  <div className="text-zinc-400">
                    Suppressed: {trend[activePointIdx].false_positives}
                  </div>
                  {trend[activePointIdx].needs_review > 0 && (
                    <div className="text-amber-300">
                      Needs review: {trend[activePointIdx].needs_review}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </article>
        </ScrollReveal>

        <ScrollReveal delayMs={140} className="flex">
        <article className="glass-card density-card flex w-full flex-col justify-between rounded-2xl">
          <div className="flex items-center justify-between">
            <div>
              <span className="block font-mono text-[11px] font-semibold tracking-wider text-zinc-400 uppercase">
                Risk Distribution
              </span>
              <strong className="text-base font-semibold text-white">
                {rangeLabelMap[range]}
              </strong>
            </div>
            <span className="rounded border border-white/20 bg-white/10 px-2 py-0.5 font-mono text-[11px] font-semibold text-zinc-200">
              LIVE DB
            </span>
          </div>

          <div className="mt-4 space-y-2">
            {riskRows.map((row) => (
              <button
                key={row.label}
                type="button"
                onClick={() => onNavigateResults(row.sev)}
                className="grid min-h-10 w-full cursor-pointer grid-cols-[92px_1fr_28px] items-center gap-3 rounded-lg px-2 text-left text-sm text-zinc-300 transition hover:bg-white/10 hover:text-white"
              >
                <span className="truncate">{row.label}</span>
                <span className="h-2 overflow-hidden rounded-full bg-white/10">
                  <span
                    className={`block h-full rounded-full ${row.color}`}
                    style={{ width: row.width }}
                  />
                </span>
                <strong className="tabular-nums text-right font-mono text-white">
                  {row.count}
                </strong>
              </button>
            ))}
          </div>

          {metrics && metrics.top_cwes.length > 0 && (
            <div className="mt-3 flex flex-wrap gap-1.5 border-t border-white/10 pt-3">
              {metrics.top_cwes.slice(0, 5).map((item) => (
                <span
                  key={item.cwe_id}
                  className="rounded border border-white/15 bg-black/40 px-2 py-0.5 font-mono text-[11px] text-zinc-300"
                >
                  {item.cwe_id} · {item.count}
                </span>
              ))}
            </div>
          )}

          <div className="mt-4 flex items-center justify-between gap-3 border-t border-white/10 pt-3">
            <div className="flex items-center gap-2 text-xs text-zinc-300">
              <RiSparklingLine className="size-4 text-white" aria-hidden="true" />
              <span>Need help triaging, {profile.firstName}?</span>
            </div>
            <button
              type="button"
              onClick={onOpenChat}
              className="inline-flex min-h-10 cursor-pointer items-center gap-1 rounded-lg border border-white/20 bg-white/10 px-3 text-xs font-semibold text-white transition hover:bg-white/15"
            >
              Ask AI <RiArrowRightSLine className="size-3.5" aria-hidden="true" />
            </button>
          </div>
        </article>
        </ScrollReveal>

        <ScrollReveal delayMs={100} className="md:col-span-2 xl:col-span-3">
        <article className="glass-card density-card rounded-2xl">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <span className="block font-mono text-[11px] font-semibold tracking-wider text-zinc-400 uppercase">
                Recent Scans
              </span>
              <strong className="text-base font-semibold text-white">Local scan history</strong>
            </div>
            <div className="flex flex-wrap items-center gap-2.5">
              <div className="relative flex items-center">
                <RiSearchLine
                  className="pointer-events-none absolute left-3 size-4 text-zinc-400"
                  aria-hidden="true"
                />
                <input
                  type="search"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Filter files or risk…"
                  aria-label="Filter recent scans"
                  className="min-h-11 w-56 rounded-lg border border-white/15 bg-black/50 pr-3 pl-9 text-sm text-white placeholder:text-zinc-400 focus:border-white/50"
                />
              </div>
              {recentScans.length > 0 && (
                <button
                  type="button"
                  onClick={() => onOpenScan(recentScans[0].id)}
                  className="inline-flex min-h-11 cursor-pointer items-center gap-1 rounded-lg border border-white/20 bg-white/10 px-3.5 text-xs font-semibold text-white transition hover:bg-white/15"
                >
                  Latest report <RiArrowRightSLine className="size-3.5" aria-hidden="true" />
                </button>
              )}
            </div>
          </div>

          <div className="mt-4 overflow-x-auto">
            {recentScans.length === 0 ? (
              <div className="flex flex-col items-center justify-center gap-3 rounded-xl border border-white/10 bg-black/35 py-10 text-center">
                <p className="text-sm text-zinc-300">
                  No scans have been recorded yet in {rangeLabelMap[range].toLowerCase()}.
                </p>
                <button
                  type="button"
                  onClick={onNavigateSource}
                  className="inline-flex min-h-11 cursor-pointer items-center gap-2 rounded-xl bg-white px-4 text-sm font-semibold text-black transition hover:bg-zinc-200"
                >
                  <RiRadarLine className="size-4" aria-hidden="true" /> Run a hybrid scan
                </button>
              </div>
            ) : filteredScans.length === 0 ? (
              <div className="flex flex-col items-center justify-center gap-3 rounded-xl border border-white/10 bg-black/35 py-8 text-center">
                <p className="text-sm text-zinc-300">
                  No scans match <strong className="text-white">&ldquo;{search}&rdquo;</strong>.
                </p>
                <button
                  type="button"
                  onClick={() => setSearch("")}
                  className="min-h-10 cursor-pointer rounded-lg border border-white/20 bg-white/10 px-3.5 text-xs font-semibold text-white hover:bg-white/15"
                >
                  Clear filter
                </button>
              </div>
            ) : (
              <table className="w-full min-w-[660px] border-collapse text-left">
                <thead>
                  <tr className="font-mono text-[11px] font-semibold tracking-wider text-zinc-400 uppercase">
                    <th className="px-3 py-2">Target</th>
                    <th className="px-3 py-2">Scanned</th>
                    <th className="px-3 py-2">Findings</th>
                    <th className="px-3 py-2">Highest Risk</th>
                    <th className="px-3 py-2 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/10 text-sm text-zinc-300">
                  {filteredScans.map((row) => (
                    <tr key={row.id} className="transition hover:bg-white/5">
                      <td className="px-3 py-3">
                        <span className="flex items-center gap-2.5">
                          <span className="grid size-7 shrink-0 place-items-center rounded-md border border-white/15 bg-white/10 text-white">
                            {row.source_type === "directory" ? (
                              <RiFolderLine className="size-3.5" aria-hidden="true" />
                            ) : (
                              <RiFileCodeLine className="size-3.5" aria-hidden="true" />
                            )}
                          </span>
                          <div>
                            <strong className="block font-mono text-[13px] text-white">
                              {row.target_name}
                            </strong>
                            <span className="font-mono text-[11px] text-zinc-400">
                              #{row.id} · {row.model} · {row.duration_seconds.toFixed(1)}s
                            </span>
                          </div>
                        </span>
                      </td>
                      <td className="px-3 py-3 font-mono text-xs text-zinc-400">
                        {formatDateTime(row.created_at)}
                      </td>
                      <td className="px-3 py-3">
                        <span className="tabular-nums text-white">{row.grouped_findings}</span>{" "}
                        <span className="text-xs text-zinc-400">
                          ({row.true_positives} TP, {row.false_positives} FP
                          {row.needs_review > 0 ? `, ${row.needs_review} review` : ""})
                        </span>
                      </td>
                      <td className="px-3 py-3">
                        <span
                          className={`inline-block rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${severityBadgeClass(row.highest_severity)}`}
                        >
                          {row.highest_severity || "Clean"}
                        </span>
                      </td>
                      <td className="px-3 py-3 text-right">
                        <div className="inline-flex items-center gap-1">
                          <button
                            type="button"
                            onClick={() => onOpenScan(row.id)}
                            className="inline-flex min-h-10 cursor-pointer items-center gap-1 rounded-lg px-2.5 font-mono text-xs text-zinc-200 transition hover:bg-white/10 hover:text-white"
                          >
                            View report
                            <RiArrowRightSLine className="size-4" aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            disabled={deletingId === row.id}
                            aria-label={`Delete scan ${row.target_name}`}
                            onClick={async () => {
                              setDeletingId(row.id)
                              try {
                                await onDeleteScan(row.id)
                              } finally {
                                setDeletingId(null)
                              }
                            }}
                            className="grid size-9 cursor-pointer place-items-center rounded-lg text-zinc-400 transition hover:bg-red-500/15 hover:text-red-300 disabled:opacity-40"
                          >
                            <RiDeleteBinLine className="size-4" aria-hidden="true" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </article>
        </ScrollReveal>
      </section>
    </div>
  )
}
