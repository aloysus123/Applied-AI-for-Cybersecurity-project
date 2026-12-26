import { useMemo, useRef, useState } from "react"
import {
  RiAlertLine,
  RiArrowLeftLine,
  RiArrowRightSLine,
  RiChat3Line,
  RiCheckLine,
  RiCodeSSlashLine,
  RiDatabase2Line,
  RiDeleteBinLine,
  RiDownload2Line,
  RiFileCodeLine,
  RiFileCopyLine,
  RiFolderLine,
  RiRadarLine,
  RiSearchLine,
  RiShieldCheckLine,
  RiSparklingLine,
  RiTimeLine,
} from "@remixicon/react"
import { api } from "@/api"
import { ScrollReveal } from "@/components/ScrollReveal"
import type { DiffMode, NormalizedFinding, ScanDetail, ScanSummary, SeverityFilter } from "@/types"

interface ResultsViewProps {
  scan: ScanDetail | null
  loading: boolean
  scans: ScanSummary[]
  scansLoading: boolean
  initialSeverity: SeverityFilter
  initialDiff: DiffMode
  showFalsePositives: boolean
  onSelectScan: (scanId: number) => void
  onBackToScans: () => void
  onDeleteScan: (scanId: number) => Promise<void>
  onNewScan: () => void
  onAskAbout: (scan: ScanDetail, finding: NormalizedFinding) => void
  onNotify: (msg: string, tone?: "default" | "error") => void
}

const SEVERITY_OPTIONS: { value: SeverityFilter; label: string }[] = [
  { value: "all", label: "All" },
  { value: "critical", label: "Critical" },
  { value: "high", label: "High" },
  { value: "medium", label: "Medium" },
  { value: "low", label: "Low" },
  { value: "suppressed", label: "Suppressed" },
]

function findingBucket(f: NormalizedFinding): Exclude<SeverityFilter, "all"> {
  if (f.verdict === "False Positive") return "suppressed"
  const s = (f.severity || "").toLowerCase()
  if (s === "critical") return "critical"
  if (s === "high") return "high"
  if (s === "low" || s === "info") return "low"
  return "medium"
}

function severityTone(bucket: Exclude<SeverityFilter, "all">): {
  badge: string
  bar: string
  cvss: string
} {
  if (bucket === "critical") {
    return {
      badge: "border-red-500/30 text-red-300",
      bar: "bg-red-500",
      cvss: "border-red-500/25 bg-red-500/10 text-red-300",
    }
  }
  if (bucket === "high") {
    return {
      badge: "border-orange-500/30 text-orange-300",
      bar: "bg-orange-500",
      cvss: "border-orange-500/25 bg-orange-500/10 text-orange-300",
    }
  }
  if (bucket === "medium") {
    return {
      badge: "border-amber-500/30 text-amber-300",
      bar: "bg-amber-500",
      cvss: "border-amber-500/25 bg-amber-500/10 text-amber-300",
    }
  }
  if (bucket === "low") {
    return {
      badge: "border-sky-500/30 text-sky-300",
      bar: "bg-sky-400",
      cvss: "border-sky-500/25 bg-sky-500/10 text-sky-300",
    }
  }
  return {
    badge: "border-emerald-500/30 text-emerald-300",
    bar: "bg-emerald-500",
    cvss: "border-emerald-500/25 bg-emerald-500/10 text-emerald-300",
  }
}

function scanRiskBadgeClass(sev: string): string {
  const s = (sev || "").toLowerCase()
  if (s === "critical") return "border-red-500/35 bg-red-500/15 text-red-300"
  if (s === "high") return "border-orange-500/35 bg-orange-500/15 text-orange-300"
  if (s === "medium") return "border-amber-500/35 bg-amber-500/15 text-amber-300"
  if (s === "low") return "border-sky-500/35 bg-sky-500/15 text-sky-300"
  return "border-emerald-500/35 bg-emerald-500/15 text-emerald-300"
}

function formatScanDate(iso: string): string {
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

export function ResultsView({
  scan,
  loading,
  scans,
  scansLoading,
  initialSeverity,
  initialDiff,
  showFalsePositives,
  onSelectScan,
  onBackToScans,
  onDeleteScan,
  onNewScan,
  onAskAbout,
  onNotify,
}: ResultsViewProps) {
  const findings = useMemo(() => scan?.findings ?? [], [scan])

  const [severity, setSeverity] = useState<SeverityFilter>(initialSeverity)
  const [search, setSearch] = useState("")
  const [scanSearch, setScanSearch] = useState("")
  const [deletingScanId, setDeletingScanId] = useState<number | null>(null)
  const [activeFindingId, setActiveFindingId] = useState<string>(() => findings[0]?.id ?? "")
  const [expandedRag, setExpandedRag] = useState<string | null>(() => findings[0]?.id ?? null)
  const [expandedCvss, setExpandedCvss] = useState<Record<string, boolean>>({})
  const [diffMode, setDiffMode] = useState<DiffMode>(initialDiff)
  const [copied, setCopied] = useState(false)
  const [patchHighlight, setPatchHighlight] = useState(false)
  const patchPanelRef = useRef<HTMLElement>(null)
  const patchHeadingRef = useRef<HTMLHeadingElement>(null)
  const highlightTimerRef = useRef<number | null>(null)

  const counts = useMemo(() => {
    const c: Record<SeverityFilter, number> = {
      all: findings.length,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      suppressed: 0,
    }
    for (const f of findings) {
      c[findingBucket(f)] += 1
    }
    return c
  }, [findings])

  const kpis = useMemo(() => {
    const truePositives = findings.filter((f) => f.verdict === "True Positive").length
    const falsePositives = findings.filter((f) => f.verdict === "False Positive").length
    const numericCvss = findings
      .map((f) => f.cvss_estimate)
      .filter((v): v is number => typeof v === "number" && !Number.isNaN(v))
    const highest = numericCvss.length > 0 ? Math.max(...numericCvss) : null
    return {
      truePositives: String(truePositives).padStart(2, "0"),
      falsePositives: String(falsePositives).padStart(2, "0"),
      highestCvss: highest !== null ? highest.toFixed(1) : "—",
      highestLabel:
        highest === null
          ? scan?.highest_severity || "N/A"
          : highest >= 9
            ? "Critical"
            : highest >= 7
              ? "High"
              : highest >= 4
                ? "Medium"
                : "Low",
    }
  }, [findings, scan?.highest_severity])

  const isMultiFile = useMemo(() => {
    if (!scan) return false
    if (scan.source_type === "directory") return true
    const uniqueFiles = new Set(findings.map((f) => f.filename).filter(Boolean))
    return uniqueFiles.size > 1
  }, [scan, findings])

  const visibleFindings = useMemo(() => {
    const q = search.trim().toLowerCase()
    return findings.filter((f) => {
      const bucket = findingBucket(f)
      if (severity === "all" && !showFalsePositives && bucket === "suppressed") {
        return false
      }
      const levelOk = severity === "all" || bucket === severity
      const searchOk =
        !q ||
        `${f.title} ${f.test_id} ${f.cwe_id} ${f.owasp_category} ${f.verdict} ${f.severity} ${f.filename}`
          .toLowerCase()
          .includes(q)
      return levelOk && searchOk
    })
  }, [findings, severity, search, showFalsePositives])

  const activeFinding =
    visibleFindings.length === 0
      ? null
      : (visibleFindings.find((f) => f.id === activeFindingId) ?? visibleFindings[0])

  const diffDelta = useMemo(() => {
    if (!activeFinding) return { removed: 0, added: 0 }
    return {
      removed: activeFinding.code_snippet ? activeFinding.code_snippet.split("\n").length : 0,
      added: activeFinding.patched_code ? activeFinding.patched_code.split("\n").length : 0,
    }
  }, [activeFinding])

  async function copyPatch() {
    if (!activeFinding?.patched_code) return
    if (!navigator.clipboard?.writeText) {
      onNotify("Clipboard API unavailable in this browser context.", "error")
      return
    }
    try {
      await navigator.clipboard.writeText(activeFinding.patched_code)
      setCopied(true)
      onNotify("Patched code copied to clipboard")
      window.setTimeout(() => setCopied(false), 1800)
    } catch {
      onNotify("Could not copy to clipboard. Copy the code manually.", "error")
    }
  }

  function handleSelectPatch(findingId: string) {
    setActiveFindingId(findingId)
    setCopied(false)
    setPatchHighlight(true)
    if (highlightTimerRef.current !== null) {
      window.clearTimeout(highlightTimerRef.current)
    }
    highlightTimerRef.current = window.setTimeout(() => {
      setPatchHighlight(false)
      highlightTimerRef.current = null
    }, 650)

    if (!window.matchMedia("(min-width: 1280px)").matches) {
      patchPanelRef.current?.scrollIntoView({ behavior: "smooth", block: "start" })
    }
    patchHeadingRef.current?.focus({ preventScroll: true })
  }

  const filteredScans = useMemo(() => {
    const q = scanSearch.trim().toLowerCase()
    if (!q) return scans
    return scans.filter(
      (s) =>
        s.target_name.toLowerCase().includes(q) ||
        (s.highest_severity || "").toLowerCase().includes(q) ||
        (s.model || "").toLowerCase().includes(q)
    )
  }, [scans, scanSearch])

  if (loading) {
    return (
      <div className="glass-card mx-auto max-w-2xl rounded-2xl p-10 text-center font-mono text-sm text-zinc-300">
        Loading persisted scan report…
      </div>
    )
  }

  if (!scan) {
    return (
      <div className="density-stack">
        <ScrollReveal delayMs={0}>
          <section className="flex flex-wrap items-end justify-between gap-4">
            <div>
              <p className="font-mono text-[11px] font-semibold tracking-[0.14em] text-zinc-300 uppercase">
                Scan Reports
              </p>
              <h1 className="mt-1.5 text-3xl font-bold tracking-tight text-white">Findings</h1>
              <p className="mt-1 text-sm text-zinc-400">
                Select a saved scan from the database to inspect its findings and patches.
              </p>
            </div>
            <button
              type="button"
              onClick={onNewScan}
              className="inline-flex min-h-11 cursor-pointer items-center gap-2 rounded-xl bg-white px-4 text-sm font-semibold text-black shadow-[0_8px_28px_rgba(255,255,255,0.16)] transition hover:bg-zinc-200"
            >
              <RiRadarLine className="size-4" aria-hidden="true" /> New scan
            </button>
          </section>
        </ScrollReveal>

        <section className="glass-card overflow-hidden rounded-2xl">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/10 bg-white/[0.03] px-5 py-4">
            <div className="flex items-center gap-2.5">
              <h2 className="text-base font-semibold text-white">Saved scans</h2>
              <span className="tabular-nums rounded bg-white/10 px-2 py-0.5 font-mono text-xs font-semibold text-zinc-200">
                {filteredScans.length}
              </span>
            </div>
            <div className="relative flex w-full items-center sm:w-80">
              <RiSearchLine
                className="pointer-events-none absolute left-3 size-4 text-zinc-400"
                aria-hidden="true"
              />
              <input
                type="search"
                value={scanSearch}
                onChange={(e) => setScanSearch(e.target.value)}
                placeholder="Filter by file, folder, risk, or model…"
                aria-label="Filter saved scans"
                className="min-h-10 w-full rounded-lg border border-white/15 bg-black/50 pr-3 pl-9 text-sm text-white placeholder:text-zinc-400 focus:border-white/50"
              />
            </div>
          </div>

          {scansLoading && scans.length === 0 ? (
            <div className="px-6 py-12 text-center font-mono text-xs text-zinc-400">
              Loading saved scans…
            </div>
          ) : scans.length === 0 ? (
            <div className="flex flex-col items-center justify-center gap-4 px-6 py-14 text-center">
              <span className="grid size-12 place-items-center rounded-xl border border-white/20 bg-white/10 text-white">
                <RiShieldCheckLine className="size-6" aria-hidden="true" />
              </span>
              <h3 className="text-lg font-semibold text-white">No saved scans yet</h3>
              <p className="max-w-md text-sm text-zinc-400">
                Run your first hybrid Python security scan to inspect Bandit SAST findings, ChromaDB
                RAG citations, and verified patches.
              </p>
              <button
                type="button"
                onClick={onNewScan}
                className="inline-flex min-h-11 cursor-pointer items-center gap-2 rounded-xl bg-white px-5 text-sm font-semibold text-black transition hover:bg-zinc-200"
              >
                <RiRadarLine className="size-4" aria-hidden="true" /> New hybrid scan
              </button>
            </div>
          ) : filteredScans.length === 0 ? (
            <div className="flex flex-col items-center justify-center gap-3 px-6 py-12 text-center">
              <p className="text-sm text-zinc-300">
                No scans match <strong className="text-white">&ldquo;{scanSearch}&rdquo;</strong>.
              </p>
              <button
                type="button"
                onClick={() => setScanSearch("")}
                className="min-h-10 cursor-pointer rounded-lg border border-white/20 bg-white/10 px-4 text-xs font-semibold text-white hover:bg-white/15"
              >
                Clear filter
              </button>
            </div>
          ) : (
            <div className="divide-y divide-white/10 p-4">
              <div className="space-y-3">
                {filteredScans.map((row, idx) => (
                  <ScrollReveal key={row.id} delayMs={Math.min(idx, 5) * 50}>
                    <div
                      role="button"
                      tabIndex={0}
                      onClick={() => onSelectScan(row.id)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault()
                          onSelectScan(row.id)
                        }
                      }}
                      className="flex cursor-pointer flex-wrap items-center justify-between gap-4 rounded-xl border border-white/15 bg-white/[0.035] p-4 transition hover:border-white/35 hover:bg-white/[0.07]"
                    >
                      <div className="flex min-w-0 flex-1 items-center gap-3.5">
                        <span className="grid size-10 shrink-0 place-items-center rounded-xl border border-white/15 bg-white/10 text-white">
                          {row.source_type === "directory" ? (
                            <RiFolderLine className="size-5" aria-hidden="true" />
                          ) : (
                            <RiFileCodeLine className="size-5" aria-hidden="true" />
                          )}
                        </span>
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <strong className="truncate font-mono text-sm font-semibold text-white">
                              {row.target_name}
                            </strong>
                            <span
                              className={`rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${scanRiskBadgeClass(row.highest_severity)}`}
                            >
                              {row.highest_severity || "Clean"}
                            </span>
                          </div>
                          <p className="mt-1 font-mono text-xs text-zinc-400">
                            Scan #{row.id} · {formatScanDate(row.created_at)} · {row.model} ·{" "}
                            {row.duration_seconds.toFixed(1)}s
                          </p>
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-4 text-xs">
                        <div className="flex items-center gap-3 font-mono">
                          <span className="text-zinc-300">
                            <strong className="tabular-nums text-white">
                              {row.grouped_findings}
                            </strong>{" "}
                            total
                          </span>
                          <span className="text-red-300">
                            <strong className="tabular-nums">{row.true_positives}</strong> TP
                          </span>
                          <span className="text-emerald-300">
                            <strong className="tabular-nums">{row.false_positives}</strong> FP
                          </span>
                        </div>

                        <div className="flex items-center gap-1.5">
                          <span className="inline-flex min-h-9 items-center gap-1 rounded-lg border border-white/20 bg-white/10 px-3 font-mono text-xs font-semibold text-white">
                            Inspect findings
                            <RiArrowRightSLine className="size-4" aria-hidden="true" />
                          </span>
                          <button
                            type="button"
                            disabled={deletingScanId === row.id}
                            aria-label={`Delete scan ${row.target_name}`}
                            onClick={async (e) => {
                              e.stopPropagation()
                              setDeletingScanId(row.id)
                              try {
                                await onDeleteScan(row.id)
                              } finally {
                                setDeletingScanId(null)
                              }
                            }}
                            className="grid size-9 cursor-pointer place-items-center rounded-lg border border-transparent text-zinc-400 transition hover:border-red-500/30 hover:bg-red-500/15 hover:text-red-300 disabled:opacity-40"
                          >
                            <RiDeleteBinLine className="size-4" aria-hidden="true" />
                          </button>
                        </div>
                      </div>
                    </div>
                  </ScrollReveal>
                ))}
              </div>
            </div>
          )}
        </section>
      </div>
    )
  }

  const pipelineStages = [
    {
      label: "Bandit SAST",
      detail:
        scan.timing.sast_ms !== undefined
          ? `${Math.round(scan.timing.sast_ms)} ms`
          : `${scan.summary.total_findings} raw`,
    },
    {
      label: "ChromaDB RAG",
      detail:
        scan.timing.rag_ms !== undefined ? `${Math.round(scan.timing.rag_ms)} ms` : "Grounded",
    },
    {
      label: "Ollama Triage",
      detail: scan.ollama_warning
        ? "Offline"
        : scan.timing.llm_ms !== undefined
          ? `${(scan.timing.llm_ms / 1000).toFixed(1)} s`
          : scan.model,
    },
    {
      label: "Patch Verify",
      detail: `${scan.summary.patches_verified} verified`,
    },
  ]

  return (
    <div className="density-stack">
      <section className="space-y-3">
        <button
          type="button"
          onClick={onBackToScans}
          className="inline-flex min-h-10 cursor-pointer items-center gap-2 rounded-lg border border-white/20 bg-white/10 px-3.5 text-sm font-semibold text-white transition hover:bg-white/15"
        >
          <RiArrowLeftLine className="size-4" aria-hidden="true" /> All scans
        </button>

        <div className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <p className="font-mono text-[11px] font-semibold tracking-[0.14em] text-zinc-300 uppercase">
              Scan #{scan.id} · {scan.model}
            </p>
            <h1 className="mt-1.5 text-3xl font-bold tracking-tight text-white">
              {scan.target_name}
            </h1>
            <p className="mt-1 text-sm text-zinc-400">
              {findings.length} {findings.length === 1 ? "finding" : "findings"} ·{" "}
              {counts.suppressed} false {counts.suppressed === 1 ? "positive" : "positives"}{" "}
              suppressed · completed in {scan.duration_seconds.toFixed(1)}s
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <a
              href={api.getScanExportUrl(scan.id)}
              download={`sentinelcode-scan-${scan.id}.json`}
              className="inline-flex min-h-11 items-center gap-2 rounded-lg border border-white/15 bg-black/45 px-3.5 text-sm font-medium text-zinc-200 transition hover:border-white/35 hover:text-white"
            >
              <RiDownload2Line className="size-4" aria-hidden="true" /> Export JSON
            </a>
            <button
              type="button"
              onClick={onNewScan}
              className="inline-flex min-h-11 cursor-pointer items-center gap-2 rounded-lg border border-white/25 bg-white/10 px-3.5 text-sm font-semibold text-white transition hover:bg-white/15"
            >
              <RiRadarLine className="size-4" aria-hidden="true" /> New scan
            </button>
          </div>
        </div>
      </section>

      {scan.ollama_warning && (
        <div
          role="note"
          className="flex items-start gap-3 rounded-xl border border-amber-500/35 bg-amber-950/35 px-4 py-3 text-sm text-amber-200"
        >
          <RiAlertLine className="mt-0.5 size-4 shrink-0 text-amber-400" aria-hidden="true" />
          <div>{scan.ollama_warning}</div>
        </div>
      )}

      <section className="glass-card overflow-x-clip rounded-2xl">
        <div className="border-b border-white/10 bg-white/[0.03] px-5 py-4">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-baseline gap-3">
              <span className="font-mono text-[11px] font-semibold tracking-wider text-zinc-300 uppercase">
                02 · Local Pipeline
              </span>
              <strong className="text-sm font-semibold text-white">Analysis complete</strong>
            </div>
            <span className="inline-flex items-center gap-2 font-mono text-[11px] font-semibold text-emerald-300">
              <i className="size-1.5 rounded-full bg-emerald-400" aria-hidden="true" /> PERSISTED IN
              SQLITE
            </span>
          </div>
          <div className="mt-3 grid grid-cols-2 gap-3 sm:grid-cols-4">
            {pipelineStages.map((stage) => (
              <div key={stage.label} className="flex items-center gap-2.5">
                <span className="grid size-6 shrink-0 place-items-center rounded-full border border-emerald-400/40 bg-emerald-500/15 text-emerald-300">
                  <RiCheckLine className="size-3.5" aria-hidden="true" />
                </span>
                <div>
                  <strong className="block text-xs font-semibold text-white">{stage.label}</strong>
                  <small className="font-mono text-[11px] text-zinc-400">{stage.detail}</small>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-2 border-b border-white/10 bg-black/35 lg:grid-cols-4">
          <ScrollReveal delayMs={0} className="border-r border-b border-white/10 lg:border-b-0">
            <div className="flex items-center gap-3 px-4 py-3.5">
              <span className="grid size-8 place-items-center rounded-lg border border-red-500/30 bg-red-500/10 text-red-400">
                <RiRadarLine className="size-4" aria-hidden="true" />
              </span>
              <div>
                <small className="block font-mono text-[11px] text-zinc-400">TRUE POSITIVES</small>
                <strong className="tabular-nums font-mono text-xl font-bold text-white">
                  {kpis.truePositives}
                </strong>
                <span className="ml-2 text-xs text-zinc-400">Confirmed</span>
              </div>
            </div>
          </ScrollReveal>
          <ScrollReveal delayMs={60} className="border-b border-white/10 lg:border-r lg:border-b-0">
            <div className="flex items-center gap-3 px-4 py-3.5">
              <span className="grid size-8 place-items-center rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-400">
                <RiShieldCheckLine className="size-4" aria-hidden="true" />
              </span>
              <div>
                <small className="block font-mono text-[11px] text-zinc-400">FALSE POSITIVES</small>
                <strong className="tabular-nums font-mono text-xl font-bold text-white">
                  {kpis.falsePositives}
                </strong>
                <span className="ml-2 text-xs text-zinc-400">Suppressed</span>
              </div>
            </div>
          </ScrollReveal>
          <ScrollReveal delayMs={120} className="border-r border-white/10">
            <div className="flex items-center gap-3 px-4 py-3.5">
              <span className="grid size-8 place-items-center rounded-lg border border-amber-500/30 bg-amber-500/10 text-amber-400">
                <RiSparklingLine className="size-4" aria-hidden="true" />
              </span>
              <div>
                <small className="block font-mono text-[11px] text-zinc-400">HIGHEST CVSS</small>
                <strong className="tabular-nums font-mono text-xl font-bold text-white">
                  {kpis.highestCvss}
                </strong>
                <span className="ml-2 text-xs text-zinc-400">{kpis.highestLabel}</span>
              </div>
            </div>
          </ScrollReveal>
          <ScrollReveal delayMs={180}>
            <div className="flex items-center gap-3 px-4 py-3.5">
              <span className="grid size-8 place-items-center rounded-lg border border-white/20 bg-white/10 text-white">
                <RiTimeLine className="size-4" aria-hidden="true" />
              </span>
              <div>
                <small className="block font-mono text-[11px] text-zinc-400">PATCHES VERIFIED</small>
                <strong className="tabular-nums font-mono text-xl font-bold text-white">
                  {scan.summary.patches_verified}
                </strong>
                <span className="ml-2 text-xs text-zinc-400">
                  {scan.summary.patches_failed > 0
                    ? `${scan.summary.patches_failed} failed`
                    : "AST + Bandit"}
                </span>
              </div>
            </div>
          </ScrollReveal>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/10 px-4 py-3">
          <div className="flex items-center gap-2.5">
            <h2 className="text-base font-semibold text-white">Findings</h2>
            <span className="tabular-nums rounded bg-white/10 px-2 py-0.5 font-mono text-xs font-semibold text-zinc-200">
              {visibleFindings.length} {visibleFindings.length === 1 ? "result" : "results"}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-2.5">
            <div className="flex flex-wrap gap-1.5" role="group" aria-label="Filter by severity">
              {SEVERITY_OPTIONS.map((opt) => (
                <button
                  key={opt.value}
                  type="button"
                  aria-pressed={severity === opt.value}
                  onClick={() => setSeverity(opt.value)}
                  className={`inline-flex min-h-10 cursor-pointer items-center gap-2 rounded-full border px-3 text-xs font-semibold transition ${
                    severity === opt.value
                      ? "border-white bg-white/15 text-white"
                      : "border-white/15 bg-black/45 text-zinc-300 hover:border-white/30 hover:text-white"
                  }`}
                >
                  {opt.label}
                  <span className="tabular-nums rounded-full bg-white/15 px-1.5 py-0.5 font-mono text-[11px]">
                    {counts[opt.value]}
                  </span>
                </button>
              ))}
            </div>
            <div className="relative flex w-full items-center sm:w-72 md:w-80">
              <RiSearchLine
                className="pointer-events-none absolute left-3 size-4 text-zinc-400"
                aria-hidden="true"
              />
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search file, CWE, Bandit ID…"
                aria-label="Search findings"
                className="min-h-10 w-full rounded-lg border border-white/15 bg-black/45 pr-3 pl-9 text-sm text-white placeholder:text-zinc-400 focus:border-white/50"
              />
            </div>
          </div>
        </div>

        {findings.length === 0 ? (
          <div className="flex flex-col items-center justify-center gap-3 px-4 py-14 text-center">
            <span className="grid size-12 place-items-center rounded-xl border border-emerald-500/35 bg-emerald-500/15 text-emerald-300">
              <RiShieldCheckLine className="size-6" aria-hidden="true" />
            </span>
            <h3 className="text-lg font-semibold text-white">No vulnerabilities detected</h3>
            <p className="max-w-md text-sm text-zinc-400">
              Bandit SAST found 0 security issues in{" "}
              <code className="font-mono text-zinc-200">{scan.target_name}</code>.
            </p>
            <button
              type="button"
              onClick={onNewScan}
              className="mt-1 min-h-11 cursor-pointer rounded-xl border border-white/25 bg-white/10 px-4 text-sm font-semibold text-white hover:bg-white/15"
            >
              Scan another file
            </button>
          </div>
        ) : visibleFindings.length === 0 ? (
          <div className="flex flex-col items-center justify-center gap-3 px-4 py-12 text-center">
            <p className="text-sm text-zinc-300">
              No findings match the current severity filter and search query.
            </p>
            <button
              type="button"
              onClick={() => {
                setSeverity("all")
                setSearch("")
              }}
              className="min-h-11 cursor-pointer rounded-xl border border-white/25 bg-white/10 px-4 text-sm font-semibold text-white hover:bg-white/15"
            >
              Clear search &amp; filters
            </button>
          </div>
        ) : (
          <div className="grid items-start gap-5 p-4 xl:grid-cols-[minmax(0,1.05fr)_minmax(0,1fr)]">
            <div className="space-y-3">
              {visibleFindings.map((finding, cardIdx) => {
                const selected = activeFinding?.id === finding.id
                const ragOpen = expandedRag === finding.id
                const ragPanelId = `rag-panel-${finding.id}`
                const bucket = findingBucket(finding)
                const tone = severityTone(bucket)
                const cvssDisplay =
                  typeof finding.cvss_estimate === "number"
                    ? finding.cvss_estimate.toFixed(1)
                    : "N/A"
                const cvssPct =
                  typeof finding.cvss_estimate === "number"
                    ? Math.max(0, Math.min(100, Math.round(finding.cvss_estimate * 10)))
                    : 0
                const lineLabel =
                  finding.grouped_lines.length > 1
                    ? `LINES ${finding.grouped_lines.join(", ")}`
                    : `LINE ${finding.line_number}`

                return (
                  <ScrollReveal key={finding.id} delayMs={Math.min(cardIdx, 4) * 50}>
                  <article
                    className={`overflow-hidden rounded-xl border transition ${
                      selected
                        ? "border-white/35 bg-white/[0.08]"
                        : "border-white/15 bg-white/[0.035] hover:bg-white/[0.06]"
                    }`}
                  >
                    <div className="p-4">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-[11px] font-semibold uppercase ${
                            finding.verdict === "False Positive"
                              ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                              : finding.verdict === "Needs Review"
                                ? "border-amber-500/30 bg-amber-500/10 text-amber-300"
                                : "border-red-500/30 bg-red-500/10 text-red-300"
                          }`}
                        >
                          <i className="size-1.5 rounded-full bg-current" aria-hidden="true" />
                          {finding.verdict}
                        </span>
                        <span
                          className={`rounded border px-2 py-0.5 font-mono text-[11px] font-semibold uppercase ${tone.badge}`}
                        >
                          {bucket === "suppressed" ? "SUPPRESSED" : finding.severity.toUpperCase()}
                        </span>
                        {finding.security_metadata.prompt_injection_detected && (
                          <span className="rounded border border-red-500/40 bg-red-950/60 px-2 py-0.5 font-mono text-[11px] font-semibold text-red-200 uppercase">
                            Prompt Injection Flagged
                          </span>
                        )}
                        <span className="tabular-nums ml-auto truncate font-mono text-xs font-semibold text-zinc-300">
                          {isMultiFile && finding.filename ? `${finding.filename} · ` : ""}
                          {lineLabel}
                        </span>
                      </div>

                      <h3 className="mt-2.5 text-base font-semibold text-white">{finding.title}</h3>
                      {finding.rationale && (
                        <p className="mt-1 text-sm leading-relaxed text-zinc-300">
                          {finding.rationale}
                        </p>
                      )}
                      {finding.error && (
                        <p className="mt-1.5 rounded-lg border border-amber-500/30 bg-amber-950/30 px-2.5 py-1.5 font-mono text-xs text-amber-200">
                          {finding.error}
                        </p>
                      )}

                      <div className="mt-3 flex flex-wrap gap-1.5 font-mono text-xs">
                        <span className="rounded border border-white/15 bg-black/40 px-2 py-0.5 text-zinc-200">
                          {finding.grouped_test_ids.join(", ")}
                        </span>
                        <span className="rounded border border-white/15 bg-black/40 px-2 py-0.5 text-zinc-200">
                          {finding.cwe_id}
                        </span>
                        <span className="rounded border border-white/15 bg-black/40 px-2 py-0.5 text-zinc-200">
                          {finding.owasp_category}
                        </span>
                        <span className={`tabular-nums rounded border px-2 py-0.5 ${tone.cvss}`}>
                          CVSS {cvssDisplay}
                        </span>
                      </div>

                      {typeof finding.cvss_estimate === "number" && (
                        <div className="mt-3 space-y-2">
                          <div className="flex flex-wrap items-center gap-3">
                            <div className="h-1.5 w-32 overflow-hidden rounded-full bg-white/10">
                              <span
                                className={`block h-full rounded-full ${tone.bar}`}
                                style={{ width: `${cvssPct}%` }}
                              />
                            </div>
                            <span className="tabular-nums font-mono text-[11px] text-zinc-400">
                              {cvssDisplay} / 10.0
                            </span>
                            {finding.cvss_vector && (
                              <button
                                type="button"
                                aria-expanded={Boolean(expandedCvss[finding.id])}
                                onClick={() =>
                                  setExpandedCvss((prev) => ({
                                    ...prev,
                                    [finding.id]: !prev[finding.id],
                                  }))
                                }
                                className="cursor-pointer rounded border border-white/15 bg-white/5 px-2 py-0.5 font-mono text-[11px] text-zinc-300 transition hover:border-white/35 hover:bg-white/10 hover:text-white"
                              >
                                {expandedCvss[finding.id] ? "Hide CVSS vector" : "CVSS vector"}
                              </button>
                            )}
                          </div>
                          {finding.cvss_vector && expandedCvss[finding.id] && (
                            <div className="rounded-lg border border-white/15 bg-black/45 px-2.5 py-1.5 font-mono text-[11px] break-all text-zinc-200">
                              {finding.cvss_vector}
                            </div>
                          )}
                        </div>
                      )}

                      <div className="mt-3 border-t border-white/10 pt-2">
                        <button
                          type="button"
                          aria-expanded={ragOpen}
                          aria-controls={ragPanelId}
                          onClick={() => setExpandedRag(ragOpen ? null : finding.id)}
                          className="flex min-h-11 w-full cursor-pointer items-center gap-2.5 text-left"
                        >
                          <span className="grid size-6 place-items-center rounded border border-white/15 bg-white/10 text-white">
                            <RiDatabase2Line className="size-3.5" aria-hidden="true" />
                          </span>
                          <span className="flex-1">
                            <small className="block font-mono text-[11px] tracking-wider text-zinc-400 uppercase">
                              ChromaDB RAG Grounding
                            </small>
                            <strong className="text-xs font-semibold text-zinc-200">
                              {finding.references.length}{" "}
                              {finding.references.length === 1 ? "reference" : "references"} ·{" "}
                              {finding.rag_summary.retrieval_tier || "local"}
                              {finding.rag_summary.zero_shot_guardrail
                                ? " · zero-shot guardrail"
                                : ""}
                            </strong>
                          </span>
                          <RiArrowRightSLine
                            aria-hidden="true"
                            className={`size-4 text-zinc-400 transition-transform ${ragOpen ? "rotate-90" : ""}`}
                          />
                        </button>
                        {ragOpen && (
                          <div
                            id={ragPanelId}
                            className="mt-2 space-y-2 rounded-lg border border-white/15 bg-black/45 p-3 font-mono text-xs leading-relaxed text-zinc-300"
                          >
                            {finding.references.length === 0 ? (
                              <p className="text-zinc-400">
                                No matching ChromaDB chunks retrieved for {finding.cwe_id}.
                              </p>
                            ) : (
                              finding.references.map((ref, idx) => (
                                <div
                                  key={`${ref.source}-${idx}`}
                                  className="rounded border border-white/10 bg-white/[0.03] px-2.5 py-2"
                                >
                                  <div className="flex flex-wrap items-center gap-2 text-[11px]">
                                    <span className="rounded bg-white/10 px-1.5 py-0.5 font-semibold text-white uppercase">
                                      {ref.doc_type || "REF"}
                                    </span>
                                    <span className="text-zinc-400">{ref.cwe_id}</span>
                                    <span className="ml-auto truncate text-zinc-500">
                                      {ref.source}
                                    </span>
                                  </div>
                                  <p className="mt-1 text-zinc-200">{ref.title || ref.source}</p>
                                </div>
                              ))
                            )}
                          </div>
                        )}
                      </div>
                    </div>

                    <div className="grid grid-cols-2 border-t border-white/10">
                      <button
                        type="button"
                        onClick={() => handleSelectPatch(finding.id)}
                        className={`flex min-h-11 cursor-pointer items-center justify-center gap-2 text-sm font-medium transition ${
                          selected
                            ? "bg-white/15 text-white"
                            : "bg-black/35 text-zinc-200 hover:bg-white/10 hover:text-white"
                        }`}
                      >
                        <RiCodeSSlashLine className="size-4" aria-hidden="true" />{" "}
                        {selected ? "Viewing patch" : "View secure patch"}
                      </button>
                      <button
                        type="button"
                        onClick={() => onAskAbout(scan, finding)}
                        className="flex min-h-11 cursor-pointer items-center justify-center gap-2 border-l border-white/10 bg-black/35 text-sm font-medium text-white transition hover:bg-white/10"
                      >
                        <RiChat3Line className="size-4" aria-hidden="true" /> Ask about this issue
                      </button>
                    </div>
                  </article>
                  </ScrollReveal>
                )
              })}
            </div>

            {activeFinding && (
              <section
                ref={patchPanelRef}
                className={`overflow-hidden rounded-xl border bg-white/[0.04] backdrop-blur-md transition-all duration-300 xl:sticky xl:top-24 xl:max-h-[calc(100vh-7.5rem)] xl:overflow-y-auto ${
                  patchHighlight
                    ? "border-white/55 ring-2 ring-white/50"
                    : "border-white/15"
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/10 px-4 py-3.5">
                  <div className="min-w-0 flex-1">
                    <h2
                      ref={patchHeadingRef}
                      tabIndex={-1}
                      className="text-base font-semibold text-white outline-none"
                    >
                      Secure patch
                    </h2>
                    <p className="mt-0.5 truncate font-mono text-xs text-zinc-400">
                      {isMultiFile && activeFinding.filename ? `${activeFinding.filename} · ` : ""}
                      {activeFinding.test_id} · {activeFinding.cwe_id} · line{" "}
                      {activeFinding.line_number}
                    </p>
                  </div>
                  {activeFinding.patched_code.trim() && (
                    <div className="inline-flex shrink-0 rounded-lg border border-white/15 bg-black/45 p-0.5">
                      {(["unified", "split"] as const).map((mode) => (
                        <button
                          key={mode}
                          type="button"
                          aria-pressed={diffMode === mode}
                          onClick={() => setDiffMode(mode)}
                          className={`min-h-10 cursor-pointer rounded-md px-3 text-xs font-semibold capitalize transition ${
                            diffMode === mode
                              ? "bg-white/15 text-white"
                              : "text-zinc-400 hover:text-white"
                          }`}
                        >
                          {mode}
                        </button>
                      ))}
                    </div>
                  )}
                </div>

                {activeFinding.remediation_explanation && (
                  <div className="flex gap-3 border-b border-white/10 bg-white/[0.03] px-4 py-3">
                    <span className="grid size-6 shrink-0 place-items-center rounded bg-white/10 text-white">
                      <RiSparklingLine className="size-3.5" aria-hidden="true" />
                    </span>
                    <p className="text-xs leading-relaxed text-zinc-300">
                      <strong className="mb-0.5 block text-white">Remediation guidance</strong>
                      {activeFinding.remediation_explanation}
                    </p>
                  </div>
                )}

                {!activeFinding.patched_code.trim() ? (
                  <div className="space-y-3 bg-black/50 p-4 text-xs text-zinc-300">
                    <p className="leading-relaxed text-zinc-300">
                      {activeFinding.verdict === "False Positive"
                        ? "No code change required — finding was triaged as a False Positive."
                        : "No automated patch was generated for this finding. Review the vulnerable snippet below or ask the AI assistant for remediation help."}
                    </p>
                    {activeFinding.code_snippet && (
                      <div className="overflow-x-auto rounded-lg border border-white/15 bg-black/70 py-2 font-mono text-xs leading-5">
                        <div className="mb-1.5 border-b border-white/10 px-3 pb-1.5 text-[11px] font-semibold tracking-wider text-zinc-400 uppercase">
                          Flagged snippet · {activeFinding.filename || scan.target_name}
                        </div>
                        {activeFinding.code_snippet.split("\n").map((lineText, idx) => (
                          <div
                            key={`snippet-${idx}`}
                            className="grid grid-cols-[44px_minmax(0,1fr)] items-start hover:bg-white/[0.03]"
                          >
                            <span className="tabular-nums border-r border-white/10 px-2 py-0.5 text-right text-zinc-500 select-none">
                              {activeFinding.line_number + idx}
                            </span>
                            <code className="px-3 py-0.5 whitespace-pre text-zinc-100">
                              {lineText || " "}
                            </code>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                ) : diffMode === "unified" ? (
                  <div className="overflow-x-auto bg-black/60 font-mono text-xs leading-5">
                    <div className="flex justify-between border-b border-white/10 bg-white/5 px-3 py-2 text-zinc-400">
                      <span>{activeFinding.filename || scan.target_name}</span>
                      <span className="tabular-nums">
                        −{diffDelta.removed} +{diffDelta.added}
                      </span>
                    </div>
                    {activeFinding.code_snippet &&
                      activeFinding.code_snippet.split("\n").map((lineText, idx) => (
                        <div
                          key={`old-${idx}`}
                          className="grid grid-cols-[44px_22px_minmax(0,1fr)] items-start bg-red-500/10 text-red-200"
                        >
                          <span className="tabular-nums border-r border-red-500/20 py-0.5 text-center text-red-400 select-none">
                            {activeFinding.line_number + idx}
                          </span>
                          <span className="border-r border-red-500/20 py-0.5 text-center text-red-400 select-none">
                            −
                          </span>
                          <code className="px-3 py-0.5 whitespace-pre">{lineText || " "}</code>
                        </div>
                      ))}
                    {activeFinding.patched_code.split("\n").map((lineText, idx) => (
                      <div
                        key={`new-${idx}`}
                        className="grid grid-cols-[44px_22px_minmax(0,1fr)] items-start bg-emerald-500/10 text-emerald-200"
                      >
                        <span className="tabular-nums border-r border-emerald-500/20 py-0.5 text-center text-emerald-400 select-none">
                          {activeFinding.line_number + idx}
                        </span>
                        <span className="border-r border-emerald-500/20 py-0.5 text-center text-emerald-400 select-none">
                          +
                        </span>
                        <code className="px-3 py-0.5 whitespace-pre">{lineText || " "}</code>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="grid grid-cols-1 divide-y divide-white/10 bg-black/60 font-mono text-xs leading-5 sm:grid-cols-2 sm:divide-x sm:divide-y-0">
                    <div className="overflow-x-auto py-2">
                      <span className="mb-1.5 block px-3 text-[11px] font-bold text-red-400">
                        VULNERABLE
                      </span>
                      {(activeFinding.code_snippet || "(snippet unavailable)")
                        .split("\n")
                        .map((lineText, idx) => (
                          <div
                            key={`split-old-${idx}`}
                            className="grid grid-cols-[40px_minmax(0,1fr)] items-start hover:bg-white/[0.03]"
                          >
                            <span className="tabular-nums border-r border-white/10 px-2 py-0.5 text-right text-zinc-500 select-none">
                              {activeFinding.line_number + idx}
                            </span>
                            <code className="px-3 py-0.5 whitespace-pre text-zinc-300">
                              {lineText || " "}
                            </code>
                          </div>
                        ))}
                    </div>
                    <div className="overflow-x-auto py-2">
                      <span className="mb-1.5 block px-3 text-[11px] font-bold text-emerald-400">
                        PATCHED
                      </span>
                      {activeFinding.patched_code.split("\n").map((lineText, idx) => (
                        <div
                          key={`split-new-${idx}`}
                          className="grid grid-cols-[40px_minmax(0,1fr)] items-start hover:bg-white/[0.03]"
                        >
                          <span className="tabular-nums border-r border-white/10 px-2 py-0.5 text-right text-zinc-500 select-none">
                            {activeFinding.line_number + idx}
                          </span>
                          <code className="px-3 py-0.5 whitespace-pre text-zinc-200">
                            {lineText || " "}
                          </code>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
                  <span className="flex items-center gap-1.5 text-xs text-zinc-300">
                    {activeFinding.patch_verification.status === "passed" ? (
                      <>
                        <RiShieldCheckLine
                          className="size-4 text-emerald-400"
                          aria-hidden="true"
                        />
                        <span className="text-emerald-300">
                          Verified (AST + Bandit clean
                          {activeFinding.patch_verification.retries_used > 0
                            ? ` · ${activeFinding.patch_verification.retries_used} retry`
                            : ""}
                          )
                        </span>
                      </>
                    ) : activeFinding.patch_verification.status === "failed" ? (
                      <>
                        <RiAlertLine className="size-4 text-amber-400" aria-hidden="true" />
                        <span className="text-amber-300">
                          Verification failed — review carefully
                        </span>
                      </>
                    ) : (
                      <>
                        <RiShieldCheckLine className="size-4 text-zinc-400" aria-hidden="true" />
                        <span className="text-zinc-400">Verification skipped</span>
                      </>
                    )}
                  </span>
                  {activeFinding.patched_code && (
                    <button
                      type="button"
                      onClick={copyPatch}
                      className="inline-flex min-h-11 cursor-pointer items-center gap-2 rounded-lg border border-white/25 bg-white/10 px-3.5 text-xs font-semibold text-white transition hover:bg-white/15"
                    >
                      {copied ? (
                        <>
                          <RiCheckLine className="size-4 text-emerald-400" aria-hidden="true" />{" "}
                          Copied
                        </>
                      ) : (
                        <>
                          <RiFileCopyLine className="size-4" aria-hidden="true" /> Copy patched code
                        </>
                      )}
                    </button>
                  )}
                </div>
              </section>
            )}
          </div>
        )}
      </section>
    </div>
  )
}
