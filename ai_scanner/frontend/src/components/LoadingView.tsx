import {
  RiAlertLine,
  RiArrowLeftLine,
  RiCheckLine,
  RiCloseLine,
  RiSparklingLine,
} from "@remixicon/react"
import { ScrollReveal } from "@/components/ScrollReveal"
import type { ScanJob } from "@/types"

interface LoadingViewProps {
  job: ScanJob | null
  filename: string
  onBackToScanner: () => void
}

export function LoadingView({ job, filename, onBackToScanner }: LoadingViewProps) {
  const percent = job ? Math.max(0, Math.min(100, job.progress)) : 5
  const isFailed = job?.status === "failed"
  const stages = job?.stages ?? [
    { id: "initializing", label: "Validating & sanitizing Python source", status: "running", detail: "" },
    { id: "sast", label: "Running Bandit deterministic SAST analysis", status: "pending", detail: "" },
    { id: "rag", label: "Retrieving OWASP/CWE/NVD context from ChromaDB", status: "pending", detail: "" },
    { id: "llm", label: "Triaging & verifying patches via local Ollama", status: "pending", detail: "" },
    { id: "saving", label: "Persisting report to local SQLite database", status: "pending", detail: "" },
  ]
  const activeStageLabel = job?.stage_label || "Initializing hybrid scan pipeline"

  return (
    <section className="flex min-h-[calc(100vh-140px)] flex-col items-center pt-6">
      <ol
        aria-label="Scan workflow steps"
        className="mx-auto grid w-full max-w-xl grid-cols-[auto_1fr_auto_1fr_auto] items-center gap-2 font-mono text-[11px] font-semibold tracking-wider text-zinc-400 uppercase"
      >
        <li className="flex items-center gap-2 text-emerald-300">
          <span className="grid size-7 place-items-center rounded-full border border-emerald-400/40 bg-emerald-500/15 text-emerald-300">
            <RiCheckLine className="size-3.5" aria-hidden="true" />
          </span>
          <span className="hidden sm:inline">Source input</span>
        </li>
        <li aria-hidden="true" className="h-px bg-white/15" />
        <li aria-current="step" className="flex items-center gap-2 text-white">
          <span className="grid size-7 place-items-center rounded-full border border-white bg-white/15 text-white">
            02
          </span>
          <span className="hidden sm:inline">Local analysis</span>
        </li>
        <li aria-hidden="true" className="h-px bg-white/15" />
        <li className="flex items-center gap-2">
          <span className="grid size-7 place-items-center rounded-full border border-white/20 bg-black/40">
            03
          </span>
          <span className="hidden sm:inline">Findings</span>
        </li>
      </ol>

      <div className="glass-card relative mt-8 flex w-full max-w-4xl flex-col items-center overflow-hidden rounded-2xl px-6 py-8 sm:px-10">
        {isFailed ? (
          <div className="grid size-24 place-items-center rounded-full border border-red-500/40 bg-red-500/15 text-red-300">
            <RiAlertLine className="size-10" aria-hidden="true" />
          </div>
        ) : (
          <div
            role="progressbar"
            aria-label="Local hybrid security scan progress"
            aria-valuenow={percent}
            aria-valuemin={0}
            aria-valuemax={100}
            className="relative grid size-36 place-items-center"
          >
            <div
              aria-hidden="true"
              className="motion-safe-spin absolute inset-2 animate-spin rounded-full border border-white/20 [animation-duration:5s]"
            >
              <i className="absolute top-2 left-5 size-2 rounded-full bg-white shadow-[0_0_12px_#fff]" />
            </div>
            <div className="grid size-20 place-items-center rounded-full border border-white/40 bg-white/10 text-white shadow-[0_0_40px_rgba(255,255,255,0.16)]">
              <div className="flex flex-col items-center">
                <RiSparklingLine className="size-6" aria-hidden="true" />
                <span className="tabular-nums mt-1 font-mono text-xs font-bold">{percent}%</span>
              </div>
            </div>
          </div>
        )}

        <div className="mt-4 text-center" aria-live="polite">
          <span className="font-mono text-[11px] font-semibold tracking-widest text-zinc-300 uppercase">
            02 · Hybrid Pipeline · {filename}
          </span>
          <h1 className="mt-1.5 text-2xl font-bold tracking-tight text-white">
            {isFailed ? "Scan failed" : activeStageLabel}
          </h1>
          <p className="mt-1.5 max-w-lg text-sm text-zinc-400">
            {isFailed
              ? "The local analysis pipeline encountered an error and could not complete."
              : "Executing deterministic Bandit SAST, ChromaDB OWASP/NVD retrieval, and local Ollama triage."}
          </p>
        </div>

        {isFailed && job?.error && (
          <div
            role="alert"
            className="mt-5 w-full rounded-xl border border-red-500/35 bg-red-950/40 px-4 py-3 text-sm text-red-200"
          >
            <strong className="block font-semibold text-red-100">Pipeline error</strong>
            <p className="mt-1 font-mono text-xs leading-relaxed">{job.error}</p>
          </div>
        )}

        {job?.ollama_warning && !isFailed && (
          <div
            role="note"
            className="mt-5 w-full rounded-xl border border-amber-500/35 bg-amber-950/35 px-4 py-3 text-xs leading-relaxed text-amber-200"
          >
            {job.ollama_warning}
          </div>
        )}

        <div className="mt-6 w-full space-y-2.5">
          {stages.map((stage, idx) => {
            const complete = stage.status === "completed"
            const active = stage.status === "running"
            const failed = stage.status === "failed"
            const skipped = stage.status === "skipped"
            const statusBadge = failed
              ? { label: "Failed", cls: "border-red-400/40 bg-red-500/15 text-red-200" }
              : complete
                ? { label: "Done", cls: "border-emerald-400/40 bg-emerald-500/15 text-emerald-200" }
                : active
                  ? { label: "Running", cls: "border-white/35 bg-white/15 text-white" }
                  : skipped
                    ? { label: "Skipped", cls: "border-white/15 bg-white/5 text-zinc-400" }
                    : { label: "Queued", cls: "border-white/10 bg-black/40 text-zinc-400" }
            return (
              <ScrollReveal key={stage.id} delayMs={idx * 60}>
              <div
                className={`flex flex-wrap items-center gap-3.5 rounded-xl border p-4 transition ${
                  failed
                    ? "border-red-500/40 bg-red-950/30"
                    : active
                      ? "border-white/45 bg-white/10"
                      : complete
                        ? "border-emerald-500/30 bg-emerald-500/10"
                        : skipped
                          ? "border-white/10 bg-black/25 opacity-75"
                          : "border-white/10 bg-black/40"
                }`}
              >
                <span
                  className={`grid size-7 shrink-0 place-items-center rounded-full border font-mono text-xs font-bold ${
                    failed
                      ? "border-red-400/50 bg-red-500/20 text-red-300"
                      : complete
                        ? "border-emerald-400/50 bg-emerald-500/20 text-emerald-300"
                        : active
                          ? "border-white text-white"
                          : "border-white/20 text-zinc-400"
                  }`}
                >
                  {complete ? (
                    <RiCheckLine className="size-3.5" aria-hidden="true" />
                  ) : failed ? (
                    <RiCloseLine className="size-3.5" aria-hidden="true" />
                  ) : (
                    idx + 1
                  )}
                </span>
                <div className="min-w-0 flex-1 break-words">
                  <strong className="block text-sm font-semibold text-white">{stage.label}</strong>
                  {stage.detail && (
                    <small className="mt-0.5 block text-xs leading-relaxed text-zinc-300">
                      {stage.detail}
                    </small>
                  )}
                </div>
                <span
                  className={`shrink-0 rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-semibold uppercase ${statusBadge.cls}`}
                >
                  {statusBadge.label}
                </span>
              </div>
              </ScrollReveal>
            )
          })}
        </div>

        <div
          aria-live="polite"
          className="mt-4 flex w-full flex-wrap items-center justify-between gap-3 rounded-xl border border-white/15 bg-black/50 px-4 py-3 font-mono text-xs"
        >
          <span className="flex items-center gap-2 font-semibold text-zinc-300">
            <i
              className={`size-1.5 rounded-full ${isFailed ? "bg-red-400" : "bg-emerald-400"}`}
              aria-hidden="true"
            />
            {isFailed ? "PIPELINE HALTED" : "LIVE LOCAL PIPELINE"}
          </span>
          <span className="tabular-nums text-zinc-300">
            Findings detected: <strong className="text-white">{job?.findings_found ?? 0}</strong> ·
            Analyzed: <strong className="text-white">{job?.findings_analyzed ?? 0}</strong>
          </span>
        </div>

        <button
          type="button"
          onClick={onBackToScanner}
          className="mt-5 inline-flex min-h-11 cursor-pointer items-center gap-2 rounded-xl border border-white/20 bg-white/5 px-4 text-sm font-medium text-zinc-200 transition hover:border-white/35 hover:bg-white/10 hover:text-white"
        >
          <RiArrowLeftLine className="size-4" aria-hidden="true" />{" "}
          {isFailed ? "Return to scanner" : "Back to scanner"}
        </button>
      </div>
    </section>
  )
}
