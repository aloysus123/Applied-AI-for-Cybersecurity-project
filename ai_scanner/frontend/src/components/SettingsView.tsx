import { type FormEvent, useMemo, useState } from "react"
import {
  RiChat3Line,
  RiDatabase2Line,
  RiDeleteBinLine,
  RiLogoutBoxRLine,
  RiRadarLine,
  RiRefreshLine,
  RiSearchLine,
  RiShieldCheckLine,
} from "@remixicon/react"
import { api } from "@/api"
import { ScrollReveal } from "@/components/ScrollReveal"
import type {
  BackendPreferences,
  DensityMode,
  DiffMode,
  HealthStatus,
  Profile,
  RagQueryResult,
  SeverityFilter,
  UiPreferences,
} from "@/types"

interface SettingsViewProps {
  profile: Profile
  preferences: BackendPreferences
  uiPreferences: UiPreferences
  health: HealthStatus | null
  refreshingHealth: boolean
  onUpdatePreferences: (partial: Partial<BackendPreferences>) => Promise<void>
  onUpdateUiPreferences: (next: UiPreferences) => void
  onRefreshHealth: () => Promise<void>
  onClearChat: () => Promise<boolean>
  onLogout: () => Promise<void>
}

export function SettingsView({
  profile,
  preferences,
  uiPreferences,
  health,
  refreshingHealth,
  onUpdatePreferences,
  onUpdateUiPreferences,
  onRefreshHealth,
  onClearChat,
  onLogout,
}: SettingsViewProps) {
  const [confirmClear, setConfirmClear] = useState(false)
  const [notice, setNotice] = useState("")

  // Direct RAG knowledge base lookup state
  const [ragCwe, setRagCwe] = useState("CWE-89")
  const [ragQuery, setRagQuery] = useState("")
  const [ragLoading, setRagLoading] = useState(false)
  const [ragResult, setRagResult] = useState<RagQueryResult | null>(null)
  const [ragError, setRagError] = useState<string | null>(null)

  const modelOptions = useMemo(() => {
    const set = new Set<string>()
    if (preferences.default_model) set.add(preferences.default_model)
    if (health?.ollama.configured_model) set.add(health.ollama.configured_model)
    for (const m of health?.ollama.available_models ?? []) {
      if (m) set.add(m)
    }
    return Array.from(set)
  }, [preferences.default_model, health])

  async function handleRagSearch(e: FormEvent) {
    e.preventDefault()
    setRagLoading(true)
    setRagError(null)
    try {
      const res = await api.queryRag({
        cwe_id: ragCwe.trim() || undefined,
        query: ragQuery.trim() || undefined,
        top_k: preferences.top_k,
      })
      setRagResult(res)
    } catch (err) {
      setRagError(err instanceof Error ? err.message : "RAG query failed.")
    } finally {
      setRagLoading(false)
    }
  }

  return (
    <section className="density-stack mx-auto max-w-5xl">
      <header>
        <p className="font-mono text-[11px] font-semibold tracking-[0.14em] text-zinc-300 uppercase">
          Workspace Preferences
        </p>
        <h1 className="mt-1.5 text-3xl font-bold tracking-tight text-white">Settings</h1>
        <p className="mt-1 text-sm text-zinc-400">
          Configure hybrid scan pipeline defaults, inspect local engine health, and query the
          ChromaDB security knowledge base.
        </p>
      </header>

      <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1.65fr)_minmax(0,1fr)]">
        <div className="space-y-4">
          <ScrollReveal delayMs={0}>
          <section className="glass-card overflow-hidden rounded-2xl">
            <header className="flex items-start gap-3 border-b border-white/10 bg-white/[0.03] p-5">
              <span className="grid size-10 shrink-0 place-items-center rounded-xl border border-white/20 bg-white/10 text-white">
                <RiRadarLine className="size-5" aria-hidden="true" />
              </span>
              <div>
                <h2 className="font-semibold text-white">Hybrid Scan Pipeline</h2>
                <p className="mt-0.5 text-sm text-zinc-400">
                  Persisted per user in SQLite and applied to every new scan.
                </p>
              </div>
            </header>

            <div className="divide-y divide-white/10 px-5">
              <div className="flex flex-col justify-between gap-3 py-4 sm:flex-row sm:items-center">
                <div>
                  <label htmlFor="pref-model" className="text-sm font-semibold text-white">
                    Default Ollama model
                  </label>
                  <p className="mt-0.5 text-sm text-zinc-400">
                    Local LLM used for vulnerability triage, patch generation, and chat.
                  </p>
                </div>
                <select
                  id="pref-model"
                  value={preferences.default_model}
                  onChange={(e) => onUpdatePreferences({ default_model: e.target.value })}
                  className="min-h-11 rounded-lg border border-white/20 bg-black/60 px-3 font-mono text-sm text-white"
                >
                  {modelOptions.map((m) => (
                    <option key={m} value={m}>
                      {m}
                    </option>
                  ))}
                </select>
              </div>

              <div className="flex flex-col justify-between gap-3 py-4 sm:flex-row sm:items-center">
                <div>
                  <label htmlFor="pref-topk" className="text-sm font-semibold text-white">
                    RAG retrieval Top-K chunks
                  </label>
                  <p className="mt-0.5 text-sm text-zinc-400">
                    Number of ChromaDB OWASP/CWE/NVD chunks retrieved per finding (1–15).
                  </p>
                </div>
                <input
                  id="pref-topk"
                  type="number"
                  min={1}
                  max={15}
                  value={preferences.top_k}
                  onChange={(e) =>
                    onUpdatePreferences({
                      top_k: Math.max(1, Math.min(15, Number(e.target.value) || 5)),
                    })
                  }
                  className="min-h-11 w-24 rounded-lg border border-white/20 bg-black/60 px-3 font-mono text-sm text-white"
                />
              </div>

              <div className="flex flex-col justify-between gap-3 py-4 sm:flex-row sm:items-center">
                <div>
                  <label htmlFor="pref-max-findings" className="text-sm font-semibold text-white">
                    Max findings per scan
                  </label>
                  <p className="mt-0.5 text-sm text-zinc-400">
                    Upper bound on prioritized findings sent to LLM triage (1–100).
                  </p>
                </div>
                <input
                  id="pref-max-findings"
                  type="number"
                  min={1}
                  max={100}
                  value={preferences.max_findings}
                  onChange={(e) =>
                    onUpdatePreferences({
                      max_findings: Math.max(1, Math.min(100, Number(e.target.value) || 20)),
                    })
                  }
                  className="min-h-11 w-24 rounded-lg border border-white/20 bg-black/60 px-3 font-mono text-sm text-white"
                />
              </div>

              <label className="flex min-h-11 cursor-pointer items-center justify-between gap-4 py-4">
                <span>
                  <span className="block text-sm font-semibold text-white">
                    Automated patch verification (AST + Bandit)
                  </span>
                  <span className="mt-0.5 block text-sm text-zinc-400">
                    Re-parse and re-scan every LLM patch and retry automatically if issues remain.
                  </span>
                </span>
                <input
                  type="checkbox"
                  checked={preferences.verify_patches}
                  onChange={(e) => onUpdatePreferences({ verify_patches: e.target.checked })}
                  className="size-5 cursor-pointer accent-white"
                />
              </label>

              <div className="flex flex-col justify-between gap-3 py-4 sm:flex-row sm:items-center">
                <div>
                  <label htmlFor="pref-retries" className="text-sm font-semibold text-white">
                    Max patch verification retries
                  </label>
                  <p className="mt-0.5 text-sm text-zinc-400">
                    Self-healing retry attempts if a generated patch fails verification (0–5).
                  </p>
                </div>
                <input
                  id="pref-retries"
                  type="number"
                  min={0}
                  max={5}
                  value={preferences.max_patch_retries}
                  onChange={(e) =>
                    onUpdatePreferences({
                      max_patch_retries: Math.max(0, Math.min(5, Number(e.target.value) || 0)),
                    })
                  }
                  className="min-h-11 w-24 rounded-lg border border-white/20 bg-black/60 px-3 font-mono text-sm text-white"
                />
              </div>

              <label className="flex min-h-11 cursor-pointer items-center justify-between gap-4 py-4">
                <span>
                  <span className="block text-sm font-semibold text-white">
                    Group nearby SAST findings
                  </span>
                  <span className="mt-0.5 block text-sm text-zinc-400">
                    Merge adjacent Bandit alerts with the same CWE before LLM triage.
                  </span>
                </span>
                <input
                  type="checkbox"
                  checked={preferences.group_nearby}
                  onChange={(e) => onUpdatePreferences({ group_nearby: e.target.checked })}
                  className="size-5 cursor-pointer accent-white"
                />
              </label>

              <label className="flex min-h-11 cursor-pointer items-center justify-between gap-4 py-4">
                <span>
                  <span className="block text-sm font-semibold text-white">
                    Show false positives in &ldquo;All&rdquo; view
                  </span>
                  <span className="mt-0.5 block text-sm text-zinc-400">
                    Include suppressed False Positive findings when viewing all results.
                  </span>
                </span>
                <input
                  type="checkbox"
                  checked={preferences.show_false_positives}
                  onChange={(e) => onUpdatePreferences({ show_false_positives: e.target.checked })}
                  className="size-5 cursor-pointer accent-white"
                />
              </label>

              <div className="flex flex-col justify-between gap-3 py-4 sm:flex-row sm:items-center">
                <div>
                  <label htmlFor="pref-diff" className="text-sm font-semibold text-white">
                    Default patch layout
                  </label>
                  <p className="mt-0.5 text-sm text-zinc-400">
                    Compare vulnerable and patched code inline or side by side.
                  </p>
                </div>
                <select
                  id="pref-diff"
                  value={preferences.diff_view_mode}
                  onChange={(e) =>
                    onUpdatePreferences({ diff_view_mode: e.target.value as DiffMode })
                  }
                  className="min-h-11 rounded-lg border border-white/20 bg-black/60 px-3 text-sm text-white"
                >
                  <option value="unified">Unified</option>
                  <option value="split">Split</option>
                </select>
              </div>
            </div>
          </section>
          </ScrollReveal>

          <ScrollReveal delayMs={70}>
          <section className="glass-card overflow-hidden rounded-2xl">
            <header className="flex items-start gap-3 border-b border-white/10 bg-white/[0.03] p-5">
              <span className="grid size-10 shrink-0 place-items-center rounded-xl border border-white/20 bg-white/10 text-white">
                <RiChat3Line className="size-5" aria-hidden="true" />
              </span>
              <div>
                <h2 className="font-semibold text-white">Interface &amp; Assistant Chat</h2>
                <p className="mt-0.5 text-sm text-zinc-400">
                  Customize workspace density, default filters, and persisted chat history.
                </p>
              </div>
            </header>

            <div className="divide-y divide-white/10 px-5">
              <div className="flex flex-col justify-between gap-3 py-4 sm:flex-row sm:items-center">
                <div>
                  <label htmlFor="ui-severity" className="text-sm font-semibold text-white">
                    Default results severity filter
                  </label>
                  <p className="mt-0.5 text-sm text-zinc-400">
                    Initial severity tab selected when opening a scan report.
                  </p>
                </div>
                <select
                  id="ui-severity"
                  value={uiPreferences.defaultSeverity}
                  onChange={(e) =>
                    onUpdateUiPreferences({
                      ...uiPreferences,
                      defaultSeverity: e.target.value as SeverityFilter,
                    })
                  }
                  className="min-h-11 rounded-lg border border-white/20 bg-black/60 px-3 text-sm text-white"
                >
                  <option value="all">All</option>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                  <option value="suppressed">Suppressed</option>
                </select>
              </div>

              <div className="flex flex-col justify-between gap-3 py-4 sm:flex-row sm:items-center">
                <div>
                  <label htmlFor="ui-density" className="text-sm font-semibold text-white">
                    Dashboard density
                  </label>
                  <p className="mt-0.5 text-sm text-zinc-400">
                    Switch between balanced spacing and compact operations density.
                  </p>
                </div>
                <select
                  id="ui-density"
                  value={uiPreferences.density}
                  onChange={(e) =>
                    onUpdateUiPreferences({
                      ...uiPreferences,
                      density: e.target.value as DensityMode,
                    })
                  }
                  className="min-h-11 rounded-lg border border-white/20 bg-black/60 px-3 text-sm text-white"
                >
                  <option value="standard">Standard</option>
                  <option value="compact">Compact</option>
                </select>
              </div>

              <div
                className="py-4"
                onKeyDown={(e) => {
                  if (confirmClear && e.key === "Escape") {
                    e.stopPropagation()
                    setConfirmClear(false)
                  }
                }}
              >
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <p className="text-sm font-semibold text-white">Persisted chat history</p>
                    <p role="status" className="mt-0.5 text-sm text-zinc-400">
                      {notice || "Delete all saved assistant conversations from SQLite."}
                    </p>
                  </div>
                  <button
                    type="button"
                    aria-expanded={confirmClear}
                    onClick={() => setConfirmClear(!confirmClear)}
                    className="inline-flex min-h-11 cursor-pointer items-center gap-2 rounded-lg border border-white/20 bg-white/10 px-3.5 text-sm font-semibold text-white hover:bg-white/15"
                  >
                    <RiDeleteBinLine className="size-4" aria-hidden="true" /> Clear chat history
                  </button>
                </div>

                {confirmClear && (
                  <div
                    role="alertdialog"
                    aria-label="Confirm clear chat history"
                    className="mt-4 rounded-xl border border-red-500/35 bg-red-950/35 p-3.5"
                  >
                    <p className="text-sm text-red-100">
                      Clear all persisted assistant conversations? This cannot be undone.
                    </p>
                    <div className="mt-3 flex flex-wrap gap-2">
                      <button
                        type="button"
                        onClick={() => setConfirmClear(false)}
                        className="min-h-11 cursor-pointer rounded-lg border border-white/20 bg-white/10 px-3.5 text-sm font-medium text-white"
                      >
                        Cancel
                      </button>
                      <button
                        type="button"
                        onClick={async () => {
                          const ok = await onClearChat()
                          setConfirmClear(false)
                          if (ok) setNotice("All chat conversations cleared.")
                        }}
                        className="min-h-11 cursor-pointer rounded-lg border border-red-400/50 bg-red-900 px-3.5 text-sm font-semibold text-red-50 hover:bg-red-800"
                      >
                        Clear all messages
                      </button>
                    </div>
                  </div>
                )}
              </div>
            </div>
          </section>
          </ScrollReveal>

          <ScrollReveal delayMs={140}>
          <section className="glass-card overflow-hidden rounded-2xl">
            <header className="flex items-start gap-3 border-b border-white/10 bg-white/[0.03] p-5">
              <span className="grid size-10 shrink-0 place-items-center rounded-xl border border-white/20 bg-white/10 text-white">
                <RiDatabase2Line className="size-5" aria-hidden="true" />
              </span>
              <div>
                <h2 className="font-semibold text-white">ChromaDB RAG Knowledge Lookup</h2>
                <p className="mt-0.5 text-sm text-zinc-400">
                  Query the local OWASP, CWE, and NVD vector store directly.
                </p>
              </div>
            </header>

            <form onSubmit={handleRagSearch} className="space-y-3 p-5">
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-[140px_1fr_auto]">
                <input
                  type="text"
                  value={ragCwe}
                  onChange={(e) => setRagCwe(e.target.value)}
                  placeholder="CWE-89"
                  aria-label="CWE ID"
                  className="min-h-11 rounded-lg border border-white/20 bg-black/60 px-3 font-mono text-sm text-white placeholder:text-zinc-500"
                />
                <input
                  type="text"
                  value={ragQuery}
                  onChange={(e) => setRagQuery(e.target.value)}
                  placeholder="Optional code snippet or security query…"
                  aria-label="RAG search query"
                  className="min-h-11 rounded-lg border border-white/20 bg-black/60 px-3 text-sm text-white placeholder:text-zinc-500"
                />
                <button
                  type="submit"
                  disabled={ragLoading}
                  className="inline-flex min-h-11 cursor-pointer items-center justify-center gap-2 rounded-lg bg-white px-4 text-sm font-semibold text-black transition hover:bg-zinc-200 disabled:opacity-50"
                >
                  <RiSearchLine className="size-4" aria-hidden="true" />
                  {ragLoading ? "Querying…" : "Query"}
                </button>
              </div>

              {ragError && (
                <p role="alert" className="text-xs text-red-300">
                  {ragError}
                </p>
              )}

              {ragResult && (
                <div className="space-y-2 rounded-xl border border-white/15 bg-black/45 p-3.5 font-mono text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-zinc-400">
                    <span>
                      Tier: <strong className="text-white">{ragResult.retrieval_tier}</strong>
                    </span>
                    <span>
                      Matches: <strong className="text-white">{ragResult.total_matches}</strong>
                    </span>
                  </div>
                  {ragResult.chunks.length === 0 ? (
                    <p className="text-zinc-400">No chunks matched this query.</p>
                  ) : (
                    <div className="max-h-56 space-y-2 overflow-y-auto pr-1">
                      {ragResult.chunks.map((c, idx) => (
                        <div
                          key={idx}
                          className="rounded-lg border border-white/10 bg-white/[0.03] p-2.5"
                        >
                          <div className="flex flex-wrap items-center gap-2 text-[11px]">
                            <span className="rounded bg-white/10 px-1.5 py-0.5 font-semibold text-white uppercase">
                              {c.doc_type || "DOC"}
                            </span>
                            <span className="text-zinc-300">{c.cwe_id}</span>
                            <span className="ml-auto truncate text-zinc-500">{c.source}</span>
                          </div>
                          {c.title && <p className="mt-1 font-semibold text-white">{c.title}</p>}
                          <p className="mt-1 line-clamp-3 font-sans text-xs text-zinc-300">
                            {c.content || c.text || ""}
                          </p>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </form>
          </section>
          </ScrollReveal>
        </div>

        <ScrollReveal delayMs={100}>
        <section className="glass-card overflow-hidden rounded-2xl">
          <header className="flex items-center justify-between gap-3 border-b border-white/10 bg-white/[0.03] p-5">
            <div className="flex items-start gap-3">
              <span className="grid size-10 shrink-0 place-items-center rounded-xl border border-white/20 bg-white/10 text-white">
                <RiShieldCheckLine className="size-5" aria-hidden="true" />
              </span>
              <div>
                <h2 className="font-semibold text-white">Account &amp; Engine Status</h2>
                <p className="mt-0.5 text-sm text-zinc-400">Live diagnostics from local backend.</p>
              </div>
            </div>
            <button
              type="button"
              disabled={refreshingHealth}
              onClick={onRefreshHealth}
              aria-label="Refresh engine health"
              className="grid size-9 cursor-pointer place-items-center rounded-lg border border-white/15 bg-white/5 text-zinc-300 transition hover:bg-white/15 hover:text-white disabled:opacity-40"
            >
              <RiRefreshLine
                className={`size-4 ${refreshingHealth ? "animate-spin" : ""}`}
                aria-hidden="true"
              />
            </button>
          </header>

          <div className="divide-y divide-white/10 px-5">
            <div className="flex items-center gap-3 py-4">
              <span className="grid size-10 shrink-0 place-items-center rounded-full border border-white/25 bg-white/10 font-mono text-sm font-bold text-white">
                {profile.initials}
              </span>
              <div className="min-w-0">
                <p className="truncate text-sm font-semibold text-white">{profile.name}</p>
                <p className="truncate font-mono text-xs text-zinc-400">
                  @{profile.username} · {profile.role}
                </p>
                {profile.email && (
                  <p className="truncate text-xs text-zinc-500">{profile.email}</p>
                )}
              </div>
            </div>

            <dl className="space-y-3.5 py-4 text-sm">
              <div>
                <dt className="flex items-center justify-between font-semibold text-white">
                  <span>Bandit SAST</span>
                  <span
                    className={`rounded px-2 py-0.5 font-mono text-[11px] ${
                      health?.bandit.available
                        ? "bg-emerald-500/15 text-emerald-300"
                        : "bg-red-500/15 text-red-300"
                    }`}
                  >
                    {health?.bandit.available ? "READY" : "UNAVAILABLE"}
                  </span>
                </dt>
                <dd className="mt-1 truncate font-mono text-xs text-zinc-400">
                  {health?.bandit.command || "Checking…"}
                </dd>
              </div>

              <div>
                <dt className="flex items-center justify-between font-semibold text-white">
                  <span>ChromaDB RAG</span>
                  <span
                    className={`rounded px-2 py-0.5 font-mono text-[11px] ${
                      health?.rag.available
                        ? "bg-emerald-500/15 text-emerald-300"
                        : "bg-red-500/15 text-red-300"
                    }`}
                  >
                    {health?.rag.available ? "ONLINE" : "OFFLINE"}
                  </span>
                </dt>
                <dd className="mt-1 text-xs text-zinc-400">
                  {health?.rag.available
                    ? `${health.rag.total_chunks} chunks across ${health.rag.cwes_count} CWEs (${health.rag.collection_name})`
                    : health?.rag.error || "Checking…"}
                </dd>
              </div>

              <div>
                <dt className="flex items-center justify-between font-semibold text-white">
                  <span>Local Ollama LLM</span>
                  <span
                    className={`rounded px-2 py-0.5 font-mono text-[11px] ${
                      health?.ollama.reachable
                        ? "bg-emerald-500/15 text-emerald-300"
                        : "bg-amber-500/15 text-amber-300"
                    }`}
                  >
                    {health?.ollama.reachable ? "ONLINE" : "OFFLINE"}
                  </span>
                </dt>
                <dd className="mt-1 text-xs text-zinc-400">
                  {health?.ollama.reachable
                    ? `${health.ollama.configured_model} · ${health.ollama.available_models.length} model(s) pulled`
                    : health?.ollama.error ||
                      `Unreachable at ${health?.ollama.base_url || "http://127.0.0.1:11434"}`}
                </dd>
              </div>

              <div>
                <dt className="flex items-center justify-between font-semibold text-white">
                  <span>SQLite Database</span>
                  <span
                    className={`rounded px-2 py-0.5 font-mono text-[11px] ${
                      health?.database.available
                        ? "bg-emerald-500/15 text-emerald-300"
                        : "bg-red-500/15 text-red-300"
                    }`}
                  >
                    {health?.database.available ? "CONNECTED" : "ERROR"}
                  </span>
                </dt>
                <dd className="mt-1 text-xs text-zinc-400">
                  Stores users, scan reports, metrics, preferences, and chat history.
                </dd>
              </div>
            </dl>

            <div className="py-4">
              <button
                type="button"
                onClick={onLogout}
                className="flex min-h-11 w-full cursor-pointer items-center justify-center gap-2 rounded-lg border border-white/20 bg-white/10 px-3 text-sm font-semibold text-white transition hover:bg-white/15"
              >
                <RiLogoutBoxRLine className="size-4" aria-hidden="true" />
                Sign out
              </button>
            </div>
          </div>
        </section>
        </ScrollReveal>
      </div>
    </section>
  )
}
