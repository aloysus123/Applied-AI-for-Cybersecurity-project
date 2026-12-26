import { useEffect, useRef, useState } from "react"
import {
  RiArrowLeftLine,
  RiAlertLine,
  RiCloseLine,
  RiDatabase2Line,
  RiDeleteBinLine,
  RiSendPlane2Line,
  RiSparklingLine,
} from "@remixicon/react"
import { ScrollReveal } from "@/components/ScrollReveal"
import type {
  ChatMessage,
  HealthStatus,
  NormalizedFinding,
  Profile,
  RagReference,
  ScanDetail,
} from "@/types"

interface ChatViewProps {
  profile: Profile
  scan: ScanDetail | null
  finding: NormalizedFinding | null
  messages: ChatMessage[]
  loadingMessages: boolean
  health: HealthStatus | null
  chatError: { message: string; ragReferences: RagReference[] } | null
  onSend: (text: string) => Promise<boolean>
  onClearCurrentChat: () => Promise<boolean>
  onClearContext: () => void
  onBackToFindings: () => void
}

export function ChatView({
  profile,
  scan,
  finding,
  messages,
  loadingMessages,
  health,
  chatError,
  onSend,
  onClearCurrentChat,
  onClearContext,
  onBackToFindings,
}: ChatViewProps) {
  const [draft, setDraft] = useState("")
  const [pendingMessage, setPendingMessage] = useState<string | null>(null)
  const [sending, setSending] = useState(false)
  const [confirmClear, setConfirmClear] = useState(false)
  const [clearing, setClearing] = useState(false)
  const threadRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (threadRef.current) {
      threadRef.current.scrollTop = threadRef.current.scrollHeight
    }
  }, [messages.length, pendingMessage, sending, finding?.id, chatError])

  async function submit(text: string) {
    const trimmed = text.trim()
    if (!trimmed || sending) return
    setDraft("")
    setPendingMessage(trimmed)
    setSending(true)
    try {
      const ok = await onSend(trimmed)
      if (!ok) {
        setDraft((curr) => (curr ? curr : trimmed))
      }
    } finally {
      setPendingMessage(null)
      setSending(false)
    }
  }

  const ollamaReachable = health ? health.ollama.reachable : true
  const modelLabel = health?.ollama.configured_model || "local Ollama"

  return (
    <section className="density-stack mx-auto max-w-4xl">
      <ScrollReveal delayMs={0}>
        <header className="space-y-3">
          {finding && (
            <button
              type="button"
              onClick={onBackToFindings}
              className="inline-flex min-h-10 cursor-pointer items-center gap-2 rounded-lg border border-white/20 bg-white/10 px-3.5 text-sm font-semibold text-white transition hover:bg-white/15"
            >
              <RiArrowLeftLine className="size-4" aria-hidden="true" /> Back to findings
            </button>
          )}
          <div>
            <p className="font-mono text-[11px] font-semibold tracking-[0.14em] text-zinc-300 uppercase">
              Security Assistant
            </p>
            <h1 className="mt-1.5 text-3xl font-bold tracking-tight text-white">
              Security Assistant
            </h1>
            <p className="mt-1 text-sm text-zinc-400">
              Ask questions grounded in ChromaDB OWASP/NVD references and local Ollama inference.
            </p>
          </div>
        </header>
      </ScrollReveal>

      <ScrollReveal delayMs={70}>
        <div className="glass-card overflow-hidden rounded-2xl">
          <div className="flex flex-wrap items-center gap-3 border-b border-white/10 bg-white/[0.03] px-5 py-4">
            <span className="grid size-11 shrink-0 place-items-center rounded-xl border border-white/20 bg-white/10 text-white">
              <RiSparklingLine className="size-5" aria-hidden="true" />
            </span>
            <div className="min-w-0 flex-1">
              <h2 className="font-semibold text-white">Security Assistant</h2>
              <p className="flex items-center gap-2 text-sm text-zinc-400">
                <i
                  className={`size-1.5 rounded-full ${ollamaReachable ? "bg-emerald-400" : "bg-amber-400"}`}
                  aria-hidden="true"
                />
                {ollamaReachable
                  ? `Local Ollama (${modelLabel}) · ChromaDB RAG · SQLite persisted`
                  : "Local Ollama offline — start Ollama to chat"}
              </p>
            </div>
            {confirmClear ? (
              <div className="flex items-center gap-1.5 rounded-lg border border-red-500/35 bg-red-950/40 px-2.5 py-1.5 text-xs">
                <span className="font-medium text-red-100">Clear?</span>
                <button
                  type="button"
                  disabled={clearing}
                  onClick={async () => {
                    setClearing(true)
                    try {
                      await onClearCurrentChat()
                    } finally {
                      setClearing(false)
                      setConfirmClear(false)
                    }
                  }}
                  className="cursor-pointer rounded bg-red-600/80 px-2.5 py-1 font-semibold text-white transition hover:bg-red-500 disabled:opacity-50"
                >
                  {clearing ? "Clearing…" : "Confirm"}
                </button>
                <button
                  type="button"
                  disabled={clearing}
                  onClick={() => setConfirmClear(false)}
                  className="cursor-pointer rounded border border-white/15 bg-white/5 px-2.5 py-1 text-zinc-200 transition hover:bg-white/15"
                >
                  Cancel
                </button>
              </div>
            ) : (
              <button
                type="button"
                disabled={messages.length === 0 || sending || clearing}
                onClick={() => setConfirmClear(true)}
                className="inline-flex min-h-10 cursor-pointer items-center gap-1.5 rounded-lg border border-white/15 bg-white/5 px-3 text-xs font-medium text-zinc-200 transition hover:border-white/35 hover:bg-white/10 hover:text-white disabled:cursor-not-allowed disabled:opacity-40"
              >
                <RiDeleteBinLine className="size-3.5" aria-hidden="true" /> Clear chat
              </button>
            )}
          </div>

          {finding ? (
            <div className="mx-5 mt-4 flex flex-wrap items-start justify-between gap-3 rounded-xl border border-white/25 bg-white/[0.06] px-4 py-3">
              <div className="min-w-0 flex-1">
                <p className="font-mono text-xs font-semibold text-zinc-300">
                  Focused on finding · {finding.test_id} · {finding.cwe_id} · line{" "}
                  {finding.line_number}
                </p>
                <p className="mt-1 font-semibold text-white">{finding.title}</p>
                <p className="mt-0.5 font-mono text-xs text-zinc-400">
                  {scan?.target_name ?? finding.filename} · {finding.verdict}
                  {typeof finding.cvss_estimate === "number"
                    ? ` · CVSS ${finding.cvss_estimate.toFixed(1)}`
                    : ""}
                </p>
              </div>
              <button
                type="button"
                onClick={onClearContext}
                className="inline-flex min-h-9 shrink-0 cursor-pointer items-center gap-1.5 rounded-lg border border-white/20 bg-black/40 px-3 text-xs font-medium text-zinc-200 transition hover:border-white/40 hover:bg-white/10 hover:text-white"
              >
                <RiCloseLine className="size-3.5" aria-hidden="true" /> Remove context
              </button>
            </div>
          ) : (
            <div className="mx-5 mt-4 rounded-xl border border-white/10 bg-black/35 px-4 py-2.5 text-xs text-zinc-400">
              General security Q&amp;A · Open{" "}
              <span className="font-medium text-zinc-200">&ldquo;Ask about this issue&rdquo;</span>{" "}
              on any finding to attach its code &amp; RAG context.
            </div>
          )}

        <div
          ref={threadRef}
          role="log"
          aria-live="polite"
          aria-label="Conversation"
          className="flex max-h-[55vh] min-h-[260px] flex-col gap-4 overflow-y-auto px-5 py-5"
        >
          {loadingMessages ? (
            <div className="py-6 text-center font-mono text-xs text-zinc-400">
              Loading persisted conversation…
            </div>
          ) : (
            <>
              <div className="flex max-w-[min(100%,42rem)] items-start gap-2.5">
                <span className="grid size-8 shrink-0 place-items-center rounded-full border border-white/20 bg-white/10 text-white">
                  <RiSparklingLine className="size-4" aria-hidden="true" />
                </span>
                <div className="rounded-xl border border-white/10 bg-black/45 px-4 py-3 text-sm leading-relaxed text-zinc-200">
                  <span className="sr-only">Assistant: </span>
                  <p className="whitespace-pre-wrap">
                    {finding
                      ? `I have full context for ${finding.test_id} (${finding.cwe_id}) at line ${finding.line_number}. Ask about the verdict, exploitability, OWASP/NVD references, or the secure patch.`
                      : `Hi ${profile.firstName}. Ask any Python security question grounded in your local OWASP/CWE/NVD knowledge base.`}
                  </p>
                </div>
              </div>

              {messages.map((msg) => (
                <div
                  key={msg.id}
                  className={`flex max-w-[min(100%,42rem)] items-start gap-2.5 ${
                    msg.role === "user" ? "self-end" : ""
                  }`}
                >
                  {msg.role === "assistant" && (
                    <span className="grid size-8 shrink-0 place-items-center rounded-full border border-white/20 bg-white/10 text-white">
                      <RiSparklingLine className="size-4" aria-hidden="true" />
                    </span>
                  )}
                  <div
                    className={`rounded-xl border px-4 py-3 text-sm leading-relaxed ${
                      msg.role === "user"
                        ? "border-white/30 bg-white/15 text-white"
                        : "border-white/10 bg-black/45 text-zinc-200"
                    }`}
                  >
                    <span className="sr-only">
                      {msg.role === "user" ? "You: " : "Assistant: "}
                    </span>
                    <p className="whitespace-pre-wrap">{msg.content}</p>
                    {msg.role === "assistant" && msg.rag_references.length > 0 && (
                      <div className="mt-3 border-t border-white/10 pt-2">
                        <span className="mb-1.5 flex items-center gap-1.5 font-mono text-[10px] font-semibold tracking-wider text-zinc-400 uppercase">
                          <RiDatabase2Line className="size-3" aria-hidden="true" /> Grounded RAG
                          References
                        </span>
                        <div className="flex flex-wrap gap-1.5">
                          {msg.rag_references.map((ref, idx) => (
                            <span
                              key={`${ref.source}-${idx}`}
                              className="rounded border border-white/15 bg-white/[0.04] px-2 py-0.5 font-mono text-[11px] text-zinc-300"
                            >
                              {ref.cwe_id || ref.doc_type}: {ref.title || ref.source}
                            </span>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              ))}
            </>
          )}

          {pendingMessage && (
            <div className="flex max-w-[min(100%,42rem)] items-start gap-2.5 self-end">
              <div className="rounded-xl border border-white/30 bg-white/15 px-4 py-3 text-sm leading-relaxed text-white">
                <span className="sr-only">You: </span>
                <p className="whitespace-pre-wrap">{pendingMessage}</p>
              </div>
            </div>
          )}

          {sending && (
            <div className="flex max-w-[min(100%,42rem)] items-start gap-2.5">
              <span className="grid size-8 shrink-0 place-items-center rounded-full border border-white/20 bg-white/10 text-white">
                <RiSparklingLine className="size-4" aria-hidden="true" />
              </span>
              <div
                role="status"
                className="flex items-center gap-1.5 rounded-xl border border-white/10 bg-black/45 px-4 py-3.5"
              >
                <span className="sr-only">Assistant is thinking…</span>
                <span className="typing-dot size-2 rounded-full bg-zinc-200" aria-hidden="true" />
                <span className="typing-dot size-2 rounded-full bg-zinc-200" aria-hidden="true" />
                <span className="typing-dot size-2 rounded-full bg-zinc-200" aria-hidden="true" />
              </div>
            </div>
          )}

          {chatError && (
            <div
              role="alert"
              className="rounded-xl border border-amber-500/35 bg-amber-950/35 px-4 py-3 text-sm text-amber-200"
            >
              <div className="flex items-start gap-2.5">
                <RiAlertLine className="mt-0.5 size-4 shrink-0 text-amber-400" aria-hidden="true" />
                <div>
                  <p>{chatError.message}</p>
                  {chatError.ragReferences.length > 0 && (
                    <div className="mt-2.5">
                      <span className="block font-mono text-[11px] font-semibold text-amber-100 uppercase">
                        Retrieved ChromaDB references for your query:
                      </span>
                      <div className="mt-1.5 flex flex-wrap gap-1.5">
                        {chatError.ragReferences.map((ref, i) => (
                          <span
                            key={`${ref.source}-${i}`}
                            className="rounded border border-amber-400/30 bg-black/40 px-2 py-0.5 font-mono text-[11px] text-amber-100"
                          >
                            {ref.cwe_id || ref.doc_type}: {ref.title || ref.source}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>

        <div className="border-t border-white/10 bg-black/30 px-5 py-4">
          <form
            onSubmit={(e) => {
              e.preventDefault()
              submit(draft)
            }}
            className="flex items-end gap-2 rounded-xl border border-white/20 bg-black/60 p-2 focus-within:border-white focus-within:ring-2 focus-within:ring-white/80"
          >
            <textarea
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
                  e.preventDefault()
                  submit(draft)
                }
              }}
              rows={2}
              aria-label="Message to the security assistant"
              placeholder="Ask about a finding, CWE risk, or remediation patch…"
              className="min-w-0 flex-1 resize-y bg-transparent p-2 text-sm text-white placeholder:text-zinc-400 focus:outline-none"
            />
            <button
              type="submit"
              disabled={!draft.trim() || sending}
              aria-label="Send message"
              className="grid size-11 shrink-0 cursor-pointer place-items-center rounded-lg bg-white text-black transition hover:bg-zinc-200 disabled:cursor-not-allowed disabled:bg-white/15 disabled:text-zinc-400"
            >
              <RiSendPlane2Line className="size-4" aria-hidden="true" />
            </button>
          </form>
        </div>
      </div>
      </ScrollReveal>
    </section>
  )
}
