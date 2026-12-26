import { useCallback, useEffect, useRef, useState } from "react"
import {
  RiChat3Line,
  RiLayoutGridLine,
  RiLogoutBoxRLine,
  RiMenuFoldLine,
  RiRadarLine,
  RiRefreshLine,
  RiSettings3Line,
  RiShieldCheckLine,
} from "@remixicon/react"
import { ApiError, api } from "@/api"
import { ChatView } from "@/components/ChatView"
import { LoadingView } from "@/components/LoadingView"
import { LoginView } from "@/components/LoginView"
import { OverviewView } from "@/components/OverviewView"
import { ResultsView } from "@/components/ResultsView"
import { ScannerView } from "@/components/ScannerView"
import { SettingsView } from "@/components/SettingsView"
import {
  type BackendPreferences,
  type ChatMessage,
  type DashboardMetrics,
  type DirectoryPayload,
  type HealthStatus,
  type NormalizedFinding,
  type RagReference,
  type ScanDetail,
  type ScanJob,
  type ScanOptions,
  type ScanSummary,
  type Screen,
  type SeverityFilter,
  type TimeRange,
  type UiPreferences,
  type User,
  userToProfile,
} from "@/types"

interface ToastItem {
  id: number
  text: string
  tone?: "default" | "error"
}

const DEFAULT_BACKEND_PREFS: BackendPreferences = {
  default_model: "qwen2.5-coder:7b",
  top_k: 5,
  verify_patches: true,
  max_patch_retries: 2,
  group_nearby: true,
  max_findings: 20,
  diff_view_mode: "unified",
  show_false_positives: true,
}

const DEFAULT_UI_PREFS: UiPreferences = {
  density: "standard",
  defaultSeverity: "all",
}

const UI_PREFS_STORAGE_KEY = "sentinelcode.uiPrefs.v1"

function loadUiPrefs(): UiPreferences {
  try {
    const raw = window.localStorage.getItem(UI_PREFS_STORAGE_KEY)
    if (!raw) return DEFAULT_UI_PREFS
    const parsed = JSON.parse(raw) as Partial<UiPreferences>
    return {
      density: parsed.density === "compact" ? "compact" : "standard",
      defaultSeverity: parsed.defaultSeverity || "all",
    }
  } catch {
    return DEFAULT_UI_PREFS
  }
}

export function App() {
  const [initializing, setInitializing] = useState(true)
  const [bootError, setBootError] = useState<string | null>(null)
  const [user, setUser] = useState<User | null>(null)
  const [screen, setScreen] = useState<Screen>("home")
  const [navOpen, setNavOpen] = useState(() =>
    typeof window !== "undefined" ? window.matchMedia("(min-width: 1024px)").matches : true
  )

  // Dashboard & health
  const [range, setRange] = useState<TimeRange>("30d")
  const [dashboard, setDashboard] = useState<DashboardMetrics | null>(null)
  const [dashboardLoading, setDashboardLoading] = useState(false)
  const [health, setHealth] = useState<HealthStatus | null>(null)
  const [refreshingHealth, setRefreshingHealth] = useState(false)

  // Scanner & job
  const [code, setCode] = useState("")
  const [activeFilename, setActiveFilename] = useState("snippet.py")
  const [directory, setDirectory] = useState<DirectoryPayload | null>(null)
  const [scannedFilename, setScannedFilename] = useState("snippet.py")
  const [activeJob, setActiveJob] = useState<ScanJob | null>(null)
  const [isScanning, setIsScanning] = useState(false)

  // Active scan report & persisted scans list
  const [scansList, setScansList] = useState<ScanSummary[]>([])
  const [scansListLoading, setScansListLoading] = useState(false)
  const [activeScan, setActiveScan] = useState<ScanDetail | null>(null)
  const [scanLoading, setScanLoading] = useState(false)
  const [resultsSeverity, setResultsSeverity] = useState<SeverityFilter>(() => loadUiPrefs().defaultSeverity)

  // Chat
  const [chatScan, setChatScan] = useState<ScanDetail | null>(null)
  const [chatFinding, setChatFinding] = useState<NormalizedFinding | null>(null)
  const [chatMessages, setChatMessages] = useState<ChatMessage[]>([])
  const [chatLoading, setChatLoading] = useState(false)
  const [chatError, setChatError] = useState<{
    message: string
    ragReferences: RagReference[]
  } | null>(null)

  // Preferences
  const [preferences, setPreferences] = useState<BackendPreferences>(DEFAULT_BACKEND_PREFS)
  const [uiPreferences, setUiPreferences] = useState<UiPreferences>(() => loadUiPrefs())
  const [toasts, setToasts] = useState<ToastItem[]>([])

  const mainRef = useRef<HTMLElement>(null)
  const navToggleRef = useRef<HTMLButtonElement>(null)
  const pollTimerRef = useRef<number | null>(null)
  const prevScreenRef = useRef<Screen>("home")

  const notify = useCallback((text: string, tone: "default" | "error" = "default") => {
    const id = Date.now() + Math.random()
    setToasts((prev) => [...prev, { id, text, tone }])
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id))
    }, 3400)
  }, [])

  const stopJobPolling = useCallback(() => {
    if (pollTimerRef.current !== null) {
      window.clearInterval(pollTimerRef.current)
      pollTimerRef.current = null
    }
  }, [])

  const refreshHealth = useCallback(async () => {
    setRefreshingHealth(true)
    try {
      const h = await api.getHealth()
      setHealth(h)
    } catch {
      // Non-fatal
    } finally {
      setRefreshingHealth(false)
    }
  }, [])

  const loadDashboard = useCallback(async (targetRange: TimeRange) => {
    setDashboardLoading(true)
    try {
      const m = await api.getDashboard(targetRange)
      setDashboard(m)
      return m
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to load dashboard"
      notify(msg, "error")
      return null
    } finally {
      setDashboardLoading(false)
    }
  }, [notify])

  const loadScanById = useCallback(
    async (scanId: number, navigateToResults = true) => {
      setScanLoading(true)
      try {
        const detail = await api.getScan(scanId)
        setActiveScan(detail)
        setScannedFilename(detail.target_name)
        if (navigateToResults) {
          setScreen("results")
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : "Failed to load scan report"
        notify(msg, "error")
      } finally {
        setScanLoading(false)
      }
    },
    [notify]
  )

  const loadScansList = useCallback(async () => {
    setScansListLoading(true)
    try {
      const res = await api.listScans(50, 0)
      setScansList(res.scans)
    } catch (err) {
      notify(err instanceof Error ? err.message : "Failed to load scans", "error")
    } finally {
      setScansListLoading(false)
    }
  }, [notify])

  const loadWorkspaceData = useCallback(
    async (targetRange: TimeRange) => {
      const [dashResult, settingsResult, scansResult] = await Promise.allSettled([
        api.getDashboard(targetRange),
        api.getSettings(),
        api.listScans(50, 0),
        refreshHealth(),
      ])

      if (dashResult.status === "fulfilled") {
        setDashboard(dashResult.value)
      }

      if (settingsResult.status === "fulfilled") {
        setPreferences(settingsResult.value.preferences)
      }

      if (scansResult.status === "fulfilled") {
        setScansList(scansResult.value.scans)
      }
    },
    [refreshHealth]
  )

  const loadChatMessages = useCallback(
    async (scanId: number | null, findingIndex: number | null) => {
      setChatLoading(true)
      setChatError(null)
      try {
        const res = await api.getChatMessages(scanId, findingIndex)
        setChatMessages(res.messages)
      } catch (err) {
        notify(err instanceof Error ? err.message : "Failed to load chat history", "error")
      } finally {
        setChatLoading(false)
      }
    },
    [notify]
  )

  const checkSession = useCallback(async () => {
    setBootError(null)
    setInitializing(true)
    try {
      const me = await api.getMe()
      if (me.authenticated && me.user) {
        setUser(me.user)
        await loadWorkspaceData(range)
      } else {
        setUser(null)
      }
    } catch (err) {
      const detail = err instanceof Error ? err.message : "Network error"
      setBootError(`Unable to reach the SentinelCode API (${detail}).`)
    } finally {
      setInitializing(false)
    }
  }, [loadWorkspaceData, range])

  useEffect(() => {
    let active = true
    api
      .getMe()
      .then(async (me) => {
        if (!active) return
        if (me.authenticated && me.user) {
          setUser(me.user)
          await loadWorkspaceData("30d")
        } else {
          setUser(null)
        }
      })
      .catch((err) => {
        if (!active) return
        const detail = err instanceof Error ? err.message : "Network error"
        setBootError(`Unable to reach the SentinelCode API (${detail}).`)
      })
      .finally(() => {
        if (active) setInitializing(false)
      })
    return () => {
      active = false
      stopJobPolling()
    }
  }, [loadWorkspaceData, stopJobPolling])

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape" && navOpen && !window.matchMedia("(min-width: 1024px)").matches) {
        setNavOpen(false)
        navToggleRef.current?.focus()
      }
    }
    window.addEventListener("keydown", onKeyDown)
    return () => window.removeEventListener("keydown", onKeyDown)
  }, [navOpen])

  useEffect(() => {
    if (prevScreenRef.current !== screen) {
      prevScreenRef.current = screen
      window.scrollTo({ top: 0 })
      mainRef.current?.focus({ preventScroll: true })
    }
  }, [screen])

  function navigate(target: Screen) {
    if (!window.matchMedia("(min-width: 1024px)").matches) {
      setNavOpen(false)
    }
    if (target === "results") {
      setActiveScan(null)
      setResultsSeverity(uiPreferences.defaultSeverity)
      loadScansList()
    }
    setScreen(target)
    if (target === "chat" && user) {
      loadChatMessages(chatScan?.id ?? null, chatFinding?.index ?? null)
    }
  }

  async function handleLogin(identifier: string, password: string): Promise<string | null> {
    try {
      const res = await api.login(identifier, password)
      setUser(res.user)
      setScreen("home")
      notify(`Signed in as ${res.user.display_name || res.user.username}`)
      await loadWorkspaceData(range)
      return null
    } catch (err) {
      return err instanceof Error ? err.message : "Sign in failed."
    }
  }

  async function handleRegister(payload: {
    username: string
    email: string
    password: string
    display_name?: string
  }): Promise<string | null> {
    try {
      const res = await api.register(payload)
      setUser(res.user)
      setScreen("home")
      notify(`Account created for ${res.user.display_name || res.user.username}`)
      await loadWorkspaceData(range)
      return null
    } catch (err) {
      return err instanceof Error ? err.message : "Registration failed."
    }
  }

  async function handleLogout() {
    stopJobPolling()
    setIsScanning(false)
    setActiveJob(null)
    try {
      await api.logout()
    } catch {
      // Clear local state regardless
    }
    setUser(null)
    setDashboard(null)
    setScansList([])
    setActiveScan(null)
    setChatMessages([])
    setChatScan(null)
    setChatFinding(null)
    setScreen("home")
    notify("Signed out")
  }

  async function handleChangeRange(nextRange: TimeRange) {
    setRange(nextRange)
    await loadDashboard(nextRange)
  }

  function startJobPolling(job: ScanJob, targetLabel: string) {
    setActiveJob(job)
    setScannedFilename(targetLabel)
    setResultsSeverity(uiPreferences.defaultSeverity)
    setIsScanning(true)
    setScreen("loading")

    const pollOnce = async () => {
      try {
        const updated = await api.getScanJob(job.job_id)
        setActiveJob(updated)
        if (updated.status === "completed") {
          stopJobPolling()
          setIsScanning(false)
          if (updated.scan_id !== null) {
            await loadScanById(updated.scan_id, true)
          }
          await Promise.all([loadDashboard(range), loadScansList()])
          notify(`Scan #${updated.scan_id ?? ""} complete`)
        } else if (updated.status === "failed") {
          stopJobPolling()
          setIsScanning(false)
          notify(updated.error || "Scan failed", "error")
        }
      } catch (err) {
        stopJobPolling()
        setIsScanning(false)
        notify(err instanceof Error ? err.message : "Lost connection to scan job", "error")
      }
    }

    pollTimerRef.current = window.setInterval(pollOnce, 600)
  }

  async function handleRunScan(options: ScanOptions) {
    if (isScanning) return
    if (!code.trim()) {
      notify("Enter or upload Python source code before running a scan.", "error")
      return
    }
    stopJobPolling()
    const targetName = activeFilename.trim() || "snippet.py"
    try {
      const job = await api.createScan(code, targetName, options)
      startJobPolling(job, targetName)
    } catch (err) {
      notify(err instanceof Error ? err.message : "Failed to start scan", "error")
    }
  }

  async function handleRunDirectoryScan(dir: DirectoryPayload, options: ScanOptions) {
    if (isScanning) return
    if (dir.files.length === 0) {
      notify("Select a folder containing at least one .py file.", "error")
      return
    }
    stopJobPolling()
    try {
      const job = await api.createDirectoryScan(dir.directoryName, dir.files, options)
      startJobPolling(job, dir.directoryName)
    } catch (err) {
      notify(err instanceof Error ? err.message : "Failed to start directory scan", "error")
    }
  }

  async function handleDeleteScan(scanId: number) {
    try {
      await api.deleteScan(scanId)
      if (activeScan?.id === scanId) {
        setActiveScan(null)
      }
      await Promise.all([loadDashboard(range), loadScansList()])
      notify(`Deleted scan #${scanId}`)
    } catch (err) {
      notify(err instanceof Error ? err.message : "Failed to delete scan", "error")
    }
  }

  async function handleSendChat(message: string): Promise<boolean> {
    setChatError(null)
    try {
      const res = await api.sendChatMessage({
        message,
        scan_id: chatScan?.id ?? null,
        finding_index: chatFinding?.index ?? null,
      })
      setChatMessages((prev) => [...prev, res.user_message, res.assistant_message])
      return true
    } catch (err) {
      if (err instanceof ApiError && err.status === 503) {
        const refs = Array.isArray(err.payload.rag_references)
          ? (err.payload.rag_references as RagReference[])
          : []
        setChatError({ message: err.message, ragReferences: refs })
        notify("Local Ollama is offline", "error")
        return false
      }
      notify(err instanceof Error ? err.message : "Could not send message", "error")
      return false
    }
  }

  async function handleUpdatePreferences(partial: Partial<BackendPreferences>) {
    const prev = preferences
    const optimistic = { ...preferences, ...partial }
    setPreferences(optimistic)
    try {
      const res = await api.updateSettings(partial)
      setPreferences(res.preferences)
      notify("Scan preferences saved")
    } catch (err) {
      setPreferences(prev)
      notify(err instanceof Error ? err.message : "Failed to save preferences", "error")
    }
  }

  function handleUpdateUiPreferences(next: UiPreferences) {
    setUiPreferences(next)
    setResultsSeverity(next.defaultSeverity)
    try {
      window.localStorage.setItem(UI_PREFS_STORAGE_KEY, JSON.stringify(next))
    } catch {
      // Ignore storage quota errors
    }
    notify("Interface preferences updated")
  }

  async function handleClearCurrentChat(): Promise<boolean> {
    try {
      await api.clearChatMessages(chatScan?.id ?? null, chatFinding?.index ?? null)
      setChatMessages([])
      setChatError(null)
      notify("Chat cleared")
      return true
    } catch (err) {
      notify(err instanceof Error ? err.message : "Failed to clear chat", "error")
      return false
    }
  }

  async function handleClearChat(): Promise<boolean> {
    try {
      await api.clearChatMessages()
      setChatMessages([])
      setChatError(null)
      notify("Chat history cleared")
      return true
    } catch (err) {
      notify(err instanceof Error ? err.message : "Failed to clear chat history", "error")
      return false
    }
  }

  const toastPortal = (
    <div
      role="status"
      aria-live="polite"
      aria-atomic="true"
      className="pointer-events-none fixed right-5 bottom-5 z-50 flex flex-col gap-2"
    >
      {toasts.map((t) => (
        <div
          key={t.id}
          className={`glass-surface pointer-events-auto rounded-xl px-4 py-2.5 text-sm font-medium shadow-2xl ${
            t.tone === "error"
              ? "border-red-500/45 bg-red-950/90 text-red-100"
              : "border-white/25 text-white"
          }`}
        >
          {t.text}
        </div>
      ))}
    </div>
  )

  if (bootError) {
    return (
      <div className="sentinel-backdrop grid min-h-screen place-items-center px-4 text-white">
        <div role="alert" className="glass-card max-w-md space-y-4 rounded-2xl p-6 text-center">
          <h1 className="text-xl font-bold text-white">Connection failed</h1>
          <p className="text-sm leading-relaxed text-zinc-300">{bootError}</p>
          <p className="font-mono text-xs text-zinc-400">
            Verify the SentinelCode backend is running on http://127.0.0.1:5000 and retry.
          </p>
          <button
            type="button"
            onClick={checkSession}
            className="inline-flex min-h-11 cursor-pointer items-center justify-center gap-2 rounded-xl bg-white px-5 text-sm font-semibold text-black transition hover:bg-zinc-200"
          >
            <RiRefreshLine className="size-4" /> Retry connection
          </button>
        </div>
        {toastPortal}
      </div>
    )
  }

  if (initializing) {
    return (
      <div className="sentinel-backdrop grid min-h-screen place-items-center text-zinc-300">
        <div
          role="status"
          aria-live="polite"
          className="glass-card rounded-xl px-6 py-4 font-mono text-sm"
        >
          Connecting to SentinelCode API…
        </div>
        {toastPortal}
      </div>
    )
  }

  if (!user) {
    return (
      <>
        <LoginView onLogin={handleLogin} onRegister={handleRegister} />
        {toastPortal}
      </>
    )
  }

  const profile = userToProfile(user)

  const navItems: { target: Screen; label: string; icon: React.ReactNode }[] = [
    { target: "home", label: "Overview", icon: <RiLayoutGridLine className="size-4" /> },
    {
      target: isScanning ? "loading" : "source",
      label: isScanning ? "Scan in progress" : "New scan",
      icon: <RiRadarLine className="size-4" />,
    },
    { target: "results", label: "Findings", icon: <RiShieldCheckLine className="size-4" /> },
    { target: "chat", label: "Assistant chat", icon: <RiChat3Line className="size-4" /> },
    { target: "settings", label: "Settings", icon: <RiSettings3Line className="size-4" /> },
  ]

  return (
    <div
      data-density={uiPreferences.density}
      className="sentinel-backdrop relative isolate min-h-screen text-white"
    >
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:rounded-lg focus:bg-white focus:px-4 focus:py-2.5 focus:text-sm focus:font-semibold focus:text-black"
      >
        Skip to main content
      </a>

      <div className="sentinel-grid-bg pointer-events-none fixed inset-0 -z-10" aria-hidden="true" />

      <header className="glass-surface sticky top-0 z-20 flex h-[68px] items-center border-x-0 border-t-0 px-4 sm:px-7">
        <button
          ref={navToggleRef}
          type="button"
          onClick={() => setNavOpen(!navOpen)}
          aria-label={navOpen ? "Collapse navigation" : "Open navigation"}
          aria-expanded={navOpen}
          aria-controls="workspace-navigation"
          className="mr-3 grid size-11 cursor-pointer place-items-center rounded-lg border border-white/20 bg-white/10 text-white transition hover:bg-white/15"
        >
          <RiMenuFoldLine className="size-5" />
        </button>

        <a
          href="#home"
          onClick={(e) => {
            e.preventDefault()
            navigate("home")
          }}
          className="flex min-h-11 items-center gap-2.5 font-bold tracking-tight text-white"
        >
          <span className="grid size-8 place-items-center rounded-lg border border-white/25 bg-white/10 text-white">
            <RiShieldCheckLine className="size-5" />
          </span>
          <span className="text-base">
            Sentinel<span className="text-zinc-400">Code</span>
          </span>
        </a>

        <div className="ml-auto flex items-center gap-3">
          <button
            type="button"
            onClick={() => navigate("settings")}
            aria-label={`Settings for ${profile.name}`}
            className="flex min-h-11 cursor-pointer items-center gap-2.5 rounded-lg px-2 text-left transition hover:bg-white/10"
          >
            <span className="grid size-9 shrink-0 place-items-center rounded-full border border-white/25 bg-white/10 font-mono text-xs font-bold text-white">
              {profile.initials}
            </span>
            <span className="hidden leading-tight sm:block">
              <strong className="block text-sm font-semibold text-white">{profile.name}</strong>
              <span className="block text-xs text-zinc-400">{profile.role}</span>
            </span>
          </button>

          <button
            type="button"
            onClick={handleLogout}
            aria-label="Sign out"
            className="inline-flex min-h-11 cursor-pointer items-center gap-2 rounded-lg border border-white/15 bg-white/5 px-3 text-sm font-medium text-zinc-200 transition hover:border-white/35 hover:bg-white/10 hover:text-white"
          >
            <RiLogoutBoxRLine className="size-4" />
            <span className="hidden sm:inline">Sign out</span>
          </button>
        </div>
      </header>

      <div
        className={`relative lg:grid ${
          navOpen ? "lg:grid-cols-[224px_minmax(0,1fr)]" : "lg:grid-cols-[minmax(0,1fr)]"
        }`}
      >
        {navOpen && (
          <>
            <div
              className="fixed inset-0 top-[68px] z-10 bg-black/60 backdrop-blur-xs lg:hidden"
              aria-hidden="true"
              onClick={() => {
                setNavOpen(false)
                navToggleRef.current?.focus()
              }}
            />
            <nav
              id="workspace-navigation"
              aria-label="Primary navigation"
              className="glass-surface fixed top-[68px] left-0 z-20 max-h-[calc(100dvh-68px)] w-[min(280px,85vw)] overflow-y-auto rounded-br-xl border-t-0 border-l-0 p-3 shadow-2xl lg:sticky lg:z-10 lg:min-h-[calc(100dvh-68px)] lg:w-full lg:rounded-none lg:border-b-0"
            >
              <p className="px-3 pt-2 pb-3 font-mono text-[11px] font-semibold tracking-widest text-zinc-400 uppercase">
                Workspace
              </p>
              {navItems.map((item) => {
                const active = screen === item.target
                return (
                  <button
                    key={item.target}
                    type="button"
                    aria-current={active ? "page" : undefined}
                    onClick={() => navigate(item.target)}
                    className={`mb-1 flex min-h-11 w-full cursor-pointer items-center gap-3 rounded-lg border px-3 text-left text-sm font-medium transition ${
                      active
                        ? "border-white/30 bg-white/15 text-white"
                        : "border-transparent text-zinc-400 hover:bg-white/10 hover:text-white"
                    }`}
                  >
                    {item.icon}
                    {item.label}
                  </button>
                )
              })}
            </nav>
          </>
        )}

        <main
          id="main-content"
          ref={mainRef}
          tabIndex={-1}
          className="mx-auto w-full max-w-[1440px] px-4 py-6 outline-none sm:px-7"
        >
          {screen === "home" && (
            <OverviewView
              profile={profile}
              range={range}
              metrics={dashboard}
              loading={dashboardLoading}
              isScanning={isScanning}
              onChangeRange={handleChangeRange}
              onNavigateSource={() => navigate("source")}
              onNavigateLoading={() => navigate("loading")}
              onNavigateResults={(sev) => {
                const targetSev = sev ?? uiPreferences.defaultSeverity
                setResultsSeverity(targetSev)
                const latest = dashboard?.recent_scans[0]
                if (sev && latest) {
                  loadScanById(latest.id, true)
                } else {
                  setActiveScan(null)
                  loadScansList()
                  setScreen("results")
                }
              }}
              onOpenScan={(id) => loadScanById(id, true)}
              onDeleteScan={handleDeleteScan}
              onOpenChat={() => {
                setChatScan(null)
                setChatFinding(null)
                setScreen("chat")
                loadChatMessages(null, null)
              }}
            />
          )}

          {screen === "source" && (
            <ScannerView
              code={code}
              filename={activeFilename}
              directory={directory}
              health={health}
              preferences={preferences}
              onChangeFilename={setActiveFilename}
              onChangeCode={setCode}
              onChangeDirectory={setDirectory}
              onRunScan={handleRunScan}
              onRunDirectoryScan={handleRunDirectoryScan}
              onCancel={() => navigate("home")}
              onNotify={notify}
            />
          )}

          {screen === "loading" && (
            <LoadingView
              job={activeJob}
              filename={scannedFilename}
              onBackToScanner={() => navigate("source")}
            />
          )}

          {screen === "results" && (
            <ResultsView
              key={`${activeScan?.id ?? "list"}-${resultsSeverity}-${preferences.diff_view_mode}`}
              scan={activeScan}
              loading={scanLoading}
              scans={scansList}
              scansLoading={scansListLoading}
              initialSeverity={resultsSeverity}
              initialDiff={preferences.diff_view_mode}
              showFalsePositives={preferences.show_false_positives}
              onSelectScan={(id) => loadScanById(id, true)}
              onBackToScans={() => {
                setActiveScan(null)
                loadScansList()
              }}
              onDeleteScan={handleDeleteScan}
              onNewScan={() => navigate(isScanning ? "loading" : "source")}
              onAskAbout={(scan, finding) => {
                setChatScan(scan)
                setChatFinding(finding)
                setScreen("chat")
                loadChatMessages(scan.id, finding.index)
              }}
              onNotify={notify}
            />
          )}

          {screen === "chat" && (
            <ChatView
              profile={profile}
              scan={chatScan}
              finding={chatFinding}
              messages={chatMessages}
              loadingMessages={chatLoading}
              health={health}
              chatError={chatError}
              onSend={handleSendChat}
              onClearCurrentChat={handleClearCurrentChat}
              onClearContext={() => {
                setChatScan(null)
                setChatFinding(null)
                setChatError(null)
                loadChatMessages(null, null)
              }}
              onBackToFindings={() => setScreen("results")}
            />
          )}

          {screen === "settings" && (
            <SettingsView
              profile={profile}
              preferences={preferences}
              uiPreferences={uiPreferences}
              health={health}
              refreshingHealth={refreshingHealth}
              onUpdatePreferences={handleUpdatePreferences}
              onUpdateUiPreferences={handleUpdateUiPreferences}
              onRefreshHealth={refreshHealth}
              onClearChat={handleClearChat}
              onLogout={handleLogout}
            />
          )}
        </main>
      </div>

      {toastPortal}
    </div>
  )
}

export default App
