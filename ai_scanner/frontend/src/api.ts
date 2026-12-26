import type {
  BackendPreferences,
  ChatMessage,
  DashboardMetrics,
  DirectoryFileInput,
  HealthStatus,
  OllamaHealth,
  RagQueryResult,
  RagReference,
  ScanDetail,
  ScanJob,
  ScanOptions,
  ScanSummary,
  TimeRange,
  User,
} from "@/types"

export class ApiError extends Error {
  status: number
  payload: Record<string, unknown>

  constructor(message: string, status: number, payload: Record<string, unknown> = {}) {
    super(message)
    this.name = "ApiError"
    this.status = status
    this.payload = payload
  }
}

async function apiFetch<T>(url: string, init: RequestInit = {}): Promise<T> {
  const res = await fetch(url, {
    credentials: "include",
    ...init,
  })
  const text = await res.text()
  let payload: Record<string, unknown> = {}
  if (text) {
    try {
      payload = JSON.parse(text) as Record<string, unknown>
    } catch {
      payload = { error: text }
    }
  }
  if (!res.ok) {
    const msg =
      typeof payload.error === "string" && payload.error.trim()
        ? payload.error
        : `Request failed (HTTP ${res.status})`
    throw new ApiError(msg, res.status, payload)
  }
  return payload as unknown as T
}

export const api = {
  // Auth
  getMe(): Promise<{ authenticated: boolean; user: User | null }> {
    return apiFetch("/api/auth/me")
  },

  login(identifier: string, password: string): Promise<{ user: User }> {
    return apiFetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ identifier, password }),
    })
  },

  register(payload: {
    username: string
    email: string
    password: string
    display_name?: string
  }): Promise<{ user: User }> {
    return apiFetch("/api/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    })
  },

  logout(): Promise<{ ok: boolean }> {
    return apiFetch("/api/auth/logout", { method: "POST" })
  },

  // Health & RAG
  getHealth(): Promise<HealthStatus> {
    return apiFetch("/api/health")
  },

  queryRag(payload: {
    cwe_id?: string
    query?: string
    code_snippet?: string
    top_k?: number
  }): Promise<RagQueryResult> {
    return apiFetch("/api/rag/query", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    })
  },

  // Dashboard
  getDashboard(range: TimeRange): Promise<DashboardMetrics> {
    return apiFetch(`/api/dashboard?range=${encodeURIComponent(range)}`)
  },

  // Scans
  createScan(
    code: string,
    filename: string,
    options: ScanOptions = {}
  ): Promise<ScanJob> {
    return apiFetch("/api/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        code,
        filename,
        async: true,
        ...options,
      }),
    })
  },

  createDirectoryScan(
    directoryName: string,
    files: DirectoryFileInput[],
    options: ScanOptions = {}
  ): Promise<ScanJob> {
    return apiFetch("/api/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        directory_name: directoryName,
        files,
        async: true,
        ...options,
      }),
    })
  },

  getScanJob(jobId: string): Promise<ScanJob> {
    return apiFetch(`/api/scans/jobs/${encodeURIComponent(jobId)}`)
  },

  listScans(limit = 50, offset = 0): Promise<{ scans: ScanSummary[] }> {
    return apiFetch(`/api/scans?limit=${limit}&offset=${offset}`)
  },

  getScan(scanId: number): Promise<ScanDetail> {
    return apiFetch(`/api/scans/${scanId}`)
  },

  deleteScan(scanId: number): Promise<{ deleted: boolean; id: number }> {
    return apiFetch(`/api/scans/${scanId}`, { method: "DELETE" })
  },

  getScanExportUrl(scanId: number): string {
    return `/api/scans/${scanId}/export`
  },

  // Chat
  getChatMessages(
    scanId?: number | null,
    findingIndex?: number | null
  ): Promise<{ messages: ChatMessage[] }> {
    const params = new URLSearchParams()
    if (scanId !== null && scanId !== undefined) params.set("scan_id", String(scanId))
    if (findingIndex !== null && findingIndex !== undefined) {
      params.set("finding_index", String(findingIndex))
    }
    const qs = params.toString()
    return apiFetch(`/api/chat/messages${qs ? `?${qs}` : ""}`)
  },

  sendChatMessage(payload: {
    message: string
    scan_id?: number | null
    finding_index?: number | null
    model?: string
  }): Promise<{
    user_message: ChatMessage
    assistant_message: ChatMessage
    rag_references: RagReference[]
    model: string
    latency_ms: number
  }> {
    return apiFetch("/api/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    })
  },

  clearChatMessages(
    scanId?: number | null,
    findingIndex?: number | null
  ): Promise<{ deleted: number }> {
    const params = new URLSearchParams()
    if (scanId !== null && scanId !== undefined) params.set("scan_id", String(scanId))
    if (findingIndex !== null && findingIndex !== undefined) {
      params.set("finding_index", String(findingIndex))
    }
    const qs = params.toString()
    return apiFetch(`/api/chat/messages${qs ? `?${qs}` : ""}`, { method: "DELETE" })
  },

  // Settings
  getSettings(): Promise<{ preferences: BackendPreferences; ollama: OllamaHealth }> {
    return apiFetch("/api/settings")
  },

  updateSettings(
    partial: Partial<BackendPreferences>
  ): Promise<{ preferences: BackendPreferences }> {
    return apiFetch("/api/settings", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(partial),
    })
  },
}
