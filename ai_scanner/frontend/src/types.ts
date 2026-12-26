export type Screen = "home" | "source" | "loading" | "results" | "chat" | "settings"

export type SeverityFilter = "all" | "critical" | "high" | "medium" | "low" | "suppressed"
export type DiffMode = "unified" | "split"
export type DensityMode = "standard" | "compact"
export type TimeRange = "7d" | "30d" | "90d"

export interface User {
  id: number
  username: string
  email: string | null
  display_name: string
  role: string
  created_at: string
}

export interface Profile {
  id: number
  username: string
  email: string | null
  name: string
  firstName: string
  initials: string
  role: string
}

export function userToProfile(user: User): Profile {
  const name = (user.display_name || user.username || "User").trim()
  const parts = name.split(/\s+/).filter(Boolean)
  const firstName = parts[0] || user.username
  const initials =
    parts.length >= 2
      ? `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase()
      : name.slice(0, 2).toUpperCase()
  return {
    id: user.id,
    username: user.username,
    email: user.email,
    name,
    firstName,
    initials,
    role: user.role || "developer",
  }
}

export interface OllamaHealth {
  reachable: boolean
  base_url: string
  configured_model: string
  configured_model_available: boolean
  available_models: string[]
  recommended_model?: string | null
  error?: string | null
}

export interface HealthStatus {
  status: "ok" | "degraded"
  bandit: {
    available: boolean
    command: string
  }
  rag: {
    available: boolean
    total_chunks: number
    cwes_count: number
    collection_name: string
    by_doc_type?: Record<string, number>
    error?: string
  }
  ollama: OllamaHealth
  database: {
    available: boolean
    error?: string
  }
}

export interface RagReference {
  doc_type: string
  source: string
  title: string
  cwe_id: string
}

export interface RagQueryChunk {
  content?: string
  text?: string
  doc_type?: string
  source?: string
  title?: string
  cwe_id?: string
  score?: number
}

export interface RagQueryResult {
  cwe_id: string
  retrieval_tier: string
  filter_applied: boolean
  zero_shot_guardrail: boolean
  total_matches: number
  chunks: RagQueryChunk[]
}

export interface RagSummary {
  cwe_id?: string
  retrieval_tier?: string
  filter_applied?: boolean
  zero_shot_guardrail?: boolean
  total_matches?: number
}

export interface PatchVerification {
  status: "passed" | "failed" | "skipped" | string
  ast_valid: boolean
  bandit_clean: boolean
  remaining_issues: unknown[]
  errors: string[]
  attempts: number
  retries_used: number
  escalate_to_chat: boolean
}

export interface SecurityMetadata {
  model?: string
  prompt_injection_detected?: boolean
  rag_filter_applied?: boolean
  retrieval_tier?: string
  zero_shot_guardrail?: boolean
  parse_mode?: string
  latency_ms?: number
}

export interface NormalizedFinding {
  id: string
  index: number
  test_id: string
  cwe_id: string
  owasp_category: string
  title: string
  filename: string
  line_number: number
  grouped_lines: number[]
  grouped_test_ids: string[]
  code_snippet: string
  issue_severity: string
  issue_confidence: string
  verdict: "True Positive" | "False Positive" | "Needs Review" | string
  confidence: string
  severity: "Critical" | "High" | "Medium" | "Low" | "Info" | string
  cvss_estimate: number | null
  cvss_vector: string
  rationale: string
  remediation_explanation: string
  patched_code: string
  patch_verification: PatchVerification
  references: RagReference[]
  rag_summary: RagSummary
  security_metadata: SecurityMetadata
  markdown_report: string
  error?: string | null
}

export interface ScanSummary {
  id: number
  user_id: number
  target_name: string
  source_type: string
  model: string
  status: string
  total_findings: number
  grouped_findings: number
  findings_merged: number
  true_positives: number
  false_positives: number
  needs_review: number
  critical_count: number
  high_count: number
  medium_count: number
  low_count: number
  patches_verified: number
  patches_failed: number
  highest_severity: string
  duration_seconds: number
  created_at: string
}

export interface ScanDetail {
  id: number
  target_name: string
  source_type: string
  model: string
  status: string
  created_at: string
  duration_seconds: number
  highest_severity: string
  source_code: string
  summary: {
    total_findings: number
    grouped_findings: number
    findings_merged: number
    analyzed: number
    true_positives: number
    false_positives: number
    needs_review: number
    patches_verified: number
    patches_failed: number
    errors?: number
    prompt_injections_flagged?: number
  }
  timing: {
    sast_ms?: number
    rag_ms?: number
    llm_ms?: number
    total_ms?: number
    total_seconds?: number
  }
  ollama_warning?: string | null
  findings: NormalizedFinding[]
}

export interface ScanJobStage {
  id: string
  label: string
  status: "pending" | "running" | "completed" | "failed" | "skipped"
  detail: string
}

export interface ScanJob {
  job_id: string
  status: "queued" | "running" | "completed" | "failed"
  stage: "initializing" | "sast" | "rag" | "llm" | "saving" | "completed" | "failed" | string
  stage_label: string
  progress: number
  stages: ScanJobStage[]
  findings_found: number
  findings_analyzed: number
  scan_id: number | null
  error: string | null
  ollama_warning: string | null
}

export interface DashboardTrendPoint {
  scan_id: number
  target_name: string
  created_at: string
  total_findings: number
  grouped_findings: number
  true_positives: number
  false_positives: number
  needs_review: number
}

export interface DashboardMetrics {
  user_id: number
  range: string
  security_posture_score: number
  total_scans: number
  total_findings: number
  grouped_findings: number
  true_positives: number
  false_positives: number
  needs_review: number
  false_positive_rate: number
  patches_verified: number
  patches_failed: number
  risk_distribution: {
    Critical: number
    High: number
    Medium: number
    Low: number
  }
  findings_trend: DashboardTrendPoint[]
  recent_scans: ScanSummary[]
  top_cwes: { cwe_id: string; count: number }[]
}

export interface ChatMessage {
  id: number
  scan_id: number | null
  finding_index: number | null
  role: "user" | "assistant"
  content: string
  rag_references: RagReference[]
  created_at: string
}

export interface BackendPreferences {
  default_model: string
  top_k: number
  verify_patches: boolean
  max_patch_retries: number
  group_nearby: boolean
  max_findings: number
  diff_view_mode: DiffMode
  show_false_positives: boolean
}

export interface UiPreferences {
  density: DensityMode
  defaultSeverity: SeverityFilter
}

export interface ScanOptions {
  model?: string
  top_k?: number
  max_findings?: number
  verify_patches?: boolean
  max_patch_retries?: number
  group_nearby?: boolean
}

export interface DirectoryFileInput {
  path: string
  code: string
}

export interface DirectoryPayload {
  directoryName: string
  files: DirectoryFileInput[]
}
