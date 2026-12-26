import { type DragEvent, useMemo, useRef, useState } from "react"
import {
  RiAlertLine,
  RiArrowGoBackLine,
  RiCloseLine,
  RiDeleteBinLine,
  RiFileCodeLine,
  RiFolderLine,
  RiPlayFill,
  RiSettings3Line,
  RiShieldCheckLine,
  RiUploadCloud2Line,
} from "@remixicon/react"
import { ScrollReveal } from "@/components/ScrollReveal"
import type {
  BackendPreferences,
  DirectoryFileInput,
  DirectoryPayload,
  HealthStatus,
  ScanOptions,
} from "@/types"

interface ScannerViewProps {
  code: string
  filename: string
  directory: DirectoryPayload | null
  health: HealthStatus | null
  preferences: BackendPreferences
  onChangeFilename: (name: string) => void
  onChangeCode: (next: string) => void
  onChangeDirectory: (next: DirectoryPayload | null) => void
  onRunScan: (options: ScanOptions) => Promise<void>
  onRunDirectoryScan: (directory: DirectoryPayload, options: ScanOptions) => Promise<void>
  onCancel: () => void
  onNotify: (msg: string, tone?: "default" | "error") => void
}

const EXCLUDED_DIRS = new Set([
  "venv",
  ".venv",
  "node_modules",
  "__pycache__",
  ".git",
  "dist",
  "build",
  ".tox",
  ".pytest_cache",
])
const MAX_FOLDER_FILES = 200
const MAX_FOLDER_BYTES = 5 * 1024 * 1024

function isExcludedPath(relPath: string): boolean {
  const parts = relPath.replace(/\\/g, "/").split("/").filter(Boolean)
  return parts.some((part) => EXCLUDED_DIRS.has(part.toLowerCase()))
}

interface FsEntryLike {
  isFile: boolean
  isDirectory: boolean
  name: string
  file?: (cb: (f: File) => void, errCb?: (err: unknown) => void) => void
  createReader?: () => {
    readEntries: (cb: (entries: FsEntryLike[]) => void, errCb?: (err: unknown) => void) => void
  }
}

async function collectDroppedEntry(
  entry: FsEntryLike,
  prefix: string,
  out: { relPath: string; file: File }[]
): Promise<void> {
  if (entry.isDirectory) {
    if (EXCLUDED_DIRS.has(entry.name.toLowerCase())) return
    const reader = entry.createReader?.()
    if (!reader) return
    const readBatch = (): Promise<FsEntryLike[]> =>
      new Promise((resolve) => {
        reader.readEntries(
          (entries) => resolve(entries),
          () => resolve([])
        )
      })
    let batch = await readBatch()
    while (batch.length > 0) {
      for (const child of batch) {
        const nextPrefix = prefix ? `${prefix}/${child.name}` : child.name
        await collectDroppedEntry(child, nextPrefix, out)
      }
      batch = await readBatch()
    }
    return
  }

  if (entry.isFile && /\.py$/i.test(entry.name) && !isExcludedPath(prefix)) {
    const file = await new Promise<File | null>((resolve) => {
      entry.file?.(
        (f) => resolve(f),
        () => resolve(null)
      )
    })
    if (file) {
      out.push({ relPath: prefix || file.name, file })
    }
  }
}

export function ScannerView({
  code,
  filename,
  directory,
  health,
  preferences,
  onChangeFilename,
  onChangeCode,
  onChangeDirectory,
  onRunScan,
  onRunDirectoryScan,
  onCancel,
  onNotify,
}: ScannerViewProps) {
  const [activeLine, setActiveLine] = useState(1)
  const [activeCol, setActiveCol] = useState(1)
  const [isDragging, setIsDragging] = useState(false)
  const [clearedBackup, setClearedBackup] = useState<string | null>(null)
  const [selectedFolderFile, setSelectedFolderFile] = useState<string>("")
  const [showOptions, setShowOptions] = useState(false)
  const [submitting, setSubmitting] = useState(false)

  // Per-scan overrides initialized from user preferences
  const [model, setModel] = useState(preferences.default_model)
  const [verifyPatches, setVerifyPatches] = useState(preferences.verify_patches)
  const [groupNearby, setGroupNearby] = useState(preferences.group_nearby)
  const [topK, setTopK] = useState(preferences.top_k)

  const textareaRef = useRef<HTMLTextAreaElement>(null)
  const gutterRef = useRef<HTMLDivElement>(null)
  const fileInputRef = useRef<HTMLInputElement>(null)
  const folderInputRef = useRef<HTMLInputElement>(null)

  const lines = useMemo(() => code.split("\n"), [code])
  const folderTotalLines = useMemo(
    () =>
      directory
        ? directory.files.reduce((sum, f) => sum + f.code.split("\n").length, 0)
        : 0,
    [directory]
  )
  const previewFile: DirectoryFileInput | null = useMemo(() => {
    if (!directory || directory.files.length === 0) return null
    return (
      directory.files.find((f) => f.path === selectedFolderFile) ?? directory.files[0]
    )
  }, [directory, selectedFolderFile])

  const availableModels = useMemo(() => {
    const list = new Set<string>()
    if (preferences.default_model) list.add(preferences.default_model)
    if (health?.ollama.configured_model) list.add(health.ollama.configured_model)
    for (const m of health?.ollama.available_models ?? []) {
      if (m) list.add(m)
    }
    return Array.from(list)
  }, [health, preferences.default_model])

  const isMac =
    typeof navigator !== "undefined" && /mac|iphone|ipad/i.test(navigator.platform || "")

  function syncScroll() {
    if (!textareaRef.current || !gutterRef.current) return
    gutterRef.current.scrollTop = textareaRef.current.scrollTop
  }

  function updateCursor() {
    const el = textareaRef.current
    if (!el) return
    const pos = el.selectionStart || 0
    const before = el.value.slice(0, pos).split("\n")
    setActiveLine(before.length)
    setActiveCol(before[before.length - 1].length + 1)
  }

  function loadSingleFile(file?: File) {
    if (!file) return
    if (!/\.py$/i.test(file.name)) {
      onNotify(`Unsupported file "${file.name}". Please select a .py Python file.`, "error")
      return
    }
    const reader = new FileReader()
    reader.onload = () => {
      const content = String(reader.result ?? "")
      setClearedBackup(null)
      onChangeDirectory(null)
      onChangeFilename(file.name)
      onChangeCode(content)
      onNotify(`Loaded ${file.name}`)
    }
    reader.onerror = () => {
      onNotify(`Could not read "${file.name}".`, "error")
    }
    reader.readAsText(file)
  }

  async function ingestFolderFiles(
    items: { relPath: string; file: File }[],
    fallbackDirName = "uploaded_folder"
  ) {
    let dirName = fallbackDirName
    const normalized: { path: string; file: File }[] = []

    for (const { relPath, file } of items) {
      const clean = relPath.replace(/\\/g, "/").replace(/^\/+/, "")
      if (!/\.py$/i.test(clean)) continue
      if (isExcludedPath(clean)) continue
      const segments = clean.split("/").filter(Boolean)
      if (segments.length > 1) {
        if (dirName === fallbackDirName) {
          dirName = segments[0]
        }
        const stripped = segments[0] === dirName ? segments.slice(1).join("/") : clean
        normalized.push({ path: stripped, file })
      } else {
        normalized.push({ path: clean, file })
      }
    }

    if (normalized.length === 0) {
      onNotify(
        "No .py files found in selection (excluding venv, node_modules, __pycache__, .git).",
        "error"
      )
      return
    }

    normalized.sort((a, b) => a.path.localeCompare(b.path))
    const loaded: DirectoryFileInput[] = []
    let totalBytes = 0
    let truncated = false

    for (const item of normalized) {
      if (loaded.length >= MAX_FOLDER_FILES) {
        truncated = true
        break
      }
      const text = await item.file.text()
      const bytes = new TextEncoder().encode(text).length
      if (totalBytes + bytes > MAX_FOLDER_BYTES) {
        truncated = true
        break
      }
      totalBytes += bytes
      loaded.push({ path: item.path, code: text })
    }

    if (loaded.length === 0) {
      onNotify("Selected .py files exceed the 5 MB scan size limit.", "error")
      return
    }

    onChangeDirectory({ directoryName: dirName, files: loaded })
    setSelectedFolderFile(loaded[0].path)
    onNotify(
      truncated
        ? `Loaded ${loaded.length} .py files from ${dirName} (limit reached)`
        : `Loaded ${loaded.length} .py ${loaded.length === 1 ? "file" : "files"} from ${dirName}`
    )
  }

  async function handleFolderSelect(fileList: FileList | null) {
    if (!fileList || fileList.length === 0) return
    const items = Array.from(fileList).map((file) => ({
      relPath: (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name,
      file,
    }))
    await ingestFolderFiles(items)
  }

  async function onDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault()
    setIsDragging(false)

    const dtItems = Array.from(event.dataTransfer.items ?? [])
    const entries: FsEntryLike[] = []
    for (const item of dtItems) {
      const raw = (
        item as DataTransferItem & { webkitGetAsEntry?: () => unknown }
      ).webkitGetAsEntry?.()
      if (raw && typeof raw === "object") {
        entries.push(raw as FsEntryLike)
      }
    }

    if (entries.some((e) => e.isDirectory)) {
      const collected: { relPath: string; file: File }[] = []
      const rootDir = entries.find((e) => e.isDirectory)?.name || "uploaded_folder"
      for (const entry of entries) {
        await collectDroppedEntry(entry, entry.name, collected)
      }
      await ingestFolderFiles(collected, rootDir)
      return
    }

    const droppedFiles = Array.from(event.dataTransfer.files ?? [])
    if (droppedFiles.length > 1) {
      await ingestFolderFiles(
        droppedFiles.map((f) => ({ relPath: f.name, file: f })),
        "uploaded_files"
      )
      return
    }
    loadSingleFile(droppedFiles[0])
  }

  async function triggerScan() {
    if (submitting) return
    const opts: ScanOptions = {
      model: model || undefined,
      verify_patches: verifyPatches,
      group_nearby: groupNearby,
      top_k: topK,
    }
    if (directory) {
      if (directory.files.length === 0) return
      setSubmitting(true)
      try {
        await onRunDirectoryScan(directory, opts)
      } finally {
        setSubmitting(false)
      }
      return
    }
    if (!code.trim()) return
    setSubmitting(true)
    try {
      await onRunScan(opts)
    } finally {
      setSubmitting(false)
    }
  }

  const ollamaOffline = health !== null && !health.ollama.reachable
  const canRun = directory ? directory.files.length > 0 : Boolean(code.trim())

  return (
    <div className="density-stack">
      <ScrollReveal delayMs={0}>
        <section className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <p className="font-mono text-[11px] font-semibold tracking-[0.14em] text-zinc-300 uppercase">
              New Scan
            </p>
            <h1 className="mt-1.5 text-3xl font-bold tracking-tight text-white">
              Choose your Python source
            </h1>
            <p className="mt-1 text-sm text-zinc-400">
              Upload a .py file, select a project folder recursively, or paste Python code to run
              the hybrid SAST + RAG + LLM pipeline.
            </p>
          </div>
          <button
            type="button"
            onClick={onCancel}
            className="inline-flex min-h-11 cursor-pointer items-center justify-center rounded-lg border border-white/20 bg-white/5 px-4 text-sm font-medium text-white transition hover:bg-white/10"
          >
            Cancel
          </button>
        </section>
      </ScrollReveal>

      <ScrollReveal delayMs={60}>
        <ol
          aria-label="Scan workflow steps"
          className="mx-auto grid max-w-xl grid-cols-[auto_1fr_auto_1fr_auto] items-center gap-2 font-mono text-[11px] font-semibold tracking-wider text-zinc-400 uppercase"
        >
          <li aria-current="step" className="flex items-center gap-2 text-white">
            <span className="grid size-7 place-items-center rounded-full border border-white bg-white/15 text-white">
              01
            </span>
            <span className="hidden sm:inline">Source input</span>
          </li>
          <li aria-hidden="true" className="h-px bg-white/15" />
          <li className="flex items-center gap-2">
            <span className="grid size-7 place-items-center rounded-full border border-white/20 bg-black/40">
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
      </ScrollReveal>

      {ollamaOffline && (
        <div
          role="note"
          className="mx-auto flex max-w-4xl items-start gap-3 rounded-xl border border-amber-500/30 bg-amber-950/30 px-4 py-3 text-sm text-amber-200"
        >
          <RiAlertLine className="mt-0.5 size-4 shrink-0 text-amber-400" aria-hidden="true" />
          <div>
            Local Ollama is currently unreachable ({health?.ollama.base_url}). Bandit SAST and
            ChromaDB RAG grounding will still run and save findings; start{" "}
            <code className="font-mono text-white">ollama serve</code> to enable AI triage and
            automated patch verification.
          </div>
        </div>
      )}

      <ScrollReveal delayMs={120}>
        <section className="glass-card density-card mx-auto max-w-4xl rounded-2xl">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <span className="block font-mono text-[11px] font-semibold tracking-widest text-zinc-300 uppercase">
                01 · Source Input
              </span>
              <h2 className="mt-0.5 text-base font-semibold text-white">
                {directory ? "Project folder workspace" : "Python workspace"}
              </h2>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {directory ? (
                <div className="flex items-center gap-2 rounded-lg border border-white/15 bg-black/45 px-3 py-1.5 font-mono text-xs text-zinc-200">
                  <RiFolderLine className="size-4 text-white" aria-hidden="true" />
                  <span className="max-w-[180px] truncate text-white">
                    {directory.directoryName}
                  </span>
                  <span className="tabular-nums text-zinc-400">
                    {directory.files.length} files · {folderTotalLines} lines
                  </span>
                </div>
              ) : (
                <div className="flex items-center gap-2 rounded-lg border border-white/15 bg-black/45 px-3 py-1.5 font-mono text-xs text-zinc-200">
                  <RiFileCodeLine className="size-4 text-white" aria-hidden="true" />
                  <input
                    type="text"
                    value={filename}
                    onChange={(e) => onChangeFilename(e.target.value)}
                    aria-label="Target filename"
                    className="w-40 bg-transparent text-zinc-100 focus:outline-none"
                  />
                  <span className="tabular-nums text-zinc-400">{lines.length} lines</span>
                </div>
              )}
              <button
                type="button"
                aria-expanded={showOptions}
                onClick={() => setShowOptions(!showOptions)}
                className={`inline-flex min-h-9 cursor-pointer items-center gap-1.5 rounded-lg border px-3 text-xs font-medium transition ${
                  showOptions
                    ? "border-white/40 bg-white/15 text-white"
                    : "border-white/15 bg-black/45 text-zinc-300 hover:text-white"
                }`}
              >
                <RiSettings3Line className="size-3.5" aria-hidden="true" /> Pipeline options
              </button>
            </div>
          </div>

          {showOptions && (
            <div className="mt-3 grid grid-cols-1 gap-3 rounded-xl border border-white/15 bg-black/45 p-3.5 sm:grid-cols-2 lg:grid-cols-4">
              <div>
                <label
                  htmlFor="scan-model"
                  className="mb-1 block font-mono text-[11px] font-semibold text-zinc-400 uppercase"
                >
                  Ollama Model
                </label>
                <select
                  id="scan-model"
                  value={model}
                  onChange={(e) => setModel(e.target.value)}
                  className="min-h-9 w-full rounded-lg border border-white/15 bg-black/60 px-2.5 text-xs text-white"
                >
                  {availableModels.map((m) => (
                    <option key={m} value={m}>
                      {m}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label
                  htmlFor="scan-topk"
                  className="mb-1 block font-mono text-[11px] font-semibold text-zinc-400 uppercase"
                >
                  RAG Top-K ({topK})
                </label>
                <input
                  id="scan-topk"
                  type="number"
                  min={1}
                  max={15}
                  value={topK}
                  onChange={(e) => setTopK(Math.max(1, Math.min(15, Number(e.target.value) || 5)))}
                  className="min-h-9 w-full rounded-lg border border-white/15 bg-black/60 px-2.5 font-mono text-xs text-white"
                />
              </div>
              <label className="flex cursor-pointer items-center gap-2.5 self-end pb-1.5 text-xs text-zinc-200">
                <input
                  type="checkbox"
                  checked={verifyPatches}
                  onChange={(e) => setVerifyPatches(e.target.checked)}
                  className="size-4 accent-white"
                />
                Verify patches (AST + Bandit)
              </label>
              <label className="flex cursor-pointer items-center gap-2.5 self-end pb-1.5 text-xs text-zinc-200">
                <input
                  type="checkbox"
                  checked={groupNearby}
                  onChange={(e) => setGroupNearby(e.target.checked)}
                  className="size-4 accent-white"
                />
                Group nearby findings
              </label>
            </div>
          )}

          <div
            onDragOver={(e) => {
              e.preventDefault()
              setIsDragging(true)
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={onDrop}
            className={`mt-3 flex min-h-14 flex-wrap items-center justify-center gap-2 rounded-xl border border-dashed px-4 py-2.5 text-sm transition ${
              isDragging
                ? "border-white bg-white/10 text-white"
                : "border-white/20 bg-black/35 text-zinc-300"
            }`}
          >
            <input
              ref={fileInputRef}
              id="scanner-file-input"
              type="file"
              accept=".py,text/x-python"
              className="sr-only"
              onChange={(e) => {
                loadSingleFile(e.target.files?.[0])
                e.target.value = ""
              }}
            />
            <input
              ref={folderInputRef}
              id="scanner-folder-input"
              type="file"
              multiple
              {...({ webkitdirectory: "", directory: "" } as Record<string, string>)}
              className="sr-only"
              onChange={(e) => {
                handleFolderSelect(e.target.files)
                e.target.value = ""
              }}
            />
            <RiUploadCloud2Line className="size-4 text-zinc-300" aria-hidden="true" />
            <span>
              Drop a <strong className="text-white">.py</strong> file or folder,
            </span>
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="min-h-10 cursor-pointer rounded-md px-2 font-medium text-white underline underline-offset-4 transition hover:bg-white/10"
            >
              browse file
            </button>
            <span className="text-zinc-500">or</span>
            <button
              type="button"
              onClick={() => folderInputRef.current?.click()}
              className="inline-flex min-h-10 cursor-pointer items-center gap-1.5 rounded-lg border border-white/20 bg-white/10 px-3 text-xs font-semibold text-white transition hover:bg-white/15"
            >
              <RiFolderLine className="size-3.5" aria-hidden="true" /> Select folder
            </button>
          </div>

          {directory ? (
            <div className="mt-3 overflow-hidden rounded-xl border border-white/15 bg-black/75">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/10 bg-white/5 px-3 py-2 font-mono text-xs text-zinc-300">
                <span className="flex items-center gap-2">
                  <RiFolderLine className="size-4 text-white" aria-hidden="true" />
                  <strong className="text-white">{directory.directoryName}</strong>
                  <span className="text-zinc-400">
                    ({directory.files.length} Python {directory.files.length === 1 ? "file" : "files"})
                  </span>
                </span>
                <button
                  type="button"
                  onClick={() => onChangeDirectory(null)}
                  className="cursor-pointer rounded-md border border-white/15 bg-black/40 px-2.5 py-1 text-[11px] font-medium text-zinc-200 transition hover:border-white/35 hover:text-white"
                >
                  Switch to single file
                </button>
              </div>

              <div className="grid h-[420px] grid-cols-1 divide-y divide-white/10 md:grid-cols-[260px_minmax(0,1fr)] md:divide-x md:divide-y-0">
                <div className="overflow-y-auto p-2">
                  {directory.files.map((f) => {
                    const active = previewFile?.path === f.path
                    const lineCount = f.code.split("\n").length
                    return (
                      <div
                        key={f.path}
                        className={`mb-1 flex items-center gap-1.5 rounded-lg border px-2 py-1.5 text-xs transition ${
                          active
                            ? "border-white/35 bg-white/15 text-white"
                            : "border-transparent text-zinc-300 hover:bg-white/5 hover:text-white"
                        }`}
                      >
                        <button
                          type="button"
                          onClick={() => setSelectedFolderFile(f.path)}
                          className="flex min-w-0 flex-1 cursor-pointer items-center gap-2 text-left"
                        >
                          <RiFileCodeLine className="size-3.5 shrink-0 text-zinc-400" aria-hidden="true" />
                          <span className="truncate font-mono text-[12px]">{f.path}</span>
                        </button>
                        <span className="tabular-nums shrink-0 font-mono text-[10px] text-zinc-500">
                          {lineCount}L
                        </span>
                        <button
                          type="button"
                          aria-label={`Remove ${f.path}`}
                          onClick={() => {
                            const remaining = directory.files.filter((x) => x.path !== f.path)
                            if (remaining.length === 0) {
                              onChangeDirectory(null)
                            } else {
                              onChangeDirectory({ ...directory, files: remaining })
                            }
                          }}
                          className="grid size-6 shrink-0 cursor-pointer place-items-center rounded text-zinc-500 transition hover:bg-white/10 hover:text-red-300"
                        >
                          <RiCloseLine className="size-3.5" aria-hidden="true" />
                        </button>
                      </div>
                    )
                  })}
                </div>

                <div className="flex min-h-0 flex-col overflow-hidden bg-black/50">
                  <div className="flex h-8 shrink-0 items-center justify-between border-b border-white/10 px-3 font-mono text-[11px] text-zinc-400">
                    <span className="truncate text-zinc-200">{previewFile?.path}</span>
                    <span>Read-only preview</span>
                  </div>
                  <div className="flex-1 overflow-auto py-2 font-mono text-[12px] leading-[20px]">
                    {(previewFile?.code ?? "").split("\n").map((lineText, idx) => (
                      <div
                        key={idx}
                        className="grid grid-cols-[44px_minmax(0,1fr)] items-start hover:bg-white/[0.03]"
                      >
                        <span className="tabular-nums border-r border-white/10 px-2 text-right text-zinc-500 select-none">
                          {idx + 1}
                        </span>
                        <code className="px-3 whitespace-pre text-zinc-200">
                          {lineText || " "}
                        </code>
                      </div>
                    ))}
                  </div>
                </div>
              </div>

              <div className="flex h-8 flex-wrap items-center gap-4 border-t border-white/10 px-3 font-mono text-[11px] text-zinc-400">
                <span className="tabular-nums">{directory.files.length} files queued</span>
                <span className="tabular-nums">{folderTotalLines} total lines</span>
                <span className="ml-auto flex items-center gap-1.5 text-emerald-300">
                  <RiShieldCheckLine className="size-3.5" aria-hidden="true" /> Recursive local
                  directory scan
                </span>
              </div>
            </div>
          ) : (
            <div className="mt-3 flex flex-col overflow-hidden rounded-xl border border-white/15 bg-black/75 focus-within:border-white/60 focus-within:ring-2 focus-within:ring-white/80">
              <div className="flex h-9 items-center border-b border-white/10 bg-white/5 px-3 font-mono text-xs text-zinc-300">
                <span className="truncate">{filename}</span>
                <span className="ml-auto flex items-center gap-1.5 text-[11px] text-zinc-400">
                  <i className="size-1.5 rounded-full bg-emerald-400" aria-hidden="true" />
                  PYTHON SOURCE
                </span>
              </div>

              <div className="relative flex h-[420px] overflow-hidden">
                <div
                  ref={gutterRef}
                  aria-hidden="true"
                  className="h-full w-14 shrink-0 overflow-hidden border-r border-white/10 bg-black/50 py-3 pb-8 font-mono text-[13px] leading-[22px] text-zinc-400 select-none"
                >
                  {lines.map((_, idx) => {
                    const ln = idx + 1
                    return (
                      <div
                        key={ln}
                        className={`flex h-[22px] items-center justify-end pr-3 ${
                          activeLine === ln ? "bg-white/10 text-white" : ""
                        }`}
                      >
                        <span className="tabular-nums">{ln}</span>
                      </div>
                    )
                  })}
                </div>
                <textarea
                  ref={textareaRef}
                  value={code}
                  wrap="off"
                  onChange={(e) => {
                    setClearedBackup(null)
                    onChangeCode(e.target.value)
                  }}
                  onScroll={syncScroll}
                  onClick={updateCursor}
                  onKeyUp={updateCursor}
                  onKeyDown={(e) => {
                    if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
                      e.preventDefault()
                      triggerScan()
                    }
                  }}
                  spellCheck={false}
                  aria-label="Python source editor"
                  placeholder="# Paste Python source code, upload a .py file, or select a project folder..."
                  className="h-full min-h-0 flex-1 resize-none overflow-auto bg-transparent px-4 py-3 font-mono text-[13px] leading-[22px] whitespace-pre text-zinc-100 placeholder:text-zinc-400 caret-white focus:outline-none"
                />
              </div>

              <div className="flex h-8 flex-wrap items-center gap-4 border-t border-white/10 px-3 font-mono text-[11px] text-zinc-400">
                <span className="tabular-nums">
                  Ln {activeLine}, Col {activeCol}
                </span>
                <span>UTF-8</span>
                <span>Python</span>
                <span className="ml-auto flex items-center gap-1.5 text-emerald-300">
                  <RiShieldCheckLine className="size-3.5" aria-hidden="true" /> Local SAST + RAG +
                  LLM
                </span>
              </div>
            </div>
          )}

          <div className="mt-3 flex flex-wrap gap-2">
            <button
              type="button"
              disabled={!canRun || submitting}
              onClick={triggerScan}
              className="flex min-h-11 flex-1 cursor-pointer items-center justify-center gap-2 rounded-xl bg-white px-4 text-sm font-semibold text-black shadow-[0_8px_28px_rgba(255,255,255,0.18)] transition hover:bg-zinc-200 disabled:cursor-not-allowed disabled:bg-white/20 disabled:text-zinc-400 disabled:shadow-none"
            >
              <RiPlayFill className="size-4" aria-hidden="true" />
              <span>
                {submitting
                  ? "Starting scan…"
                  : directory
                    ? `Scan ${directory.files.length} Python ${directory.files.length === 1 ? "file" : "files"}`
                    : "Run Hybrid Scan"}
              </span>
              {!directory && (
                <span className="ml-auto font-mono text-[11px] text-zinc-700">
                  {isMac ? "⌘ ↵" : "Ctrl ↵"}
                </span>
              )}
            </button>

            {directory ? (
              <button
                type="button"
                onClick={() => {
                  onChangeDirectory(null)
                  onNotify("Cleared folder selection")
                }}
                className="flex min-h-11 cursor-pointer items-center gap-1.5 rounded-xl border border-white/15 bg-black/50 px-4 text-sm font-medium text-zinc-200 transition hover:bg-white/10 hover:text-white"
              >
                <RiDeleteBinLine className="size-4" aria-hidden="true" /> Clear folder
              </button>
            ) : clearedBackup !== null ? (
              <button
                type="button"
                onClick={() => {
                  onChangeCode(clearedBackup)
                  setClearedBackup(null)
                  onNotify("Restored cleared buffer")
                }}
                className="flex min-h-11 cursor-pointer items-center gap-1.5 rounded-xl border border-white/25 bg-white/10 px-4 text-sm font-medium text-white transition hover:bg-white/15"
              >
                <RiArrowGoBackLine className="size-4" aria-hidden="true" /> Undo clear
              </button>
            ) : (
              <button
                type="button"
                disabled={!code}
                onClick={() => {
                  setClearedBackup(code)
                  onChangeCode("")
                  onNotify("Editor buffer cleared — click Undo clear to restore")
                }}
                className="flex min-h-11 cursor-pointer items-center gap-1.5 rounded-xl border border-white/15 bg-black/50 px-4 text-sm font-medium text-zinc-200 transition hover:bg-white/10 hover:text-white disabled:cursor-not-allowed disabled:opacity-40"
              >
                <RiDeleteBinLine className="size-4" aria-hidden="true" /> Clear
              </button>
            )}
          </div>
        </section>
      </ScrollReveal>
    </div>
  )
}
