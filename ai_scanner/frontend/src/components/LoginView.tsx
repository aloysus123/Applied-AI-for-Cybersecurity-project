import { type FormEvent, useState } from "react"
import {
  RiArrowRightLine,
  RiCodeSSlashLine,
  RiDatabase2Line,
  RiEyeLine,
  RiEyeOffLine,
  RiLockPasswordLine,
  RiMailLine,
  RiShieldCheckLine,
  RiUserLine,
} from "@remixicon/react"
import { ScrollReveal } from "@/components/ScrollReveal"

interface LoginViewProps {
  onLogin: (identifier: string, password: string) => Promise<string | null>
  onRegister: (payload: {
    username: string
    email: string
    password: string
    display_name?: string
  }) => Promise<string | null>
}

export function LoginView({ onLogin, onRegister }: LoginViewProps) {
  const [mode, setMode] = useState<"login" | "register">("login")
  const [identifier, setIdentifier] = useState("")
  const [username, setUsername] = useState("")
  const [email, setEmail] = useState("")
  const [displayName, setDisplayName] = useState("")
  const [password, setPassword] = useState("")
  const [showPassword, setShowPassword] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  function switchMode(next: "login" | "register") {
    setMode(next)
    setError(null)
    setPassword("")
  }

  async function handleSubmit(event: FormEvent) {
    event.preventDefault()
    setError(null)

    if (mode === "login") {
      const trimmedId = identifier.trim()
      if (!trimmedId || !password) {
        setError("Please enter both your email/username and password.")
        return
      }
      setSubmitting(true)
      try {
        const err = await onLogin(trimmedId, password)
        if (err) setError(err)
      } finally {
        setSubmitting(false)
      }
      return
    }

    const trimmedUser = username.trim()
    const trimmedEmail = email.trim()
    if (!trimmedUser || !trimmedEmail || !password) {
      setError("Username, email address, and password are required.")
      return
    }
    setSubmitting(true)
    try {
      const err = await onRegister({
        username: trimmedUser,
        email: trimmedEmail,
        password,
        display_name: displayName.trim() || undefined,
      })
      if (err) setError(err)
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <main className="sentinel-backdrop relative isolate flex min-h-screen items-center justify-center px-4 py-10 text-white sm:px-6 lg:px-10">
      <div className="sentinel-grid-bg pointer-events-none fixed inset-0 -z-10" aria-hidden="true" />

      <div className="grid w-full max-w-5xl items-center gap-8 lg:grid-cols-[minmax(0,1.05fr)_minmax(0,440px)] lg:gap-12">
        <section className="space-y-6 text-center lg:text-left">
          <ScrollReveal delayMs={0}>
            <div className="inline-flex items-center gap-2.5">
              <span className="grid size-10 place-items-center rounded-xl border border-white/25 bg-white/10 text-white">
                <RiShieldCheckLine className="size-6" aria-hidden="true" />
              </span>
              <span className="text-xl font-bold tracking-tight text-white">
                Sentinel<span className="text-zinc-400">Code</span>
              </span>
            </div>

            <div className="mt-6 space-y-3">
              <p className="font-mono text-[11px] font-semibold tracking-[0.16em] text-zinc-400 uppercase">
                Local Python Vulnerability Workspace
              </p>
              <h1 className="text-3xl font-bold tracking-tight text-white sm:text-4xl lg:text-[2.6rem] lg:leading-[1.12]">
                Static analysis, grounded locally.
              </h1>
              <p className="mx-auto max-w-md text-sm leading-relaxed text-zinc-300 sm:text-base lg:mx-0">
                Scan Python source files with Bandit SAST, ground findings in local ChromaDB OWASP
                &amp; NVD references, and verify patches using local Ollama.
              </p>
            </div>
          </ScrollReveal>

          <div className="hidden gap-3 sm:grid sm:grid-cols-3 lg:grid-cols-1">
            <ScrollReveal delayMs={60}>
              <div className="glass-card flex items-start gap-3.5 rounded-xl p-4 text-left">
                <span className="grid size-9 shrink-0 place-items-center rounded-lg border border-white/15 bg-white/10 text-white">
                  <RiShieldCheckLine className="size-4" aria-hidden="true" />
                </span>
                <div>
                  <h2 className="text-sm font-semibold text-white">Hybrid SAST Triage</h2>
                  <p className="mt-0.5 text-xs leading-relaxed text-zinc-400">
                    Prioritize confirmed vulnerabilities with Bandit rules and CVSS 3.1 scoring.
                  </p>
                </div>
              </div>
            </ScrollReveal>

            <ScrollReveal delayMs={120}>
              <div className="glass-card flex items-start gap-3.5 rounded-xl p-4 text-left">
                <span className="grid size-9 shrink-0 place-items-center rounded-lg border border-white/15 bg-white/10 text-white">
                  <RiDatabase2Line className="size-4" aria-hidden="true" />
                </span>
                <div>
                  <h2 className="text-sm font-semibold text-white">OWASP &amp; NVD Grounding</h2>
                  <p className="mt-0.5 text-xs leading-relaxed text-zinc-400">
                    Trace every alert to local ChromaDB security references.
                  </p>
                </div>
              </div>
            </ScrollReveal>

            <ScrollReveal delayMs={180}>
              <div className="glass-card flex items-start gap-3.5 rounded-xl p-4 text-left">
                <span className="grid size-9 shrink-0 place-items-center rounded-lg border border-white/15 bg-white/10 text-white">
                  <RiCodeSSlashLine className="size-4" aria-hidden="true" />
                </span>
                <div>
                  <h2 className="text-sm font-semibold text-white">Verified Secure Patches</h2>
                  <p className="mt-0.5 text-xs leading-relaxed text-zinc-400">
                    AST-checked and Bandit-verified Python remediation diffs.
                  </p>
                </div>
              </div>
            </ScrollReveal>
          </div>
        </section>

        <ScrollReveal delayMs={120} className="mx-auto w-full max-w-md">
        <section className="glass-card w-full rounded-2xl p-6 sm:p-8">
          <div
            role="tablist"
            aria-label="Authentication mode"
            className="mb-6 grid grid-cols-2 rounded-xl border border-white/15 bg-black/50 p-1"
          >
            <button
              type="button"
              role="tab"
              aria-selected={mode === "login"}
              onClick={() => switchMode("login")}
              className={`min-h-10 cursor-pointer rounded-lg text-sm font-semibold transition ${
                mode === "login"
                  ? "bg-white text-black shadow"
                  : "text-zinc-400 hover:text-white"
              }`}
            >
              Sign in
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === "register"}
              onClick={() => switchMode("register")}
              className={`min-h-10 cursor-pointer rounded-lg text-sm font-semibold transition ${
                mode === "register"
                  ? "bg-white text-black shadow"
                  : "text-zinc-400 hover:text-white"
              }`}
            >
              Create account
            </button>
          </div>

          <header className="mb-5">
            <p className="font-mono text-[11px] font-semibold tracking-widest text-zinc-400 uppercase">
              Workspace Access
            </p>
            <h2 className="mt-1.5 text-2xl font-bold tracking-tight text-white">
              {mode === "login" ? "Sign in" : "Create your account"}
            </h2>
            <p className="mt-1 text-sm text-zinc-300">
              {mode === "login"
                ? "Sign in with your local SentinelCode account to access your scan history."
                : "Register a local workspace account backed by SQLite."}
            </p>
          </header>

          {error && (
            <div
              id="login-error"
              role="alert"
              className="mb-5 rounded-xl border border-red-500/35 bg-red-950/40 px-4 py-3 text-sm text-red-200"
            >
              {error}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4" noValidate>
            {mode === "login" ? (
              <div>
                <label
                  htmlFor="login-identifier"
                  className="mb-1.5 block text-sm font-medium text-zinc-200"
                >
                  Email or username
                </label>
                <div className="relative flex items-center">
                  <RiMailLine
                    className="pointer-events-none absolute left-3.5 size-4 text-zinc-400"
                    aria-hidden="true"
                  />
                  <input
                    id="login-identifier"
                    name="identifier"
                    type="text"
                    autoComplete="username"
                    required
                    value={identifier}
                    onChange={(e) => {
                      setIdentifier(e.target.value)
                      if (error) setError(null)
                    }}
                    placeholder="name@company.com or username"
                    aria-invalid={Boolean(error && !identifier.trim())}
                    aria-describedby={error ? "login-error" : undefined}
                    className="min-h-11 w-full rounded-xl border border-white/15 bg-black/50 pr-3.5 pl-10 text-sm text-white placeholder:text-zinc-400 transition focus:border-white/60 focus-visible:ring-2 focus-visible:ring-white/80"
                  />
                </div>
              </div>
            ) : (
              <>
                <div>
                  <label
                    htmlFor="reg-username"
                    className="mb-1.5 block text-sm font-medium text-zinc-200"
                  >
                    Username
                  </label>
                  <div className="relative flex items-center">
                    <RiUserLine
                      className="pointer-events-none absolute left-3.5 size-4 text-zinc-400"
                      aria-hidden="true"
                    />
                    <input
                      id="reg-username"
                      name="username"
                      type="text"
                      autoComplete="username"
                      required
                      value={username}
                      onChange={(e) => {
                        setUsername(e.target.value)
                        if (error) setError(null)
                      }}
                      placeholder="3–32 chars (letters, numbers, _, ., -)"
                      className="min-h-11 w-full rounded-xl border border-white/15 bg-black/50 pr-3.5 pl-10 text-sm text-white placeholder:text-zinc-400 transition focus:border-white/60 focus-visible:ring-2 focus-visible:ring-white/80"
                    />
                  </div>
                </div>

                <div>
                  <label
                    htmlFor="reg-email"
                    className="mb-1.5 block text-sm font-medium text-zinc-200"
                  >
                    Email address
                  </label>
                  <div className="relative flex items-center">
                    <RiMailLine
                      className="pointer-events-none absolute left-3.5 size-4 text-zinc-400"
                      aria-hidden="true"
                    />
                    <input
                      id="reg-email"
                      name="email"
                      type="email"
                      autoComplete="email"
                      required
                      value={email}
                      onChange={(e) => {
                        setEmail(e.target.value)
                        if (error) setError(null)
                      }}
                      placeholder="name@company.com"
                      className="min-h-11 w-full rounded-xl border border-white/15 bg-black/50 pr-3.5 pl-10 text-sm text-white placeholder:text-zinc-400 transition focus:border-white/60 focus-visible:ring-2 focus-visible:ring-white/80"
                    />
                  </div>
                </div>

                <div>
                  <label
                    htmlFor="reg-display"
                    className="mb-1.5 block text-sm font-medium text-zinc-200"
                  >
                    Display name <span className="text-zinc-500">(optional)</span>
                  </label>
                  <div className="relative flex items-center">
                    <RiUserLine
                      className="pointer-events-none absolute left-3.5 size-4 text-zinc-400"
                      aria-hidden="true"
                    />
                    <input
                      id="reg-display"
                      name="display_name"
                      type="text"
                      autoComplete="name"
                      value={displayName}
                      onChange={(e) => setDisplayName(e.target.value)}
                      placeholder="Your name"
                      className="min-h-11 w-full rounded-xl border border-white/15 bg-black/50 pr-3.5 pl-10 text-sm text-white placeholder:text-zinc-400 transition focus:border-white/60 focus-visible:ring-2 focus-visible:ring-white/80"
                    />
                  </div>
                </div>
              </>
            )}

            <div>
              <label
                htmlFor="login-password"
                className="mb-1.5 block text-sm font-medium text-zinc-200"
              >
                Password
              </label>
              <div className="relative flex items-center">
                <RiLockPasswordLine
                  className="pointer-events-none absolute left-3.5 size-4 text-zinc-400"
                  aria-hidden="true"
                />
                <input
                  id="login-password"
                  name="password"
                  type={showPassword ? "text" : "password"}
                  autoComplete={mode === "login" ? "current-password" : "new-password"}
                  required
                  value={password}
                  onChange={(e) => {
                    setPassword(e.target.value)
                    if (error) setError(null)
                  }}
                  placeholder={mode === "register" ? "At least 8 characters" : "Enter password"}
                  aria-invalid={Boolean(error && !password)}
                  aria-describedby={error ? "login-error" : undefined}
                  className="min-h-11 w-full rounded-xl border border-white/15 bg-black/50 pr-12 pl-10 text-sm text-white placeholder:text-zinc-400 transition focus:border-white/60 focus-visible:ring-2 focus-visible:ring-white/80"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  aria-label={showPassword ? "Hide password" : "Show password"}
                  aria-pressed={showPassword}
                  className="absolute right-1 grid size-10 cursor-pointer place-items-center rounded-lg text-zinc-300 transition hover:bg-white/10 hover:text-white"
                >
                  {showPassword ? (
                    <RiEyeOffLine className="size-4" aria-hidden="true" />
                  ) : (
                    <RiEyeLine className="size-4" aria-hidden="true" />
                  )}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="mt-2 flex min-h-11 w-full cursor-pointer items-center justify-center gap-2 rounded-xl bg-white px-4 text-sm font-semibold text-black shadow-[0_8px_28px_rgba(255,255,255,0.16)] transition hover:bg-zinc-200 disabled:cursor-wait disabled:opacity-60"
            >
              <span>
                {submitting
                  ? mode === "login"
                    ? "Signing in…"
                    : "Creating account…"
                  : mode === "login"
                    ? "Sign in to workspace"
                    : "Create workspace account"}
              </span>
              <RiArrowRightLine className="size-4" aria-hidden="true" />
            </button>
          </form>

          <p className="mt-5 text-center font-mono text-[11px] text-zinc-400">
            Local SQLite authentication · Signed HttpOnly session cookie
          </p>
        </section>
        </ScrollReveal>
      </div>
    </main>
  )
}
