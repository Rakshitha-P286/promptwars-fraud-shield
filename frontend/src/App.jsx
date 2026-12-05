
import { useCallback, useEffect, useState } from 'react'
import MessageScanner from './components/MessageScanner.jsx'
import UrlScanner from './components/UrlScanner.jsx'

const API_BASE_URL = (
  import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000'
).replace(/\/$/, '')

const CAPABILITIES = [
  {
    id: 'phishing',
    tag: 'MODULE 01 // NLP + AI',
    title: 'Phishing & Social Engineering',
    description:
      'Multi-signal message inspection using explainable detection rules and optional Google Gemini semantic analysis.',
    status: 'Active',
  },
  {
    id: 'urls',
    tag: 'MODULE 02 // LINKS',
    title: 'Malicious URL & Domain Signals',
    description:
      'Inspection of suspicious URL structures, typosquatting patterns, deceptive domains, and redirect behavior.',
    status: 'Active',
  },
  {
    id: 'telemetry',
    tag: 'MODULE 03 // RISK',
    title: 'Risk Scoring & Threat Intelligence',
    description:
      'Structured risk scoring, detected evidence, plain-language explanations, and recommended safe actions.',
    status: 'Active',
  },
]

function ShieldIcon({ className = 'h-6 w-6' }) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
      <path d="m9 12 2 2 4-4" />
    </svg>
  )
}

export default function App() {
  const [health, setHealth] = useState(null)
  const [status, setStatus] = useState('checking')
  const [errorMessage, setErrorMessage] = useState('')
  const [latencyMs, setLatencyMs] = useState(null)

  const checkBackendHealth = useCallback(async () => {
    setStatus('checking')
    setErrorMessage('')

    const startedAt = performance.now()

    try {
      const response = await fetch(`${API_BASE_URL}/api/health`, {
        headers: {
          Accept: 'application/json',
        },
      })

      if (!response.ok) {
        throw new Error(
          `HTTP ${response.status} ${response.statusText}`
        )
      }

      const data = await response.json()

      setHealth(data)
      setLatencyMs(Math.round(performance.now() - startedAt))
      setStatus(data?.status === 'ok' ? 'online' : 'degraded')
    } catch (error) {
      setHealth(null)
      setLatencyMs(null)
      setStatus('offline')

      setErrorMessage(
        error instanceof Error
          ? error.message
          : 'Unable to reach FastAPI backend.'
      )
    }
  }, [])

  useEffect(() => {
    checkBackendHealth()
  }, [checkBackendHealth])

  const statusMeta = {
    checking: {
      label: 'Probing API...',
      dotClass: 'bg-amber-400 animate-pulse',
      pillClass:
        'border-amber-500/30 bg-amber-500/10 text-amber-300',
    },
    online: {
      label: 'API Connected',
      dotClass: 'bg-emerald-400',
      pillClass:
        'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
    },
    degraded: {
      label: 'API Degraded',
      dotClass: 'bg-amber-400',
      pillClass:
        'border-amber-500/30 bg-amber-500/10 text-amber-300',
    },
    offline: {
      label: 'API Offline',
      dotClass: 'bg-rose-400',
      pillClass:
        'border-rose-500/30 bg-rose-500/10 text-rose-300',
    },
  }[status]

  return (
    <div className="relative min-h-screen overflow-hidden bg-slate-950 text-slate-100">
      {/* Background Effects */}
      <div className="pointer-events-none absolute inset-0 cyber-grid opacity-80" />

      <div className="pointer-events-none absolute -top-40 left-1/2 h-96 w-[44rem] -translate-x-1/2 rounded-full bg-cyan-500/10 blur-3xl" />

      <div className="relative mx-auto flex min-h-screen max-w-6xl flex-col px-6 py-6">
        {/* Header */}
        <header className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800/80 pb-5">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-400/30 bg-cyan-500/10 text-cyan-300 shadow-lg shadow-cyan-500/10">
              <ShieldIcon className="h-5 w-5" />
            </div>

            <div>
              <span className="block text-sm font-bold tracking-[0.2em] text-white">
                FRAUD SHIELD AI
              </span>

              <span className="block font-mono text-xs text-slate-400">
                PROMPTWARS x QUAD AI HACKATHON
              </span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div
              className={`inline-flex items-center gap-2 rounded-full border px-3 py-1.5 text-xs font-medium ${statusMeta.pillClass}`}
            >
              <span
                className={`h-2 w-2 rounded-full ${statusMeta.dotClass}`}
              />
              <span>{statusMeta.label}</span>
            </div>

            <span className="hidden rounded-full border border-slate-800 bg-slate-900/80 px-3 py-1.5 font-mono text-xs text-slate-400 sm:inline-block">
              v0.3.0-hybrid
            </span>
          </div>
        </header>

        {/* Hero Section */}
        <main className="flex flex-1 flex-col justify-center py-14">
          <div className="grid items-start gap-10 lg:grid-cols-12">
            <section className="lg:col-span-7">
              <div className="mb-5 inline-flex items-center gap-2 rounded-full border border-cyan-500/25 bg-cyan-500/10 px-3.5 py-1 font-mono text-xs text-cyan-300">
                <span className="h-1.5 w-1.5 rounded-full bg-cyan-400" />
                REAL-TIME DIGITAL FRAUD DEFENSE PLATFORM
              </div>

              <h1 className="text-4xl font-extrabold tracking-tight text-white sm:text-5xl lg:text-6xl">
                FRAUD SHIELD{' '}
                <span className="bg-gradient-to-r from-cyan-300 via-sky-400 to-emerald-300 bg-clip-text text-transparent">
                  AI
                </span>
              </h1>

              <p className="mt-5 max-w-2xl text-base leading-relaxed text-slate-300 sm:text-lg">
                Intelligent digital fraud detection designed to identify
                phishing attempts, social engineering messages, and
                suspicious URLs. Combines explainable rule-based detection
                with optional Google Gemini AI analysis.
              </p>

              {/* Navigation and Engine Information */}
              <div className="mt-8 flex flex-wrap items-center gap-4">
                <a
                  href="#message-scanner"
                  className="inline-flex items-center gap-2 rounded-lg bg-cyan-400 px-5 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-cyan-300"
                >
                  <span>Open Message Scanner</span>
                </a>

                <a
                  href="#url-scanner"
                  className="inline-flex items-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-4 py-2.5 text-sm font-semibold text-cyan-200 transition hover:bg-cyan-500/20"
                >
                  <span>Open URL Scanner</span>
                </a>

                <button
                  type="button"
                  onClick={checkBackendHealth}
                  disabled={status === 'checking'}
                  className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-slate-700 bg-slate-900/80 px-4 py-2.5 text-sm font-medium text-slate-200 transition hover:border-cyan-500/50 hover:text-white disabled:cursor-not-allowed disabled:opacity-60"
                >
                  <span>
                    {status === 'checking'
                      ? 'Verifying Backend...'
                      : 'Verify Backend Health'}
                  </span>
                </button>

                <span className="rounded-lg border border-cyan-500/25 bg-cyan-500/5 px-3.5 py-2.5 font-mono text-xs text-cyan-300">
                  Hybrid Detection // Gemini Optional
                </span>
              </div>
            </section>

            {/* Backend Telemetry */}
            <aside className="lg:col-span-5">
              <div className="rounded-2xl border border-slate-800 bg-slate-900/75 p-6 shadow-2xl shadow-black/50 backdrop-blur">
                <div className="flex items-center justify-between border-b border-slate-800 pb-4">
                  <div>
                    <p className="font-mono text-xs uppercase tracking-wider text-cyan-400">
                      System Telemetry
                    </p>

                    <h2 className="mt-1 text-base font-semibold text-white">
                      FastAPI Health Check
                    </h2>
                  </div>

                  <span
                    className={`rounded-md border px-2.5 py-1 font-mono text-xs ${statusMeta.pillClass}`}
                  >
                    GET /api/health
                  </span>
                </div>

                <dl className="mt-5 space-y-3 text-sm">
                  <div className="flex items-center justify-between gap-3">
                    <dt className="text-slate-400">Endpoint</dt>
                    <dd className="break-all text-right font-mono text-xs text-slate-200">
                      {API_BASE_URL}/api/health
                    </dd>
                  </div>

                  <div className="flex items-center justify-between gap-3">
                    <dt className="text-slate-400">Backend Status</dt>
                    <dd className="font-mono text-xs text-slate-200">
                      {health?.status
                        ? health.status.toUpperCase()
                        : status.toUpperCase()}
                    </dd>
                  </div>

                  <div className="flex items-center justify-between gap-3">
                    <dt className="text-slate-400">Environment</dt>
                    <dd className="font-mono text-xs text-slate-200">
                      {health?.environment ?? '—'}
                    </dd>
                  </div>

                  <div className="flex items-center justify-between gap-3">
                    <dt className="text-slate-400">Gemini API Key</dt>
                    <dd className="font-mono text-xs text-slate-200">
                      {health
                        ? health.gemini_configured
                          ? 'Configured'
                          : 'Not Configured'
                        : '—'}
                    </dd>
                  </div>

                  <div className="flex items-center justify-between gap-3">
                    <dt className="text-slate-400">AI Analysis</dt>
                    <dd className="font-mono text-xs text-slate-200">
                      {health
                        ? health.gemini_configured
                          ? 'Available (Optional)'
                          : 'Rule-Based Only'
                        : '—'}
                    </dd>
                  </div>

                  <div className="flex items-center justify-between gap-3">
                    <dt className="text-slate-400">Round-Trip Latency</dt>
                    <dd className="font-mono text-xs text-slate-200">
                      {latencyMs !== null ? `${latencyMs} ms` : '—'}
                    </dd>
                  </div>
                </dl>

                {errorMessage && (
                  <div className="mt-4 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 font-mono text-xs text-rose-300">
                    Connection failed: {errorMessage}
                  </div>
                )}
              </div>
            </aside>
          </div>

          {/* Message Scanner */}
          <MessageScanner apiBaseUrl={API_BASE_URL} />

          {/* URL Scanner */}
          <UrlScanner apiBaseUrl={API_BASE_URL} />

          {/* Architecture and Capabilities */}
          <section className="mt-14">
            <div className="mb-5">
              <p className="font-mono text-xs uppercase tracking-wider text-cyan-400">
                SYSTEM ARCHITECTURE
              </p>

              <h2 className="mt-1 text-2xl font-bold text-white">
                Detection Capabilities
              </h2>

              <p className="mt-2 text-sm text-slate-400">
                Multiple analysis modules working together to identify
                digital fraud indicators and communicate risk clearly.
              </p>
            </div>

            <div className="grid gap-5 md:grid-cols-3">
              {CAPABILITIES.map((item) => (
                <div
                  key={item.id}
                  className="rounded-xl border border-slate-800/90 bg-slate-900/55 p-5 transition hover:border-cyan-500/40"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[11px] tracking-wider text-cyan-400">
                      {item.tag}
                    </span>

                    <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-emerald-300">
                      {item.status}
                    </span>
                  </div>

                  <h3 className="mt-3 text-base font-semibold text-white">
                    {item.title}
                  </h3>

                  <p className="mt-2 text-sm leading-relaxed text-slate-400">
                    {item.description}
                  </p>
                </div>
              ))}
            </div>
          </section>
        </main>

        {/* Footer */}
        <footer className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-800/80 pt-5 text-xs text-slate-500">
          <span>FRAUD SHIELD AI &middot; PromptWars x Quad AI</span>

          <span className="font-mono">
            React + Vite + Tailwind CSS &middot; Python 3.11 + FastAPI
            &middot; Google Gemini API
          </span>
        </footer>
      </div>
    </div>
  )
}
