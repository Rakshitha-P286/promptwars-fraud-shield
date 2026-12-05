import { useState } from 'react'
import { SAMPLE_URLS } from '../data/sampleUrls'
import { RISK_STYLES, RiskMeterBar, SEVERITY_BADGE } from './RiskMeterBar'

export default function UrlScanner({ apiBaseUrl }) {
  const [url, setUrl] = useState('')
  const [selectedSampleId, setSelectedSampleId] = useState('')
  const [checkRedirects, setCheckRedirects] = useState(true)
  const [isAnalyzing, setIsAnalyzing] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState(null)

  const handleSampleChange = (event) => {
    const id = event.target.value
    setSelectedSampleId(id)
    setError('')
    if (!id) return
    const sample = SAMPLE_URLS.find((item) => item.id === id)
    if (!sample) return
    setUrl(sample.url)
    setResult(null)
  }

  const handleClear = () => {
    setUrl('')
    setSelectedSampleId('')
    setError('')
    setResult(null)
  }

  const handleSubmit = async (event) => {
    event.preventDefault()
    const trimmed = url.trim()
    if (!trimmed) {
      setError('Please enter or select a URL to inspect.')
      return
    }

    setIsAnalyzing(true)
    setError('')

    try {
      const response = await fetch(`${apiBaseUrl}/api/analyze-url`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({
          url: trimmed,
          check_redirects: checkRedirects,
        }),
      })

      const data = await response.json().catch(() => null)

      if (!response.ok) {
        const detail =
          data?.detail?.[0]?.msg ||
          data?.detail ||
          `HTTP ${response.status} ${response.statusText}`
        throw new Error(
          typeof detail === 'string' ? detail : 'Failed to analyze URL.'
        )
      }

      setResult(data)
    } catch (err) {
      setResult(null)
      setError(
        err instanceof Error
          ? err.message
          : 'Unable to reach the URL analysis endpoint.'
      )
    } finally {
      setIsAnalyzing(false)
    }
  }

  const riskStyle = result
    ? RISK_STYLES[result.risk_category] || RISK_STYLES.LOW
    : null
  const observed = result?.observed_evidence

  return (
    <section
      id="url-scanner"
      aria-labelledby="url-scanner-heading"
      className="mt-16 scroll-mt-8 border-t border-slate-800/80 pt-14"
    >
      <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="font-mono text-xs uppercase tracking-wider text-cyan-400">
            Milestone 3 // Link &amp; Domain Inspection
          </p>
          <h2
            id="url-scanner-heading"
            className="mt-1 text-2xl font-bold tracking-tight text-white sm:text-3xl"
          >
            URL Intelligence Scanner
          </h2>
          <p className="mt-1.5 max-w-2xl text-sm text-slate-400">
            Inspect standalone links for shorteners, IP hosts, deceptive
            subdomains, lookalike patterns, suspicious encoding, and
            SSRF-guarded redirects.
          </p>
        </div>

        <span className="inline-flex items-center gap-2 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-1.5 font-mono text-xs text-emerald-300">
          <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
          SSRF Guarded &middot; HEAD-Only Probe
        </span>
      </div>

      <div className="grid gap-6 lg:grid-cols-12">
        {/* Left Column: Standalone URL Form */}
        <form
          onSubmit={handleSubmit}
          className="rounded-2xl border border-slate-800 bg-slate-900/75 p-6 shadow-xl shadow-black/40 backdrop-blur lg:col-span-5"
        >
          <div>
            <label
              htmlFor="url-sample-select"
              className="block text-xs font-semibold uppercase tracking-wider text-slate-300"
            >
              Load Sample URL
            </label>
            <select
              id="url-sample-select"
              value={selectedSampleId}
              onChange={handleSampleChange}
              className="mt-2 w-full rounded-lg border border-slate-800 bg-slate-950 px-3 py-2.5 text-sm text-slate-200 focus:border-cyan-400 focus:outline-none focus:ring-1 focus:ring-cyan-400"
            >
              <option value="">-- Choose a legitimate or suspicious URL --</option>
              <optgroup label="Suspicious URL Samples">
                {SAMPLE_URLS.filter((s) => s.kind === 'suspicious').map((sample) => (
                  <option key={sample.id} value={sample.id}>
                    {sample.label}
                  </option>
                ))}
              </optgroup>
              <optgroup label="Legitimate URL Samples">
                {SAMPLE_URLS.filter((s) => s.kind === 'legitimate').map((sample) => (
                  <option key={sample.id} value={sample.id}>
                    {sample.label}
                  </option>
                ))}
              </optgroup>
            </select>
          </div>

          <div className="mt-4">
            <label
              htmlFor="url-input"
              className="block text-xs font-semibold uppercase tracking-wider text-slate-300"
            >
              Target URL
            </label>
            <input
              id="url-input"
              type="text"
              inputMode="url"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://example.com/path or bit.ly/..."
              className="mt-2 w-full rounded-lg border border-slate-800 bg-slate-950 px-3.5 py-2.5 font-mono text-sm text-slate-100 placeholder:text-slate-600 focus:border-cyan-400 focus:outline-none focus:ring-1 focus:ring-cyan-400"
            />
          </div>

          <label className="mt-4 flex cursor-pointer items-start gap-2.5 rounded-lg border border-slate-800/80 bg-slate-950/60 p-3 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={checkRedirects}
              onChange={(e) => setCheckRedirects(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-slate-700 bg-slate-900 text-cyan-400 focus:ring-cyan-400"
            />
            <span>
              Enable controlled redirect inspection{' '}
              <span className="block text-[11px] text-slate-500">
                Timeout-limited HEAD requests (max 3 hops); blocks localhost,
                private IPs, and non-HTTP(S) schemes. Never opens pages or
                executes scripts.
              </span>
            </span>
          </label>

          {error && (
            <div
              role="alert"
              className="mt-4 rounded-lg border border-rose-500/35 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300"
            >
              {error}
            </div>
          )}

          <div className="mt-5 flex flex-wrap items-center gap-3">
            <button
              type="submit"
              disabled={isAnalyzing}
              aria-busy={isAnalyzing}
              className="inline-flex flex-1 cursor-pointer items-center justify-center gap-2 rounded-lg bg-cyan-400 px-5 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-cyan-300 disabled:cursor-not-allowed disabled:opacity-60"
            >
              {isAnalyzing ? (
                <>
                  <span
                    className="h-4 w-4 animate-spin rounded-full border-2 border-slate-950 border-t-transparent"
                    aria-hidden="true"
                  />
                  <span>Inspecting URL...</span>
                </>
              ) : (
                <span>Analyze URL</span>
              )}
            </button>

            <button
              type="button"
              onClick={handleClear}
              disabled={isAnalyzing}
              className="cursor-pointer rounded-lg border border-slate-700 bg-slate-950 px-4 py-2.5 text-sm font-medium text-slate-300 transition hover:border-slate-600 hover:text-white disabled:opacity-50"
            >
              Clear
            </button>
          </div>
        </form>

        {/* Right Column: URL Intelligence Results */}
        <div aria-live="polite" className="flex flex-col gap-5 lg:col-span-7">
          {!result && !isAnalyzing && (
            <div className="flex min-h-[22rem] flex-col items-center justify-center rounded-2xl border border-dashed border-slate-800 bg-slate-900/40 p-8 text-center">
              <div className="rounded-full border border-cyan-500/25 bg-cyan-500/10 px-3 py-1 font-mono text-xs text-cyan-300">
                URL ENGINE READY
              </div>
              <h3 className="mt-4 text-lg font-semibold text-white">
                Inspect Domain Structure &amp; Link Signals
              </h3>
              <p className="mt-2 max-w-md text-sm text-slate-400">
                Enter or choose a URL on the left and click{' '}
                <span className="font-semibold text-slate-200">Analyze URL</span>{' '}
                to separate factual domain observations from suspicious
                heuristics.
              </p>
            </div>
          )}

          {isAnalyzing && (
            <div className="flex min-h-[22rem] flex-col items-center justify-center rounded-2xl border border-slate-800 bg-slate-900/60 p-8 text-center">
              <div className="h-9 w-9 animate-spin rounded-full border-2 border-cyan-400 border-t-transparent" />
              <p className="mt-4 font-mono text-xs uppercase tracking-wider text-cyan-300">
                Running Structural Checks via POST /api/analyze-url...
              </p>
            </div>
          )}

          {result && !isAnalyzing && riskStyle && observed && (
            <>
              {/* Risk Meter & Verdict */}
              <div
                className={`rounded-2xl border ${riskStyle.border} bg-slate-900/80 p-6 shadow-xl shadow-black/40`}
              >
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="min-w-0 flex-1">
                    <p className="font-mono text-xs uppercase tracking-wider text-slate-400">
                      URL Intelligence Verdict
                    </p>
                    <h3 className="mt-1 text-xl font-bold text-white">
                      {result.verdict_label}
                    </h3>
                    <p className="mt-1 truncate font-mono text-xs text-cyan-300">
                      {observed.normalized_url}
                    </p>
                  </div>

                  <span
                    className={`shrink-0 rounded-full border px-3.5 py-1 font-mono text-xs font-bold tracking-wider ${riskStyle.badge}`}
                  >
                    {result.risk_category} RISK
                  </span>
                </div>

                <RiskMeterBar
                  score={result.risk_score}
                  category={result.risk_category}
                  label="URL Heuristic Risk Score"
                />

                <div className="mt-5 rounded-xl border border-slate-800 bg-slate-950/75 p-4">
                  <p className="font-mono text-[11px] uppercase tracking-wider text-cyan-400">
                    Explanation
                  </p>
                  <p className="mt-1.5 text-sm leading-relaxed text-slate-200">
                    {result.explanation}
                  </p>
                </div>
              </div>

              {/* Observed Evidence vs Suspicious Heuristics */}
              <div className="grid gap-5 md:grid-cols-2">
                {/* Observed Evidence Card */}
                <div className="rounded-2xl border border-slate-800 bg-slate-900/75 p-5">
                  <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                    <h4 className="text-sm font-semibold text-white">
                      Observed Domain Evidence
                    </h4>
                    <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-slate-300">
                      FACTUAL PARSE
                    </span>
                  </div>

                  <dl className="mt-4 space-y-2.5 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <dt className="text-slate-400">Scheme / HTTPS</dt>
                      <dd className="font-mono text-slate-200">
                        {observed.scheme.toUpperCase()} (
                        {observed.is_https ? 'HTTPS' : 'Unencrypted'})
                      </dd>
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <dt className="text-slate-400">Hostname</dt>
                      <dd className="break-all text-right font-mono text-slate-200">
                        {observed.hostname || '—'}
                      </dd>
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <dt className="text-slate-400">Subdomain</dt>
                      <dd className="break-all text-right font-mono text-slate-200">
                        {observed.subdomain || 'None'}
                      </dd>
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <dt className="text-slate-400">Registrable Domain</dt>
                      <dd className="break-all text-right font-mono text-cyan-200">
                        {observed.registrable_domain || '—'}
                      </dd>
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <dt className="text-slate-400">TLD / Port</dt>
                      <dd className="font-mono text-slate-200">
                        {observed.tld || '—'} &middot;{' '}
                        {observed.port ?? (observed.is_https ? '443 (default)' : '80 (default)')}
                      </dd>
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <dt className="text-slate-400">IP Literal / Punycode</dt>
                      <dd className="font-mono text-slate-200">
                        {observed.is_ip_address ? 'IP Host' : 'Domain'} /{' '}
                        {observed.is_punycode ? 'Punycode' : 'ASCII'}
                      </dd>
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <dt className="text-slate-400">Redirect Probe</dt>
                      <dd className="text-right font-mono text-slate-200">
                        {observed.redirect_analysis.status}
                      </dd>
                    </div>
                  </dl>

                  <p className="mt-3 rounded-lg border border-slate-800 bg-slate-950/70 p-2.5 text-[11px] leading-relaxed text-slate-400">
                    {observed.redirect_analysis.note}
                  </p>

                  {observed.redirect_analysis.hops?.length > 0 && (
                    <ul className="mt-2.5 space-y-1.5">
                      {observed.redirect_analysis.hops.map((hop) => (
                        <li
                          key={hop.hop}
                          className="break-all rounded bg-slate-950 px-2.5 py-1.5 font-mono text-[11px] text-slate-300"
                        >
                          Hop {hop.hop} ({hop.status_code}): {hop.to_url}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                {/* Suspicious Heuristics & Safe Actions */}
                <div className="flex flex-col gap-5">
                  <div className="rounded-2xl border border-slate-800 bg-slate-900/75 p-5">
                    <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                      <h4 className="text-sm font-semibold text-white">
                        Suspicious Heuristics
                      </h4>
                      <span className="font-mono text-xs text-slate-400">
                        {result.suspicious_heuristics.length} flagged
                      </span>
                    </div>

                    {result.suspicious_heuristics.length === 0 ? (
                      <p className="mt-3 text-xs leading-relaxed text-slate-400">
                        No suspicious URL heuristics were flagged. Remember:
                        absence of heuristic flags does not prove the site is
                        safe.
                      </p>
                    ) : (
                      <ul className="mt-3 space-y-2.5">
                        {result.suspicious_heuristics.map((item) => (
                          <li
                            key={item.id}
                            className="rounded-xl border border-slate-800 bg-slate-950/80 p-3"
                          >
                            <div className="flex items-start justify-between gap-2">
                              <span className="text-xs font-semibold text-white">
                                {item.label}
                              </span>
                              <span
                                className={`shrink-0 rounded border px-2 py-0.5 font-mono text-[10px] uppercase ${
                                  SEVERITY_BADGE[item.severity] ||
                                  SEVERITY_BADGE.medium
                                }`}
                              >
                                {item.severity} (+{item.points})
                              </span>
                            </div>
                            <p className="mt-1 text-xs leading-relaxed text-slate-400">
                              {item.explanation}
                            </p>
                            {item.evidence?.length > 0 && (
                              <div className="mt-2 flex flex-wrap gap-1.5">
                                {item.evidence.map((ev, idx) => (
                                  <span
                                    key={`${item.id}-${idx}`}
                                    className="break-all rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-cyan-200"
                                  >
                                    {ev}
                                  </span>
                                ))}
                              </div>
                            )}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>

                  <div className="flex-1 rounded-2xl border border-slate-800 bg-slate-900/75 p-5">
                    <h4 className="border-b border-slate-800 pb-3 text-sm font-semibold text-white">
                      Recommended Safe Actions
                    </h4>
                    <ul className="mt-3 space-y-2">
                      {result.recommended_safe_actions.map((action, idx) => (
                        <li
                          key={idx}
                          className="flex items-start gap-2 text-xs leading-relaxed text-slate-300"
                        >
                          <span
                            className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-cyan-400"
                            aria-hidden="true"
                          />
                          <span>{action}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                </div>
              </div>

              <div className="rounded-xl border border-slate-800 bg-slate-900/50 px-4 py-2.5 font-mono text-[11px] text-slate-400">
                {result.engine?.disclosure}
              </div>
            </>
          )}
        </div>
      </div>
    </section>
  )
}
