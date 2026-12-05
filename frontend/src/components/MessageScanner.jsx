
import { useState } from 'react'
import { SAMPLE_MESSAGES } from '../data/sampleMessages'
import {
  RISK_STYLES,
  RiskMeterBar,
  SEVERITY_BADGE,
} from './RiskMeterBar'

const CHANNELS = [
  { id: 'sms', label: 'SMS' },
  { id: 'whatsapp', label: 'WhatsApp' },
  { id: 'email', label: 'Email' },
]

function GeminiStatusBadge({ status }) {
  const badges = {
    used: {
      label: 'GEMINI AI ACTIVE',
      className:
        'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
    },
    unavailable: {
      label: 'RULE-BASED FALLBACK',
      className:
        'border-amber-500/30 bg-amber-500/10 text-amber-300',
    },
    not_configured: {
      label: 'GEMINI NOT CONFIGURED',
      className:
        'border-amber-500/30 bg-amber-500/10 text-amber-300',
    },
    not_requested: {
      label: 'RULE-BASED ONLY',
      className:
        'border-slate-700 bg-slate-800 text-slate-300',
    },
  }

  const badge = badges[status] || badges.not_requested

  return (
    <span
      className={`rounded-full border px-3 py-1 font-mono text-xs font-semibold ${badge.className}`}
    >
      {badge.label}
    </span>
  )
}

export default function MessageScanner({ apiBaseUrl }) {
  const [channel, setChannel] = useState('sms')
  const [sender, setSender] = useState('')
  const [subject, setSubject] = useState('')
  const [message, setMessage] = useState('')
  const [selectedSampleId, setSelectedSampleId] = useState('')
  const [checkRedirects, setCheckRedirects] = useState(false)
  const [includeGemini, setIncludeGemini] = useState(false)
  const [isAnalyzing, setIsAnalyzing] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState(null)

  const handleSampleChange = (event) => {
    const id = event.target.value

    setSelectedSampleId(id)
    setError('')

    if (!id) return

    const sample = SAMPLE_MESSAGES.find((item) => item.id === id)

    if (!sample) return

    setChannel(sample.channel)
    setSender(sample.sender || '')
    setSubject(sample.subject || '')
    setMessage(sample.message)
    setResult(null)
  }

  const handleClear = () => {
    setSelectedSampleId('')
    setSender('')
    setSubject('')
    setMessage('')
    setError('')
    setResult(null)
    setIncludeGemini(false)
  }

  const handleSubmit = async (event) => {
    event.preventDefault()

    const trimmedMessage = message.trim()

    if (!trimmedMessage) {
      setError(
        'Please enter or select a message before running an analysis.'
      )
      return
    }

    setIsAnalyzing(true)
    setError('')
    setResult(null)

    try {
      const response = await fetch(`${apiBaseUrl}/api/analyze`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({
          channel,
          message: trimmedMessage,
          sender: sender.trim() || null,
          subject:
            channel === 'email' && subject.trim()
              ? subject.trim()
              : null,
          check_redirects: checkRedirects,
          include_gemini: includeGemini,
        }),
      })

      const data = await response.json().catch(() => null)

      if (!response.ok) {
        const detail =
          data?.detail?.[0]?.msg ||
          data?.detail ||
          `HTTP ${response.status} ${response.statusText}`

        throw new Error(
          typeof detail === 'string'
            ? detail
            : 'Failed to analyze message.'
        )
      }

      setResult(data)
    } catch (err) {
      setResult(null)

      setError(
        err instanceof Error
          ? err.message
          : 'Unable to reach the analysis endpoint.'
      )
    } finally {
      setIsAnalyzing(false)
    }
  }

  const riskStyle = result
    ? RISK_STYLES[result.risk_category] || RISK_STYLES.LOW
    : null

  return (
    <section
      id="message-scanner"
      aria-labelledby="scanner-heading"
      className="mt-14 scroll-mt-8"
    >
      {/* Section Header */}
      <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="font-mono text-xs uppercase tracking-wider text-cyan-400">
            Milestone 2 // Interactive Threat Triage
          </p>

          <h2
            id="scanner-heading"
            className="mt-1 text-2xl font-bold tracking-tight text-white sm:text-3xl"
          >
            Message Scanner
          </h2>

          <p className="mt-1.5 max-w-2xl text-sm text-slate-400">
            Inspect suspicious SMS, WhatsApp, and email messages using
            explainable rule-based detection with optional Gemini AI
            semantic analysis.
          </p>
        </div>

        <span className="inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3.5 py-1.5 font-mono text-xs text-cyan-300">
          <span className="h-1.5 w-1.5 rounded-full bg-cyan-400" />
          Hybrid Detection // Gemini Optional
        </span>
      </div>

      {/* Transparency Notice */}
      <div className="mb-6 rounded-xl border border-amber-500/25 bg-amber-500/5 px-4 py-3 text-xs leading-relaxed text-amber-200/90">
        <strong className="font-semibold text-amber-300">
          Transparency & Privacy Notice:
        </strong>{' '}
        Rule-based analysis always runs. Gemini semantic analysis is
        optional and only runs when enabled. When enabled, the message
        text is sent to Google's Gemini API; extracted URLs are masked
        before that text is sent. Sender information and email subject
        are not sent to Gemini. If Gemini is unavailable, the system
        falls back to rule-based results. A low risk score does not
        guarantee that a message or link is safe.
      </div>

      <div className="grid gap-6 lg:grid-cols-12">
        {/* Left Column: Input Form */}
        <form
          onSubmit={handleSubmit}
          className="rounded-2xl border border-slate-800 bg-slate-900/75 p-6 shadow-xl shadow-black/40 backdrop-blur lg:col-span-5"
        >
          {/* Channel Selector */}
          <div>
            <span
              id="channel-label"
              className="block text-xs font-semibold uppercase tracking-wider text-slate-300"
            >
              Message Channel
            </span>

            <div
              role="group"
              aria-labelledby="channel-label"
              className="mt-2 grid grid-cols-3 gap-2"
            >
              {CHANNELS.map((item) => {
                const active = channel === item.id

                return (
                  <button
                    key={item.id}
                    type="button"
                    aria-pressed={active}
                    onClick={() => setChannel(item.id)}
                    className={`cursor-pointer rounded-lg border px-3 py-2 text-xs font-semibold transition focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${
                      active
                        ? 'border-cyan-400/60 bg-cyan-400/15 text-cyan-200 shadow-sm shadow-cyan-500/20'
                        : 'border-slate-800 bg-slate-950/70 text-slate-400 hover:border-slate-700 hover:text-slate-200'
                    }`}
                  >
                    {item.label}
                  </button>
                )
              })}
            </div>
          </div>

          {/* Sample Selector */}
          <div className="mt-5">
            <label
              htmlFor="sample-select"
              className="block text-xs font-semibold uppercase tracking-wider text-slate-300"
            >
              Load Sample Message
            </label>

            <select
              id="sample-select"
              value={selectedSampleId}
              onChange={handleSampleChange}
              className="mt-2 w-full rounded-lg border border-slate-800 bg-slate-950 px-3 py-2.5 text-sm text-slate-200 focus:border-cyan-400 focus:outline-none focus:ring-1 focus:ring-cyan-400"
            >
              <option value="">
                -- Choose a legitimate or fraud sample --
              </option>

              <optgroup label="Fraudulent Samples">
                {SAMPLE_MESSAGES.filter(
                  (sample) => sample.expectedKind === 'fraud'
                ).map((sample) => (
                  <option key={sample.id} value={sample.id}>
                    [{sample.channel.toUpperCase()}] {sample.label}
                  </option>
                ))}
              </optgroup>

              <optgroup label="Legitimate Samples">
                {SAMPLE_MESSAGES.filter(
                  (sample) => sample.expectedKind === 'legitimate'
                ).map((sample) => (
                  <option key={sample.id} value={sample.id}>
                    [{sample.channel.toUpperCase()}] {sample.label}
                  </option>
                ))}
              </optgroup>
            </select>
          </div>

          {/* Sender and Subject */}
          <div className="mt-4 grid gap-3 sm:grid-cols-2">
            <div className={channel === 'email' ? '' : 'sm:col-span-2'}>
              <label
                htmlFor="sender-input"
                className="block text-xs font-medium text-slate-400"
              >
                Sender (optional)
              </label>

              <input
                id="sender-input"
                type="text"
                value={sender}
                onChange={(e) => setSender(e.target.value)}
                placeholder={
                  channel === 'email'
                    ? 'e.g. alerts@domain.com'
                    : 'e.g. +91-98... or VM-BANK'
                }
                className="mt-1.5 w-full rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-600 focus:border-cyan-400 focus:outline-none focus:ring-1 focus:ring-cyan-400"
              />
            </div>

            {channel === 'email' && (
              <div>
                <label
                  htmlFor="subject-input"
                  className="block text-xs font-medium text-slate-400"
                >
                  Email Subject (optional)
                </label>

                <input
                  id="subject-input"
                  type="text"
                  value={subject}
                  onChange={(e) => setSubject(e.target.value)}
                  placeholder="e.g. Urgent KYC Notice"
                  className="mt-1.5 w-full rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-600 focus:border-cyan-400 focus:outline-none focus:ring-1 focus:ring-cyan-400"
                />
              </div>
            )}
          </div>

          {/* Message Body */}
          <div className="mt-4">
            <div className="flex items-center justify-between">
              <label
                htmlFor="message-input"
                className="block text-xs font-semibold uppercase tracking-wider text-slate-300"
              >
                Message Content
              </label>

              <span className="font-mono text-[11px] text-slate-500">
                {message.length}/10000
              </span>
            </div>

            <textarea
              id="message-input"
              rows={6}
              maxLength={10000}
              value={message}
              onChange={(e) => setMessage(e.target.value)}
              placeholder="Paste an SMS, WhatsApp message, or email body here to inspect fraud indicators..."
              className="mt-2 w-full resize-y rounded-lg border border-slate-800 bg-slate-950 px-3.5 py-3 text-sm leading-relaxed text-slate-100 placeholder:text-slate-600 focus:border-cyan-400 focus:outline-none focus:ring-1 focus:ring-cyan-400"
            />
          </div>

          {/* Redirect Checking */}
          <label className="mt-4 flex cursor-pointer items-start gap-2.5 rounded-lg border border-slate-800/80 bg-slate-950/60 p-3 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={checkRedirects}
              onChange={(e) => setCheckRedirects(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-slate-700 bg-slate-900 text-cyan-400 focus:ring-cyan-400"
            />

            <span>
              Check redirects on extracted links
              <span className="block text-[11px] text-slate-500">
                Optional SSRF-guarded HEAD probe with a 2-second timeout
                and a maximum of 3 hops.
              </span>
            </span>
          </label>

          {/* Gemini AI Toggle */}
          <label className="mt-3 flex cursor-pointer items-start gap-2.5 rounded-lg border border-cyan-500/30 bg-cyan-500/5 p-3 text-xs text-slate-300 transition hover:border-cyan-400/50">
            <input
              type="checkbox"
              checked={includeGemini}
              onChange={(e) => setIncludeGemini(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-slate-700 bg-slate-900 text-cyan-400 focus:ring-cyan-400"
            />

            <span>
              <span className="font-semibold text-cyan-300">
                Enable Gemini AI Analysis
              </span>

              <span className="mt-1 block text-[11px] leading-relaxed text-slate-400">
                Add AI-powered semantic analysis alongside rule-based
                fraud detection. Your message text, with extracted URLs
                masked, is sent to Google's Gemini API when enabled.
              </span>
            </span>
          </label>

          {/* Error Message */}
          {error && (
            <div
              role="alert"
              className="mt-4 rounded-lg border border-rose-500/35 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300"
            >
              {error}
            </div>
          )}

          {/* Action Buttons */}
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
                  <span>Analyzing Signals...</span>
                </>
              ) : (
                <span>Scan Message</span>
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

        {/* Right Column: Results */}
        <div
          aria-live="polite"
          className="flex flex-col gap-5 lg:col-span-7"
        >
          {/* Empty State */}
          {!result && !isAnalyzing && (
            <div className="flex min-h-[26rem] flex-col items-center justify-center rounded-2xl border border-dashed border-slate-800 bg-slate-900/40 p-8 text-center">
              <div className="rounded-full border border-cyan-500/25 bg-cyan-500/10 px-3 py-1 font-mono text-xs text-cyan-300">
                AWAITING INPUT
              </div>

              <h3 className="mt-4 text-lg font-semibold text-white">
                Ready for Multi-Signal Inspection
              </h3>

              <p className="mt-2 max-w-md text-sm text-slate-400">
                Select a sample message or paste your own SMS,
                WhatsApp, or email text on the left. Then click{' '}
                <span className="font-semibold text-slate-200">
                  Scan Message
                </span>{' '}
                to view the risk meter, matched indicators, and
                explanation.
              </p>
            </div>
          )}

          {/* Loading State */}
          {isAnalyzing && (
            <div className="flex min-h-[26rem] flex-col items-center justify-center rounded-2xl border border-slate-800 bg-slate-900/60 p-8 text-center">
              <div className="h-9 w-9 animate-spin rounded-full border-2 border-cyan-400 border-t-transparent" />

              <p className="mt-4 font-mono text-xs uppercase tracking-wider text-cyan-300">
                {includeGemini
                  ? 'Running Rule-Based + Gemini AI Analysis...'
                  : 'Evaluating Multi-Signal Rules...'}
              </p>
            </div>
          )}

          {/* Analysis Results */}
          {result && !isAnalyzing && riskStyle && (
            <>
              {/* Risk Meter Card */}
              <div
                className={`rounded-2xl border ${riskStyle.border} bg-slate-900/80 p-6 shadow-xl shadow-black/40`}
              >
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div>
                    <p className="font-mono text-xs uppercase tracking-wider text-slate-400">
                      Assessment // {result.channel.toUpperCase()}
                    </p>

                    <h3 className="mt-1 text-xl font-bold text-white">
                      {result.scam_type}
                    </h3>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`rounded-full border px-3.5 py-1 font-mono text-xs font-bold tracking-wider ${riskStyle.badge}`}
                    >
                      {result.risk_category} RISK
                    </span>

                    <GeminiStatusBadge
                      status={result.engine?.gemini_status}
                    />
                  </div>
                </div>

                <RiskMeterBar
                  score={result.risk_score}
                  category={result.risk_category}
                  label="Combined Multi-Signal Risk Score"
                />

                {/* Explanation */}
                <div className="mt-5 rounded-xl border border-slate-800 bg-slate-950/75 p-4">
                  <p className="font-mono text-[11px] uppercase tracking-wider text-cyan-400">
                    Plain-Language Explanation ({result.signal_count}{' '}
                    {result.signal_count === 1 ? 'signal' : 'signals'}{' '}
                    matched)
                  </p>

                  <p className="mt-1.5 text-sm leading-relaxed text-slate-200">
                    {result.explanation}
                  </p>

                  {result.combined_summary && (
                    <p className="mt-2 border-t border-slate-800/80 pt-2 font-mono text-[11px] text-cyan-300/90">
                      {result.combined_summary}
                    </p>
                  )}
                </div>
              </div>

              {/* Extracted URLs */}
              {result.url_analyses?.length > 0 && (
                <div className="rounded-2xl border border-slate-800 bg-slate-900/75 p-5">
                  <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                    <h4 className="text-sm font-semibold text-white">
                      Extracted URL Intelligence ({result.url_analyses.length})
                    </h4>

                    <span className="font-mono text-[11px] text-cyan-400">
                      Combined Without Double-Counting
                    </span>
                  </div>

                  <ul className="mt-4 space-y-3">
                    {result.url_analyses.map((urlItem, index) => {
                      const urlBadge =
                        RISK_STYLES[urlItem.risk_category]?.badge ||
                        RISK_STYLES.LOW.badge

                      const evidence = urlItem.observed_evidence

                      return (
                        <li
                          key={`${evidence.submitted_url}-${index}`}
                          className="rounded-xl border border-slate-800 bg-slate-950/80 p-4"
                        >
                          <div className="flex flex-wrap items-start justify-between gap-2">
                            <div className="min-w-0 flex-1">
                              <p className="break-all font-mono text-xs text-cyan-300">
                                {evidence.submitted_url}
                              </p>

                              <p className="mt-1 font-mono text-[11px] text-slate-400">
                                Host: {evidence.hostname || '—'} &middot;
                                Domain: {evidence.registrable_domain || '—'}{' '}
                                &middot; {evidence.is_https ? 'HTTPS' : 'HTTP'}{' '}
                                &middot; Redirects:{' '}
                                {evidence.redirect_analysis.status}
                              </p>
                            </div>

                            <span
                              className={`shrink-0 rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-semibold ${urlBadge}`}
                            >
                              {urlItem.risk_category} ({urlItem.risk_score}/100)
                            </span>
                          </div>

                          {urlItem.suspicious_heuristics.length > 0 ? (
                            <div className="mt-2.5 flex flex-wrap gap-1.5">
                              {urlItem.suspicious_heuristics.map((item) => (
                                <span
                                  key={item.id}
                                  className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[10px] text-slate-200"
                                >
                                  {item.label} (+{item.points})
                                </span>
                              ))}
                            </div>
                          ) : (
                            <p className="mt-2 text-[11px] text-slate-400">
                              No structural URL heuristics triggered.
                              This does not guarantee safety.
                            </p>
                          )}
                        </li>
                      )
                    })}
                  </ul>
                </div>
              )}

              {/* Detected Indicators and Safe Actions */}
              <div className="grid gap-5 md:grid-cols-2">
                {/* Detected Indicators */}
                <div className="rounded-2xl border border-slate-800 bg-slate-900/75 p-5">
                  <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                    <h4 className="text-sm font-semibold text-white">
                      Detected Indicators
                    </h4>

                    <span className="font-mono text-xs text-slate-400">
                      {result.detected_indicators.length} triggered
                    </span>
                  </div>

                  {result.detected_indicators.length === 0 ? (
                    <p className="mt-4 text-sm text-slate-400">
                      No fraud indicators were triggered. Continue to
                      verify unexpected links or requests independently.
                    </p>
                  ) : (
                    <ul className="mt-4 space-y-3">
                      {result.detected_indicators.map((indicator) => (
                        <li
                          key={indicator.id}
                          className="rounded-xl border border-slate-800 bg-slate-950/80 p-3.5"
                        >
                          <div className="flex items-start justify-between gap-2">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="text-xs font-semibold text-white">
                                {indicator.label}
                              </span>

                              <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[9px] uppercase text-slate-400">
                                {indicator.source || 'message'}
                              </span>
                            </div>

                            <span
                              className={`shrink-0 rounded border px-2 py-0.5 font-mono text-[10px] uppercase ${
                                SEVERITY_BADGE[indicator.severity] ||
                                SEVERITY_BADGE.medium
                              }`}
                            >
                              {indicator.severity} (+{indicator.points})
                            </span>
                          </div>

                          <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
                            {indicator.explanation}
                          </p>

                          {indicator.evidence?.length > 0 && (
                            <div className="mt-2 flex flex-wrap gap-1.5">
                              {indicator.evidence.map((item, index) => (
                                <span
                                  key={`${indicator.id}-${index}`}
                                  className="rounded bg-slate-800/90 px-2 py-0.5 font-mono text-[11px] text-cyan-200"
                                >
                                  {item}
                                </span>
                              ))}
                            </div>
                          )}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                {/* Suspicious Phrases and Safe Actions */}
                <div className="flex flex-col gap-5">
                  <div className="rounded-2xl border border-slate-800 bg-slate-900/75 p-5">
                    <h4 className="border-b border-slate-800 pb-3 text-sm font-semibold text-white">
                      Suspicious Phrases &amp; Artifacts
                    </h4>

                    {result.suspicious_phrases.length === 0 ? (
                      <p className="mt-3 text-xs text-slate-400">
                        No suspicious phrases or unverified URLs were
                        extracted by the current rules.
                      </p>
                    ) : (
                      <div className="mt-3 flex flex-wrap gap-2">
                        {result.suspicious_phrases.map((phrase, index) => (
                          <span
                            key={`${phrase}-${index}`}
                            className="break-all rounded-md border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 font-mono text-xs text-rose-200"
                          >
                            {phrase}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Recommended Safe Actions */}
                  <div className="flex-1 rounded-2xl border border-slate-800 bg-slate-900/75 p-5">
                    <h4 className="border-b border-slate-800 pb-3 text-sm font-semibold text-white">
                      Recommended Safe Actions
                    </h4>

                    <ul className="mt-3 space-y-2.5">
                      {result.recommended_safe_actions.map((action, index) => (
                        <li
                          key={index}
                          className="flex items-start gap-2.5 text-xs leading-relaxed text-slate-300"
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

              {/* Engine Disclosure */}
              {result.engine?.disclosure && (
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 px-4 py-2.5 font-mono text-[11px] text-slate-400">
                  {result.engine.disclosure}
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </section>
  )
}
