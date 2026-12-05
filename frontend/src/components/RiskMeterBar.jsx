export const RISK_STYLES = {
  LOW: {
    badge: 'border-emerald-500/35 bg-emerald-500/15 text-emerald-300',
    bar: 'from-emerald-400 to-teal-300',
    scoreText: 'text-emerald-300',
    border: 'border-emerald-500/30',
  },
  MEDIUM: {
    badge: 'border-amber-500/35 bg-amber-500/15 text-amber-300',
    bar: 'from-amber-400 to-orange-400',
    scoreText: 'text-amber-300',
    border: 'border-amber-500/30',
  },
  HIGH: {
    badge: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
    bar: 'from-orange-500 to-rose-500',
    scoreText: 'text-rose-300',
    border: 'border-rose-500/35',
  },
}

export const SEVERITY_BADGE = {
  low: 'border-slate-700 bg-slate-800 text-slate-300',
  medium: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  high: 'border-rose-500/30 bg-rose-500/10 text-rose-300',
}

export function RiskMeterBar({ score, category, label = 'Risk Score' }) {
  const riskStyle = RISK_STYLES[category] || RISK_STYLES.LOW

  return (
    <div className="mt-5">
      <div className="mb-2 flex items-baseline justify-between">
        <span className="text-xs font-medium text-slate-400">{label}</span>
        <span className={`font-mono text-2xl font-extrabold ${riskStyle.scoreText}`}>
          {score}
          <span className="text-sm font-normal text-slate-500">/100</span>
        </span>
      </div>

      <div
        role="meter"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={score}
        className="relative h-3.5 w-full overflow-hidden rounded-full bg-slate-950 ring-1 ring-slate-800"
      >
        <div
          className={`h-full rounded-full bg-gradient-to-r ${riskStyle.bar} transition-all duration-500`}
          style={{
            width: score === 0 ? '0%' : `${Math.max(score, 3)}%`,
          }}
        />
        <span
          aria-hidden="true"
          className="pointer-events-none absolute inset-y-0 left-[30%] w-px bg-slate-700/90"
        />
        <span
          aria-hidden="true"
          className="pointer-events-none absolute inset-y-0 left-[60%] w-px bg-slate-700/90"
        />
      </div>

      <div className="mt-2 grid grid-cols-[30fr_30fr_40fr] font-mono text-[10px]">
        <div className="flex items-center justify-between pr-1.5 text-emerald-400/85">
          <span>0</span>
          <span className="hidden sm:inline">LOW (0–29)</span>
        </div>
        <div className="border-l border-slate-700/80 pl-1.5 text-amber-400/85">
          <span>30 MEDIUM</span>
          <span className="hidden sm:inline"> (30–59)</span>
        </div>
        <div className="flex items-center justify-between border-l border-slate-700/80 pl-1.5 text-rose-400/85">
          <span>
            60 HIGH
            <span className="hidden sm:inline"> (60–100)</span>
          </span>
          <span className="text-slate-500">100</span>
        </div>
      </div>
    </div>
  )
}
