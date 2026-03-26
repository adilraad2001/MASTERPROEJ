export function SeverityBadge({ severity, size = 'sm' }: { severity: string | null; size?: 'sm' | 'md' }) {
  const s = (severity || 'none').toLowerCase()
  const label = s.charAt(0).toUpperCase() + s.slice(1)
  const cls = size === 'md' ? 'px-3 py-1 text-xs' : 'px-2 py-0.5 text-[10px]'
  return (
    <span className={`severity-${s} ${cls} rounded-full font-semibold uppercase tracking-wider inline-flex items-center`}>
      {s === 'critical' && <span className="mr-1">🔴</span>}
      {s === 'high' && <span className="mr-1">🟠</span>}
      {s === 'medium' && <span className="mr-1">🟡</span>}
      {s === 'low' && <span className="mr-1">🔵</span>}
      {label}
    </span>
  )
}

export function StatusPill({ status }: { status: string }) {
  const cls = `status-${status.replace(' ', '_')}`
  const label = status.replace('_', ' ').charAt(0).toUpperCase() + status.replace('_', ' ').slice(1)
  return (
    <span className={`${cls} px-2 py-0.5 rounded-full text-[10px] font-medium uppercase tracking-wider`}>
      {label}
    </span>
  )
}

export function CvssScore({ score }: { score: number | null }) {
  if (score == null) return <span className="text-text-muted text-xs">N/A</span>
  let color = 'text-text-muted'
  if (score >= 9) color = 'text-red-400'
  else if (score >= 7) color = 'text-orange-400'
  else if (score >= 4) color = 'text-yellow-400'
  else if (score > 0) color = 'text-blue-400'
  return (
    <span className={`font-mono font-semibold text-sm ${color}`}>
      {score.toFixed(1)}
    </span>
  )
}
