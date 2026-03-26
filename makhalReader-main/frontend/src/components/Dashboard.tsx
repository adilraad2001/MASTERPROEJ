import { useEffect, useState } from 'react'
import type { DashboardStats } from '../types'
import { SeverityBadge } from './SeverityBadge'

export function Dashboard() {
  const [stats, setStats] = useState<DashboardStats | null>(null)

  useEffect(() => {
    fetch('/api/dashboard', { credentials: 'include' })
      .then(r => r.json())
      .then(setStats)
      .catch(console.error)
  }, [])

  if (!stats) {
    return (
      <div className="flex items-center justify-center h-full">
        <div className="flex items-center gap-3 text-text-muted text-sm">
          <svg className="animate-spin" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
            <path d="M21 12a9 9 0 11-6.219-8.56"/>
          </svg>
          Loading dashboard…
        </div>
      </div>
    )
  }

  return (
    <div className="h-full overflow-auto p-6 animate-slide-in">
      {/* Header */}
      <div className="mb-8">
        <h1 className="text-2xl font-bold text-text-primary mb-1 flex items-center gap-3">
          <span className="text-3xl">🛡️</span>
          VulnTracker Dashboard
        </h1>
        <p className="text-sm text-text-muted">Real-time vulnerability intelligence overview</p>
      </div>

      {/* Stats Grid */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-4 mb-8">
        <StatCard label="Total CVEs" value={stats.total} variant="total" icon="📊" />
        <StatCard label="Critical" value={stats.critical} variant="critical" icon="🔴" />
        <StatCard label="High" value={stats.high} variant="high" icon="🟠" />
        <StatCard label="New Today" value={stats.new_today} variant="new" icon="✨" />
        <StatCard label="Unreviewed" value={stats.unreviewed} variant="medium" icon="👁️" />
      </div>

      {/* Severity Distribution */}
      <div className="bg-bg-surface border border-border-default rounded-xl p-6 mb-6">
        <h2 className="text-sm font-semibold text-text-secondary mb-4 uppercase tracking-wider">Severity Distribution</h2>
        <div className="space-y-3">
          {stats.by_severity.map(({ severity, count }) => {
            const maxCount = Math.max(...stats.by_severity.map(s => s.count), 1)
            const pct = (count / maxCount) * 100
            return (
              <div key={severity} className="flex items-center gap-3">
                <SeverityBadge severity={severity} size="sm" />
                <div className="flex-1 h-2.5 bg-bg-elevated rounded-full overflow-hidden">
                  <div
                    className={`h-full rounded-full transition-all duration-700 severity-bar-${severity}`}
                    style={{
                      width: `${pct}%`,
                      backgroundColor: `var(--severity-${severity})`,
                      opacity: 0.8,
                    }}
                  />
                </div>
                <span className="text-sm font-mono text-text-secondary w-10 text-right">{count}</span>
              </div>
            )
          })}
        </div>
      </div>

      {/* Quick Actions */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <QuickAction
          icon="🔥"
          title="Critical Vulns"
          desc="View all critical severity vulnerabilities"
          color="red"
        />
        <QuickAction
          icon="⏰"
          title="Unreviewed"
          desc={`${stats.unreviewed} vulnerabilities awaiting review`}
          color="cyan"
        />
        <QuickAction
          icon="📋"
          title="Latest Digest"
          desc="Critical & high vulns from last 48h"
          color="emerald"
        />
      </div>
    </div>
  )
}

function StatCard({ label, value, variant, icon }: {
  label: string; value: number; variant: string; icon: string
}) {
  return (
    <div className={`stat-card ${variant} bg-bg-surface border border-border-default rounded-xl p-4`}>
      <div className="flex items-center justify-between mb-2">
        <span className="text-lg">{icon}</span>
      </div>
      <div className="text-2xl font-bold text-text-primary font-mono">{value.toLocaleString()}</div>
      <div className="text-xs text-text-muted mt-1 uppercase tracking-wider">{label}</div>
    </div>
  )
}

function QuickAction({ icon, title, desc, color }: {
  icon: string; title: string; desc: string; color: string
}) {
  return (
    <div className="bg-bg-surface border border-border-default rounded-xl p-4 hover:bg-bg-hover transition-colors cursor-pointer group">
      <div className="flex items-center gap-3 mb-2">
        <span className="text-xl">{icon}</span>
        <h3 className="text-sm font-semibold text-text-primary group-hover:text-accent transition-colors">{title}</h3>
      </div>
      <p className="text-xs text-text-muted">{desc}</p>
    </div>
  )
}
