import { useEffect, useRef, useCallback, useState } from 'react'
import { useVulnStore } from '../store/articles'
import { SeverityBadge, StatusPill, CvssScore } from './SeverityBadge'
import type { SeverityFilter, StatusFilter, SortOption } from '../types'

export function VulnList({ onSelect, selectedId }: {
  onSelect: (id: number) => void
  selectedId: number | null
}) {
  const { vulnerabilities, filter, setFilter, fetchVulnerabilities, loading, hasMore } = useVulnStore()
  const [searchInput, setSearchInput] = useState('')
  const listRef = useRef<HTMLDivElement>(null)
  const searchTimeout = useRef<ReturnType<typeof setTimeout>>()

  useEffect(() => {
    fetchVulnerabilities(true)
  }, [])

  const handleSearchChange = (value: string) => {
    setSearchInput(value)
    clearTimeout(searchTimeout.current)
    searchTimeout.current = setTimeout(() => {
      setFilter({ search: value })
    }, 300)
  }

  const handleScroll = useCallback(() => {
    if (!listRef.current || loading || !hasMore) return
    const { scrollTop, scrollHeight, clientHeight } = listRef.current
    if (scrollHeight - scrollTop - clientHeight < 200) {
      fetchVulnerabilities()
    }
  }, [loading, hasMore, fetchVulnerabilities])

  const timeAgo = (dateStr: string | null) => {
    if (!dateStr) return ''
    const d = new Date(dateStr)
    const now = new Date()
    const diff = Math.floor((now.getTime() - d.getTime()) / 1000)
    if (diff < 60) return `${diff}s`
    if (diff < 3600) return `${Math.floor(diff / 60)}m`
    if (diff < 86400) return `${Math.floor(diff / 3600)}h`
    return `${Math.floor(diff / 86400)}d`
  }

  return (
    <div className="flex flex-col h-full bg-bg-surface">
      {/* Header */}
      <div className="flex-shrink-0 p-4 border-b border-border-default">
        <div className="flex items-center gap-2 mb-3">
          <span className="text-xl">🛡️</span>
          <h1 className="text-sm font-bold text-text-primary tracking-wide">VulnTracker</h1>
          <span className="ml-auto text-xs text-text-muted font-mono">
            {vulnerabilities.length} items
          </span>
        </div>

        {/* Search */}
        <div className="relative mb-3">
          <svg className="absolute left-3 top-1/2 -translate-y-1/2 text-text-muted" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>
          </svg>
          <input
            type="text"
            placeholder="Search CVEs, keywords..."
            value={searchInput}
            onChange={(e) => handleSearchChange(e.target.value)}
            className="w-full pl-9 pr-3 py-2 bg-bg-elevated border border-border-default rounded-lg text-xs text-text-primary placeholder:text-text-muted focus:outline-none focus:border-accent focus:ring-1 focus:ring-accent/30 transition-colors"
          />
        </div>

        {/* Filters */}
        <div className="flex gap-2 flex-wrap">
          <select
            value={filter.severity}
            onChange={(e) => setFilter({ severity: e.target.value as SeverityFilter })}
            className="bg-bg-elevated border border-border-default rounded-md px-2 py-1 text-xs text-text-secondary focus:outline-none focus:border-accent"
          >
            <option value="all">All Severity</option>
            <option value="critical">🔴 Critical</option>
            <option value="high">🟠 High</option>
            <option value="medium">🟡 Medium</option>
            <option value="low">🔵 Low</option>
          </select>

          <select
            value={filter.status}
            onChange={(e) => setFilter({ status: e.target.value as StatusFilter })}
            className="bg-bg-elevated border border-border-default rounded-md px-2 py-1 text-xs text-text-secondary focus:outline-none focus:border-accent"
          >
            <option value="all">All Status</option>
            <option value="new">New</option>
            <option value="reviewing">Reviewing</option>
            <option value="mitigated">Mitigated</option>
            <option value="accepted">Accepted</option>
            <option value="false_positive">False +</option>
          </select>

          <select
            value={filter.sort}
            onChange={(e) => setFilter({ sort: e.target.value as SortOption })}
            className="bg-bg-elevated border border-border-default rounded-md px-2 py-1 text-xs text-text-secondary focus:outline-none focus:border-accent"
          >
            <option value="date">Latest</option>
            <option value="cvss">CVSS ↓</option>
            <option value="risk">Risk ↓</option>
          </select>
        </div>
      </div>

      {/* Vulnerability List */}
      <div ref={listRef} onScroll={handleScroll} className="flex-1 overflow-auto">
        {vulnerabilities.length === 0 && !loading ? (
          <div className="flex flex-col items-center justify-center h-full text-center p-8">
            <div className="text-4xl mb-3 opacity-30">🔍</div>
            <p className="text-sm text-text-muted">No vulnerabilities found</p>
            <p className="text-xs text-text-muted mt-1">Waiting for the poller to fetch data…</p>
          </div>
        ) : (
          vulnerabilities.map((vuln) => (
            <div
              key={vuln.id}
              onClick={() => onSelect(vuln.id)}
              className={`vuln-row px-4 py-3 border-b border-border-subtle cursor-pointer ${
                selectedId === vuln.id ? 'selected' : ''
              } ${!vuln.is_read ? 'unread' : ''}`}
            >
              <div className="flex items-start gap-2 mb-1.5">
                <SeverityBadge severity={vuln.severity} />
                {vuln.cvss_score != null && (
                  <CvssScore score={vuln.cvss_score} />
                )}
                <span className="ml-auto text-[10px] text-text-muted">{timeAgo(vuln.published_at || vuln.created_at)}</span>
              </div>

              <h3 className={`text-xs leading-snug mb-1.5 line-clamp-2 ${!vuln.is_read ? 'text-text-primary font-medium' : 'text-text-secondary'}`}>
                {vuln.cve_id && (
                  <span className="font-mono text-accent mr-1.5">{vuln.cve_id}</span>
                )}
                {vuln.title.replace(vuln.cve_id ? `${vuln.cve_id}: ` : '', '')}
              </h3>

              <div className="flex items-center gap-2">
                <StatusPill status={vuln.status} />
                {vuln.source && (
                  <span className="text-[10px] text-text-muted">{vuln.source}</span>
                )}
                {vuln.is_bookmarked && <span className="text-xs">⭐</span>}
                {vuln.risk_score != null && (
                  <span className="ml-auto text-[10px] text-text-muted">
                    Risk: <span className="font-mono font-medium text-text-secondary">{vuln.risk_score.toFixed(1)}</span>
                  </span>
                )}
              </div>
            </div>
          ))
        )}

        {loading && (
          <div className="flex items-center justify-center py-4">
            <svg className="animate-spin text-text-muted" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
              <path d="M21 12a9 9 0 11-6.219-8.56"/>
            </svg>
          </div>
        )}
      </div>
    </div>
  )
}
