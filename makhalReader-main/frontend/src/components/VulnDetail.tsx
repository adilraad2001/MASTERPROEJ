import { useEffect, useState } from 'react'
import type { Vulnerability } from '../types'
import { SeverityBadge, StatusPill, CvssScore } from './SeverityBadge'
import { useVulnStore } from '../store/articles'

export function VulnDetail({ vulnId, onBack }: { vulnId: number; onBack?: () => void }) {
  const [vuln, setVuln] = useState<Vulnerability | null>(null)
  const [loading, setLoading] = useState(true)
  const { markRead, toggleBookmark, updateStatus } = useVulnStore()

  useEffect(() => {
    setLoading(true)
    fetch(`/api/vulnerabilities/${vulnId}`, { credentials: 'include' })
      .then(r => r.json())
      .then((data) => {
        setVuln(data)
        setLoading(false)
        markRead(vulnId)
      })
      .catch(() => setLoading(false))
  }, [vulnId])

  const handleStatusChange = async (status: string) => {
    await updateStatus(vulnId, status)
    setVuln(v => v ? { ...v, status } : v)
  }

  if (loading || !vuln) {
    return (
      <div className="flex items-center justify-center h-full">
        <svg className="animate-spin text-text-muted" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
          <path d="M21 12a9 9 0 11-6.219-8.56"/>
        </svg>
      </div>
    )
  }

  const statuses = ['new', 'reviewing', 'mitigated', 'accepted', 'false_positive']

  return (
    <div className="h-full flex flex-col bg-bg-base animate-slide-in">
      {/* Toolbar */}
      <div className="flex items-center gap-2 px-4 py-3 border-b border-border-default bg-bg-surface flex-shrink-0">
        {onBack && (
          <button onClick={onBack} className="p-1.5 rounded-lg hover:bg-bg-hover text-text-secondary hover:text-text-primary transition-colors">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <path d="m15 18-6-6 6-6"/>
            </svg>
          </button>
        )}
        <div className="flex-1" />
        <button
          onClick={() => toggleBookmark(vulnId)}
          className={`p-1.5 rounded-lg transition-colors ${vuln.is_bookmarked ? 'text-yellow-400 bg-yellow-400/10' : 'text-text-muted hover:text-text-primary hover:bg-bg-hover'}`}
        >
          ⭐
        </button>
        {vuln.source_url && (
          <a
            href={vuln.source_url}
            target="_blank"
            rel="noopener noreferrer"
            className="p-1.5 rounded-lg text-text-muted hover:text-text-primary hover:bg-bg-hover transition-colors text-sm"
          >
            🔗 Source
          </a>
        )}
      </div>

      {/* Content */}
      <div className="flex-1 overflow-auto p-6">
        {/* Title section */}
        <div className="mb-6">
          {vuln.cve_id && (
            <div className="text-accent font-mono text-lg font-bold mb-2">{vuln.cve_id}</div>
          )}
          <h1 className="text-lg font-semibold text-text-primary leading-snug mb-3">
            {vuln.title.replace(vuln.cve_id ? `${vuln.cve_id}: ` : '', '')}
          </h1>
          <div className="flex items-center flex-wrap gap-2">
            <SeverityBadge severity={vuln.severity} size="md" />
            <CvssScore score={vuln.cvss_score} />
            <StatusPill status={vuln.status} />
            {vuln.source && (
              <span className="text-xs text-text-muted bg-bg-elevated px-2 py-0.5 rounded-full">{vuln.source}</span>
            )}
          </div>
        </div>

        {/* Status Management */}
        <div className="bg-bg-surface border border-border-default rounded-xl p-4 mb-6">
          <h3 className="text-xs font-semibold text-text-secondary uppercase tracking-wider mb-3">Status</h3>
          <div className="flex flex-wrap gap-2">
            {statuses.map((s) => (
              <button
                key={s}
                onClick={() => handleStatusChange(s)}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-all ${
                  vuln.status === s
                    ? 'bg-accent/20 text-accent border border-accent/30'
                    : 'bg-bg-elevated text-text-muted hover:text-text-secondary hover:bg-bg-hover border border-transparent'
                }`}
              >
                {s.replace('_', ' ')}
              </button>
            ))}
          </div>
        </div>

        {/* Risk Assessment */}
        {vuln.risk_score != null && (
          <div className="bg-bg-surface border border-border-default rounded-xl p-4 mb-6">
            <h3 className="text-xs font-semibold text-text-secondary uppercase tracking-wider mb-3">
              🧠 AI Risk Assessment
            </h3>
            <div className="flex items-center gap-4 mb-3">
              <div>
                <span className="text-2xl font-bold font-mono text-text-primary">{vuln.risk_score.toFixed(1)}</span>
                <span className="text-xs text-text-muted ml-1">/10</span>
              </div>
              <div className="flex-1 h-2.5 bg-bg-elevated rounded-full overflow-hidden">
                <div
                  className="h-full rounded-full transition-all duration-500"
                  style={{
                    width: `${(vuln.risk_score / 10) * 100}%`,
                    backgroundColor: vuln.risk_score >= 7 ? 'var(--severity-critical)' :
                      vuln.risk_score >= 5 ? 'var(--severity-high)' :
                        vuln.risk_score >= 3 ? 'var(--severity-medium)' : 'var(--severity-low)',
                  }}
                />
              </div>
            </div>
            {vuln.risk_summary && (
              <p className="text-sm text-text-secondary leading-relaxed">{vuln.risk_summary}</p>
            )}
            {vuln.risk_tags.length > 0 && (
              <div className="flex flex-wrap gap-1.5 mt-3">
                {vuln.risk_tags.map((tag) => (
                  <span key={tag} className="px-2 py-0.5 bg-accent/10 text-accent text-[10px] rounded-full font-medium">{tag}</span>
                ))}
              </div>
            )}
          </div>
        )}

        {/* Description */}
        {vuln.description && (
          <div className="bg-bg-surface border border-border-default rounded-xl p-4 mb-6">
            <h3 className="text-xs font-semibold text-text-secondary uppercase tracking-wider mb-3">Description</h3>
            <p className="text-sm text-text-secondary leading-relaxed whitespace-pre-wrap">{vuln.description}</p>
          </div>
        )}

        {/* CVSS Vector */}
        {vuln.cvss_vector && (
          <div className="bg-bg-surface border border-border-default rounded-xl p-4 mb-6">
            <h3 className="text-xs font-semibold text-text-secondary uppercase tracking-wider mb-3">CVSS Vector</h3>
            <code className="text-xs font-mono text-accent bg-bg-elevated px-3 py-1.5 rounded-lg inline-block break-all">
              {vuln.cvss_vector}
            </code>
          </div>
        )}

        {/* Affected Products */}
        {vuln.affected_products.length > 0 && (
          <div className="bg-bg-surface border border-border-default rounded-xl p-4 mb-6">
            <h3 className="text-xs font-semibold text-text-secondary uppercase tracking-wider mb-3">
              Affected Products ({vuln.affected_products.length})
            </h3>
            <div className="flex flex-wrap gap-2">
              {vuln.affected_products.map((p, i) => (
                <span key={i} className="px-2 py-1 bg-bg-elevated text-xs text-text-secondary rounded-lg font-mono">
                  {p}
                </span>
              ))}
            </div>
          </div>
        )}

        {/* References */}
        {vuln.references.length > 0 && (
          <div className="bg-bg-surface border border-border-default rounded-xl p-4 mb-6">
            <h3 className="text-xs font-semibold text-text-secondary uppercase tracking-wider mb-3">
              References ({vuln.references.length})
            </h3>
            <div className="space-y-2">
              {vuln.references.map((ref, i) => (
                <a
                  key={i}
                  href={ref.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="block text-xs text-accent hover:text-accent/80 hover:underline truncate"
                >
                  🔗 {ref.url}
                </a>
              ))}
            </div>
          </div>
        )}

        {/* Metadata */}
        <div className="bg-bg-surface border border-border-default rounded-xl p-4">
          <h3 className="text-xs font-semibold text-text-secondary uppercase tracking-wider mb-3">Metadata</h3>
          <div className="grid grid-cols-2 gap-3 text-xs">
            <div><span className="text-text-muted">Published:</span> <span className="text-text-secondary">{vuln.published_at ? new Date(vuln.published_at).toLocaleDateString() : 'N/A'}</span></div>
            <div><span className="text-text-muted">Ingested:</span> <span className="text-text-secondary">{new Date(vuln.created_at).toLocaleDateString()}</span></div>
            <div><span className="text-text-muted">Source:</span> <span className="text-text-secondary">{vuln.source || 'N/A'}</span></div>
            <div><span className="text-text-muted">Updated:</span> <span className="text-text-secondary">{new Date(vuln.updated_at).toLocaleDateString()}</span></div>
          </div>
        </div>
      </div>
    </div>
  )
}
