import { useEffect, useState, useCallback } from 'react'
import { VulnList } from './components/VulnList'
import { VulnDetail } from './components/VulnDetail'
import { Dashboard } from './components/Dashboard'
import { LoginView } from './components/LoginView'
import { useVulnStore } from './store/articles'
import { useSSE } from './hooks/useSSE'

type AuthState = 'loading' | 'authenticated' | 'unauthenticated'

function useAuth(): [AuthState, () => void] {
  const [state, setState] = useState<AuthState>('loading')

  const check = useCallback(() => {
    fetch('/auth/status', { credentials: 'include' })
      .then(r => setState(r.ok ? 'authenticated' : 'unauthenticated'))
      .catch(() => setState('unauthenticated'))
  }, [])

  useEffect(() => { check() }, [check])
  return [state, check]
}

export default function App() {
  const [authState, recheckAuth] = useAuth()

  if (authState === 'loading') {
    return (
      <div className="flex h-screen w-screen items-center justify-center bg-bg-base">
        <div className="flex items-center gap-3 text-text-muted text-sm">
          <svg className="animate-spin" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
            <path d="M21 12a9 9 0 11-6.219-8.56"/>
          </svg>
          Loading…
        </div>
      </div>
    )
  }

  if (authState === 'unauthenticated') {
    return <LoginView onLogin={recheckAuth} />
  }

  return <AuthenticatedApp onLogout={recheckAuth} />
}

function AuthenticatedApp({ onLogout }: { onLogout: () => void }) {
  const [showDetail, setShowDetail] = useState(false)
  const [sidebarOpen, setSidebarOpen] = useState(true)
  const [appView, setAppView] = useState<'dashboard' | 'vulnerabilities'>('dashboard')
  const { selectedId, setSelectedId } = useVulnStore()

  useSSE(onLogout)

  const handleSelect = useCallback((id: number) => {
    setSelectedId(id)
    setShowDetail(true)
  }, [setSelectedId])

  const handleBack = useCallback(() => {
    setShowDetail(false)
  }, [])

  const handleLogout = async () => {
    await fetch('/auth/logout', { method: 'POST', credentials: 'include' })
    onLogout()
  }

  return (
    <div className="flex h-screen bg-bg-base text-text-primary overflow-hidden">
      {/* ── Desktop layout ── */}
      <div className="hidden lg:flex w-full h-full">
        {/* Sidebar */}
        <div className={`flex-shrink-0 border-r border-border-default h-full overflow-hidden transition-all duration-300 ease-in-out ${sidebarOpen ? 'w-[400px]' : 'w-0'}`}>
          <div className="w-[400px] h-full flex flex-col">
            {/* Navigation tabs */}
            <div className="flex items-center border-b border-border-default bg-bg-surface">
              <button
                onClick={() => setAppView('dashboard')}
                className={`flex-1 px-4 py-2.5 text-xs font-medium transition-colors ${appView === 'dashboard' ? 'text-accent border-b-2 border-accent' : 'text-text-muted hover:text-text-secondary'}`}
              >
                📊 Dashboard
              </button>
              <button
                onClick={() => setAppView('vulnerabilities')}
                className={`flex-1 px-4 py-2.5 text-xs font-medium transition-colors ${appView === 'vulnerabilities' ? 'text-accent border-b-2 border-accent' : 'text-text-muted hover:text-text-secondary'}`}
              >
                🔍 Vulnerabilities
              </button>
              <button
                onClick={handleLogout}
                className="px-3 py-2.5 text-xs text-text-muted hover:text-red-400 transition-colors"
                title="Logout"
              >
                🚪
              </button>
            </div>

            {/* Content */}
            {appView === 'dashboard' ? (
              <Dashboard />
            ) : (
              <VulnList onSelect={handleSelect} selectedId={selectedId} />
            )}
          </div>
        </div>

        {/* Main panel */}
        <div className="flex-1 h-full overflow-hidden min-w-0">
          {/* Toggle sidebar button */}
          <div className="flex items-center px-3 py-2 border-b border-border-subtle bg-bg-surface flex-shrink-0">
            <button
              onClick={() => setSidebarOpen(v => !v)}
              className="p-1.5 rounded-lg hover:bg-bg-hover transition-colors text-text-secondary hover:text-text-primary"
            >
              {sidebarOpen ? (
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <rect width="18" height="18" x="3" y="3" rx="2"/><path d="M9 3v18"/><path d="m16 15-3-3 3-3"/>
                </svg>
              ) : (
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <rect width="18" height="18" x="3" y="3" rx="2"/><path d="M9 3v18"/><path d="m14 9 3 3-3 3"/>
                </svg>
              )}
            </button>
          </div>

          {selectedId ? (
            <VulnDetail vulnId={selectedId} />
          ) : (
            <EmptyState />
          )}
        </div>
      </div>

      {/* ── Mobile layout ── */}
      <div className="flex lg:hidden w-full h-full">
        {!showDetail || !selectedId ? (
          <div className="w-full h-full flex flex-col">
            <div className="flex items-center border-b border-border-default bg-bg-surface">
              <button
                onClick={() => setAppView('dashboard')}
                className={`flex-1 px-4 py-2.5 text-xs font-medium ${appView === 'dashboard' ? 'text-accent border-b-2 border-accent' : 'text-text-muted'}`}
              >
                📊 Dashboard
              </button>
              <button
                onClick={() => setAppView('vulnerabilities')}
                className={`flex-1 px-4 py-2.5 text-xs font-medium ${appView === 'vulnerabilities' ? 'text-accent border-b-2 border-accent' : 'text-text-muted'}`}
              >
                🔍 Vulns
              </button>
              <button onClick={handleLogout} className="px-3 py-2.5 text-xs text-text-muted">🚪</button>
            </div>
            {appView === 'dashboard' ? (
              <Dashboard />
            ) : (
              <VulnList onSelect={handleSelect} selectedId={selectedId} />
            )}
          </div>
        ) : (
          <div className="w-full h-full">
            <VulnDetail vulnId={selectedId} onBack={handleBack} />
          </div>
        )}
      </div>
    </div>
  )
}

function EmptyState() {
  return (
    <div className="flex flex-col items-center justify-center h-full text-center p-8">
      <div className="text-5xl mb-4 opacity-20">🛡️</div>
      <h2 className="text-base font-semibold text-text-secondary mb-2">Select a vulnerability</h2>
      <p className="text-xs text-text-muted max-w-xs leading-relaxed">
        Choose a vulnerability from the list to view its details, CVSS score, affected products, and risk assessment.
      </p>
    </div>
  )
}
