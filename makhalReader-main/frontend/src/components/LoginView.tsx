import { useState } from 'react'

export function LoginView({ onLogin }: { onLogin: () => void }) {
  const [password, setPassword] = useState('')
  const [remember, setRemember] = useState(false)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setLoading(true)

    try {
      const resp = await fetch('/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ password, remember }),
      })
      if (resp.ok) {
        onLogin()
      } else if (resp.status === 429) {
        const data = await resp.json()
        setError(data.detail || 'Too many attempts')
      } else {
        setError('Invalid password')
      }
    } catch {
      setError('Connection failed')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="flex h-screen w-screen items-center justify-center bg-bg-base">
      {/* Subtle grid background */}
      <div className="absolute inset-0 opacity-[0.03]" style={{
        backgroundImage: 'linear-gradient(rgba(34, 211, 238, 0.5) 1px, transparent 1px), linear-gradient(90deg, rgba(34, 211, 238, 0.5) 1px, transparent 1px)',
        backgroundSize: '40px 40px',
      }} />

      <div className="relative z-10 w-full max-w-sm mx-4">
        {/* Logo */}
        <div className="text-center mb-8">
          <div className="text-5xl mb-4">🛡️</div>
          <h1 className="text-2xl font-bold text-text-primary tracking-tight">VulnTracker</h1>
          <p className="text-sm text-text-muted mt-1">Vulnerability Intelligence Dashboard</p>
        </div>

        {/* Login card */}
        <div className="bg-bg-surface border border-border-default rounded-2xl p-6 shadow-2xl shadow-black/30">
          <form onSubmit={handleSubmit}>
            <label className="block text-xs font-medium text-text-secondary mb-2 uppercase tracking-wider">
              Password
            </label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoFocus
              required
              className="w-full px-4 py-3 bg-bg-elevated border border-border-default rounded-xl text-sm text-text-primary placeholder:text-text-muted focus:outline-none focus:border-accent focus:ring-1 focus:ring-accent/30 transition-colors"
              placeholder="Enter password"
            />

            {error && (
              <div className="mt-3 px-3 py-2 bg-red-500/10 border border-red-500/20 rounded-lg text-xs text-red-400">
                {error}
              </div>
            )}

            <label className="flex items-center gap-2 mt-4 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={remember}
                onChange={(e) => setRemember(e.target.checked)}
                className="w-3.5 h-3.5 rounded accent-cyan-500"
              />
              <span className="text-xs text-text-muted">Remember me</span>
            </label>

            <button
              type="submit"
              disabled={loading || !password}
              className="w-full mt-5 px-4 py-3 rounded-xl text-sm font-semibold transition-all
                bg-gradient-to-r from-cyan-600 to-cyan-500 text-white
                hover:from-cyan-500 hover:to-cyan-400
                disabled:opacity-50 disabled:cursor-not-allowed
                shadow-lg shadow-cyan-500/20 hover:shadow-cyan-500/30"
            >
              {loading ? (
                <span className="flex items-center justify-center gap-2">
                  <svg className="animate-spin" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                    <path d="M21 12a9 9 0 11-6.219-8.56"/>
                  </svg>
                  Authenticating…
                </span>
              ) : 'Login'}
            </button>
          </form>
        </div>

        <p className="text-center text-[10px] text-text-muted mt-6 opacity-50">
          Secure session · HttpOnly cookies · Brute-force protected
        </p>
      </div>
    </div>
  )
}
