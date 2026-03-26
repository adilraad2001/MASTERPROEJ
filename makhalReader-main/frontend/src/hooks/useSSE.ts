import { useEffect, useRef } from 'react'
import { useVulnStore } from '../store/articles'

export function useSSE(onAuthFail: () => void) {
  const addVulnerability = useVulnStore((s) => s.addVulnerability)
  const fetchVulnerabilities = useVulnStore((s) => s.fetchVulnerabilities)
  const sourceRef = useRef<EventSource | null>(null)

  useEffect(() => {
    let retryTimeout: ReturnType<typeof setTimeout>
    let retryDelay = 1000

    function connect() {
      if (sourceRef.current) {
        sourceRef.current.close()
      }

      const es = new EventSource('/api/stream', { withCredentials: true })
      sourceRef.current = es

      es.onmessage = (event) => {
        try {
          const msg = JSON.parse(event.data)
          if (msg.type === 'new_vulnerability' && msg.data) {
            // Refresh the list to get the full item
            fetchVulnerabilities(true)
          } else if (msg.type === 'score_update') {
            fetchVulnerabilities(true)
          }
        } catch { /* ignore */ }
      }

      es.onopen = () => {
        retryDelay = 1000
      }

      es.onerror = () => {
        es.close()
        // Check if it's an auth issue
        fetch('/auth/status', { credentials: 'include' })
          .then(r => {
            if (r.status === 401) {
              onAuthFail()
            } else {
              retryTimeout = setTimeout(connect, retryDelay)
              retryDelay = Math.min(retryDelay * 2, 30000)
            }
          })
          .catch(() => {
            retryTimeout = setTimeout(connect, retryDelay)
            retryDelay = Math.min(retryDelay * 2, 30000)
          })
      }
    }

    connect()

    return () => {
      clearTimeout(retryTimeout)
      sourceRef.current?.close()
    }
  }, [onAuthFail, addVulnerability, fetchVulnerabilities])
}
