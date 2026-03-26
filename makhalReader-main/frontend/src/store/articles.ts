import { create } from 'zustand'
import type { VulnerabilityListItem, VulnFilter } from '../types'

interface VulnState {
  vulnerabilities: VulnerabilityListItem[]
  selectedId: number | null
  filter: VulnFilter
  loading: boolean
  hasMore: boolean

  setSelectedId: (id: number | null) => void
  setFilter: (filter: Partial<VulnFilter>) => void
  fetchVulnerabilities: (reset?: boolean) => Promise<void>
  markRead: (id: number) => Promise<void>
  toggleBookmark: (id: number) => Promise<void>
  updateStatus: (id: number, status: string) => Promise<void>
  addVulnerability: (vuln: VulnerabilityListItem) => void
}

const PAGE_SIZE = 50

export const useVulnStore = create<VulnState>((set, get) => ({
  vulnerabilities: [],
  selectedId: null,
  filter: {
    severity: 'all',
    status: 'all',
    sort: 'date',
    bookmarked: false,
    search: '',
  },
  loading: false,
  hasMore: true,

  setSelectedId: (id) => set({ selectedId: id }),

  setFilter: (partial) => {
    set((state) => ({ filter: { ...state.filter, ...partial } }))
    get().fetchVulnerabilities(true)
  },

  fetchVulnerabilities: async (reset = false) => {
    const state = get()
    if (state.loading) return

    set({ loading: true })

    const offset = reset ? 0 : state.vulnerabilities.length
    const params = new URLSearchParams({
      limit: String(PAGE_SIZE),
      offset: String(offset),
      sort: state.filter.sort,
    })

    if (state.filter.severity !== 'all') params.set('severity', state.filter.severity)
    if (state.filter.status !== 'all') params.set('status', state.filter.status)
    if (state.filter.bookmarked) params.set('bookmarked', 'true')
    if (state.filter.search) params.set('search', state.filter.search)

    try {
      const resp = await fetch(`/api/vulnerabilities?${params}`, { credentials: 'include' })
      if (!resp.ok) throw new Error('Failed to fetch')
      const data: VulnerabilityListItem[] = await resp.json()

      set({
        vulnerabilities: reset ? data : [...state.vulnerabilities, ...data],
        hasMore: data.length >= PAGE_SIZE,
        loading: false,
      })
    } catch {
      set({ loading: false })
    }
  },

  markRead: async (id) => {
    try {
      await fetch(`/api/vulnerabilities/${id}/read`, { method: 'POST', credentials: 'include' })
      set((state) => ({
        vulnerabilities: state.vulnerabilities.map((v) =>
          v.id === id ? { ...v, is_read: true } : v
        ),
      }))
    } catch { /* ignore */ }
  },

  toggleBookmark: async (id) => {
    try {
      const resp = await fetch(`/api/vulnerabilities/${id}/bookmark`, { method: 'POST', credentials: 'include' })
      if (!resp.ok) return
      const { bookmarked } = await resp.json()
      set((state) => ({
        vulnerabilities: state.vulnerabilities.map((v) =>
          v.id === id ? { ...v, is_bookmarked: bookmarked } : v
        ),
      }))
    } catch { /* ignore */ }
  },

  updateStatus: async (id, status) => {
    try {
      await fetch(`/api/vulnerabilities/${id}/status`, {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status }),
      })
      set((state) => ({
        vulnerabilities: state.vulnerabilities.map((v) =>
          v.id === id ? { ...v, status } : v
        ),
      }))
    } catch { /* ignore */ }
  },

  addVulnerability: (vuln) => {
    set((state) => {
      if (state.vulnerabilities.some((v) => v.id === vuln.id)) return state
      return { vulnerabilities: [vuln, ...state.vulnerabilities] }
    })
  },
}))
