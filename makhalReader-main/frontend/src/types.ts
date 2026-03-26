export interface VulnSource {
  id: number
  url: string
  name: string
  source_type: string
  category: string
  active: boolean
  last_fetched: string | null
  vuln_count?: number
}

export interface Vulnerability {
  id: number
  cve_id: string | null
  title: string
  description: string | null
  severity: string | null
  cvss_score: number | null
  cvss_vector: string | null
  source: string | null
  source_url: string | null
  affected_products_json: string
  references_json: string
  status: string
  risk_score: number | null
  risk_summary: string | null
  risk_tags_json: string
  is_read: boolean
  is_bookmarked: boolean
  published_at: string | null
  created_at: string
  updated_at: string
  affected_products: string[]
  references: { url: string; source: string }[]
  risk_tags: string[]
}

export interface VulnerabilityListItem {
  id: number
  cve_id: string | null
  title: string
  severity: string | null
  cvss_score: number | null
  source: string | null
  status: string
  risk_score: number | null
  risk_summary: string | null
  risk_tags_json: string
  is_read: boolean
  is_bookmarked: boolean
  published_at: string | null
  created_at: string
  risk_tags: string[]
}

export interface DashboardStats {
  total: number
  critical: number
  high: number
  medium: number
  low: number
  new_today: number
  unreviewed: number
  by_severity: { severity: string; count: number }[]
}

export type SortOption = 'date' | 'cvss' | 'risk'
export type SeverityFilter = 'all' | 'critical' | 'high' | 'medium' | 'low'
export type StatusFilter = 'all' | 'new' | 'reviewing' | 'mitigated' | 'accepted' | 'false_positive'

export interface VulnFilter {
  severity: SeverityFilter
  status: StatusFilter
  sort: SortOption
  bookmarked: boolean
  search: string
}
