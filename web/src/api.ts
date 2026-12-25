import { useCallback, useEffect, useState } from 'react'

export type Severity = 'low' | 'medium' | 'high' | 'critical'
export interface Me {
  username: string
  role: 'viewer' | 'analyst' | 'admin'
  mode: 'monitor' | 'enforce'
  grcEnabled: boolean
}
export interface Alert {
  id: number
  ruleId: string
  title: string
  severity: Severity
  groupKey: string
  status: 'new' | 'investigating' | 'closed'
  verdict: string | null
  assignee: string | null
  eventCount: number
  firstSeen: number
  lastSeen: number
  createdAt: number
  grcReference: string | null
}
export interface LogEvent {
  id: number
  ts: number
  source: string
  host: string
  outcome: string
  srcIp: string
  raw: string
}
export interface Block {
  id: number
  ip: string
  reason: string
  origin: string
  mode: string
  alertId: number | null
  createdBy: string
  createdAt: number
  expiresAt: number
  releasedAt: number | null
  releasedBy: string | null
}
export interface Rule {
  id: string
  title: string
  description: string
  severity: Severity
  mitre: { tactic: string; technique: string; name: string }
  threshold?: { count: number; window: number; distinct?: string }
  precededBy?: { count: number; window: number }
  response?: { blockFor: number }
  falsePositives: string[]
  playbook: string[]
}
export interface AlertDetail extends Alert {
  rule: Rule | null
  events: LogEvent[]
  blocks: Block[]
  notes: { id: number; author: string; body: string; createdAt: number }[]
  related: { id: number; title: string; severity: Severity; status: string }[]
}
export interface Overview {
  openAlerts: { severity: Severity; count: number }[]
  events: number
  activeBlocks: number
  meanTimeToAcknowledge: number | null
  falsePositiveRate: number | null
  activity: { ts: number; success: number; failure: number }[]
  topSources: { ip: string; alerts: number; events: number }[]
  byRule: { ruleId: string; title: string; alerts: number }[]
}
export interface AuditEntry {
  id: number
  ts: number
  actor: string
  action: string
  target: string
  detail: string | null
}

export class ApiError extends Error {
  readonly status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

export async function api<T>(path: string, method = 'GET', body?: unknown): Promise<T> {
  const response = await fetch(`/api${path}`, {
    method,
    headers: body === undefined ? {} : { 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  if (response.status === 401 && path !== '/login' && path !== '/me')
    window.dispatchEvent(new Event('signed-out'))
  if (!response.ok) {
    const { error } = (await response.json().catch(() => ({ error: '' }))) as { error?: string }
    throw new ApiError(response.status, error || `Request failed (${response.status})`)
  }
  return (response.status === 204 ? undefined : await response.json()) as T
}

/** Loads a path and reloads it whenever the server reports a change. */
export function useApi<T>(path: string) {
  const [state, setState] = useState<{ path: string; data?: T; error?: string }>({ path })
  const [version, setVersion] = useState(0)
  const reload = useCallback(() => setVersion((value) => value + 1), [])

  useEffect(() => {
    let current = true
    api<T>(path).then(
      (data) => {
        if (current) setState({ path, data })
      },
      (error: Error) => {
        if (current)
          setState((previous) => ({
            path,
            data: previous.path === path ? previous.data : undefined,
            error: error.message,
          }))
      },
    )
    return () => {
      current = false
    }
  }, [path, version])

  useEffect(() => {
    window.addEventListener('soc-change', reload)
    return () => window.removeEventListener('soc-change', reload)
  }, [reload])

  const fresh = state.path === path
  return { data: fresh ? state.data : undefined, error: fresh ? state.error : undefined, reload }
}
