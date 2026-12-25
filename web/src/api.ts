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
  grcReference: string | null
}

export interface LogEvent {
  id: number
  ts: number
  source: string
  outcome: string
  raw: string
}

export interface Block {
  id: number
  ip: string
  reason: string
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

export interface Note {
  id: number
  author: string
  body: string
  createdAt: number
}

export interface AlertDetail extends Alert {
  rule: Rule | null
  events: LogEvent[]
  blocks: Block[]
  notes: Note[]
  related: { id: number; title: string; severity: Severity }[]
}

export interface HourActivity {
  ts: number
  success: number
  failure: number
}

export interface OverviewData {
  openAlerts: { severity: Severity; count: number }[]
  events: number
  activeBlocks: number
  meanTimeToAcknowledge: number | null
  falsePositiveRate: number | null
  activity: HourActivity[]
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
  status: number

  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

export async function api<T>(path: string, method = 'GET', body?: unknown): Promise<T> {
  const options: RequestInit = { method }
  if (body) {
    options.headers = { 'content-type': 'application/json' }
    options.body = JSON.stringify(body)
  }

  const response = await fetch(`/api${path}`, options)
  if (response.status === 401 && path !== '/login') {
    window.dispatchEvent(new Event('signed-out'))
  }

  const text = await response.text()
  if (!response.ok) {
    throw new ApiError(response.status, readError(text) ?? `Request failed (${response.status})`)
  }
  return JSON.parse(text || 'null')
}

function readError(text: string): string | undefined {
  try {
    return JSON.parse(text).error
  } catch {
    return undefined
  }
}
