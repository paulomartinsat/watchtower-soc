export type Source = 'sshd' | 'nginx'
export type Severity = 'low' | 'medium' | 'high' | 'critical'
export type AlertStatus = 'new' | 'investigating' | 'closed'
export type Verdict = 'true_positive' | 'false_positive' | 'benign'
export type Role = 'viewer' | 'analyst' | 'admin'

/** Every log source is normalised to this shape, so rules never deal with raw formats. */
export interface NormalizedEvent {
  ts: number
  source: Source
  host: string
  action: 'login' | 'http_request'
  outcome: 'success' | 'failure'
  srcIp: string
  user: string | null
  method: string | null
  path: string | null
  status: number | null
  userAgent: string | null
  raw: string
}

export interface StoredEvent extends NormalizedEvent {
  id: number
}
