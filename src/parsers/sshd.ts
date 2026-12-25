import { normalizeIp } from '../response/ip.ts'
import type { NormalizedEvent } from '../types.ts'

const DAY = 24 * 60 * 60 * 1000

const LINE =
  /^(?<time>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) (?<host>\S+) sshd(?:-session)?\[\d+\]: (?<message>.*)$/

// The (.*) for the user must stay greedy: a username can contain "from 8.8.8.8 port 22",
// and only the last "from" was written by sshd.
const AUTH =
  /^(?<result>Failed|Accepted) \S+ for (?:invalid user )?(?<user>.*) from (?<ip>\S+) port \d+(?: ssh2)?(?:: .*)?$/

export function parseSshd(raw: string, now: number): NormalizedEvent | null {
  const line = raw.match(LINE)
  if (!line?.groups) return null

  const auth = line.groups.message.match(AUTH)
  if (!auth?.groups) return null

  const srcIp = normalizeIp(auth.groups.ip)
  const ts = parseTime(line.groups.time, now)
  if (!srcIp || Number.isNaN(ts)) return null

  return {
    ts,
    source: 'sshd',
    host: line.groups.host,
    action: 'login',
    outcome: auth.groups.result === 'Accepted' ? 'success' : 'failure',
    srcIp,
    user: auth.groups.user,
    method: null,
    path: null,
    status: null,
    userAgent: null,
    raw,
  }
}

function parseTime(value: string, now: number): number {
  const isIsoDate = /^\d{4}-/.test(value)
  if (isIsoDate) return Date.parse(value)

  // Syslog dates have no year, so a December line read in January belongs to last year.
  const year = new Date(now).getUTCFullYear()
  const ts = Date.parse(`${value} ${year} UTC`)
  if (ts > now + DAY) return Date.parse(`${value} ${year - 1} UTC`)
  return ts
}
