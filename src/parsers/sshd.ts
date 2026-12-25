import type { NormalizedEvent } from '../types.ts'
import { normalizeIp } from '../response/ip.ts'

const LINE =
  /^(?<time>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) (?<host>\S+) sshd(?:-session)?\[\d+\]: (?<message>.*)$/

// The username is chosen by the attacker and may itself contain "from 8.8.8.8 port 22". The
// greedy (.*) forces the LAST "from <ip> port" to win, which is the part sshd wrote. A lazy
// match here would let an attacker get any address they like blocked.
const AUTH =
  /^(?<result>Failed|Accepted) \S+ for (?:invalid user )?(?<user>.*) from (?<ip>\S+) port \d+(?: ssh2)?(?:: .*)?$/

export function parseSshd(raw: string, now: number): NormalizedEvent | null {
  const line = LINE.exec(raw)?.groups
  const auth = line && AUTH.exec(line.message!)?.groups
  if (!line || !auth) return null
  const srcIp = normalizeIp(auth.ip!)
  const ts = parseTime(line.time!, now)
  if (!srcIp || Number.isNaN(ts)) return null
  return {
    ts,
    source: 'sshd',
    host: line.host!,
    action: 'login',
    outcome: auth.result === 'Accepted' ? 'success' : 'failure',
    srcIp,
    user: auth.user!,
    method: null,
    path: null,
    status: null,
    userAgent: null,
    raw,
  }
}

/** Classic syslog timestamps carry no year: assume the current one, or last year around New Year. */
function parseTime(value: string, now: number): number {
  if (/^\d{4}-/.test(value)) return Date.parse(value)
  const year = new Date(now).getUTCFullYear()
  const ts = Date.parse(`${value} ${year} UTC`)
  return ts > now + 86_400_000 ? Date.parse(`${value} ${year - 1} UTC`) : ts
}
