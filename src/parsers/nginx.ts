import { normalizeIp } from '../response/ip.ts'
import type { NormalizedEvent } from '../types.ts'

// The user can contain brackets, but not quotes, so only the real date is followed by ] and a quote.
const LINE =
  /^(?<ip>\S+) - (?<user>[^"]*) \[(?<time>[^\]]+)\] "(?<request>[^"]*)" (?<status>\d{3}) \d+ "[^"]*" "(?<agent>[^"]*)"$/
const TIME = /^(\d\d)\/([A-Z][a-z]{2})\/(\d{4}):(\d\d:\d\d:\d\d) ([+-]\d{4})$/
const REQUEST = /^([A-Z]+) (.*?)(?: HTTP\/[\d.]+)?$/

export function parseNginx(raw: string, host: string): NormalizedEvent | null {
  const line = raw.match(LINE)
  if (!line?.groups) return null

  const { ip, user, time, request, status, agent } = line.groups
  const srcIp = normalizeIp(ip)
  const ts = parseTime(time)
  if (!srcIp || Number.isNaN(ts)) return null

  let method = null
  let path = request
  const requestParts = request.match(REQUEST)
  if (requestParts) {
    method = requestParts[1]
    path = requestParts[2]
  }

  return {
    ts,
    source: 'nginx',
    host,
    action: 'http_request',
    outcome: Number(status) < 400 ? 'success' : 'failure',
    srcIp,
    user: user === '-' ? null : user,
    method,
    path,
    status: Number(status),
    userAgent: agent,
    raw,
  }
}

function parseTime(value: string): number {
  const parts = value.match(TIME)
  if (!parts) return NaN
  const [, day, month, year, time, zone] = parts
  return Date.parse(`${day} ${month} ${year} ${time} ${zone}`)
}
