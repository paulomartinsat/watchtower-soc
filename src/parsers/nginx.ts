import type { NormalizedEvent } from '../types.ts'
import { normalizeIp } from '../response/ip.ts'

// nginx "combined" format. nginx escapes quotes inside fields as \x22, so a quote always ends a field.
const LINE =
  /^(?<ip>\S+) - (?<user>.*?) \[(?<time>[^\]]+)\] "(?<request>[^"]*)" (?<status>\d{3}) \d+ "[^"]*" "(?<agent>[^"]*)"$/
const TIME = /^(\d\d)\/([A-Z][a-z]{2})\/(\d{4}):(\d\d:\d\d:\d\d) ([+-]\d{4})$/

export function parseNginx(raw: string, host: string): NormalizedEvent | null {
  const line = LINE.exec(raw)?.groups
  const time = line && TIME.exec(line.time!)
  if (!line || !time) return null
  const srcIp = normalizeIp(line.ip!)
  const ts = Date.parse(`${time[1]} ${time[2]} ${time[3]} ${time[4]} ${time[5]}`)
  if (!srcIp || Number.isNaN(ts)) return null
  const request = /^([A-Z]+) (.*?)(?: HTTP\/[\d.]+)?$/.exec(line.request!)
  const status = Number(line.status)
  return {
    ts,
    source: 'nginx',
    host,
    action: 'http_request',
    outcome: status < 400 ? 'success' : 'failure',
    srcIp,
    user: line.user === '-' ? null : line.user!,
    // Malformed requests (raw TLS bytes, probes) are kept: they are a signal, not noise.
    method: request?.[1] ?? null,
    path: request?.[2] ?? line.request!,
    status,
    userAgent: line.agent!,
    raw,
  }
}
