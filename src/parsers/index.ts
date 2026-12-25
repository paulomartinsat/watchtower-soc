import type { NormalizedEvent, Source } from '../types.ts'
import { parseNginx } from './nginx.ts'
import { parseSshd } from './sshd.ts'

const MAX_CLOCK_SKEW = 5 * 60_000

export function parseLine(
  source: Source,
  raw: string,
  host: string,
  now: number,
): NormalizedEvent | null {
  const event = source === 'sshd' ? parseSshd(raw, now) : parseNginx(raw, host)
  // A host with a wrong clock must not push events into the future, outside every window.
  if (event && event.ts > now + MAX_CLOCK_SKEW) event.ts = now
  return event
}
