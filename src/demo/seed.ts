/** Builds a demo database: 24 hours of simulated traffic, run through the real pipeline. */
import { rmSync } from 'node:fs'
import { join } from 'node:path'
import { close, investigate, addNote, listAlerts } from '../alerts.ts'
import { createUser } from '../auth.ts'
import { openDb } from '../db.ts'
import { loadRules } from '../detection/rule.ts'
import { Pipeline } from '../pipeline.ts'
import { Blocks } from '../response/blocks.ts'
import type { Source } from '../types.ts'
import { sshLine, webLine } from './logs.ts'

const PATH = 'data/demo.db'
const MINUTE = 60_000
const HOUR = 60 * MINUTE
const now = Date.now()
const start = now - 24 * HOUR

let state = 42
const random = (): number => {
  state = (state * 1_103_515_245 + 12_345) % 2_147_483_648
  return state / 2_147_483_648
}
const pick = <T>(items: T[]): T => items[Math.floor(random() * items.length)]!

const timeline: { ts: number; source: Source; line: string }[] = []
const ssh = (ts: number, ip: string, user: string, ok: boolean) =>
  timeline.push({ ts, source: 'sshd', line: sshLine(ts, ip, user, ok) })
const web = (
  ts: number,
  ip: string,
  method: string,
  path: string,
  status: number,
  agent?: string,
) => timeline.push({ ts, source: 'nginx', line: webLine(ts, ip, method, path, status, agent) })

// Ordinary traffic, busier during the day, with the occasional honest mistake.
for (let ts = start; ts < now - MINUTE; ts += MINUTE) {
  const requests = Math.round(
    (3 + 5 * Math.max(0, Math.sin(((new Date(ts).getHours() - 6) / 24) * 2 * Math.PI))) *
      random() *
      1.6,
  )
  for (let index = 0; index < requests; index++) {
    const ip = `192.0.2.${10 + Math.floor(random() * 60)}`
    const missing = random() < 0.03
    web(
      ts + random() * MINUTE,
      ip,
      'GET',
      missing ? '/old-page' : pick(['/', '/pricing', '/docs', '/api/orders', '/assets/app.js']),
      missing ? 404 : 200,
    )
  }
  if (random() < 0.05)
    ssh(ts, `192.0.2.${pick([11, 12, 13])}`, pick(['ana', 'bruno', 'deploy']), random() > 0.15)
}

// Attacks.
const at = (hoursAgo: number): number => now - hoursAgo * HOUR
for (let i = 0; i < 48; i++) ssh(at(21) + i * 4_000, '203.0.113.45', 'root', false)
for (let i = 0; i < 90; i++)
  web(at(17) + i * 500, '198.51.100.23', 'GET', `/backup-${i}.zip`, 404, 'gobuster/3.6')
for (const [i, user] of [
  'admin',
  'oracle',
  'postgres',
  'git',
  'jenkins',
  'ubuntu',
  'test',
].entries())
  ssh(at(12) + i * 40_000, '203.0.113.77', user, false)
for (let i = 0; i < 65; i++) web(at(8.5) + i * 900, '198.51.100.140', 'POST', '/login', 401)
for (let i = 0; i < 14; i++)
  web(
    at(5) + i * 6_000,
    '203.0.113.201',
    'GET',
    `/products?id=${i}%27%20UNION%20SELECT%20username,password%20FROM%20users--`,
    pick([400, 403, 500]),
    'sqlmap/1.8',
  )
for (let i = 0; i < 24; i++) ssh(at(2.2) + i * 5_000, '203.0.113.12', 'admin', false)
// Low and slow enough to stay under the brute force rule, until one guess works.
for (let i = 0; i < 9; i++) ssh(at(0.5) + i * 70_000, '198.51.100.9', 'deploy', false)
ssh(at(0.5) + 10 * 70_000, '198.51.100.9', 'deploy', true)
for (let i = 0; i < 8; i++)
  web(at(0.15) + i * 9_000, '203.0.113.99', 'GET', '/download?file=..%2f..%2f..%2fetc/passwd', 400)

for (const suffix of ['', '-wal', '-shm']) rmSync(PATH + suffix, { force: true })
const db = openDb(PATH)
const blocks = new Blocks(db, {
  RESPONSE_MODE: 'enforce',
  NEVER_BLOCK: ['192.0.2.0/24'],
  MAX_AUTO_BLOCKS_PER_HOUR: 50,
})
const pipeline = new Pipeline(db, loadRules(join(import.meta.dirname, '../../rules')), blocks)

for (const { ts, source, line } of timeline.sort((a, b) => a.ts - b.ts))
  pipeline.ingest(source, 'edge-01', [line], ts)

await createUser(db, 'admin', 'watchtower-demo', 'admin')
await createUser(db, 'analyst', 'watchtower-demo', 'analyst')
await createUser(db, 'viewer', 'watchtower-demo', 'viewer')

// Some triage history, so the response metrics have something to measure.
const byIp = (ip: string) =>
  listAlerts(db, { status: 'all' }).filter((alert) => alert.groupKey === ip)
for (const alert of byIp('203.0.113.45')) {
  investigate(db, alert.id, 'analyst', alert.createdAt + 6 * MINUTE)
  addNote(
    db,
    alert.id,
    'Only root was targeted and root login is disabled. No successful login.',
    'analyst',
    alert.createdAt + 14 * MINUTE,
  )
  close(db, blocks, alert.id, 'true_positive', 'analyst', alert.createdAt + 15 * MINUTE)
}
for (const alert of byIp('198.51.100.23')) {
  investigate(db, alert.id, 'analyst', alert.createdAt + 11 * MINUTE)
  close(db, blocks, alert.id, 'benign', 'analyst', alert.createdAt + 25 * MINUTE)
}
for (const alert of byIp('203.0.113.77'))
  investigate(db, alert.id, 'analyst', alert.createdAt + 9 * MINUTE)

console.log(
  `Seeded ${timeline.length} simulated events and ${listAlerts(db, { status: 'all' }).length} alerts into ${PATH}`,
)
db.close()
