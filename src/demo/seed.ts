import { rmSync } from 'node:fs'
import { join } from 'node:path'
import { addNote, close, investigate, listAlerts } from '../alerts.ts'
import { createUser } from '../auth.ts'
import { openDb } from '../db.ts'
import { loadRules } from '../detection/rule.ts'
import { Pipeline } from '../pipeline.ts'
import { Blocks } from '../response/blocks.ts'
import type { Source } from '../types.ts'
import { sshLine, webLine } from './logs.ts'

const DB_PATH = 'data/demo.db'
const PASSWORD = 'watchtower-demo'
const SECOND = 1000
const MINUTE = 60 * SECOND
const HOUR = 60 * MINUTE
const PAGES = ['/', '/pricing', '/docs', '/api/orders', '/assets/app.js']
const STAFF = ['ana', 'bruno', 'deploy']

const now = Date.now()
const logs: { ts: number; source: Source; line: string }[] = []

function ssh(ts: number, ip: string, user: string, ok: boolean) {
  logs.push({ ts, source: 'sshd', line: sshLine(ts, ip, user, ok) })
}

function web(ts: number, ip: string, method: string, path: string, status: number, agent?: string) {
  logs.push({ ts, source: 'nginx', line: webLine(ts, ip, method, path, status, agent) })
}

function hoursAgo(hours: number) {
  return now - hours * HOUR
}

function randomInt(max: number) {
  return Math.floor(Math.random() * max)
}

function pick<T>(items: T[]): T {
  return items[randomInt(items.length)]
}

function addNormalTraffic() {
  for (let ts = hoursAgo(24); ts < now - MINUTE; ts += MINUTE) {
    const hour = new Date(ts).getHours()
    const busy = hour >= 8 && hour < 19
    const requests = randomInt(busy ? 12 : 6)

    for (let i = 0; i < requests; i++) {
      const ip = `192.0.2.${10 + randomInt(60)}`
      const time = ts + randomInt(MINUTE)
      if (Math.random() < 0.03) web(time, ip, 'GET', '/old-page', 404)
      else web(time, ip, 'GET', pick(PAGES), 200)
    }
    if (Math.random() < 0.05) {
      ssh(ts, `192.0.2.${11 + randomInt(3)}`, pick(STAFF), Math.random() > 0.15)
    }
  }
}

function addAttacks() {
  for (let i = 0; i < 48; i++) {
    ssh(hoursAgo(21) + i * 4 * SECOND, '203.0.113.45', 'root', false)
  }

  for (let i = 0; i < 90; i++) {
    const ts = hoursAgo(17) + i * 500
    web(ts, '198.51.100.23', 'GET', `/backup-${i}.zip`, 404, 'gobuster/3.6')
  }

  const users = ['admin', 'oracle', 'postgres', 'git', 'jenkins', 'ubuntu', 'test']
  for (let i = 0; i < users.length; i++) {
    ssh(hoursAgo(12) + i * 40 * SECOND, '203.0.113.77', users[i], false)
  }

  for (let i = 0; i < 65; i++) {
    web(hoursAgo(8.5) + i * 900, '198.51.100.140', 'POST', '/login', 401)
  }

  for (let i = 0; i < 14; i++) {
    const path = `/products?id=${i}%27%20UNION%20SELECT%20username,password%20FROM%20users--`
    web(hoursAgo(5) + i * 6 * SECOND, '203.0.113.201', 'GET', path, 400, 'sqlmap/1.8')
  }

  for (let i = 0; i < 24; i++) {
    ssh(hoursAgo(2.2) + i * 5 * SECOND, '203.0.113.12', 'admin', false)
  }

  // Slow enough to stay under the brute force rule until a guess works.
  for (let i = 0; i < 9; i++) {
    ssh(hoursAgo(0.5) + i * 70 * SECOND, '198.51.100.9', 'deploy', false)
  }
  ssh(hoursAgo(0.5) + 700 * SECOND, '198.51.100.9', 'deploy', true)

  for (let i = 0; i < 8; i++) {
    const path = '/download?file=..%2f..%2f..%2fetc/passwd'
    web(hoursAgo(0.15) + i * 9 * SECOND, '203.0.113.99', 'GET', path, 400)
  }
}

for (const suffix of ['', '-wal', '-shm']) {
  rmSync(DB_PATH + suffix, { force: true })
}
const db = openDb(DB_PATH)
const rules = loadRules(join(import.meta.dirname, '../../rules'))
const blocks = new Blocks(db, {
  RESPONSE_MODE: 'enforce',
  NEVER_BLOCK: ['192.0.2.0/24'],
  MAX_AUTO_BLOCKS_PER_HOUR: 50,
})
const pipeline = new Pipeline(db, rules, blocks)

addNormalTraffic()
addAttacks()
logs.sort((a, b) => a.ts - b.ts)
for (const log of logs) {
  pipeline.ingest(log.source, 'edge-01', [log.line], log.ts)
}

await createUser(db, 'admin', PASSWORD, 'admin')
await createUser(db, 'analyst', PASSWORD, 'analyst')
await createUser(db, 'viewer', PASSWORD, 'viewer')

const alerts = listAlerts(db, 'all')
for (const { id, groupKey, createdAt } of alerts) {
  if (groupKey === '203.0.113.45') {
    const note = 'Only root was targeted and root login is disabled. No successful login.'
    investigate(db, id, 'analyst', createdAt + 6 * MINUTE)
    addNote(db, id, note, 'analyst', createdAt + 14 * MINUTE)
    close(db, blocks, id, 'true_positive', 'analyst', createdAt + 15 * MINUTE)
  }
  if (groupKey === '198.51.100.23') {
    investigate(db, id, 'analyst', createdAt + 11 * MINUTE)
    close(db, blocks, id, 'benign', 'analyst', createdAt + 25 * MINUTE)
  }
  if (groupKey === '203.0.113.77') {
    investigate(db, id, 'analyst', createdAt + 9 * MINUTE)
  }
}

console.log(`Seeded ${logs.length} events and ${alerts.length} alerts into ${DB_PATH}`)
db.close()
