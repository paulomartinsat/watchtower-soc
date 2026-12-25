import { audit, transaction, type Db } from './db.ts'
import type { Blocks } from './response/blocks.ts'
import type { AlertStatus, Verdict } from './types.ts'

export interface Alert {
  id: number
  ruleId: string
  title: string
  severity: string
  groupKey: string
  status: AlertStatus
  verdict: Verdict | null
  assignee: string | null
  eventCount: number
  firstSeen: number
  lastSeen: number
  createdAt: number
  grcReference: string | null
}

export function listAlerts(db: Db, status = 'open', severity?: string) {
  const where: string[] = []
  const params: string[] = []

  if (status === 'open') {
    where.push(`status <> 'closed'`)
  } else if (status !== 'all') {
    where.push('status = ?')
    params.push(status)
  }
  if (severity) {
    where.push('severity = ?')
    params.push(severity)
  }

  const filter = where.length > 0 ? `WHERE ${where.join(' AND ')}` : ''
  const rows = db
    .prepare(
      `SELECT * FROM alerts ${filter}
       ORDER BY
         status = 'closed',
         CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,
         lastSeen DESC
       LIMIT 200`,
    )
    .all(...params)
  return rows as unknown as Alert[]
}

export function findAlert(db: Db, id: number) {
  return db.prepare('SELECT * FROM alerts WHERE id = ?').get(id) as Alert | undefined
}

export function alertDetail(db: Db, id: number) {
  const alert = findAlert(db, id)
  if (!alert) return null

  const events = db
    .prepare(
      `SELECT events.* FROM events
       JOIN alert_events ON alert_events.eventId = events.id
       WHERE alertId = ? ORDER BY ts DESC LIMIT 100`,
    )
    .all(id)
  const notes = db
    .prepare('SELECT id, author, body, createdAt FROM alert_notes WHERE alertId = ? ORDER BY id')
    .all(id)
  const blocks = db
    .prepare('SELECT * FROM blocks WHERE ip = ? ORDER BY id DESC LIMIT 5')
    .all(alert.groupKey)
  const related = db
    .prepare(
      `SELECT id, title, severity, status FROM alerts
       WHERE groupKey = ? AND id <> ? ORDER BY id DESC LIMIT 10`,
    )
    .all(alert.groupKey, id)

  return { ...alert, events, notes, blocks, related }
}

export function investigate(db: Db, id: number, actor: string, now: number): boolean {
  return transaction(db, () => {
    const result = db
      .prepare(
        `UPDATE alerts
         SET status = 'investigating', assignee = ?, acknowledgedAt = COALESCE(acknowledgedAt, ?)
         WHERE id = ? AND status <> 'closed'`,
      )
      .run(actor, now, id)
    if (result.changes === 0) return false

    audit(db, now, actor, 'alert.investigating', `alert:${id}`)
    return true
  })
}

export function close(
  db: Db,
  blocks: Blocks,
  id: number,
  verdict: Verdict,
  actor: string,
  now: number,
): boolean {
  return transaction(db, () => {
    const result = db
      .prepare(
        `UPDATE alerts
         SET status = 'closed', verdict = ?, closedAt = ?,
             assignee = COALESCE(assignee, ?), acknowledgedAt = COALESCE(acknowledgedAt, ?)
         WHERE id = ? AND status <> 'closed'`,
      )
      .run(verdict, now, actor, now, id)
    if (result.changes === 0) return false

    audit(db, now, actor, 'alert.closed', `alert:${id}`, verdict)
    if (verdict !== 'true_positive') blocks.releaseForAlert(id, actor, now)
    return true
  })
}

export function addNote(db: Db, id: number, body: string, actor: string, now: number) {
  db.prepare('INSERT INTO alert_notes (alertId, author, body, createdAt) VALUES (?, ?, ?, ?)').run(
    id,
    actor,
    body,
    now,
  )
}
