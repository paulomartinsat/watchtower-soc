import { audit, transaction, type Db } from './db.ts'
import type { Blocks } from './response/blocks.ts'
import type { AlertStatus, Verdict } from './types.ts'

export interface AlertRow {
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

const SEVERITY_ORDER = `CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END`

export function listAlerts(db: Db, filter: { status?: string; severity?: string }): AlertRow[] {
  const status = filter.status ?? 'open'
  return db
    .prepare(
      `SELECT * FROM alerts
    WHERE (:status = 'all' OR status = :status OR (:status = 'open' AND status <> 'closed'))
      AND (:severity IS NULL OR severity = :severity)
    ORDER BY status = 'closed', ${SEVERITY_ORDER}, lastSeen DESC LIMIT 200`,
    )
    .all({ status, severity: filter.severity ?? null }) as unknown as AlertRow[]
}

export function findAlert(db: Db, id: number): AlertRow | undefined {
  return db.prepare('SELECT * FROM alerts WHERE id = ?').get(id) as AlertRow | undefined
}

export function alertDetail(db: Db, id: number) {
  const alert = findAlert(db, id)
  if (!alert) return undefined
  return {
    ...alert,
    events: db
      .prepare(
        `SELECT events.* FROM events JOIN alert_events ON eventId = events.id
      WHERE alertId = ? ORDER BY ts DESC LIMIT 100`,
      )
      .all(id),
    notes: db
      .prepare('SELECT id, author, body, createdAt FROM alert_notes WHERE alertId = ? ORDER BY id')
      .all(id),
    blocks: db
      .prepare('SELECT * FROM blocks WHERE ip = ? ORDER BY id DESC LIMIT 5')
      .all(alert.groupKey),
    related: db
      .prepare(
        'SELECT id, title, severity, status FROM alerts WHERE groupKey = ? AND id <> ? ORDER BY id DESC LIMIT 10',
      )
      .all(alert.groupKey, id),
  }
}

export function investigate(db: Db, id: number, actor: string, now: number): boolean {
  return transaction(db, () => {
    const { changes } = db
      .prepare(
        `UPDATE alerts SET status = 'investigating', assignee = ?,
      acknowledgedAt = COALESCE(acknowledgedAt, ?) WHERE id = ? AND status <> 'closed'`,
      )
      .run(actor, now, id)
    if (changes) audit(db, now, actor, 'alert.investigating', `alert:${id}`)
    return changes > 0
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
    const { changes } = db
      .prepare(
        `UPDATE alerts SET status = 'closed', verdict = ?, closedAt = ?,
      assignee = COALESCE(assignee, ?), acknowledgedAt = COALESCE(acknowledgedAt, ?)
      WHERE id = ? AND status <> 'closed'`,
      )
      .run(verdict, now, actor, now, id)
    if (!changes) return false
    audit(db, now, actor, 'alert.closed', `alert:${id}`, verdict)
    if (verdict !== 'true_positive') blocks.releaseForAlert(id, actor, now)
    return true
  })
}

export function addNote(db: Db, id: number, body: string, actor: string, now: number): void {
  db.prepare('INSERT INTO alert_notes (alertId, author, body, createdAt) VALUES (?, ?, ?, ?)').run(
    id,
    actor,
    body,
    now,
  )
}
