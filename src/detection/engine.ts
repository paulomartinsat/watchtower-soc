import type { Db } from '../db.ts'
import type { StoredEvent } from '../types.ts'
import { matches, type Rule } from './rule.ts'

export interface Detection {
  alertId: number
  rule: Rule
  isNew: boolean
}

export function detect(db: Db, rules: Rule[], event: StoredEvent, now: number): Detection[] {
  const detections: Detection[] = []

  for (const rule of rules) {
    if (rule.precededBy && matches(rule.precededBy.match, event)) {
      saveMatch(db, priorKey(rule), event, null)
    }
    if (!matches(rule.match, event)) continue

    const distinct = rule.threshold?.distinct
    saveMatch(db, rule.id, event, distinct ? String(event[distinct]) : null)

    // Events from an alert that was already closed don't count towards a new one.
    const since = lastClosedEventId(db, rule.id, event.srcIp)
    if (!hasEnoughEvidence(db, rule, event, since)) continue

    const openAlertId = findOpenAlert(db, rule.id, event.srcIp)
    if (openAlertId) {
      updateAlert(db, openAlertId, event)
      detections.push({ alertId: openAlertId, rule, isNew: false })
    } else {
      const alertId = createAlert(db, rule, event, since, now)
      detections.push({ alertId, rule, isNew: true })
    }
  }
  return detections
}

function priorKey(rule: Rule): string {
  return `${rule.id}#prior`
}

function saveMatch(db: Db, ruleKey: string, event: StoredEvent, distinctValue: string | null) {
  db.prepare(
    `INSERT INTO rule_matches (ruleKey, groupKey, eventId, ts, distinctValue)
     VALUES (?, ?, ?, ?, ?)`,
  ).run(ruleKey, event.srcIp, event.id, event.ts, distinctValue)
}

function hasEnoughEvidence(db: Db, rule: Rule, event: StoredEvent, since: number): boolean {
  if (rule.precededBy) {
    const { count, window } = rule.precededBy
    if (countMatches(db, priorKey(rule), event, window, since) < count) return false
  }
  if (rule.threshold) {
    const { count, window, distinct } = rule.threshold
    const column = distinct ? 'DISTINCT distinctValue' : '*'
    if (countMatches(db, rule.id, event, window, since, column) < count) return false
  }
  return true
}

function countMatches(
  db: Db,
  ruleKey: string,
  event: StoredEvent,
  window: number,
  since: number,
  column = '*',
): number {
  const row = db
    .prepare(
      `SELECT COUNT(${column}) AS total FROM rule_matches
       WHERE ruleKey = ? AND groupKey = ? AND ts > ? AND ts <= ? AND eventId > ?`,
    )
    .get(ruleKey, event.srcIp, event.ts - window, event.ts, since)
  return Number(row?.total)
}

function lastClosedEventId(db: Db, ruleId: string, ip: string): number {
  const row = db
    .prepare(
      `SELECT MAX(lastEventId) AS id FROM alerts
       WHERE ruleId = ? AND groupKey = ? AND status = 'closed'`,
    )
    .get(ruleId, ip)
  return Number(row?.id ?? 0)
}

function findOpenAlert(db: Db, ruleId: string, ip: string): number | null {
  const row = db
    .prepare(`SELECT id FROM alerts WHERE ruleId = ? AND groupKey = ? AND status <> 'closed'`)
    .get(ruleId, ip)
  return row ? Number(row.id) : null
}

function updateAlert(db: Db, alertId: number, event: StoredEvent) {
  db.prepare(
    `UPDATE alerts
     SET eventCount = eventCount + 1, lastSeen = MAX(lastSeen, ?), lastEventId = ?
     WHERE id = ?`,
  ).run(event.ts, event.id, alertId)
  linkEvent(db, alertId, event.id)
}

function createAlert(db: Db, rule: Rule, event: StoredEvent, since: number, now: number): number {
  const window = Math.max(rule.threshold?.window ?? 0, rule.precededBy?.window ?? 0)
  const evidence = db
    .prepare(
      `SELECT DISTINCT eventId, ts FROM rule_matches
       WHERE ruleKey IN (?, ?) AND groupKey = ? AND ts >= ? AND ts <= ? AND eventId > ?
       ORDER BY ts`,
    )
    .all(rule.id, priorKey(rule), event.srcIp, event.ts - window, event.ts, since)

  const result = db
    .prepare(
      `INSERT INTO alerts
       (ruleId, title, severity, groupKey, eventCount, firstSeen, lastSeen, lastEventId, createdAt)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .run(
      rule.id,
      rule.title,
      rule.severity,
      event.srcIp,
      evidence.length,
      evidence[0].ts,
      event.ts,
      event.id,
      now,
    )

  const alertId = Number(result.lastInsertRowid)
  for (const item of evidence) linkEvent(db, alertId, Number(item.eventId))
  return alertId
}

function linkEvent(db: Db, alertId: number, eventId: number) {
  db.prepare('INSERT INTO alert_events (alertId, eventId) VALUES (?, ?)').run(alertId, eventId)
}
