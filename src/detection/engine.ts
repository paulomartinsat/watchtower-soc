import type { Db } from '../db.ts'
import type { StoredEvent } from '../types.ts'
import { matches, type Rule } from './rule.ts'

export interface Detection {
  alertId: number
  rule: Rule
  /** False when the event was folded into an alert that was already open. */
  isNew: boolean
}

/** Runs every rule against one event and opens or updates alerts. Call inside a transaction. */
export function detect(db: Db, rules: Rule[], event: StoredEvent, now: number): Detection[] {
  const detections: Detection[] = []
  for (const rule of rules) {
    const priorKey = `${rule.id}#prior`
    if (rule.precededBy && matches(rule.precededBy.match, event)) record(db, priorKey, event, null)
    if (!matches(rule.match, event)) continue

    record(
      db,
      rule.id,
      event,
      rule.threshold?.distinct ? String(event[rule.threshold.distinct]) : null,
    )

    // Evidence an analyst has already closed must not reopen the case on its own.
    const since = lastClosedEventId(db, rule.id, event.srcIp)
    if (
      rule.precededBy &&
      countMatches(db, priorKey, event, rule.precededBy.window, since) < rule.precededBy.count
    )
      continue
    if (
      rule.threshold &&
      countMatches(
        db,
        rule.id,
        event,
        rule.threshold.window,
        since,
        rule.threshold.distinct !== undefined,
      ) < rule.threshold.count
    )
      continue

    detections.push(openOrUpdateAlert(db, rule, event, since, now))
  }
  return detections
}

function record(db: Db, ruleKey: string, event: StoredEvent, distinctValue: string | null): void {
  db.prepare(
    'INSERT INTO rule_matches (ruleKey, groupKey, eventId, ts, distinctValue) VALUES (?, ?, ?, ?, ?)',
  ).run(ruleKey, event.srcIp, event.id, event.ts, distinctValue)
}

function countMatches(
  db: Db,
  ruleKey: string,
  event: StoredEvent,
  window: number,
  since: number,
  distinct = false,
): number {
  const what = distinct ? 'DISTINCT distinctValue' : '*'
  const row = db
    .prepare(
      `SELECT COUNT(${what}) AS n FROM rule_matches
    WHERE ruleKey = ? AND groupKey = ? AND ts > ? AND ts <= ? AND eventId > ?`,
    )
    .get(ruleKey, event.srcIp, event.ts - window, event.ts, since)
  return Number(row!.n)
}

function lastClosedEventId(db: Db, ruleId: string, groupKey: string): number {
  const row = db
    .prepare(
      `SELECT MAX(lastEventId) AS id FROM alerts
    WHERE ruleId = ? AND groupKey = ? AND status = 'closed'`,
    )
    .get(ruleId, groupKey)
  return Number(row!.id ?? 0)
}

function openOrUpdateAlert(
  db: Db,
  rule: Rule,
  event: StoredEvent,
  since: number,
  now: number,
): Detection {
  const open = db
    .prepare(`SELECT id FROM alerts WHERE ruleId = ? AND groupKey = ? AND status <> 'closed'`)
    .get(rule.id, event.srcIp)
  if (open) {
    const alertId = Number(open.id)
    db.prepare(
      `UPDATE alerts SET eventCount = eventCount + 1, lastSeen = MAX(lastSeen, ?), lastEventId = ? WHERE id = ?`,
    ).run(event.ts, event.id, alertId)
    db.prepare('INSERT INTO alert_events VALUES (?, ?)').run(alertId, event.id)
    return { alertId, rule, isNew: false }
  }

  const window = Math.max(rule.threshold?.window ?? 0, rule.precededBy?.window ?? 0)
  const evidence = db
    .prepare(
      `SELECT DISTINCT eventId, ts FROM rule_matches
    WHERE ruleKey IN (?, ?) AND groupKey = ? AND ts >= ? AND ts <= ? AND eventId > ? ORDER BY ts`,
    )
    .all(rule.id, `${rule.id}#prior`, event.srcIp, event.ts - window, event.ts, since)
  const alertId = Number(
    db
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
        Number(evidence[0]!.ts),
        event.ts,
        event.id,
        now,
      ).lastInsertRowid,
  )
  const link = db.prepare('INSERT INTO alert_events VALUES (?, ?)')
  for (const item of evidence) link.run(alertId, Number(item.eventId))
  return { alertId, rule, isNew: true }
}
