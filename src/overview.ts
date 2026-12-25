import type { Db } from './db.ts'

const HOUR = 60 * 60 * 1000

export function overview(db: Db, hours: number, now: number) {
  const since = now - hours * HOUR

  const openAlerts = db
    .prepare(
      `SELECT severity, COUNT(*) AS count FROM alerts WHERE status <> 'closed' GROUP BY severity`,
    )
    .all()
  const events = db.prepare('SELECT COUNT(*) AS total FROM events WHERE ts >= ?').get(since)
  const activeBlocks = db
    .prepare(
      `SELECT COUNT(DISTINCT ip) AS total FROM blocks WHERE releasedAt IS NULL AND expiresAt > ?`,
    )
    .get(now)
  const acknowledge = db
    .prepare(
      `SELECT AVG(acknowledgedAt - createdAt) AS average FROM alerts
       WHERE createdAt >= ? AND acknowledgedAt IS NOT NULL`,
    )
    .get(since)
  const falsePositives = db
    .prepare(`SELECT AVG(verdict = 'false_positive') AS rate FROM alerts WHERE closedAt >= ?`)
    .get(since)
  const topSources = db
    .prepare(
      `SELECT groupKey AS ip, COUNT(DISTINCT alerts.id) AS alerts, COUNT(DISTINCT eventId) AS events
       FROM alerts JOIN alert_events ON alertId = alerts.id
       WHERE lastSeen >= ? GROUP BY groupKey ORDER BY events DESC LIMIT 6`,
    )
    .all(since)
  const byRule = db
    .prepare(
      `SELECT ruleId, title, COUNT(*) AS alerts FROM alerts
       WHERE lastSeen >= ? GROUP BY ruleId ORDER BY alerts DESC`,
    )
    .all(since)

  return {
    openAlerts,
    events: events?.total,
    activeBlocks: activeBlocks?.total,
    meanTimeToAcknowledge: acknowledge?.average,
    falsePositiveRate: falsePositives?.rate,
    activity: eventsPerHour(db, hours, now),
    topSources,
    byRule,
  }
}

function eventsPerHour(db: Db, hours: number, now: number) {
  const currentHour = Math.floor(now / HOUR) * HOUR
  const firstHour = currentHour - (hours - 1) * HOUR

  const activity = []
  for (let i = 0; i < hours; i++) {
    activity.push({ ts: firstHour + i * HOUR, success: 0, failure: 0 })
  }

  const rows = db
    .prepare(
      `SELECT ts / ${HOUR} * ${HOUR} AS hour, outcome, COUNT(*) AS total FROM events
       WHERE ts >= ? GROUP BY hour, outcome`,
    )
    .all(firstHour)
  for (const row of rows) {
    const point = activity.find((item) => item.ts === row.hour)
    if (!point) continue
    if (row.outcome === 'success') point.success = Number(row.total)
    else point.failure = Number(row.total)
  }
  return activity
}
