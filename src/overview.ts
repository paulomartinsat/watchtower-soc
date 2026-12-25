import type { Db } from './db.ts'

const HOUR = 3_600_000

export function overview(db: Db, hours: number, now: number) {
  const since = now - hours * HOUR
  const scalar = (sql: string, ...params: number[]) => {
    const value = db.prepare(sql).get(...params)!.n
    return value === null ? null : Number(value)
  }

  const firstBucket = Math.floor(since / HOUR) + 1
  const counts = new Map(
    db
      .prepare(
        `SELECT ts / ${HOUR} AS bucket, outcome, COUNT(*) AS n
    FROM events WHERE ts >= ? GROUP BY 1, 2`,
      )
      .all(firstBucket * HOUR)
      .map((row) => [`${row.bucket}:${row.outcome}`, Number(row.n)]),
  )

  return {
    openAlerts: db
      .prepare(
        `SELECT severity, COUNT(*) AS count FROM alerts WHERE status <> 'closed' GROUP BY severity`,
      )
      .all(),
    events: scalar('SELECT COUNT(*) AS n FROM events WHERE ts >= ?', since),
    activeBlocks: scalar(
      'SELECT COUNT(DISTINCT ip) AS n FROM blocks WHERE releasedAt IS NULL AND expiresAt > ?',
      now,
    ),
    meanTimeToAcknowledge: scalar(
      'SELECT AVG(acknowledgedAt - createdAt) AS n FROM alerts WHERE createdAt >= ? AND acknowledgedAt IS NOT NULL',
      since,
    ),
    falsePositiveRate: scalar(
      `SELECT AVG(verdict = 'false_positive') AS n FROM alerts WHERE closedAt >= ?`,
      since,
    ),
    activity: Array.from({ length: hours }, (_, index) => {
      const bucket = firstBucket + index
      return {
        ts: bucket * HOUR,
        success: counts.get(`${bucket}:success`) ?? 0,
        failure: counts.get(`${bucket}:failure`) ?? 0,
      }
    }),
    topSources: db
      .prepare(
        `SELECT groupKey AS ip, COUNT(DISTINCT alerts.id) AS alerts, COUNT(DISTINCT eventId) AS events
      FROM alerts JOIN alert_events ON alertId = alerts.id WHERE lastSeen >= ? GROUP BY groupKey ORDER BY events DESC LIMIT 6`,
      )
      .all(since),
    byRule: db
      .prepare(
        `SELECT ruleId, title, COUNT(*) AS alerts FROM alerts WHERE lastSeen >= ?
      GROUP BY ruleId ORDER BY alerts DESC`,
      )
      .all(since),
  }
}
