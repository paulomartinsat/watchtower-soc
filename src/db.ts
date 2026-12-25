import { mkdirSync } from 'node:fs'
import { dirname } from 'node:path'
import { DatabaseSync } from 'node:sqlite'

const SCHEMA = `
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  source TEXT NOT NULL,
  host TEXT NOT NULL,
  action TEXT NOT NULL,
  outcome TEXT NOT NULL,
  srcIp TEXT NOT NULL,
  user TEXT, method TEXT, path TEXT, status INTEGER, userAgent TEXT,
  raw TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_ts ON events (ts);
CREATE INDEX IF NOT EXISTS events_ip ON events (srcIp, ts);

-- One row per event that satisfied a rule condition. Holding window state here rather than
-- in memory means a restart does not blind the detector, and it doubles as alert evidence.
CREATE TABLE IF NOT EXISTS rule_matches (
  ruleKey TEXT NOT NULL,
  groupKey TEXT NOT NULL,
  eventId INTEGER NOT NULL REFERENCES events (id),
  ts INTEGER NOT NULL,
  distinctValue TEXT,
  PRIMARY KEY (ruleKey, groupKey, eventId)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS rule_matches_window ON rule_matches (ruleKey, groupKey, ts);

CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY,
  ruleId TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL,
  groupKey TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'new',
  verdict TEXT,
  assignee TEXT,
  eventCount INTEGER NOT NULL,
  firstSeen INTEGER NOT NULL,
  lastSeen INTEGER NOT NULL,
  lastEventId INTEGER NOT NULL,
  createdAt INTEGER NOT NULL,
  acknowledgedAt INTEGER,
  closedAt INTEGER,
  grcReference TEXT
);
-- Deduplication guarantee: at most one open alert per rule and attacker.
CREATE UNIQUE INDEX IF NOT EXISTS alerts_open ON alerts (ruleId, groupKey) WHERE status <> 'closed';

CREATE TABLE IF NOT EXISTS alert_events (
  alertId INTEGER NOT NULL REFERENCES alerts (id),
  eventId INTEGER NOT NULL REFERENCES events (id),
  PRIMARY KEY (alertId, eventId)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS alert_notes (
  id INTEGER PRIMARY KEY,
  alertId INTEGER NOT NULL REFERENCES alerts (id),
  author TEXT NOT NULL,
  body TEXT NOT NULL,
  createdAt INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS blocks (
  id INTEGER PRIMARY KEY,
  ip TEXT NOT NULL,
  reason TEXT NOT NULL,
  origin TEXT NOT NULL,
  mode TEXT NOT NULL,
  alertId INTEGER REFERENCES alerts (id),
  createdBy TEXT NOT NULL,
  createdAt INTEGER NOT NULL,
  expiresAt INTEGER NOT NULL,
  releasedAt INTEGER,
  releasedBy TEXT
);
CREATE INDEX IF NOT EXISTS blocks_ip ON blocks (ip, expiresAt);

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  passwordHash TEXT NOT NULL,
  role TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  tokenHash TEXT PRIMARY KEY,
  userId INTEGER NOT NULL REFERENCES users (id),
  expiresAt INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL,
  detail TEXT
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
  BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
  BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
`

export type Db = DatabaseSync

export function openDb(path: string): Db {
  if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true })
  const db = new DatabaseSync(path)
  db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;')
  db.exec(SCHEMA)
  return db
}

export function transaction<T>(db: Db, work: () => T): T {
  db.exec('BEGIN IMMEDIATE')
  try {
    const result = work()
    db.exec('COMMIT')
    return result
  } catch (error) {
    db.exec('ROLLBACK')
    throw error
  }
}

export function audit(
  db: Db,
  now: number,
  actor: string,
  action: string,
  target: string,
  detail?: string,
): void {
  db.prepare(
    'INSERT INTO audit_log (ts, actor, action, target, detail) VALUES (?, ?, ?, ?, ?)',
  ).run(now, actor, action, target, detail ?? null)
}
