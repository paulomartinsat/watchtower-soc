import type { Config } from '../config.ts'
import { audit, type Db } from '../db.ts'
import { ipMatcher, normalizeIp } from './ip.ts'

const HOUR = 60 * 60 * 1000
const MAX_EVIDENCE_AGE = 15 * 60 * 1000
const LOCAL_ADDRESSES = ['127.0.0.0/8', '::1', '0.0.0.0/32']

type BlockSettings = Pick<Config, 'RESPONSE_MODE' | 'NEVER_BLOCK' | 'MAX_AUTO_BLOCKS_PER_HOUR'>

export interface BlockRequest {
  ip: string
  reason: string
  ttl: number
  actor: string
  alertId?: number
}

export type BlockResult = { ok: true; id: number } | { ok: false; reason: string }

export class Blocks {
  private db: Db
  private mode: string
  private hourlyLimit: number
  private isProtected: (ip: string) => boolean

  constructor(db: Db, settings: BlockSettings) {
    this.db = db
    this.mode = settings.RESPONSE_MODE
    this.hourlyLimit = settings.MAX_AUTO_BLOCKS_PER_HOUR
    this.isProtected = ipMatcher([...LOCAL_ADDRESSES, ...settings.NEVER_BLOCK])
  }

  automatic(
    request: BlockRequest & { alertId: number },
    evidenceAt: number,
    now: number,
    isRepeat: boolean,
  ): BlockResult {
    if (isRepeat && !this.hasExpiredBlock(request.alertId, now)) {
      return { ok: false, reason: 'already decided' }
    }
    if (now - evidenceAt > MAX_EVIDENCE_AGE) {
      return this.refuse(request, now, 'evidence is too old')
    }
    if (this.countAutomaticSince(now - HOUR) >= this.hourlyLimit) {
      return this.refuse(request, now, 'hourly automatic block limit reached')
    }
    return this.create(request, 'automatic', now)
  }

  manual(request: BlockRequest, now: number): BlockResult {
    return this.create(request, 'manual', now)
  }

  release(id: number, actor: string, now: number): boolean {
    const row = this.db
      .prepare(
        `UPDATE blocks SET releasedAt = ?, releasedBy = ?
         WHERE id = ? AND releasedAt IS NULL AND expiresAt > ?
         RETURNING ip`,
      )
      .get(now, actor, id, now)
    if (!row) return false

    audit(this.db, now, actor, 'block.released', String(row.ip))
    return true
  }

  releaseForAlert(alertId: number, actor: string, now: number) {
    const rows = this.db
      .prepare('SELECT id FROM blocks WHERE alertId = ? AND releasedAt IS NULL AND expiresAt > ?')
      .all(alertId, now)
    for (const row of rows) this.release(Number(row.id), actor, now)
  }

  isBlocked(value: string, now: number): boolean {
    const ip = normalizeIp(value)
    if (!ip) return false

    const row = this.db
      .prepare(
        `SELECT 1 FROM blocks
         WHERE ip = ? AND mode = 'enforce' AND releasedAt IS NULL AND expiresAt > ?`,
      )
      .get(ip, now)
    return row !== undefined
  }

  feed(now: number): string[] {
    const rows = this.db
      .prepare(
        `SELECT DISTINCT ip FROM blocks
         WHERE mode = 'enforce' AND releasedAt IS NULL AND expiresAt > ?
         ORDER BY ip`,
      )
      .all(now)
    return rows.map((row) => String(row.ip))
  }

  private create(request: BlockRequest, origin: string, now: number): BlockResult {
    const ip = normalizeIp(request.ip)
    if (!ip) return { ok: false, reason: 'not a valid IP address' }
    if (this.isProtected(ip)) {
      return this.refuse(request, now, 'address is on the never-block list')
    }

    const expiresAt = now + request.ttl
    const active = this.db
      .prepare(
        `SELECT id FROM blocks
         WHERE ip = ? AND mode = ? AND releasedAt IS NULL AND expiresAt > ?`,
      )
      .get(ip, this.mode, now)

    if (active) {
      this.db
        .prepare('UPDATE blocks SET expiresAt = MAX(expiresAt, ?) WHERE id = ?')
        .run(expiresAt, active.id)
      return { ok: true, id: Number(active.id) }
    }

    const result = this.db
      .prepare(
        `INSERT INTO blocks (ip, reason, origin, mode, alertId, createdBy, createdAt, expiresAt)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        ip,
        request.reason,
        origin,
        this.mode,
        request.alertId ?? null,
        request.actor,
        now,
        expiresAt,
      )
    audit(this.db, now, request.actor, 'block.created', ip, `${request.reason} (${this.mode})`)
    return { ok: true, id: Number(result.lastInsertRowid) }
  }

  private refuse(request: BlockRequest, now: number, reason: string): BlockResult {
    audit(this.db, now, request.actor, 'block.refused', request.ip, reason)
    return { ok: false, reason }
  }

  // An open alert may block again after its block expires, but not after an analyst released it.
  private hasExpiredBlock(alertId: number, now: number): boolean {
    const last = this.db
      .prepare(
        'SELECT releasedAt, expiresAt FROM blocks WHERE alertId = ? ORDER BY id DESC LIMIT 1',
      )
      .get(alertId)
    return last !== undefined && last.releasedAt === null && Number(last.expiresAt) <= now
  }

  private countAutomaticSince(since: number): number {
    const row = this.db
      .prepare(`SELECT COUNT(*) AS total FROM blocks WHERE origin = 'automatic' AND createdAt > ?`)
      .get(since)
    return Number(row?.total)
  }
}
