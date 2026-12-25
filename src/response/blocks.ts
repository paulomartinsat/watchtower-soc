import type { Config } from '../config.ts'
import { audit, type Db } from '../db.ts'
import { ipMatcher, normalizeIp } from './ip.ts'

const HOUR = 3_600_000
/** Older evidence still raises alerts, but replaying last week's log must not block anyone today. */
const MAX_EVIDENCE_AGE = 15 * 60_000

export interface BlockRequest {
  ip: string
  reason: string
  ttl: number
  actor: string
  alertId?: number
}

export type BlockResult = { ok: true; id: number; created: boolean } | { ok: false; reason: string }

export class Blocks {
  readonly #db: Db
  readonly #mode: Config['RESPONSE_MODE']
  readonly #autoLimit: number
  readonly #isProtected: (ip: string) => boolean

  constructor(
    db: Db,
    config: Pick<Config, 'RESPONSE_MODE' | 'NEVER_BLOCK' | 'MAX_AUTO_BLOCKS_PER_HOUR'>,
  ) {
    this.#db = db
    this.#mode = config.RESPONSE_MODE
    this.#autoLimit = config.MAX_AUTO_BLOCKS_PER_HOUR
    this.#isProtected = ipMatcher(['127.0.0.0/8', '::1', '0.0.0.0/32', ...config.NEVER_BLOCK])
  }

  /** Called for new alerts and again while an open alert keeps receiving events. */
  automatic(
    request: BlockRequest & { alertId: number },
    evidenceAt: number,
    now: number,
    isRepeat = false,
  ): BlockResult {
    if (isRepeat) {
      const last = this.#db
        .prepare(
          'SELECT releasedAt, expiresAt FROM blocks WHERE alertId = ? ORDER BY id DESC LIMIT 1',
        )
        .get(request.alertId)
      // A refusal stands, an active block needs nothing, and a release by an analyst outranks the rule.
      if (!last || last.releasedAt !== null || Number(last.expiresAt) > now)
        return { ok: false, reason: 'already decided' }
    }
    if (now - evidenceAt > MAX_EVIDENCE_AGE)
      return this.#refuse(request, now, 'evidence is too old')
    const recent = this.#db
      .prepare(`SELECT COUNT(*) AS n FROM blocks WHERE origin = 'automatic' AND createdAt > ?`)
      .get(now - HOUR)
    // Hundreds of blocks an hour points to a bad rule or a spoofed log more often than to hundreds of attackers.
    if (Number(recent!.n) >= this.#autoLimit)
      return this.#refuse(request, now, 'hourly automatic block limit reached')
    return this.#create(request, 'automatic', now)
  }

  manual(request: BlockRequest, now: number): BlockResult {
    return this.#create(request, 'manual', now)
  }

  #create(request: BlockRequest, origin: 'automatic' | 'manual', now: number): BlockResult {
    const ip = normalizeIp(request.ip)
    if (!ip) return { ok: false, reason: 'not a valid IP address' }
    if (this.#isProtected(ip))
      return this.#refuse(request, now, 'address is on the never-block list')

    const expiresAt = now + request.ttl
    const active = this.#db
      .prepare(
        'SELECT id FROM blocks WHERE ip = ? AND mode = ? AND releasedAt IS NULL AND expiresAt > ?',
      )
      .get(ip, this.#mode, now)
    if (active) {
      this.#db
        .prepare('UPDATE blocks SET expiresAt = MAX(expiresAt, ?) WHERE id = ?')
        .run(expiresAt, active.id!)
      return { ok: true, id: Number(active.id), created: false }
    }
    const id = Number(
      this.#db
        .prepare(
          `INSERT INTO blocks
      (ip, reason, origin, mode, alertId, createdBy, createdAt, expiresAt) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          ip,
          request.reason,
          origin,
          this.#mode,
          request.alertId ?? null,
          request.actor,
          now,
          expiresAt,
        ).lastInsertRowid,
    )
    audit(this.#db, now, request.actor, 'block.created', ip, `${request.reason} (${this.#mode})`)
    return { ok: true, id, created: true }
  }

  #refuse(request: BlockRequest, now: number, reason: string): BlockResult {
    audit(this.#db, now, request.actor, 'block.refused', request.ip, reason)
    return { ok: false, reason }
  }

  release(id: number, actor: string, now: number): boolean {
    const row = this.#db
      .prepare(
        `UPDATE blocks SET releasedAt = ?, releasedBy = ?
      WHERE id = ? AND releasedAt IS NULL AND expiresAt > ? RETURNING ip`,
      )
      .get(now, actor, id, now)
    if (row) audit(this.#db, now, actor, 'block.released', String(row.ip))
    return row !== undefined
  }

  /** Undo what an alert caused once an analyst rules it a false positive. */
  releaseForAlert(alertId: number, actor: string, now: number): void {
    const rows = this.#db
      .prepare('SELECT id FROM blocks WHERE alertId = ? AND releasedAt IS NULL AND expiresAt > ?')
      .all(alertId, now)
    for (const row of rows) this.release(Number(row.id), actor, now)
  }

  isBlocked(value: string, now: number): boolean {
    const ip = normalizeIp(value)
    return (
      ip !== null &&
      this.#db
        .prepare(
          `SELECT 1 FROM blocks
      WHERE ip = ? AND mode = 'enforce' AND releasedAt IS NULL AND expiresAt > ?`,
        )
        .get(ip, now) !== undefined
    )
  }

  feed(now: number): string[] {
    return this.#db
      .prepare(
        `SELECT DISTINCT ip FROM blocks
      WHERE mode = 'enforce' AND releasedAt IS NULL AND expiresAt > ? ORDER BY ip`,
      )
      .all(now)
      .map((row) => String(row.ip))
  }
}
