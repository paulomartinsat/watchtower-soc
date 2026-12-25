import { EventEmitter } from 'node:events'
import { transaction, type Db } from './db.ts'
import { detect } from './detection/engine.ts'
import type { Rule } from './detection/rule.ts'
import { parseLine } from './parsers/index.ts'
import type { Blocks } from './response/blocks.ts'
import type { NormalizedEvent, Source } from './types.ts'

export interface IngestResult {
  accepted: number
  /** Lines that no parser understood. Worth watching: a format change shows up here first. */
  ignored: number
  alerts: number
}

/** Collect, normalise, detect, respond. */
export class Pipeline extends EventEmitter<{ change: [] }> {
  readonly #db: Db
  readonly #rules: Rule[]
  readonly #blocks: Blocks

  constructor(db: Db, rules: Rule[], blocks: Blocks) {
    super()
    this.#db = db
    this.#rules = rules
    this.#blocks = blocks
  }

  ingest(source: Source, host: string, lines: string[], now = Date.now()): IngestResult {
    const result = transaction(this.#db, () => {
      const totals: IngestResult = { accepted: 0, ignored: 0, alerts: 0 }
      for (const line of lines) {
        const event = parseLine(source, line, host, now)
        if (!event) {
          totals.ignored++
          continue
        }
        totals.accepted++
        for (const detection of detect(
          this.#db,
          this.#rules,
          { ...event, id: this.#store(event) },
          now,
        )) {
          if (detection.isNew) totals.alerts++
          if (!detection.rule.response) continue
          this.#blocks.automatic(
            {
              ip: event.srcIp,
              reason: detection.rule.title,
              ttl: detection.rule.response.blockFor,
              actor: 'system',
              alertId: detection.alertId,
            },
            event.ts,
            now,
            !detection.isNew,
          )
        }
      }
      return totals
    })
    if (result.accepted) this.emit('change')
    return result
  }

  #store(event: NormalizedEvent): number {
    return Number(
      this.#db
        .prepare(
          `INSERT INTO events
      (ts, source, host, action, outcome, srcIp, user, method, path, status, userAgent, raw)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          event.ts,
          event.source,
          event.host,
          event.action,
          event.outcome,
          event.srcIp,
          event.user,
          event.method,
          event.path,
          event.status,
          event.userAgent,
          event.raw,
        ).lastInsertRowid,
    )
  }
}
