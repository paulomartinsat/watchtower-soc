import { EventEmitter } from 'node:events'
import { transaction, type Db } from './db.ts'
import { detect } from './detection/engine.ts'
import type { Rule } from './detection/rule.ts'
import { parseLine } from './parsers/index.ts'
import type { Blocks } from './response/blocks.ts'
import type { NormalizedEvent, Source, StoredEvent } from './types.ts'

export class Pipeline extends EventEmitter {
  private db: Db
  private rules: Rule[]
  private blocks: Blocks

  constructor(db: Db, rules: Rule[], blocks: Blocks) {
    super()
    this.db = db
    this.rules = rules
    this.blocks = blocks
  }

  ingest(source: Source, host: string, lines: string[], now = Date.now()) {
    const result = { accepted: 0, ignored: 0, alerts: 0 }

    transaction(this.db, () => {
      for (const line of lines) {
        const event = parseLine(source, line, host, now)
        if (!event) {
          result.ignored++
          continue
        }
        result.accepted++
        result.alerts += this.process(event, now)
      }
    })

    if (result.accepted > 0) this.emit('change')
    return result
  }

  private process(event: NormalizedEvent, now: number): number {
    const stored = this.save(event)
    let newAlerts = 0

    for (const { alertId, rule, isNew } of detect(this.db, this.rules, stored, now)) {
      if (isNew) newAlerts++
      if (!rule.response) continue

      const request = {
        ip: event.srcIp,
        reason: rule.title,
        ttl: rule.response.blockFor,
        actor: 'system',
        alertId,
      }
      this.blocks.automatic(request, event.ts, now, !isNew)
    }
    return newAlerts
  }

  private save(event: NormalizedEvent): StoredEvent {
    const result = this.db
      .prepare(
        `INSERT INTO events
         (ts, source, host, action, outcome, srcIp, user, method, path, status, userAgent, raw)
         VALUES
         (:ts, :source, :host, :action, :outcome, :srcIp, :user, :method, :path, :status, :userAgent, :raw)`,
      )
      .run({ ...event })
    return { ...event, id: Number(result.lastInsertRowid) }
  }
}
