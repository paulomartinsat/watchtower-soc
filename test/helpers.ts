import { join } from 'node:path'
import type { Config } from '../src/config.ts'
import { openDb } from '../src/db.ts'
import { loadRules } from '../src/detection/rule.ts'
import { Pipeline } from '../src/pipeline.ts'
import { Blocks } from '../src/response/blocks.ts'

export const NOW = Date.UTC(2026, 5, 15, 12)
export const ATTACKER = '203.0.113.7'

export const config: Config = {
  PORT: 0,
  HOST: '127.0.0.1',
  DATABASE_PATH: ':memory:',
  RESPONSE_MODE: 'enforce',
  NEVER_BLOCK: ['192.0.2.0/24'],
  MAX_AUTO_BLOCKS_PER_HOUR: 3,
  INGEST_TOKEN: 'ingest-token-test',
  FEED_TOKEN: 'feed-token-test',
  COOKIE_SECURE: false,
}

export function setup(overrides: Partial<Config> = {}) {
  const settings = { ...config, ...overrides }
  const db = openDb(':memory:')
  const rules = loadRules(join(import.meta.dirname, '../rules'))
  const blocks = new Blocks(db, settings)
  const pipeline = new Pipeline(db, rules, blocks)
  const alerts = () => db.prepare('SELECT * FROM alerts ORDER BY id').all()
  return { db, rules, blocks, pipeline, alerts, config: settings }
}
