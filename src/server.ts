import { randomBytes } from 'node:crypto'
import { join } from 'node:path'
import { buildApp } from './app.ts'
import { createUser } from './auth.ts'
import { loadConfig } from './config.ts'
import { openDb } from './db.ts'
import { loadRules } from './detection/rule.ts'
import { Pipeline } from './pipeline.ts'
import { Blocks } from './response/blocks.ts'

const config = loadConfig()
const db = openDb(config.DATABASE_PATH)
const rules = loadRules(join(import.meta.dirname, '../rules'))
const blocks = new Blocks(db, config)
const pipeline = new Pipeline(db, rules, blocks)
pipeline.setMaxListeners(200)

const hasUsers = db.prepare('SELECT 1 FROM users').get()
if (!hasUsers) {
  const password = config.ADMIN_PASSWORD ?? randomBytes(18).toString('base64url')
  await createUser(db, 'admin', password, 'admin')
  if (config.ADMIN_PASSWORD) {
    console.log('Created user "admin" with ADMIN_PASSWORD.')
  } else {
    console.log(`Created user "admin" with password: ${password}`)
    console.log('This is shown only once.')
  }
}

const app = await buildApp({ db, config, rules, pipeline, blocks }, true)
await app.listen({ port: config.PORT, host: config.HOST })
console.log(`Watchtower running on http://localhost:${config.PORT} (${config.RESPONSE_MODE} mode)`)

async function shutdown() {
  app.server.closeAllConnections()
  await app.close()
  db.close()
}

process.once('SIGINT', shutdown)
process.once('SIGTERM', shutdown)
