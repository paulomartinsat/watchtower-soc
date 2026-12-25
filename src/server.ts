import { join } from 'node:path'
import { buildApp } from './app.ts'
import { createUser } from './auth.ts'
import { loadConfig, randomSecret } from './config.ts'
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

if (!db.prepare('SELECT 1 FROM users').get()) {
  const password = config.ADMIN_PASSWORD ?? randomSecret()
  await createUser(db, 'admin', password, 'admin')
  console.log(
    config.ADMIN_PASSWORD
      ? 'Created user "admin" with ADMIN_PASSWORD.'
      : `Created user "admin" with password: ${password}\nThis is shown only once.`,
  )
}

const app = await buildApp({ db, config, rules, pipeline, blocks }, { logger: true })
await app.listen({ port: config.PORT, host: config.HOST })
console.log(
  `Watchtower on http://localhost:${config.PORT} | ${rules.length} rules | response mode: ${config.RESPONSE_MODE}`,
)

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.once(signal, () => {
    app.server.closeAllConnections()
    void app.close().then(() => db.close())
  })
}
