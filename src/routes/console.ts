import type { FastifyInstance } from 'fastify'
import { z } from 'zod'
import { sessionUser } from '../auth.ts'
import { requireRole, SESSION_COOKIE } from '../guards.ts'
import { overview } from '../overview.ts'
import type { Services } from '../services.ts'

const overviewQuery = z.object({
  hours: z.coerce.number().int().min(1).max(168).default(24),
})
const eventsQuery = z.object({
  q: z.string().max(200).default(''),
  source: z.enum(['sshd', 'nginx']).optional(),
})

export function consoleRoutes(app: FastifyInstance, { db, rules, pipeline }: Services) {
  const viewer = { preHandler: requireRole(db, 'viewer') }
  const admin = { preHandler: requireRole(db, 'admin') }

  app.get('/api/overview', viewer, async (request) => {
    const { hours } = overviewQuery.parse(request.query)
    return overview(db, hours, Date.now())
  })

  app.get('/api/events', viewer, async (request) => {
    const { q, source } = eventsQuery.parse(request.query)
    return db
      .prepare(
        `SELECT id, ts, source, host, outcome, srcIp, raw FROM events
         WHERE (:source IS NULL OR source = :source) AND instr(lower(raw), lower(:q)) > 0
         ORDER BY ts DESC LIMIT 200`,
      )
      .all({ q, source: source ?? null })
  })

  app.get('/api/rules', viewer, async () => rules)

  app.get('/api/audit', admin, async () => {
    return db.prepare('SELECT * FROM audit_log ORDER BY id DESC LIMIT 200').all()
  })

  // Server-sent events. Only says that something changed; the browser then reloads its data.
  app.get('/api/stream', viewer, (request, reply) => {
    const stream = reply.raw
    let timer: NodeJS.Timeout | undefined

    function notify() {
      timer = undefined
      if (sessionUser(db, request.cookies[SESSION_COOKIE], Date.now())) {
        stream.write('data: change\n\n')
      } else {
        stream.end()
      }
    }

    function onChange() {
      if (!timer) timer = setTimeout(notify, 500)
    }

    reply.hijack()
    stream.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store' })
    stream.write(': connected\n\n')
    pipeline.on('change', onChange)
    const heartbeat = setInterval(() => stream.write(': ping\n\n'), 25_000)

    stream.on('close', () => {
      pipeline.off('change', onChange)
      clearInterval(heartbeat)
      clearTimeout(timer)
    })
  })
}
