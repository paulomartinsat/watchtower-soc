import cookie from '@fastify/cookie'
import helmet from '@fastify/helmet'
import rateLimit from '@fastify/rate-limit'
import staticFiles from '@fastify/static'
import Fastify, { type FastifyReply, type FastifyRequest } from 'fastify'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { z } from 'zod'
import { addNote, alertDetail, close, findAlert, investigate, listAlerts } from './alerts.ts'
import { bearerMatches, login, logout, SESSION_TTL, sessionUser, type User } from './auth.ts'
import type { Config } from './config.ts'
import { audit, type Db } from './db.ts'
import type { Rule } from './detection/rule.ts'
import { escalate } from './grc.ts'
import { overview } from './overview.ts'
import type { Pipeline } from './pipeline.ts'
import type { Blocks } from './response/blocks.ts'
import type { Role } from './types.ts'

const COOKIE = 'watchtower_session'
const RANK: Record<Role, number> = { viewer: 0, analyst: 1, admin: 2 }

const idParams = z.object({ id: z.coerce.number().int().positive() })
const ingestBody = z.object({
  source: z.enum(['sshd', 'nginx']),
  host: z.string().min(1).max(255),
  lines: z.array(z.string().max(8192)).min(1).max(1000),
})

export interface Services {
  db: Db
  config: Config
  rules: Rule[]
  pipeline: Pipeline
  blocks: Blocks
}

export async function buildApp(
  { db, config, rules, pipeline, blocks }: Services,
  options: { logger?: boolean } = {},
) {
  const app = Fastify({ logger: options.logger ?? false, bodyLimit: 4 * 1024 * 1024 })
  await app.register(cookie)
  await app.register(rateLimit, { global: false })
  await app.register(helmet, {
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        defaultSrc: ["'none'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'"],
        imgSrc: ["'self'", 'data:'],
        connectSrc: ["'self'"],
        baseUri: ["'none'"],
        formAction: ["'self'"],
        frameAncestors: ["'none'"],
      },
    },
  })

  app.setErrorHandler((error: Error & { statusCode?: number }, request, reply) => {
    if (error instanceof z.ZodError) return reply.code(400).send({ error: z.prettifyError(error) })
    const status = error.statusCode ?? 500
    if (status >= 500) request.log.error(error)
    return reply.code(status).send({ error: status >= 500 ? 'Internal error' : error.message })
  })

  const users = new WeakMap<FastifyRequest, User>()
  const currentUser = (request: FastifyRequest): User => users.get(request)!
  const requireRole = (role: Role) => async (request: FastifyRequest, reply: FastifyReply) => {
    const user = sessionUser(db, request.cookies[COOKIE], Date.now())
    if (!user) return reply.code(401).send({ error: 'Sign in required' })
    if (RANK[user.role] < RANK[role])
      return reply.code(403).send({ error: `Requires the ${role} role` })
    users.set(request, user)
  }
  const requireToken = (token: string) => async (request: FastifyRequest, reply: FastifyReply) => {
    if (!bearerMatches(request.headers.authorization, token))
      return reply.code(401).send({ error: 'Invalid token' })
  }
  const viewer = { preHandler: requireRole('viewer') }
  const analyst = { preHandler: requireRole('analyst') }
  const admin = { preHandler: requireRole('admin') }
  const feed = { preHandler: requireToken(config.FEED_TOKEN) }

  // ---- Machine endpoints: bearer tokens, one per purpose ----

  app.get('/healthz', async () => ({ status: 'ok' }))

  app.post('/api/ingest', { preHandler: requireToken(config.INGEST_TOKEN) }, async (request) => {
    const { source, host, lines } = ingestBody.parse(request.body)
    return pipeline.ingest(source, host, lines)
  })

  /** Called by nginx auth_request before each request reaches the protected site. */
  app.get('/enforce/check', feed, async (request, reply) => {
    const ip = request.headers['x-client-ip']
    return reply.code(typeof ip === 'string' && blocks.isBlocked(ip, Date.now()) ? 403 : 204).send()
  })

  /** Plain list, one address per line: the format firewalls accept as an external blocklist. */
  app.get('/feed/blocklist.txt', feed, async (_request, reply) =>
    reply.type('text/plain').send(
      blocks
        .feed(Date.now())
        .map((ip) => `${ip}\n`)
        .join(''),
    ),
  )

  // ---- Session ----

  app.post(
    '/api/login',
    { config: { rateLimit: { max: 10, timeWindow: '1 minute' } } },
    async (request, reply) => {
      const { username, password } = z
        .object({ username: z.string().max(100), password: z.string().max(200) })
        .parse(request.body)
      const now = Date.now()
      const token = await login(db, username, password, now)
      audit(db, now, username, token ? 'session.login' : 'session.login_failed', request.ip)
      if (!token) return reply.code(401).send({ error: 'Wrong username or password' })
      reply.setCookie(COOKIE, token, {
        path: '/',
        httpOnly: true,
        sameSite: 'strict',
        secure: config.COOKIE_SECURE,
        maxAge: SESSION_TTL / 1000,
      })
      return { ok: true }
    },
  )
  app.post('/api/logout', viewer, async (request, reply) => {
    logout(db, request.cookies[COOKIE]!)
    return reply.clearCookie(COOKIE, { path: '/' }).code(204).send()
  })
  app.get('/api/me', viewer, async (request) => {
    const { username, role } = currentUser(request)
    return {
      username,
      role,
      mode: config.RESPONSE_MODE,
      grcEnabled: Boolean(config.GRC_URL && config.GRC_TOKEN),
    }
  })

  // ---- Analyst console ----

  app.get('/api/overview', viewer, async (request) => {
    const { hours } = z
      .object({ hours: z.coerce.number().int().min(1).max(168).default(24) })
      .parse(request.query)
    return overview(db, hours, Date.now())
  })

  app.get('/api/alerts', viewer, async (request) =>
    listAlerts(
      db,
      z
        .object({
          status: z.enum(['open', 'new', 'investigating', 'closed', 'all']).optional(),
          severity: z.enum(['low', 'medium', 'high', 'critical']).optional(),
        })
        .parse(request.query),
    ),
  )

  app.get('/api/alerts/:id', viewer, async (request, reply) => {
    const detail = alertDetail(db, idParams.parse(request.params).id)
    if (!detail) return reply.code(404).send({ error: 'Alert not found' })
    return { ...detail, rule: rules.find((rule) => rule.id === detail.ruleId) ?? null }
  })

  app.post('/api/alerts/:id/investigate', analyst, async (request, reply) => {
    const { id } = idParams.parse(request.params)
    if (!investigate(db, id, currentUser(request).username, Date.now()))
      return reply.code(409).send({ error: 'Alert is closed or missing' })
    pipeline.emit('change')
    return { ok: true }
  })

  app.post('/api/alerts/:id/close', analyst, async (request, reply) => {
    const { id } = idParams.parse(request.params)
    const { verdict } = z
      .object({ verdict: z.enum(['true_positive', 'false_positive', 'benign']) })
      .parse(request.body)
    if (!close(db, blocks, id, verdict, currentUser(request).username, Date.now()))
      return reply.code(409).send({ error: 'Alert is closed or missing' })
    pipeline.emit('change')
    return { ok: true }
  })

  app.post('/api/alerts/:id/notes', analyst, async (request, reply) => {
    const { id } = idParams.parse(request.params)
    const { body } = z.object({ body: z.string().trim().min(1).max(4000) }).parse(request.body)
    if (!findAlert(db, id)) return reply.code(404).send({ error: 'Alert not found' })
    addNote(db, id, body, currentUser(request).username, Date.now())
    return reply.code(201).send({ ok: true })
  })

  app.post('/api/alerts/:id/escalate', analyst, async (request, reply) => {
    const alert = findAlert(db, idParams.parse(request.params).id)
    if (!alert) return reply.code(404).send({ error: 'Alert not found' })
    if (alert.grcReference) return { reference: alert.grcReference }
    if (!config.GRC_URL || !config.GRC_TOKEN)
      return reply.code(409).send({ error: 'GRC integration is not configured' })
    let reference: string
    try {
      reference = await escalate(
        config.GRC_URL,
        config.GRC_TOKEN,
        alert,
        rules.find((rule) => rule.id === alert.ruleId),
      )
    } catch (error) {
      request.log.warn(error)
      return reply
        .code(502)
        .send({ error: 'The GRC platform did not accept the finding. Try again.' })
    }
    db.prepare('UPDATE alerts SET grcReference = ? WHERE id = ?').run(reference, alert.id)
    audit(
      db,
      Date.now(),
      currentUser(request).username,
      'alert.escalated',
      `alert:${alert.id}`,
      reference,
    )
    return { reference }
  })

  app.get('/api/blocks', viewer, async () =>
    db.prepare('SELECT * FROM blocks ORDER BY id DESC LIMIT 200').all(),
  )

  app.post('/api/blocks', analyst, async (request, reply) => {
    const body = z
      .object({
        ip: z.string().max(45),
        reason: z.string().trim().min(3).max(300),
        hours: z.number().positive().max(720),
        alertId: z.number().int().positive().optional(),
      })
      .parse(request.body)
    if (body.alertId && !findAlert(db, body.alertId))
      return reply.code(404).send({ error: 'Alert not found' })
    const result = blocks.manual(
      {
        ip: body.ip,
        reason: body.reason,
        ttl: body.hours * 3_600_000,
        actor: currentUser(request).username,
        alertId: body.alertId,
      },
      Date.now(),
    )
    if (!result.ok) return reply.code(422).send({ error: `Not blocked: ${result.reason}` })
    pipeline.emit('change')
    return reply.code(201).send({ id: result.id })
  })

  app.delete('/api/blocks/:id', analyst, async (request, reply) => {
    if (
      !blocks.release(idParams.parse(request.params).id, currentUser(request).username, Date.now())
    )
      return reply.code(404).send({ error: 'No active block' })
    pipeline.emit('change')
    return reply.code(204).send()
  })

  app.get('/api/events', viewer, async (request) => {
    const { q, source } = z
      .object({ q: z.string().max(200).default(''), source: z.enum(['sshd', 'nginx']).optional() })
      .parse(request.query)
    return db
      .prepare(
        `SELECT id, ts, source, host, outcome, srcIp, raw FROM events
      WHERE (:source IS NULL OR source = :source) AND instr(lower(raw), lower(:q)) > 0
      ORDER BY ts DESC LIMIT 200`,
      )
      .all({ q, source: source ?? null })
  })

  app.get('/api/rules', viewer, async () => rules)
  app.get('/api/audit', admin, async () =>
    db.prepare('SELECT * FROM audit_log ORDER BY id DESC LIMIT 200').all(),
  )

  /** Server-sent events. The stream carries no data, only "something changed": clients refetch with their own permissions. */
  app.get('/api/stream', viewer, (request, reply) => {
    reply.hijack()
    reply.raw.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store' })
    let pending: NodeJS.Timeout | undefined
    const onChange = () => {
      pending ??= setTimeout(() => {
        pending = undefined
        if (!sessionUser(db, request.cookies[COOKIE], Date.now())) return reply.raw.end()
        reply.raw.write('data: change\n\n')
      }, 500)
    }
    const heartbeat = setInterval(() => reply.raw.write(': ping\n\n'), 25_000)
    pipeline.on('change', onChange)
    reply.raw.write(': connected\n\n')
    reply.raw.on('close', () => {
      pipeline.off('change', onChange)
      clearInterval(heartbeat)
      clearTimeout(pending)
    })
  })

  const webRoot = join(import.meta.dirname, '../web/dist')
  if (existsSync(webRoot)) await app.register(staticFiles, { root: webRoot })
  return app
}
