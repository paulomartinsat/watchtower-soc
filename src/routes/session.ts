import type { FastifyInstance } from 'fastify'
import { z } from 'zod'
import { login, logout, SESSION_TTL } from '../auth.ts'
import { audit } from '../db.ts'
import { requireRole, SESSION_COOKIE } from '../guards.ts'
import type { Services } from '../services.ts'

const loginBody = z.object({
  username: z.string().max(100),
  password: z.string().max(200),
})
const loginOptions = { config: { rateLimit: { max: 10, timeWindow: '1 minute' } } }

export function sessionRoutes(app: FastifyInstance, { db, config }: Services) {
  const viewer = { preHandler: requireRole(db, 'viewer') }

  app.post('/api/login', loginOptions, async (request, reply) => {
    const { username, password } = loginBody.parse(request.body)
    const now = Date.now()
    const token = await login(db, username, password, now)

    if (!token) {
      audit(db, now, username, 'session.login_failed', request.ip)
      return reply.code(401).send({ error: 'Wrong username or password' })
    }

    audit(db, now, username, 'session.login', request.ip)
    reply.setCookie(SESSION_COOKIE, token, {
      path: '/',
      httpOnly: true,
      sameSite: 'strict',
      secure: config.COOKIE_SECURE,
      maxAge: SESSION_TTL / 1000,
    })
    return { ok: true }
  })

  app.post('/api/logout', viewer, async (request, reply) => {
    logout(db, request.cookies[SESSION_COOKIE]!)
    return reply.clearCookie(SESSION_COOKIE, { path: '/' }).code(204).send()
  })

  app.get('/api/me', viewer, async (request) => ({
    username: request.user.username,
    role: request.user.role,
    mode: config.RESPONSE_MODE,
    grcEnabled: Boolean(config.GRC_URL && config.GRC_TOKEN),
  }))
}
