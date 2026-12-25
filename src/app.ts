import cookie from '@fastify/cookie'
import helmet from '@fastify/helmet'
import rateLimit from '@fastify/rate-limit'
import staticFiles from '@fastify/static'
import Fastify, { type FastifyError } from 'fastify'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { ZodError, prettifyError } from 'zod'
import { alertRoutes } from './routes/alerts.ts'
import { blockRoutes } from './routes/blocks.ts'
import { consoleRoutes } from './routes/console.ts'
import { machineRoutes } from './routes/machine.ts'
import { sessionRoutes } from './routes/session.ts'
import type { Services } from './services.ts'

const WEB_ROOT = join(import.meta.dirname, '../web/dist')

const contentSecurityPolicy = {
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
}

export async function buildApp(services: Services, logger = false) {
  const app = Fastify({ logger, bodyLimit: 4 * 1024 * 1024 })

  await app.register(cookie)
  await app.register(rateLimit, { global: false })
  await app.register(helmet, { contentSecurityPolicy })
  app.decorateRequest('user')

  app.setErrorHandler((error: FastifyError, request, reply) => {
    if (error instanceof ZodError) {
      return reply.code(400).send({ error: prettifyError(error) })
    }
    const status = error.statusCode ?? 500
    if (status >= 500) {
      request.log.error(error)
      return reply.code(status).send({ error: 'Internal error' })
    }
    return reply.code(status).send({ error: error.message })
  })

  machineRoutes(app, services)
  sessionRoutes(app, services)
  alertRoutes(app, services)
  blockRoutes(app, services)
  consoleRoutes(app, services)

  if (existsSync(WEB_ROOT)) {
    await app.register(staticFiles, { root: WEB_ROOT })
  }
  return app
}
