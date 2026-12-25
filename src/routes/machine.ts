import type { FastifyInstance } from 'fastify'
import { z } from 'zod'
import { requireToken } from '../guards.ts'
import { MAX_LINE_LENGTH } from '../limits.ts'
import type { Services } from '../services.ts'

const ingestBody = z.object({
  source: z.enum(['sshd', 'nginx']),
  host: z.string().min(1).max(255),
  lines: z.array(z.string().max(MAX_LINE_LENGTH)).min(1).max(1000),
})

export function machineRoutes(app: FastifyInstance, { config, pipeline, blocks }: Services) {
  const ingestToken = { preHandler: requireToken(config.INGEST_TOKEN) }
  const feedToken = { preHandler: requireToken(config.FEED_TOKEN) }

  app.get('/healthz', async () => ({ status: 'ok' }))

  app.post('/api/ingest', ingestToken, async (request) => {
    const { source, host, lines } = ingestBody.parse(request.body)
    return pipeline.ingest(source, host, lines)
  })

  app.get('/enforce/check', feedToken, async (request, reply) => {
    const ip = String(request.headers['x-client-ip'])
    const status = blocks.isBlocked(ip, Date.now()) ? 403 : 204
    return reply.code(status).send()
  })

  app.get('/feed/blocklist.txt', feedToken, async (request, reply) => {
    const lines = blocks.feed(Date.now()).map((ip) => `${ip}\n`)
    return reply.type('text/plain').send(lines.join(''))
  })
}
