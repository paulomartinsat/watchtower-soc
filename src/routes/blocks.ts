import type { FastifyInstance } from 'fastify'
import { z } from 'zod'
import { findAlert } from '../alerts.ts'
import { requireRole } from '../guards.ts'
import type { Services } from '../services.ts'

const HOUR = 60 * 60 * 1000

const idParams = z.object({ id: z.coerce.number().int().positive() })
const blockBody = z.object({
  ip: z.string().max(45),
  reason: z.string().trim().min(3).max(300),
  hours: z.number().positive().max(720),
  alertId: z.number().int().positive().optional(),
})

export function blockRoutes(app: FastifyInstance, { db, pipeline, blocks }: Services) {
  const viewer = { preHandler: requireRole(db, 'viewer') }
  const analyst = { preHandler: requireRole(db, 'analyst') }

  app.get('/api/blocks', viewer, async () => {
    return db.prepare('SELECT * FROM blocks ORDER BY id DESC LIMIT 200').all()
  })

  app.post('/api/blocks', analyst, async (request, reply) => {
    const { ip, reason, hours, alertId } = blockBody.parse(request.body)
    if (alertId && !findAlert(db, alertId)) {
      return reply.code(404).send({ error: 'Alert not found' })
    }

    const actor = request.user.username
    const result = blocks.manual({ ip, reason, ttl: hours * HOUR, actor, alertId }, Date.now())
    if (!result.ok) {
      return reply.code(422).send({ error: `Not blocked: ${result.reason}` })
    }
    pipeline.emit('change')
    return reply.code(201).send({ id: result.id })
  })

  app.delete('/api/blocks/:id', analyst, async (request, reply) => {
    const { id } = idParams.parse(request.params)
    if (!blocks.release(id, request.user.username, Date.now())) {
      return reply.code(404).send({ error: 'No active block' })
    }
    pipeline.emit('change')
    return reply.code(204).send()
  })
}
