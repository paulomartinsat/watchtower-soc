import type { FastifyInstance } from 'fastify'
import { z } from 'zod'
import { addNote, alertDetail, close, findAlert, investigate, listAlerts } from '../alerts.ts'
import { audit } from '../db.ts'
import { escalate } from '../grc.ts'
import { requireRole } from '../guards.ts'
import type { Services } from '../services.ts'

const idParams = z.object({ id: z.coerce.number().int().positive() })
const listQuery = z.object({
  status: z.enum(['open', 'new', 'investigating', 'closed', 'all']).optional(),
  severity: z.enum(['low', 'medium', 'high', 'critical']).optional(),
})
const closeBody = z.object({ verdict: z.enum(['true_positive', 'false_positive', 'benign']) })
const noteBody = z.object({ body: z.string().trim().min(1).max(4000) })

export function alertRoutes(
  app: FastifyInstance,
  { db, config, rules, pipeline, blocks }: Services,
) {
  const viewer = { preHandler: requireRole(db, 'viewer') }
  const analyst = { preHandler: requireRole(db, 'analyst') }

  app.get('/api/alerts', viewer, async (request) => {
    const { status, severity } = listQuery.parse(request.query)
    return listAlerts(db, status, severity)
  })

  app.get('/api/alerts/:id', viewer, async (request, reply) => {
    const { id } = idParams.parse(request.params)
    const alert = alertDetail(db, id)
    if (!alert) return reply.code(404).send({ error: 'Alert not found' })

    const rule = rules.find((rule) => rule.id === alert.ruleId)
    return { ...alert, rule: rule ?? null }
  })

  app.post('/api/alerts/:id/investigate', analyst, async (request, reply) => {
    const { id } = idParams.parse(request.params)
    if (!investigate(db, id, request.user.username, Date.now())) {
      return reply.code(409).send({ error: 'Alert is closed or missing' })
    }
    pipeline.emit('change')
    return { ok: true }
  })

  app.post('/api/alerts/:id/close', analyst, async (request, reply) => {
    const { id } = idParams.parse(request.params)
    const { verdict } = closeBody.parse(request.body)
    if (!close(db, blocks, id, verdict, request.user.username, Date.now())) {
      return reply.code(409).send({ error: 'Alert is closed or missing' })
    }
    pipeline.emit('change')
    return { ok: true }
  })

  app.post('/api/alerts/:id/notes', analyst, async (request, reply) => {
    const { id } = idParams.parse(request.params)
    const { body } = noteBody.parse(request.body)
    if (!findAlert(db, id)) return reply.code(404).send({ error: 'Alert not found' })

    addNote(db, id, body, request.user.username, Date.now())
    return reply.code(201).send({ ok: true })
  })

  app.post('/api/alerts/:id/escalate', analyst, async (request, reply) => {
    const { id } = idParams.parse(request.params)
    const alert = findAlert(db, id)
    if (!alert) return reply.code(404).send({ error: 'Alert not found' })
    if (alert.grcReference) return { reference: alert.grcReference }
    if (!config.GRC_URL || !config.GRC_TOKEN) {
      return reply.code(409).send({ error: 'GRC integration is not configured' })
    }

    const rule = rules.find((rule) => rule.id === alert.ruleId)
    try {
      const reference = await escalate(config.GRC_URL, config.GRC_TOKEN, alert, rule)
      db.prepare('UPDATE alerts SET grcReference = ? WHERE id = ?').run(reference, id)
      audit(db, Date.now(), request.user.username, 'alert.escalated', `alert:${id}`, reference)
      return { reference }
    } catch (error) {
      request.log.warn(error)
      return reply.code(502).send({ error: 'The GRC platform did not accept the finding.' })
    }
  })
}
