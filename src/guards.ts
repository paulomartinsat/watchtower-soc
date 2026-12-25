import type { FastifyReply, FastifyRequest } from 'fastify'
import { bearerMatches, sessionUser, type User } from './auth.ts'
import type { Db } from './db.ts'
import type { Role } from './types.ts'

declare module 'fastify' {
  interface FastifyRequest {
    user: User
  }
}

export const SESSION_COOKIE = 'watchtower_session'

const ROLES: Role[] = ['viewer', 'analyst', 'admin']

export function requireRole(db: Db, role: Role) {
  return async (request: FastifyRequest, reply: FastifyReply) => {
    const user = sessionUser(db, request.cookies[SESSION_COOKIE], Date.now())
    if (!user) {
      return reply.code(401).send({ error: 'Sign in required' })
    }
    if (ROLES.indexOf(user.role) < ROLES.indexOf(role)) {
      return reply.code(403).send({ error: `Requires the ${role} role` })
    }
    request.user = user
  }
}

export function requireToken(token: string) {
  return async (request: FastifyRequest, reply: FastifyReply) => {
    if (!bearerMatches(request.headers.authorization, token)) {
      return reply.code(401).send({ error: 'Invalid token' })
    }
  }
}
