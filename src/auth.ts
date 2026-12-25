import { createHash, randomBytes, scrypt, timingSafeEqual } from 'node:crypto'
import { promisify } from 'node:util'
import type { Db } from './db.ts'
import type { Role } from './types.ts'

const derive = promisify<
  string,
  Buffer,
  number,
  { N: number; r: number; p: number; maxmem: number },
  Buffer
>(scrypt)
const COST = { N: 2 ** 16, r: 8, p: 1, maxmem: 128 * 1024 * 1024 }
export const SESSION_TTL = 8 * 3_600_000

export interface User {
  id: number
  username: string
  role: Role
}

export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(16)
  return `${salt.toString('hex')}:${(await derive(password, salt, 32, COST)).toString('hex')}`
}

async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const [salt = '', hash = ''] = stored.split(':')
  return timingSafeEqual(
    await derive(password, Buffer.from(salt, 'hex'), 32, COST),
    Buffer.from(hash, 'hex'),
  )
}

const DUMMY_HASH = `${'0'.repeat(32)}:${'0'.repeat(64)}`
const sha256 = (value: string): string => createHash('sha256').update(value).digest('hex')

export async function createUser(
  db: Db,
  username: string,
  password: string,
  role: Role,
): Promise<void> {
  db.prepare('INSERT INTO users (username, passwordHash, role) VALUES (?, ?, ?)').run(
    username,
    await hashPassword(password),
    role,
  )
}

/** Returns a session token, or null. Unknown users cost the same time as wrong passwords. */
export async function login(
  db: Db,
  username: string,
  password: string,
  now: number,
): Promise<string | null> {
  const row = db.prepare('SELECT id, passwordHash FROM users WHERE username = ?').get(username)
  const valid = await verifyPassword(password, row ? String(row.passwordHash) : DUMMY_HASH)
  if (!row || !valid) return null
  const token = randomBytes(32).toString('base64url')
  db.prepare('DELETE FROM sessions WHERE expiresAt <= ?').run(now)
  // Only the hash is stored, so a leaked database does not hand out live sessions.
  db.prepare('INSERT INTO sessions VALUES (?, ?, ?)').run(sha256(token), row.id!, now + SESSION_TTL)
  return token
}

export function sessionUser(db: Db, token: string | undefined, now: number): User | null {
  if (!token) return null
  const row = db
    .prepare(
      `SELECT users.id, username, role FROM sessions JOIN users ON users.id = userId
    WHERE tokenHash = ? AND expiresAt > ?`,
    )
    .get(sha256(token), now)
  return row ? { id: Number(row.id), username: String(row.username), role: row.role as Role } : null
}

export function logout(db: Db, token: string): void {
  db.prepare('DELETE FROM sessions WHERE tokenHash = ?').run(sha256(token))
}

export function bearerMatches(header: string | undefined, expected: string): boolean {
  const given = createHash('sha256')
    .update(header ?? '')
    .digest()
  return timingSafeEqual(given, createHash('sha256').update(`Bearer ${expected}`).digest())
}
