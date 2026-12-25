import { createHash, randomBytes, scrypt, timingSafeEqual } from 'node:crypto'
import type { Db } from './db.ts'
import type { Role } from './types.ts'

const SCRYPT_OPTIONS = { N: 65536, r: 8, p: 1, maxmem: 128 * 1024 * 1024 }
const DUMMY_HASH = `${'0'.repeat(32)}:${'0'.repeat(64)}`

export const SESSION_TTL = 8 * 60 * 60 * 1000

export interface User {
  id: number
  username: string
  role: Role
}

export async function createUser(db: Db, username: string, password: string, role: Role) {
  const passwordHash = await hashPassword(password)
  db.prepare('INSERT INTO users (username, passwordHash, role) VALUES (?, ?, ?)').run(
    username,
    passwordHash,
    role,
  )
}

export async function login(db: Db, username: string, password: string, now: number) {
  const user = db.prepare('SELECT id, passwordHash FROM users WHERE username = ?').get(username)

  // Hash even when the user doesn't exist, so response time doesn't reveal valid usernames.
  const storedHash = user ? String(user.passwordHash) : DUMMY_HASH
  const valid = await verifyPassword(password, storedHash)
  if (!user || !valid) return null

  const token = randomBytes(32).toString('base64url')
  db.prepare('DELETE FROM sessions WHERE expiresAt <= ?').run(now)
  db.prepare('INSERT INTO sessions (tokenHash, userId, expiresAt) VALUES (?, ?, ?)').run(
    sha256(token),
    user.id,
    now + SESSION_TTL,
  )
  return token
}

export function logout(db: Db, token: string) {
  db.prepare('DELETE FROM sessions WHERE tokenHash = ?').run(sha256(token))
}

export function sessionUser(db: Db, token: string | undefined, now: number): User | undefined {
  if (!token) return undefined
  return db
    .prepare(
      `SELECT users.id, username, role FROM sessions
       JOIN users ON users.id = sessions.userId
       WHERE tokenHash = ? AND expiresAt > ?`,
    )
    .get(sha256(token), now) as User | undefined
}

export function bearerMatches(header: string | undefined, token: string): boolean {
  const given = Buffer.from(sha256(header ?? ''))
  const expected = Buffer.from(sha256(`Bearer ${token}`))
  return timingSafeEqual(given, expected)
}

async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(16)
  const key = await deriveKey(password, salt)
  return `${salt.toString('hex')}:${key.toString('hex')}`
}

async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const [salt, hash] = stored.split(':')
  const key = await deriveKey(password, Buffer.from(salt, 'hex'))
  return timingSafeEqual(key, Buffer.from(hash, 'hex'))
}

function deriveKey(password: string, salt: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(password, salt, 32, SCRYPT_OPTIONS, (error, key) => {
      if (error) reject(error)
      else resolve(key)
    })
  })
}

function sha256(value: string): string {
  return createHash('sha256').update(value).digest('hex')
}
