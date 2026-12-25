import { randomBytes } from 'node:crypto'
import { z } from 'zod'

const list = z.string().transform((text) =>
  text
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean),
)
const secret = z.string().min(12, 'must have at least 12 characters')

const schema = z.object({
  PORT: z.coerce.number().int().default(4000),
  HOST: z.string().default('127.0.0.1'),
  DATABASE_PATH: z.string().default('data/watchtower.db'),
  /** monitor: record what would be blocked. enforce: publish blocks to nginx and firewalls. */
  RESPONSE_MODE: z.enum(['monitor', 'enforce']).default('monitor'),
  /** Addresses that must never be blocked: office, VPN, load balancers, uptime checks. */
  NEVER_BLOCK: list.default([]),
  MAX_AUTO_BLOCKS_PER_HOUR: z.coerce.number().int().positive().default(50),
  INGEST_TOKEN: secret,
  FEED_TOKEN: secret,
  ADMIN_PASSWORD: secret.optional(),
  COOKIE_SECURE: z.stringbool().default(false),
  GRC_URL: z.url({ protocol: /^https?$/ }).optional(),
  GRC_TOKEN: z.string().optional(),
})

export type Config = z.output<typeof schema>

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const result = schema.safeParse(env)
  if (!result.success) throw new Error(`Invalid configuration\n${z.prettifyError(result.error)}`)
  return result.data
}

export const randomSecret = (): string => randomBytes(18).toString('base64url')
