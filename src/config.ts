import { z } from 'zod'

const secret = z.string().min(12, 'must have at least 12 characters')

const schema = z.object({
  PORT: z.coerce.number().int().default(4000),
  HOST: z.string().default('127.0.0.1'),
  DATABASE_PATH: z.string().default('data/watchtower.db'),
  RESPONSE_MODE: z.enum(['monitor', 'enforce']).default('monitor'),
  NEVER_BLOCK: z.string().default('').transform(splitList),
  MAX_AUTO_BLOCKS_PER_HOUR: z.coerce.number().int().positive().default(50),
  INGEST_TOKEN: secret,
  FEED_TOKEN: secret,
  ADMIN_PASSWORD: secret.optional(),
  COOKIE_SECURE: z.stringbool().default(false),
  GRC_URL: z.url({ protocol: /^https?$/ }).optional(),
  GRC_TOKEN: z.string().optional(),
})

export type Config = z.infer<typeof schema>

function splitList(text: string) {
  return text
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item !== '')
}

export function loadConfig(): Config {
  const result = schema.safeParse(process.env)
  if (!result.success) {
    throw new Error(`Invalid configuration\n${z.prettifyError(result.error)}`)
  }
  return result.data
}
