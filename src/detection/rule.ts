import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { parse } from 'yaml'
import { z } from 'zod'
import type { NormalizedEvent } from '../types.ts'

const UNITS = { s: 1_000, m: 60_000, h: 3_600_000 } as const
const duration = z
  .string()
  .regex(/^\d+[smh]$/)
  .transform((text) => Number(text.slice(0, -1)) * UNITS[text.slice(-1) as keyof typeof UNITS])

const regex = z.string().transform((source, ctx) => {
  try {
    return new RegExp(source, 'i')
  } catch {
    ctx.addIssue({ code: 'custom', message: `invalid regex: ${source}` })
    return z.NEVER
  }
})

const scalar = z.union([z.string(), z.number()])
const condition = z.union([
  scalar.transform((equals) => ({ equals })),
  z.strictObject({ in: z.array(scalar).min(1) }),
  z.strictObject({ regex }),
])
type Condition = z.output<typeof condition>

const FIELDS = [
  'source',
  'action',
  'outcome',
  'user',
  'method',
  'path',
  'status',
  'userAgent',
] as const
const match = z
  .partialRecord(z.enum(FIELDS), condition)
  .refine((fields) => Object.keys(fields).length > 0, 'match needs at least one field')
type Match = z.output<typeof match>

const ruleSchema = z.strictObject({
  id: z.string().regex(/^[a-z0-9-]+$/),
  title: z.string(),
  description: z.string(),
  severity: z.enum(['low', 'medium', 'high', 'critical']),
  mitre: z.strictObject({
    tactic: z.string(),
    technique: z.string().regex(/^T\d{4}(\.\d{3})?$/),
    name: z.string(),
  }),
  match,
  /** Fire once this many matches from one IP fall inside the window. */
  threshold: z
    .strictObject({
      count: z.number().int().positive(),
      window: duration,
      /** Count distinct values of this field instead of events. */
      distinct: z.enum(['user', 'path']).optional(),
    })
    .optional(),
  /** Fire when a match follows at least `count` earlier events of another kind. */
  precededBy: z
    .strictObject({ match, count: z.number().int().positive(), window: duration })
    .optional(),
  response: z.strictObject({ blockFor: duration }).optional(),
  falsePositives: z.array(z.string()).default([]),
  playbook: z.array(z.string()).min(1),
})

export type Rule = z.output<typeof ruleSchema>

export function parseRule(yaml: string): Rule {
  return ruleSchema.parse(parse(yaml))
}

/** Loading is strict: one broken rule stops start-up, because a silently skipped rule is a blind spot. */
export function loadRules(directory: string): Rule[] {
  const rules = readdirSync(directory)
    .filter((file) => file.endsWith('.yml'))
    .sort()
    .map((file) => {
      try {
        return parseRule(readFileSync(join(directory, file), 'utf8'))
      } catch (error) {
        throw new Error(`Rule ${file} is invalid: ${(error as Error).message}`)
      }
    })
  if (new Set(rules.map((rule) => rule.id)).size !== rules.length)
    throw new Error('Duplicate rule id')
  return rules
}

export function matches(fields: Match, event: NormalizedEvent): boolean {
  return Object.entries(fields).every(([field, test]) => {
    const value = event[field as keyof Match]
    return (
      value !== null &&
      check(test as Condition, field === 'path' ? decodePath(String(value)) : value)
    )
  })
}

function check(test: Condition, value: string | number): boolean {
  if ('equals' in test) return test.equals === value
  if ('in' in test) return test.in.includes(value)
  return test.regex.test(String(value))
}

/** Undo percent-encoding, twice, since double encoding is a common way around filters. */
function decodePath(path: string): string {
  let decoded = path.replaceAll('+', ' ')
  for (let pass = 0; pass < 2; pass++) {
    decoded = decoded.replace(/%([0-9a-f]{2})/gi, (_, hex: string) =>
      String.fromCharCode(parseInt(hex, 16)),
    )
  }
  return decoded
}
