import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { parse } from 'yaml'
import { z } from 'zod'
import type { NormalizedEvent } from '../types.ts'

const UNITS: Record<string, number> = { s: 1000, m: 60 * 1000, h: 60 * 60 * 1000 }

const duration = z
  .string()
  .regex(/^\d+[smh]$/)
  .transform((text) => parseInt(text) * UNITS[text.slice(-1)])

const value = z.union([z.string(), z.number()])
const condition = z.union([
  value,
  z.strictObject({ in: z.array(value).min(1) }),
  z.strictObject({ regex: z.string().transform((text) => new RegExp(text, 'i')) }),
])

const match = z.strictObject({
  source: condition.optional(),
  action: condition.optional(),
  outcome: condition.optional(),
  user: condition.optional(),
  method: condition.optional(),
  path: condition.optional(),
  status: condition.optional(),
  userAgent: condition.optional(),
})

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
  threshold: z
    .strictObject({
      count: z.number().int().positive(),
      window: duration,
      distinct: z.enum(['user', 'path']).optional(),
    })
    .optional(),
  precededBy: z
    .strictObject({ match, count: z.number().int().positive(), window: duration })
    .optional(),
  response: z.strictObject({ blockFor: duration }).optional(),
  falsePositives: z.array(z.string()).default([]),
  playbook: z.array(z.string()).min(1),
})

export type Rule = z.infer<typeof ruleSchema>
type Match = z.infer<typeof match>
type Condition = z.infer<typeof condition>

export function parseRule(yaml: string): Rule {
  const rule = ruleSchema.parse(parse(yaml))
  if (Object.keys(rule.match).length === 0) {
    throw new Error('match needs at least one field')
  }
  if (rule.precededBy && Object.keys(rule.precededBy.match).length === 0) {
    throw new Error('precededBy.match needs at least one field')
  }
  return rule
}

export function loadRules(directory: string): Rule[] {
  const files = readdirSync(directory).filter((file) => file.endsWith('.yml'))
  const rules: Rule[] = []

  for (const file of files.sort()) {
    try {
      const rule = parseRule(readFileSync(join(directory, file), 'utf8'))
      if (rules.some((other) => other.id === rule.id)) throw new Error('duplicate id')
      rules.push(rule)
    } catch (error) {
      throw new Error(`Rule ${file} is invalid: ${(error as Error).message}`)
    }
  }
  return rules
}

export function matches(fields: Match, event: NormalizedEvent): boolean {
  for (const [name, condition] of Object.entries(fields)) {
    let value = event[name as keyof Match]
    if (value === null) return false
    if (name === 'path') value = decodePath(String(value))
    if (!check(condition, value)) return false
  }
  return true
}

function check(condition: Condition, value: string | number): boolean {
  if (typeof condition !== 'object') return condition === value
  if ('in' in condition) return condition.in.includes(value)
  return condition.regex.test(String(value))
}

function decodePath(path: string): string {
  const once = decodePercent(path.replaceAll('+', ' '))
  return decodePercent(once) // attackers encode twice to get past filters
}

// decodeURIComponent throws on malformed input, which is common in attack traffic.
function decodePercent(text: string): string {
  return text.replace(/%([0-9a-f]{2})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
}
