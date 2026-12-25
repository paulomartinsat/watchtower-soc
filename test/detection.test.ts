import assert from 'node:assert/strict'
import { test } from 'node:test'
import { close } from '../src/alerts.ts'
import { parseRule } from '../src/detection/rule.ts'
import { sshLine, webLine } from '../src/demo/logs.ts'
import { overview } from '../src/overview.ts'
import type { Source } from '../src/types.ts'
import { ATTACKER, NOW, setup } from './helpers.ts'

type Line = (index: number) => string
const seconds = (index: number, step = 1) => NOW - 10 * 60_000 + index * step * 1000

/** Every rule needs one sample that fires and one that must stay quiet. */
const cases: Record<string, { source: Source; fires: [number, Line]; quiet: [number, Line] }> = {
  'ssh-brute-force': {
    source: 'sshd',
    fires: [6, (i) => sshLine(seconds(i), ATTACKER, 'root', false)],
    quiet: [6, (i) => sshLine(seconds(i, 60), ATTACKER, 'root', false)],
  },
  'ssh-password-spraying': {
    source: 'sshd',
    fires: [5, (i) => sshLine(seconds(i, 60), ATTACKER, `user${i}`, false)],
    quiet: [5, (i) => sshLine(seconds(i, 60), ATTACKER, 'ana', false)],
  },
  'ssh-compromised-account': {
    source: 'sshd',
    fires: [6, (i) => sshLine(seconds(i, 60), ATTACKER, 'deploy', i === 5)],
    quiet: [3, (i) => sshLine(seconds(i, 60), ATTACKER, 'deploy', i === 2)],
  },
  'web-credential-stuffing': {
    source: 'nginx',
    fires: [10, (i) => webLine(seconds(i), ATTACKER, 'POST', '/login', 401)],
    quiet: [10, (i) => webLine(seconds(i), ATTACKER, 'POST', '/login', 302)],
  },
  'web-content-discovery': {
    source: 'nginx',
    fires: [20, (i) => webLine(seconds(i), ATTACKER, 'GET', `/x${i}`, 404)],
    quiet: [40, (i) => webLine(seconds(i), ATTACKER, 'GET', '/favicon.ico', 404)],
  },
  'web-exploit-attempt': {
    source: 'nginx',
    fires: [
      3,
      (i) =>
        webLine(
          seconds(i),
          ATTACKER,
          'GET',
          [
            '/?q=1%27%20OR%20%271%27=%271',
            '/?f=%252e%252e%252f%252e%252e%252fetc',
            '/?q=1+UNION+ALL+SELECT+1',
          ][i]!,
          400,
        ),
    ],
    quiet: [
      3,
      (i) => webLine(seconds(i), ATTACKER, 'GET', '/docs/select-a-union-representative', 200),
    ],
  },
  'web-scanner-user-agent': {
    source: 'nginx',
    fires: [1, (i) => webLine(seconds(i), ATTACKER, 'GET', '/', 200, 'sqlmap/1.8')],
    quiet: [1, (i) => webLine(seconds(i), ATTACKER, 'GET', '/', 200)],
  },
  'web-sensitive-file-exposed': {
    source: 'nginx',
    fires: [1, (i) => webLine(seconds(i), ATTACKER, 'GET', '/.env', 200)],
    quiet: [1, (i) => webLine(seconds(i), ATTACKER, 'GET', '/.env', 404)],
  },
}

test('every rule in rules/ has a detection case', () => {
  assert.deepEqual(
    setup()
      .rules.map((rule) => rule.id)
      .sort(),
    Object.keys(cases).sort(),
  )
})

for (const [ruleId, { source, fires, quiet }] of Object.entries(cases)) {
  const run = ([count, line]: [number, Line]) => {
    const { pipeline, alerts } = setup()
    pipeline.ingest(
      source,
      'h',
      Array.from({ length: count }, (_, i) => line(i)),
      NOW,
    )
    return alerts().filter((alert) => alert.ruleId === ruleId)
  }
  test(`${ruleId}: fires on the attack`, () => assert.equal(run(fires).length, 1))
  test(`${ruleId}: stays quiet on benign activity`, () => assert.equal(run(quiet).length, 0))
}

const bruteForce = (count: number, from = 0) =>
  Array.from({ length: count }, (_, i) => sshLine(seconds(from + i), ATTACKER, 'root', false))

test('a continuing attack updates one alert instead of opening more', () => {
  const { pipeline, alerts, db } = setup()
  pipeline.ingest('sshd', 'h', bruteForce(50), NOW)
  assert.equal(alerts().length, 1)
  assert.equal(alerts()[0]!.eventCount, 50)
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM alert_events').get()!.n, 50)
})

test('after closing, only a full set of new evidence raises the alert again', () => {
  const { pipeline, alerts, db, blocks } = setup()
  pipeline.ingest('sshd', 'h', bruteForce(6), NOW)
  close(db, blocks, 1, 'true_positive', 'ana', NOW)
  pipeline.ingest('sshd', 'h', bruteForce(5, 6), NOW)
  assert.equal(alerts().length, 1)
  pipeline.ingest('sshd', 'h', bruteForce(1, 11), NOW)
  assert.equal(alerts().length, 2)
})

test('evidence shared by two alerts is counted once in the overview', () => {
  const { pipeline, db } = setup()
  pipeline.ingest(
    'nginx',
    'h',
    Array.from({ length: 30 }, (_, i) =>
      webLine(seconds(i), ATTACKER, 'GET', `/x${i}`, 404, 'gobuster/3.6'),
    ),
    NOW,
  )
  const [source] = overview(db, 24, NOW).topSources
  assert.deepEqual({ ...source }, { ip: ATTACKER, alerts: 2, events: 30 })
})

test('a rule with an unknown field is rejected', () => {
  assert.throws(() =>
    parseRule(`
id: x
title: x
description: x
severity: low
mitre: { tactic: x, technique: T1110, name: x }
match: { sorce: sshd }
playbook: [x]`),
  )
})
