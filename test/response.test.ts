import assert from 'node:assert/strict'
import { test } from 'node:test'
import { close } from '../src/alerts.ts'
import { sshLine } from '../src/demo/logs.ts'
import { ATTACKER, NOW, setup } from './helpers.ts'

const HOUR = 3_600_000
const attack = (ip: string, at = NOW) =>
  Array.from({ length: 6 }, (_, i) => sshLine(at - 6000 + i * 1000, ip, 'root', false))

test('an attack is blocked until the block expires', () => {
  const { pipeline, blocks } = setup()
  pipeline.ingest('sshd', 'h', attack(ATTACKER), NOW)
  assert.equal(blocks.isBlocked(ATTACKER, NOW), true)
  assert.equal(blocks.isBlocked(`::ffff:${ATTACKER}`, NOW), true)
  assert.deepEqual(blocks.feed(NOW), [ATTACKER])
  assert.equal(blocks.isBlocked(ATTACKER, NOW + HOUR + 1), false)
})

test('never-block addresses raise an alert but are not blocked, even by hand', () => {
  const { pipeline, blocks, alerts, db } = setup()
  pipeline.ingest('sshd', 'h', [...attack('192.0.2.10'), ...attack('192.0.2.10')], NOW)
  assert.equal(alerts().length, 1)
  assert.equal(blocks.isBlocked('192.0.2.10', NOW), false)
  assert.equal(
    blocks.manual({ ip: '192.0.2.10', reason: 'x', ttl: HOUR, actor: 'ana' }, NOW).ok,
    false,
  )
  assert.equal(
    db.prepare(`SELECT COUNT(*) AS n FROM audit_log WHERE action = 'block.refused'`).get()!.n,
    2,
  )
})

test('monitor mode records the decision without enforcing it', () => {
  const { pipeline, blocks, db } = setup({ RESPONSE_MODE: 'monitor' })
  pipeline.ingest('sshd', 'h', attack(ATTACKER), NOW)
  assert.equal(db.prepare('SELECT mode FROM blocks').get()!.mode, 'monitor')
  assert.equal(blocks.isBlocked(ATTACKER, NOW), false)
  assert.deepEqual(blocks.feed(NOW), [])
})

test('replaying old logs raises alerts but blocks nobody', () => {
  const { pipeline, blocks, alerts } = setup()
  pipeline.ingest('sshd', 'h', attack(ATTACKER, NOW - 24 * HOUR), NOW)
  assert.equal(alerts().length, 1)
  assert.equal(blocks.isBlocked(ATTACKER, NOW), false)
})

test('the circuit breaker caps automatic blocks per hour but not manual ones', () => {
  const { pipeline, blocks } = setup()
  for (let i = 1; i <= 5; i++) pipeline.ingest('sshd', 'h', attack(`203.0.113.${i}`), NOW)
  assert.equal(blocks.feed(NOW).length, 3)
  assert.equal(
    blocks.manual({ ip: '203.0.113.5', reason: 'x', ttl: HOUR, actor: 'ana' }, NOW).ok,
    true,
  )
})

test('a false positive verdict lifts the block', () => {
  const { pipeline, blocks, db } = setup()
  pipeline.ingest('sshd', 'h', attack(ATTACKER), NOW)
  close(db, blocks, 1, 'false_positive', 'ana', NOW)
  assert.equal(blocks.isBlocked(ATTACKER, NOW), false)
})

test('a release by an analyst is not undone by the next event', () => {
  const { pipeline, blocks } = setup()
  pipeline.ingest('sshd', 'h', attack(ATTACKER), NOW)
  assert.equal(blocks.release(1, 'ana', NOW), true)
  pipeline.ingest('sshd', 'h', attack(ATTACKER, NOW + 5000), NOW + 5000)
  assert.equal(blocks.isBlocked(ATTACKER, NOW + 5000), false)
})

test('an attack that continues after the block expires is blocked again', () => {
  const { pipeline, blocks } = setup()
  pipeline.ingest('sshd', 'h', attack(ATTACKER), NOW)
  const later = NOW + 2 * HOUR
  pipeline.ingest('sshd', 'h', attack(ATTACKER, later), later)
  assert.equal(blocks.isBlocked(ATTACKER, later), true)
})
