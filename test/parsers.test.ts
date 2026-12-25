import assert from 'node:assert/strict'
import { test } from 'node:test'
import { parseLine } from '../src/parsers/index.ts'
import { normalizeIp, ipMatcher } from '../src/response/ip.ts'
import { NOW } from './helpers.ts'

const sshd = (line: string) => parseLine('sshd', line, 'web-1', NOW)
const nginx = (line: string) => parseLine('nginx', line, 'web-1', NOW)

test('sshd: parses a failed login', () => {
  const event = sshd(
    '2026-06-15T11:59:00Z bastion sshd[1]: Failed password for invalid user bob from 203.0.113.7 port 22 ssh2',
  )
  assert.equal(event?.outcome, 'failure')
  assert.equal(event?.user, 'bob')
  assert.equal(event?.srcIp, '203.0.113.7')
  assert.equal(event?.host, 'bastion')
})

test('sshd: parses an accepted key and a classic syslog timestamp', () => {
  const event = sshd(
    'Jun 15 11:59:00 bastion sshd-session[1]: Accepted publickey for ana from 2001:db8::1 port 22 ssh2: ED25519 SHA256:abc',
  )
  assert.equal(event?.outcome, 'success')
  assert.equal(event?.srcIp, '2001:db8::1')
  assert.equal(event?.ts, Date.UTC(2026, 5, 15, 11, 59))
})

test('sshd: a crafted username cannot frame another address', () => {
  for (const user of ['x from 8.8.8.8 port 22 ssh2', 'x from 8.8.8.8 port 22 ssh2: y']) {
    assert.equal(
      sshd(
        `2026-06-15T11:59:00Z b sshd[1]: Failed password for invalid user ${user} from 203.0.113.7 port 22 ssh2`,
      )?.srcIp,
      '203.0.113.7',
    )
  }
})

test('nginx: parses the combined format', () => {
  const event = nginx(
    '203.0.113.7 - - [15/Jun/2026:11:59:00 +0000] "GET /a?b=1 HTTP/1.1" 404 153 "-" "curl/8"',
  )
  assert.deepEqual(
    [event?.method, event?.path, event?.status, event?.userAgent],
    ['GET', '/a?b=1', 404, 'curl/8'],
  )
})

test('nginx: keeps malformed requests as events', () => {
  assert.equal(
    nginx('203.0.113.7 - - [15/Jun/2026:11:59:00 +0000] "\\x16\\x03\\x01" 400 157 "-" "-"')?.path,
    '\\x16\\x03\\x01',
  )
})

test('unknown lines are ignored', () => {
  assert.equal(sshd('garbage'), null)
  assert.equal(
    nginx('not-an-ip - - [15/Jun/2026:11:59:00 +0000] "GET / HTTP/1.1" 200 1 "-" "-"'),
    null,
  )
})

test('a timestamp in the future is replaced by the receive time', () => {
  assert.equal(
    sshd('2030-01-01T00:00:00Z b sshd[1]: Failed password for x from 203.0.113.7 port 22 ssh2')?.ts,
    NOW,
  )
})

test('IP addresses have one canonical form', () => {
  assert.equal(normalizeIp('::ffff:203.0.113.7'), '203.0.113.7')
  assert.equal(normalizeIp('2001:DB8:0:0::1'), '2001:db8::1')
  assert.equal(normalizeIp('203.0.113.7; rm -rf /'), null)
})

test('an invalid never-block entry is an error, not a silent gap', () => {
  assert.throws(() => ipMatcher(['10.0.0.0/33']))
  assert.throws(() => ipMatcher(['10.0.0.0/']))
  assert.throws(() => ipMatcher(['office']))
  assert.equal(ipMatcher(['10.0.0.0/8'])('10.1.2.3'), true)
})

test('nginx: a crafted username cannot hide the request', () => {
  for (const user of ['a [b', '[', 'x [01/Jan/2020:00:00:00 +0000]']) {
    const event = nginx(
      `203.0.113.7 - ${user} [15/Jun/2026:11:59:00 +0000] "POST /login HTTP/1.1" 401 15 "-" "curl/8"`,
    )
    assert.equal(event?.user, user)
    assert.equal(event?.status, 401)
    assert.equal(event?.ts, Date.UTC(2026, 5, 15, 11, 59))
  }
})
