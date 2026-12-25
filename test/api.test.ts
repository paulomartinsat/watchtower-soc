import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test } from 'node:test'
import { buildApp } from '../src/app.ts'
import { createUser } from '../src/auth.ts'
import type { Config } from '../src/config.ts'
import { sshLine, webLine } from '../src/demo/logs.ts'
import { ATTACKER, setup } from './helpers.ts'

const PASSWORD = 'correct horse battery'

async function start(overrides: Partial<Config> = {}) {
  const services = setup(overrides)
  const app = await buildApp(services)
  for (const role of ['viewer', 'analyst', 'admin'] as const)
    await createUser(services.db, role, PASSWORD, role)
  const signIn = async (username: string) => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/login',
      payload: { username, password: PASSWORD },
    })
    return { cookie: String(response.headers['set-cookie']).split(';')[0]! }
  }
  const attack = () =>
    app.inject({
      method: 'POST',
      url: '/api/ingest',
      headers: { authorization: 'Bearer ingest-token-test' },
      payload: {
        source: 'sshd',
        host: 'h',
        lines: Array.from({ length: 6 }, (_, i) =>
          sshLine(Date.now() - 6000 + i * 1000, ATTACKER, 'root', false),
        ),
      },
    })
  return { ...services, app, signIn, attack }
}

test('ingest needs its own token', async () => {
  const { app, attack } = await start()
  assert.equal(
    (await app.inject({ method: 'POST', url: '/api/ingest', payload: {} })).statusCode,
    401,
  )
  assert.equal(
    (
      await app.inject({
        method: 'POST',
        url: '/api/ingest',
        headers: { authorization: 'Bearer feed-token-test' },
        payload: {},
      })
    ).statusCode,
    401,
  )
  assert.deepEqual((await attack()).json(), { accepted: 6, ignored: 0, alerts: 1 })
})

test('the enforcement check turns away blocked addresses only', async () => {
  const { app, attack } = await start()
  await attack()
  const check = async (ip: string) =>
    (
      await app.inject({
        url: '/enforce/check',
        headers: { authorization: 'Bearer feed-token-test', 'x-client-ip': ip },
      })
    ).statusCode
  assert.equal(await check(ATTACKER), 403)
  assert.equal(await check('198.51.100.1'), 204)
  assert.equal(
    (
      await app.inject({
        url: '/feed/blocklist.txt',
        headers: { authorization: 'Bearer feed-token-test' },
      })
    ).body,
    `${ATTACKER}\n`,
  )
})

test('every console endpoint requires a session', async () => {
  const { app } = await start()
  for (const path of [
    'me',
    'overview',
    'alerts',
    'alerts/1',
    'blocks',
    'events',
    'rules',
    'audit',
    'stream',
  ]) {
    assert.equal((await app.inject({ url: `/api/${path}` })).statusCode, 401, path)
  }
})

test('roles are enforced on the server', async () => {
  const { app, signIn, attack } = await start()
  await attack()
  const viewer = await signIn('viewer')
  const analyst = await signIn('analyst')
  assert.equal((await app.inject({ url: '/api/alerts', headers: viewer })).statusCode, 200)
  assert.equal(
    (await app.inject({ method: 'POST', url: '/api/alerts/1/investigate', headers: viewer }))
      .statusCode,
    403,
  )
  assert.equal(
    (await app.inject({ method: 'DELETE', url: '/api/blocks/1', headers: viewer })).statusCode,
    403,
  )
  assert.equal(
    (await app.inject({ method: 'POST', url: '/api/alerts/1/investigate', headers: analyst }))
      .statusCode,
    200,
  )
  assert.equal((await app.inject({ url: '/api/audit', headers: analyst })).statusCode, 403)
})

test('the session cookie is protected, and logout ends the session on the server', async () => {
  const { app, signIn } = await start()
  const response = await app.inject({
    method: 'POST',
    url: '/api/login',
    payload: { username: 'admin', password: PASSWORD },
  })
  assert.match(String(response.headers['set-cookie']), /HttpOnly.*SameSite=Strict/)
  const admin = await signIn('admin')
  await app.inject({ method: 'POST', url: '/api/logout', headers: admin })
  assert.equal((await app.inject({ url: '/api/me', headers: admin })).statusCode, 401)
})

test('login attempts are rate limited', async () => {
  const { app } = await start()
  const attempt = () =>
    app.inject({
      method: 'POST',
      url: '/api/login',
      payload: { username: 'admin', password: 'wrong' },
    })
  const codes = []
  for (let i = 0; i < 11; i++) codes.push((await attempt()).statusCode)
  assert.deepEqual([codes[0], codes[10]], [401, 429])
})

test('event search treats input as text, not SQL', async () => {
  const { app, signIn, attack } = await start()
  await attack()
  const search = async (q: string) =>
    (await app.inject({ url: '/api/events', query: { q }, headers: await signIn('viewer') })).json()
  assert.equal((await search('ROOT')).length, 6)
  assert.equal((await search(`' OR 1=1 --`)).length, 0)
  assert.equal((await search('%')).length, 0)
})

test('escalation files a finding once', async () => {
  const received: { auth?: string; body: string }[] = []
  const grc = createServer((request, response) => {
    let body = ''
    request
      .on('data', (chunk) => {
        body += chunk
      })
      .on('end', () => {
        received.push({ auth: request.headers.authorization, body })
        response
          .writeHead(201, { 'content-type': 'application/json' })
          .end('{"reference":"FND-001"}')
      })
  })
  await new Promise<void>((resolve) => {
    grc.listen(0, '127.0.0.1', resolve)
  })
  const { app, signIn, attack } = await start({
    GRC_URL: `http://127.0.0.1:${(grc.address() as AddressInfo).port}`,
    GRC_TOKEN: 'grc-token',
  })
  await attack()
  const headers = await signIn('analyst')
  for (let i = 0; i < 2; i++) {
    const response = await app.inject({ method: 'POST', url: '/api/alerts/1/escalate', headers })
    assert.deepEqual(response.json(), { reference: 'FND-001' })
  }
  grc.close()
  assert.equal(received.length, 1)
  assert.equal(received[0]!.auth, 'Bearer grc-token')
  assert.equal(JSON.parse(received[0]!.body).finding.external_id, 'watchtower-alert-1')
})

test('the audit log cannot be rewritten', async () => {
  const { db, attack } = await start()
  await attack()
  assert.throws(() => db.exec(`UPDATE audit_log SET actor = 'nobody'`), /append-only/)
  assert.throws(() => db.exec('DELETE FROM audit_log'), /append-only/)
})

test('long log lines are still detected', async () => {
  const { app } = await start()
  const userAgents = ['A'.repeat(8200), '\\x22'.repeat(24_000)]

  for (const [index, userAgent] of userAgents.entries()) {
    const ip = `203.0.113.${index + 1}`
    const lines: string[] = []
    for (let i = 0; i < 10; i++) {
      lines.push(webLine(Date.now(), ip, 'POST', '/login', 401, userAgent))
    }

    const response = await app.inject({
      method: 'POST',
      url: '/api/ingest',
      headers: { authorization: 'Bearer ingest-token-test' },
      payload: { source: 'nginx', host: 'h', lines },
    })

    assert.equal(response.statusCode, 200)
    assert.equal(response.json().alerts, 1)
  }
})
