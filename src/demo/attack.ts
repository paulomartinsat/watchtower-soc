import { setTimeout as sleep } from 'node:timers/promises'
import { sshLine, webLine } from './logs.ts'

const url = process.env.WATCHTOWER_URL ?? 'http://localhost:4000'
const token = process.env.INGEST_TOKEN
const ip = `203.0.113.${1 + Math.floor(Math.random() * 254)}`

async function send(source: string, line: string) {
  const response = await fetch(`${url}/api/ingest`, {
    method: 'POST',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: JSON.stringify({ source, host: 'edge-01', lines: [line] }),
  })
  if (!response.ok) throw new Error(`Ingest answered ${response.status}`)

  const { alerts } = (await response.json()) as { alerts: number }
  console.log(alerts > 0 ? `ALERT ${line}` : `      ${line}`)
}

console.log(`Simulating an intrusion from ${ip}. Only log lines are sent, no host is attacked.\n`)

for (let i = 0; i < 25; i++) {
  await send('nginx', webLine(Date.now(), ip, 'GET', `/admin-${i}`, 404))
  await sleep(120)
}
for (let i = 0; i < 8; i++) {
  await send('sshd', sshLine(Date.now(), ip, 'deploy', false))
  await sleep(400)
}
await send('sshd', sshLine(Date.now(), ip, 'deploy', true))
