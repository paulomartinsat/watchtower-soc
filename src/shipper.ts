/** Follows a log file and sends new lines to Watchtower. Usage: node src/shipper.ts <sshd|nginx> <file> */
import { open, stat } from 'node:fs/promises'
import { hostname } from 'node:os'
import { setTimeout as sleep } from 'node:timers/promises'

const [source, file] = process.argv.slice(2)
const url = process.env.WATCHTOWER_URL ?? 'http://localhost:4000'
const token = process.env.INGEST_TOKEN
if (!source || !file || !token) {
  console.error('Usage: INGEST_TOKEN=... node src/shipper.ts <sshd|nginx> <file>')
  process.exit(1)
}

const CHUNK = 256 * 1024
let position = (await stat(file).catch(() => null))?.size ?? 0
let inode: number | undefined
let partial = Buffer.alloc(0)

async function send(lines: string[]): Promise<void> {
  for (let delay = 1_000; ; delay = Math.min(delay * 2, 30_000)) {
    try {
      const response = await fetch(`${url}/api/ingest`, {
        method: 'POST',
        headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
        body: JSON.stringify({ source, host: process.env.LOG_HOST ?? hostname(), lines }),
        signal: AbortSignal.timeout(10_000),
      })
      if (response.ok) return
      console.error(`Ingest answered ${response.status}, retrying`)
    } catch (error) {
      console.error(`Ingest unreachable (${(error as Error).message}), retrying`)
    }
    await sleep(delay) // Keep the batch and wait: losing logs during an outage is what an attacker would want.
  }
}

console.log(`Shipping ${file} as ${source} to ${url}`)
for (;;) {
  const info = await stat(file).catch(() => null)
  if (info) {
    if ((inode !== undefined && info.ino !== inode) || info.size < position) {
      // rotated or truncated
      position = 0
      partial = Buffer.alloc(0)
    }
    inode = info.ino
    if (info.size > position) {
      const handle = await open(file)
      const { bytesRead, buffer } = await handle.read(Buffer.alloc(CHUNK), 0, CHUNK, position)
      await handle.close()
      position += bytesRead
      const data = Buffer.concat([partial, buffer.subarray(0, bytesRead)])
      const end = data.lastIndexOf(10) + 1
      partial = data.subarray(end)
      const lines = data
        .subarray(0, end)
        .toString('utf8')
        .split('\n')
        .filter(Boolean)
        .map((line) => line.slice(0, 8192))
      for (let index = 0; index < lines.length; index += 500)
        await send(lines.slice(index, index + 500))
      if (bytesRead === CHUNK) continue
    }
  }
  await sleep(500)
}
