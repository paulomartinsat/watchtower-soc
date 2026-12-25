import { open, stat } from 'node:fs/promises'
import { hostname } from 'node:os'
import { setTimeout as sleep } from 'node:timers/promises'
import { MAX_LINE_LENGTH } from './limits.ts'

const CHUNK_SIZE = 256 * 1024
const BATCH_SIZE = 500
const NEW_LINE = 10

const [source, file] = process.argv.slice(2)
const url = process.env.WATCHTOWER_URL ?? 'http://localhost:4000'
const token = process.env.INGEST_TOKEN
const host = process.env.LOG_HOST ?? hostname()

if (!source || !file || !token) {
  console.error('Usage: INGEST_TOKEN=... node src/shipper.ts <sshd|nginx> <file>')
  process.exit(1)
}

async function post(lines: string[]) {
  const response = await fetch(`${url}/api/ingest`, {
    method: 'POST',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: JSON.stringify({ source, host, lines }),
    signal: AbortSignal.timeout(10_000),
  })
  if (!response.ok) throw new Error(`server answered ${response.status}`)
}

async function sendWithRetry(lines: string[]) {
  let delay = 1000
  while (true) {
    try {
      await post(lines)
      return
    } catch (error) {
      console.error(`Could not send logs: ${(error as Error).message}. Retrying.`)
    }
    await sleep(delay)
    delay = Math.min(delay * 2, 30_000)
  }
}

async function getFileInfo() {
  try {
    return await stat(file)
  } catch {
    return null
  }
}

async function readFrom(position: number) {
  const handle = await open(file)
  try {
    const { bytesRead, buffer } = await handle.read(
      Buffer.alloc(CHUNK_SIZE),
      0,
      CHUNK_SIZE,
      position,
    )
    return buffer.subarray(0, bytesRead)
  } finally {
    await handle.close()
  }
}

console.log(`Shipping ${file} as ${source} to ${url}`)

const initial = await getFileInfo()
let position = initial?.size ?? 0
let inode = initial?.ino
let partialLine = Buffer.alloc(0)

while (true) {
  const info = await getFileInfo()
  if (!info) {
    await sleep(500)
    continue
  }

  const rotated = inode !== undefined && info.ino !== inode
  const truncated = info.size < position
  if (rotated || truncated) {
    position = 0
    partialLine = Buffer.alloc(0)
  }
  inode = info.ino

  if (info.size === position) {
    await sleep(500)
    continue
  }

  const chunk = await readFrom(position)
  position += chunk.length

  const data = Buffer.concat([partialLine, chunk])
  const end = data.lastIndexOf(NEW_LINE) + 1
  partialLine = data.subarray(end)

  const lines = data
    .subarray(0, end)
    .toString('utf8')
    .split('\n')
    .filter((line) => line !== '')
    .map((line) => line.slice(0, MAX_LINE_LENGTH))

  for (let i = 0; i < lines.length; i += BATCH_SIZE) {
    await sendWithRetry(lines.slice(i, i + BATCH_SIZE))
  }
}
