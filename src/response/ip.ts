import { BlockList, isIP } from 'node:net'

export function normalizeIp(value: string): string | null {
  const version = isIP(value)
  if (version === 4) return value
  if (version === 0 || value.includes('%')) return null

  // The URL parser gives every IPv6 address a single spelling.
  const ip = new URL(`http://[${value}]`).hostname.slice(1, -1)

  const mapped = ip.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/)
  if (!mapped) return ip

  const high = parseInt(mapped[1], 16)
  const low = parseInt(mapped[2], 16)
  return [high >> 8, high & 255, low >> 8, low & 255].join('.')
}

export function ipMatcher(entries: string[]) {
  const list = new BlockList()

  for (const entry of entries) {
    const [address, prefix] = entry.split('/')
    const version = isIP(address)
    const maxBits = version === 4 ? 32 : 128
    const bits = parsePrefix(prefix, maxBits)

    if (version === 0 || Number.isNaN(bits) || bits > maxBits) {
      throw new Error(`Invalid IP or CIDR range: "${entry}"`)
    }
    list.addSubnet(address, bits, version === 4 ? 'ipv4' : 'ipv6')
  }

  return (ip: string) => list.check(ip, isIP(ip) === 6 ? 'ipv6' : 'ipv4')
}

function parsePrefix(prefix: string | undefined, defaultBits: number): number {
  if (prefix === undefined) return defaultBits
  if (!/^\d+$/.test(prefix)) return NaN
  return Number(prefix)
}
