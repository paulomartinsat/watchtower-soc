import { BlockList, isIP } from 'node:net'

/** Canonical form, so ::ffff:1.2.3.4 or a differently written IPv6 cannot dodge a block. */
export function normalizeIp(value: string): string | null {
  const version = isIP(value)
  if (version === 4) return value
  if (version !== 6 || value.includes('%')) return null
  const canonical = new URL(`http://[${value}]`).hostname.slice(1, -1)
  const mapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(canonical)
  if (!mapped) return canonical
  const high = parseInt(mapped[1]!, 16)
  const low = parseInt(mapped[2]!, 16)
  return [high >> 8, high & 255, low >> 8, low & 255].join('.')
}

/** Matcher for a list of IPs and CIDR ranges. Throws on bad input: a typo here must not pass silently. */
export function ipMatcher(entries: string[]): (ip: string) => boolean {
  const list = new BlockList()
  for (const entry of entries) {
    const [address = '', prefix] = entry.split('/')
    const version = isIP(address)
    const max = version === 4 ? 32 : 128
    const bits = prefix === undefined ? max : /^\d+$/.test(prefix) ? Number(prefix) : NaN
    if (!version || !(bits >= 0 && bits <= max))
      throw new Error(`Invalid IP or CIDR range: "${entry}"`)
    list.addSubnet(address, bits, version === 4 ? 'ipv4' : 'ipv6')
  }
  return (ip) => list.check(ip, isIP(ip) === 6 ? 'ipv6' : 'ipv4')
}
