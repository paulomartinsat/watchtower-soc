/** Builders for realistic log lines. Attackers use addresses reserved for documentation (RFC 5737). */
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']
const pad = (value: number): string => String(value).padStart(2, '0')

export function sshLine(ts: number, ip: string, user: string, ok: boolean): string {
  return `${new Date(ts).toISOString()} bastion-01 sshd[4242]: ${ok ? 'Accepted' : 'Failed'} password for ${user} from ${ip} port 51234 ssh2`
}

export function webLine(
  ts: number,
  ip: string,
  method: string,
  path: string,
  status: number,
  agent = 'Mozilla/5.0',
): string {
  const date = new Date(ts)
  const day = `${pad(date.getUTCDate())}/${MONTHS[date.getUTCMonth()]}/${date.getUTCFullYear()}`
  const time = `${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}:${pad(date.getUTCSeconds())}`
  return `${ip} - - [${day}:${time} +0000] "${method} ${path} HTTP/1.1" ${status} 512 "-" "${agent}"`
}
