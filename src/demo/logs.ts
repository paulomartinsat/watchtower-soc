const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']

export function sshLine(ts: number, ip: string, user: string, ok: boolean): string {
  const time = new Date(ts).toISOString()
  const result = ok ? 'Accepted' : 'Failed'
  return `${time} bastion-01 sshd[4242]: ${result} password for ${user} from ${ip} port 51234 ssh2`
}

export function webLine(
  ts: number,
  ip: string,
  method: string,
  path: string,
  status: number,
  agent = 'Mozilla/5.0',
): string {
  const iso = new Date(ts).toISOString()
  const [year, month, day] = iso.slice(0, 10).split('-')
  const date = `${day}/${MONTHS[Number(month) - 1]}/${year}:${iso.slice(11, 19)} +0000`
  return `${ip} - - [${date}] "${method} ${path} HTTP/1.1" ${status} 512 "-" "${agent}"`
}
