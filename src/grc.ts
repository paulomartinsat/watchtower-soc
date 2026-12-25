import type { Alert } from './alerts.ts'
import type { Rule } from './detection/rule.ts'

export async function escalate(url: string, token: string, alert: Alert, rule?: Rule) {
  const details = rule ? `${rule.description} MITRE ATT&CK ${rule.mitre.technique}.` : ''
  const finding = {
    external_id: `watchtower-alert-${alert.id}`,
    title: `${alert.title} from ${alert.groupKey}`,
    severity: alert.severity,
    description: `${alert.eventCount} events observed. ${details}`,
  }

  const response = await fetch(new URL('/api/v1/findings', url), {
    method: 'POST',
    headers: {
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
      accept: 'application/json',
    },
    body: JSON.stringify({ finding }),
    redirect: 'error',
    signal: AbortSignal.timeout(5000),
  })
  if (!response.ok) throw new Error(`GRC platform answered ${response.status}`)

  const body = (await response.json()) as { reference?: string }
  if (!body.reference) throw new Error('GRC platform sent no reference')
  return body.reference
}
