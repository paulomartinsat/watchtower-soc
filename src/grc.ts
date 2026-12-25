import type { AlertRow } from './alerts.ts'
import type { Rule } from './detection/rule.ts'

/** Files a confirmed incident as a finding in the GRC platform and returns its reference. */
export async function escalate(
  url: string,
  token: string,
  alert: AlertRow,
  rule: Rule | undefined,
): Promise<string> {
  const response = await fetch(new URL('/api/v1/findings', url), {
    method: 'POST',
    headers: {
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
      accept: 'application/json',
    },
    body: JSON.stringify({
      finding: {
        // The receiver treats this as an idempotency key, so a retry never files a duplicate.
        external_id: `watchtower-alert-${alert.id}`,
        title: `${alert.title} from ${alert.groupKey}`,
        severity: alert.severity,
        description:
          `${rule?.description ?? ''} ${alert.eventCount} events observed. MITRE ATT&CK ${rule?.mitre.technique ?? 'unmapped'}.`.trim(),
      },
    }),
    redirect: 'error',
    signal: AbortSignal.timeout(5_000),
  })
  if (!response.ok) throw new Error(`GRC platform answered ${response.status}`)
  const { reference } = (await response.json()) as { reference?: unknown }
  if (typeof reference !== 'string') throw new Error('GRC platform sent no reference')
  return reference
}
