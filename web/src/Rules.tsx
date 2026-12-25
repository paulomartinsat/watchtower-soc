import type { Rule } from './api.ts'
import { formatDuration } from './format.ts'
import { useApi } from './hooks.ts'
import { ErrorMessage, SeverityLabel } from './ui.tsx'

export function Rules() {
  const { data: rules, error } = useApi<Rule[]>('/rules')

  return (
    <>
      <h1>Detection rules</h1>
      <ErrorMessage text={error} />
      {rules && (
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th>Rule</th>
                <th>Severity</th>
                <th>ATT&CK</th>
                <th>Condition</th>
                <th>Block</th>
              </tr>
            </thead>
            <tbody>
              {rules.map((rule) => (
                <tr key={rule.id}>
                  <td className="rule">
                    {rule.title}
                    <div className="muted">{rule.description}</div>
                  </td>
                  <td>
                    <SeverityLabel value={rule.severity} />
                  </td>
                  <td>
                    <a href={mitreUrl(rule.mitre.technique)} target="_blank" rel="noreferrer">
                      {rule.mitre.technique}
                    </a>
                    <div className="muted">{rule.mitre.name}</div>
                  </td>
                  <td>{describeCondition(rule)}</td>
                  <td>{rule.response ? formatDuration(rule.response.blockFor) : '-'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  )
}

function mitreUrl(technique: string): string {
  return `https://attack.mitre.org/techniques/${technique.replace('.', '/')}/`
}

function describeCondition({ threshold, precededBy }: Rule): string {
  if (threshold) {
    const what = threshold.distinct ? `different ${threshold.distinct}s` : 'events'
    return `${threshold.count} ${what} in ${formatDuration(threshold.window)}`
  }
  if (precededBy) {
    return `after ${precededBy.count} failures in ${formatDuration(precededBy.window)}`
  }
  return 'any match'
}
