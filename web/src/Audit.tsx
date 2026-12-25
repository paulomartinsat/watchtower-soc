import type { AuditEntry } from './api.ts'
import { formatTime } from './format.ts'
import { useApi } from './hooks.ts'
import { ErrorMessage } from './ui.tsx'

export function Audit() {
  const { data: entries, error } = useApi<AuditEntry[]>('/audit')

  return (
    <>
      <h1>Audit log</h1>
      <ErrorMessage text={error} />
      {entries && (
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Target</th>
                <th>Detail</th>
              </tr>
            </thead>
            <tbody>
              {entries.map((entry) => (
                <tr key={entry.id}>
                  <td className="nowrap">{formatTime(entry.ts)}</td>
                  <td>{entry.actor}</td>
                  <td>{entry.action}</td>
                  <td className="mono">{entry.target}</td>
                  <td>{entry.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  )
}
