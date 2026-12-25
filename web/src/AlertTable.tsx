import type { Alert } from './api.ts'
import { formatStatus, formatTime } from './format.ts'
import { SeverityLabel } from './ui.tsx'

export function AlertTable({ alerts }: { alerts: Alert[] }) {
  if (alerts.length === 0) return <p>No alerts.</p>

  return (
    <div className="scroll">
      <table>
        <thead>
          <tr>
            <th>Severity</th>
            <th>Alert</th>
            <th>Address</th>
            <th>Status</th>
            <th>Assignee</th>
            <th className="number">Events</th>
            <th>Last seen</th>
          </tr>
        </thead>
        <tbody>
          {alerts.map((alert) => (
            <tr key={alert.id}>
              <td>
                <SeverityLabel value={alert.severity} />
              </td>
              <td>
                <a href={`#/alerts/${alert.id}`}>{alert.title}</a>
              </td>
              <td className="mono">{alert.groupKey}</td>
              <td>{formatStatus(alert.verdict ?? alert.status)}</td>
              <td>{alert.assignee ?? '-'}</td>
              <td className="number">{alert.eventCount}</td>
              <td className="nowrap">{formatTime(alert.lastSeen)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
