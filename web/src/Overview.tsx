import { useState } from 'react'
import { ActivityChart } from './ActivityChart.tsx'
import { AlertTable } from './AlertTable.tsx'
import type { Alert, OverviewData } from './api.ts'
import { formatDuration } from './format.ts'
import { useApi } from './hooks.ts'
import { ErrorMessage } from './ui.tsx'

export function Overview() {
  const [hours, setHours] = useState(24)
  const { data, error } = useApi<OverviewData>(`/overview?hours=${hours}`)
  const { data: alerts } = useApi<Alert[]>('/alerts?status=open')

  return (
    <>
      <div className="page-header">
        <h1>Overview</h1>
        <label className="inline">
          Period
          <select value={hours} onChange={(event) => setHours(Number(event.target.value))}>
            <option value={24}>Last 24 hours</option>
            <option value={72}>Last 3 days</option>
            <option value={168}>Last 7 days</option>
          </select>
        </label>
      </div>
      <ErrorMessage text={error} />
      {data && <Numbers data={data} />}

      <h2>Open alerts</h2>
      {alerts && <AlertTable alerts={alerts.slice(0, 8)} />}
      {alerts && alerts.length > 8 && <a href="#/alerts">See all {alerts.length} alerts</a>}

      {data && (
        <>
          <h2>Events per hour</h2>
          <ActivityChart data={data.activity} />
          <div className="two-columns">
            <TopSources sources={data.topSources} />
            <AlertsByRule rules={data.byRule} />
          </div>
        </>
      )}
    </>
  )
}

function Numbers({ data }: { data: OverviewData }) {
  let openAlerts = 0
  for (const row of data.openAlerts) openAlerts += row.count

  const { meanTimeToAcknowledge, falsePositiveRate } = data
  return (
    <dl className="numbers">
      <div>
        <dt>Open alerts</dt>
        <dd>{openAlerts}</dd>
      </div>
      <div>
        <dt>Blocked now</dt>
        <dd>{data.activeBlocks}</dd>
      </div>
      <div>
        <dt>Events</dt>
        <dd>{data.events.toLocaleString()}</dd>
      </div>
      <div>
        <dt>Time to acknowledge</dt>
        <dd>{meanTimeToAcknowledge === null ? '-' : formatDuration(meanTimeToAcknowledge)}</dd>
      </div>
      <div>
        <dt>False positives</dt>
        <dd>{falsePositiveRate === null ? '-' : `${Math.round(falsePositiveRate * 100)}%`}</dd>
      </div>
    </dl>
  )
}

function TopSources({ sources }: { sources: OverviewData['topSources'] }) {
  return (
    <section>
      <h2>Top sources</h2>
      <table>
        <thead>
          <tr>
            <th>Address</th>
            <th className="number">Alerts</th>
            <th className="number">Events</th>
          </tr>
        </thead>
        <tbody>
          {sources.map((source) => (
            <tr key={source.ip}>
              <td className="mono">
                <a href={`#/events?q=${encodeURIComponent(source.ip)}`}>{source.ip}</a>
              </td>
              <td className="number">{source.alerts}</td>
              <td className="number">{source.events}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {sources.length === 0 && <p>No alerts in this period.</p>}
    </section>
  )
}

function AlertsByRule({ rules }: { rules: OverviewData['byRule'] }) {
  return (
    <section>
      <h2>Alerts by rule</h2>
      <table>
        <thead>
          <tr>
            <th>Rule</th>
            <th className="number">Alerts</th>
          </tr>
        </thead>
        <tbody>
          {rules.map((rule) => (
            <tr key={rule.ruleId}>
              <td>{rule.title}</td>
              <td className="number">{rule.alerts}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {rules.length === 0 && <p>No alerts in this period.</p>}
    </section>
  )
}
