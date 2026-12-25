import { useState } from 'react'
import { ActivityChart } from './ActivityChart.tsx'
import { useApi, type Alert, type Overview as Data, type Severity } from './api.ts'
import { AlertTable } from './Alerts.tsx'
import { duration, Panel, SeverityBadge, Status } from './ui.tsx'

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low']

export function Overview() {
  const [hours, setHours] = useState(24)
  const { data, error } = useApi<Data>(`/overview?hours=${hours}`)
  const alerts = useApi<Alert[]>('/alerts?status=open')
  const count = (severity: Severity) =>
    data?.openAlerts.find((row) => row.severity === severity)?.count ?? 0
  const open = data?.openAlerts.reduce((sum, row) => sum + row.count, 0) ?? 0
  const topEvents = Math.max(1, ...(data?.topSources.map((row) => row.events) ?? []))

  return (
    <>
      <div className="title">
        <h1>Overview</h1>
        <div className="segmented" role="group" aria-label="Time range">
          {[
            [24, '24 hours'],
            [72, '3 days'],
            [168, '7 days'],
          ].map(([value, text]) => (
            <button
              key={value}
              type="button"
              aria-pressed={hours === value}
              onClick={() => setHours(Number(value))}
            >
              {text}
            </button>
          ))}
        </div>
      </div>
      {!data ? (
        <Status error={error} loading={!error} />
      ) : (
        <>
          <div className="summary">
            <a className="open-alerts" href="#/alerts">
              <span className="label">Open alerts</span>
              <strong>{open}</strong>
              <span className="breakdown">
                {SEVERITIES.map((severity) => (
                  <span key={severity}>
                    <SeverityBadge value={severity} /> <b>{count(severity)}</b>
                  </span>
                ))}
              </span>
            </a>
            <dl>
              <div>
                <dt>Events collected</dt>
                <dd>{data.events.toLocaleString()}</dd>
              </div>
              <div>
                <dt>Addresses blocked now</dt>
                <dd>{data.activeBlocks}</dd>
              </div>
              <div>
                <dt>Mean time to acknowledge</dt>
                <dd>
                  {data.meanTimeToAcknowledge === null
                    ? 'No data'
                    : duration(data.meanTimeToAcknowledge)}
                </dd>
              </div>
              <div>
                <dt>False positive rate</dt>
                <dd>
                  {data.falsePositiveRate === null
                    ? 'No data'
                    : `${Math.round(data.falsePositiveRate * 100)}%`}
                </dd>
              </div>
            </dl>
          </div>
          <Panel title="Events per hour">
            <ActivityChart data={data.activity} />
          </Panel>
          <Panel title="Needs attention" action={<a href="#/alerts">All alerts</a>}>
            {alerts.data?.length ? (
              <AlertTable alerts={alerts.data.slice(0, 6)} />
            ) : (
              <Status error={alerts.error} loading={!alerts.data} empty="No open alerts." />
            )}
          </Panel>
          <div className="columns">
            <Panel title="Top attacking addresses">
              {data.topSources.length ? (
                <ul className="bars">
                  {data.topSources.map((row) => (
                    <li key={row.ip}>
                      <a className="mono" href={`#/events?q=${encodeURIComponent(row.ip)}`}>
                        {row.ip}
                      </a>
                      <span className="track">
                        <span style={{ width: `${(row.events / topEvents) * 100}%` }} />
                      </span>
                      <span className="num">{row.events}</span>
                    </li>
                  ))}
                </ul>
              ) : (
                <Status empty="No attacks detected in this period." />
              )}
              <p className="caption">Number of events linked to alerts</p>
            </Panel>
            <Panel title="Detections by rule" action={<a href="#/rules">Rules</a>}>
              {data.byRule.length ? (
                <table>
                  <tbody>
                    {data.byRule.map((row) => (
                      <tr key={row.ruleId}>
                        <td>{row.title}</td>
                        <td className="num">{row.alerts}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <Status empty="No detections in this period." />
              )}
            </Panel>
          </div>
        </>
      )}
    </>
  )
}
