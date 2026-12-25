import type { HourActivity } from './api.ts'

const LABEL_COUNT = 6

export function ActivityChart({ data }: { data: HourActivity[] }) {
  const max = Math.max(1, ...data.map((hour) => hour.success + hour.failure))
  const labelEvery = Math.ceil(data.length / LABEL_COUNT)

  function formatLabel(ts: number) {
    return data.length > 24 ? formatDay(ts) : formatHour(ts)
  }

  function formatFull(ts: number) {
    return `${formatDay(ts)} ${formatHour(ts)}`
  }

  return (
    <>
      <p className="legend">
        <span>
          <span className="key success" /> succeeded
        </span>
        <span>
          <span className="key failure" /> failed or denied
        </span>
        <span className="peak">Peak: {max.toLocaleString()} events in one hour</span>
      </p>
      <div className="chart" aria-hidden="true">
        {data.map((hour, index) => (
          <div
            key={hour.ts}
            className="hour"
            title={`${formatFull(hour.ts)}: ${hour.success} succeeded, ${hour.failure} failed or denied`}
          >
            <div className="failure" style={{ height: `${(hour.failure / max) * 100}%` }} />
            <div className="success" style={{ height: `${(hour.success / max) * 100}%` }} />
            {index % labelEvery === 0 && <span>{formatLabel(hour.ts)}</span>}
          </div>
        ))}
      </div>
      <details>
        <summary>Show numbers</summary>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th>Hour</th>
                <th className="number">Succeeded</th>
                <th className="number">Failed or denied</th>
              </tr>
            </thead>
            <tbody>
              {data.map((hour) => (
                <tr key={hour.ts}>
                  <td>{formatFull(hour.ts)}</td>
                  <td className="number">{hour.success}</td>
                  <td className="number">{hour.failure}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </>
  )
}

function formatHour(ts: number): string {
  return new Date(ts).toLocaleTimeString(undefined, {
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
  })
}

function formatDay(ts: number): string {
  return new Date(ts).toLocaleDateString(undefined, { day: 'numeric', month: 'short' })
}
