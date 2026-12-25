import { useEffect, useRef, useState } from 'react'
import type { Overview } from './api.ts'

const HEIGHT = 200
const PAD = { top: 10, right: 4, bottom: 24, left: 40 }

function niceMax(value: number): number {
  const power = 10 ** Math.floor(Math.log10(Math.max(value, 4)))
  return [1, 2, 4, 5, 8, 10].map((step) => step * power).find((candidate) => candidate >= value)!
}

export function ActivityChart({ data }: { data: Overview['activity'] }) {
  const frame = useRef<HTMLDivElement>(null)
  const [width, setWidth] = useState(720)
  const [active, setActive] = useState<number>()
  const [asTable, setAsTable] = useState(false)

  useEffect(() => {
    if (!frame.current) return
    const observer = new ResizeObserver(([entry]) =>
      setWidth(Math.max(280, entry!.contentRect.width)),
    )
    observer.observe(frame.current)
    return () => observer.disconnect()
  }, [asTable])

  const max = niceMax(Math.max(...data.map((point) => point.success + point.failure)))
  const plot = HEIGHT - PAD.top - PAD.bottom
  const band = (width - PAD.left - PAD.right) / data.length
  const bar = Math.max(1, Math.min(24, band - 2))
  const y = (value: number) => PAD.top + plot * (1 - value / max)
  const every = Math.ceil(data.length / Math.max(2, Math.floor(width / 90)))
  const label = (ts: number) =>
    new Date(ts).toLocaleString(
      undefined,
      data.length > 24
        ? { month: 'short', day: 'numeric', hour: '2-digit' }
        : { hour: '2-digit', minute: '2-digit' },
    )
  const point = active === undefined ? undefined : data[active]

  return (
    <div>
      <div className="legend">
        <span>
          <i className="key success" />
          Succeeded
        </span>
        <span>
          <i className="key failure" />
          Failed or denied
        </span>
        <button type="button" className="link" onClick={() => setAsTable(!asTable)}>
          {asTable ? 'Show chart' : 'Show table'}
        </button>
      </div>
      {asTable ? (
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th>Hour</th>
                <th className="num">Succeeded</th>
                <th className="num">Failed or denied</th>
              </tr>
            </thead>
            <tbody>
              {data.map((row) => (
                <tr key={row.ts}>
                  <td>{label(row.ts)}</td>
                  <td className="num">{row.success}</td>
                  <td className="num">{row.failure}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="chart" ref={frame} onPointerLeave={() => setActive(undefined)}>
          <svg
            width={width}
            height={HEIGHT}
            role="img"
            aria-label="Events per hour, split by outcome. Use Show table for the values."
          >
            {[0, max / 2, max].map((tick) => (
              <g key={tick}>
                <line
                  className="grid"
                  x1={PAD.left}
                  x2={width - PAD.right}
                  y1={y(tick)}
                  y2={y(tick)}
                />
                <text x={PAD.left - 8} y={y(tick) + 4} textAnchor="end">
                  {tick.toLocaleString()}
                </text>
              </g>
            ))}
            {data.map((row, index) => {
              const x = PAD.left + index * band + (band - bar) / 2
              const gap = row.success && row.failure ? 2 : 0
              const success = (plot * row.success) / max
              const failure = Math.max(row.failure ? 1 : 0, (plot * row.failure) / max - gap)
              return (
                <g key={row.ts} className={active === undefined || active === index ? '' : 'dim'}>
                  <path className="success" d={column(x, y(0), bar, success, row.failure === 0)} />
                  <path
                    className="failure"
                    d={column(x, y(0) - success - gap, bar, failure, true)}
                  />
                  {index % every === 0 && (
                    <text x={x + bar / 2} y={HEIGHT - 6} textAnchor={index ? 'middle' : 'start'}>
                      {label(row.ts)}
                    </text>
                  )}
                  <rect
                    className="hit"
                    x={PAD.left + index * band}
                    y={0}
                    width={band}
                    height={HEIGHT}
                    onPointerEnter={() => setActive(index)}
                  />
                </g>
              )
            })}
          </svg>
          {point && (
            <div
              className="tooltip"
              style={{ left: Math.min(width - 170, Math.max(0, PAD.left + active! * band - 60)) }}
            >
              <strong>{label(point.ts)}</strong>
              <span>
                <i className="key success" />
                {point.success.toLocaleString()} succeeded
              </span>
              <span>
                <i className="key failure" />
                {point.failure.toLocaleString()} failed or denied
              </span>
            </div>
          )}
        </div>
      )}
    </div>
  )
}

function column(x: number, base: number, width: number, height: number, rounded: boolean): string {
  if (height <= 0) return ''
  const radius = rounded ? Math.min(4, width / 2, height) : 0
  const top = base - height
  return `M${x},${base}V${top + radius}q0,${-radius} ${radius},${-radius}H${x + width - radius}q${radius},0 ${radius},${radius}V${base}Z`
}
