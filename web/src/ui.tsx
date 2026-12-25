import { useState, type ReactNode } from 'react'
import type { Severity } from './api.ts'

export const time = (ts: number): string =>
  new Date(ts).toLocaleString(undefined, {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  })

export function duration(ms: number): string {
  const minutes = Math.round(ms / 60_000)
  if (minutes < 1) return `${Math.max(0, Math.round(ms / 1000))}s`
  if (minutes < 60) return `${minutes}m`
  const hours = Math.floor(minutes / 60)
  return minutes % 60 ? `${hours}h ${minutes % 60}m` : `${hours}h`
}

const LEVEL: Record<Severity, number> = { low: 1, medium: 2, high: 3, critical: 4 }

/** Severity is shown by bar count and word as well as color. */
export function SeverityBadge({ value }: { value: Severity }) {
  return (
    <span className={`severity ${value}`}>
      <svg width="14" height="12" aria-hidden="true">
        {[1, 2, 3, 4].map((step) => (
          <rect
            key={step}
            x={(step - 1) * 4}
            y={12 - step * 3}
            width="2.5"
            height={step * 3}
            rx="0.5"
            className={step <= LEVEL[value] ? 'on' : 'off'}
          />
        ))}
      </svg>
      {value}
    </span>
  )
}

export function Panel({
  title,
  action,
  children,
}: {
  title: string
  action?: ReactNode
  children: ReactNode
}) {
  return (
    <section className="panel">
      <header>
        <h2>{title}</h2>
        {action}
      </header>
      {children}
    </section>
  )
}

export function Status({
  error,
  loading,
  empty,
}: {
  error?: string
  loading?: boolean
  empty?: string
}) {
  if (error)
    return (
      <p className="message error" role="alert">
        {error}
      </p>
    )
  if (loading)
    return (
      <p className="message" role="status">
        Loading…
      </p>
    )
  return empty ? <p className="message">{empty}</p> : null
}

/** Runs an action, disables its button meanwhile and keeps the error for display. */
export function useAction() {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()
  const run = async (work: () => Promise<unknown>): Promise<boolean> => {
    setBusy(true)
    setError(undefined)
    try {
      await work()
      return true
    } catch (failure) {
      setError((failure as Error).message)
      return false
    } finally {
      setBusy(false)
    }
  }
  return { busy, error, run }
}
