import { useState } from 'react'
import { AlertTable } from './AlertTable.tsx'
import type { Alert } from './api.ts'
import { useApi } from './hooks.ts'
import { ErrorMessage } from './ui.tsx'

export function Alerts() {
  const [status, setStatus] = useState('open')
  const [severity, setSeverity] = useState('')

  let path = `/alerts?status=${status}`
  if (severity) path += `&severity=${severity}`
  const { data: alerts, error } = useApi<Alert[]>(path)

  return (
    <>
      <h1>Alerts</h1>
      <div className="filters">
        <label>
          Status
          <select value={status} onChange={(event) => setStatus(event.target.value)}>
            <option>open</option>
            <option>new</option>
            <option>investigating</option>
            <option>closed</option>
            <option>all</option>
          </select>
        </label>
        <label>
          Severity
          <select value={severity} onChange={(event) => setSeverity(event.target.value)}>
            <option value="">any</option>
            <option>critical</option>
            <option>high</option>
            <option>medium</option>
            <option>low</option>
          </select>
        </label>
      </div>
      <ErrorMessage text={error} />
      {alerts && <AlertTable alerts={alerts} />}
    </>
  )
}
