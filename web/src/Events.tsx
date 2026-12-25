import { useState, type FormEvent } from 'react'
import type { LogEvent } from './api.ts'
import { formatTime } from './format.ts'
import { useApi } from './hooks.ts'
import { ErrorMessage } from './ui.tsx'

export function Events({ initialSearch }: { initialSearch: string }) {
  const [text, setText] = useState(initialSearch)
  const [search, setSearch] = useState(initialSearch)
  const [source, setSource] = useState('')

  let path = `/events?q=${encodeURIComponent(search)}`
  if (source) path += `&source=${source}`
  const { data: events, error } = useApi<LogEvent[]>(path)

  function submit(event: FormEvent) {
    event.preventDefault()
    setSearch(text)
  }

  return (
    <>
      <h1>Events</h1>
      <form className="filters" onSubmit={submit}>
        <label className="wide">
          Search in raw logs
          <input
            type="search"
            value={text}
            maxLength={200}
            onChange={(event) => setText(event.target.value)}
          />
        </label>
        <label>
          Source
          <select value={source} onChange={(event) => setSource(event.target.value)}>
            <option value="">any</option>
            <option>sshd</option>
            <option>nginx</option>
          </select>
        </label>
        <button>Search</button>
      </form>
      <ErrorMessage text={error} />
      {events?.length === 0 && <p>No events found.</p>}
      {events && events.length > 0 && (
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Source</th>
                <th>Outcome</th>
                <th>Raw log</th>
              </tr>
            </thead>
            <tbody>
              {events.map((event) => (
                <tr key={event.id}>
                  <td className="nowrap">{formatTime(event.ts)}</td>
                  <td>{event.source}</td>
                  <td>{event.outcome}</td>
                  <td className="mono raw">{event.raw}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {events?.length === 200 && <p className="muted">Only the latest 200 events are shown.</p>}
    </>
  )
}
