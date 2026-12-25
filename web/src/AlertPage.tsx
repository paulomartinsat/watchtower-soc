import { useState, type FormEvent } from 'react'
import { api, type AlertDetail, type Block, type Me, type Note, type Rule } from './api.ts'
import { formatDuration, formatStatus, formatTime } from './format.ts'
import { useAction, useApi } from './hooks.ts'
import { ErrorMessage, SeverityLabel } from './ui.tsx'

export function AlertPage({ id, me }: { id: string; me: Me }) {
  const { data: alert, error, reload } = useApi<AlertDetail>(`/alerts/${id}`)
  const action = useAction()
  const canEdit = me.role !== 'viewer'

  if (!alert) return error ? <ErrorMessage text={error} /> : <p>Loading...</p>

  function send(path: string, method: string, body?: unknown) {
    return action.run(async () => {
      await api(path, method, body)
      reload()
    })
  }

  function closeAlert(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const verdict = new FormData(event.currentTarget).get('verdict')
    send(`/alerts/${id}/close`, 'POST', { verdict })
  }

  function blockAddress() {
    if (!alert) return
    const body = { ip: alert.groupKey, reason: alert.title, hours: 24, alertId: alert.id }
    send('/blocks', 'POST', body)
  }

  const activeBlock = alert.blocks.find(
    (block) => block.releasedAt === null && block.expiresAt > Date.now(),
  )

  return (
    <>
      <p>
        <a href="#/alerts">Back to alerts</a>
      </p>
      <h1>{alert.title}</h1>

      {canEdit && (
        <div className="toolbar">
          {alert.status === 'new' && (
            <button
              disabled={action.busy}
              onClick={() => send(`/alerts/${id}/investigate`, 'POST')}
            >
              Start investigating
            </button>
          )}
          {alert.status !== 'closed' && (
            <form onSubmit={closeAlert}>
              <select name="verdict" aria-label="Verdict">
                <option value="true_positive">true positive</option>
                <option value="false_positive">false positive</option>
                <option value="benign">benign</option>
              </select>
              <button disabled={action.busy}>Close alert</button>
            </form>
          )}
          {me.grcEnabled && !alert.grcReference && (
            <button disabled={action.busy} onClick={() => send(`/alerts/${id}/escalate`, 'POST')}>
              Send to GRC
            </button>
          )}
        </div>
      )}
      <ErrorMessage text={action.error || error} />

      <div className="alert-page">
        <div>
          <h2>Evidence</h2>
          <ol className="log">
            {alert.events.map((event) => (
              <li key={event.id}>{event.raw}</li>
            ))}
          </ol>
          {alert.eventCount > alert.events.length && (
            <p className="muted">
              Latest {alert.events.length} of {alert.eventCount} events.
            </p>
          )}
          <Notes
            notes={alert.notes}
            canEdit={canEdit}
            busy={action.busy}
            onAdd={(body) => send(`/alerts/${id}/notes`, 'POST', { body })}
          />
        </div>

        <aside>
          <h2>Details</h2>
          <Details alert={alert} />

          <h2>Block</h2>
          <BlockStatus block={activeBlock} />
          {canEdit && activeBlock && (
            <button
              disabled={action.busy}
              onClick={() => send(`/blocks/${activeBlock.id}`, 'DELETE')}
            >
              Release block
            </button>
          )}
          {canEdit && !activeBlock && (
            <button disabled={action.busy} onClick={blockAddress}>
              Block for 24 hours
            </button>
          )}

          {alert.rule && <Playbook rule={alert.rule} />}

          {alert.related.length > 0 && (
            <>
              <h2>Other alerts from this address</h2>
              <ul>
                {alert.related.map((related) => (
                  <li key={related.id}>
                    <a href={`#/alerts/${related.id}`}>{related.title}</a>
                  </li>
                ))}
              </ul>
            </>
          )}
        </aside>
      </div>
    </>
  )
}

function Details({ alert }: { alert: AlertDetail }) {
  return (
    <dl className="details">
      <dt>Severity</dt>
      <dd>
        <SeverityLabel value={alert.severity} />
      </dd>
      <dt>Status</dt>
      <dd>{formatStatus(alert.verdict ?? alert.status)}</dd>
      <dt>Assignee</dt>
      <dd>{alert.assignee ?? '-'}</dd>
      <dt>Address</dt>
      <dd className="mono">{alert.groupKey}</dd>
      <dt>Events</dt>
      <dd>{alert.eventCount}</dd>
      <dt>First seen</dt>
      <dd>{formatTime(alert.firstSeen)}</dd>
      <dt>Last seen</dt>
      <dd>{formatTime(alert.lastSeen)}</dd>
      {alert.rule && (
        <>
          <dt>ATT&CK</dt>
          <dd>
            {alert.rule.mitre.technique} {alert.rule.mitre.name}
          </dd>
        </>
      )}
      {alert.grcReference && (
        <>
          <dt>GRC finding</dt>
          <dd>{alert.grcReference}</dd>
        </>
      )}
    </dl>
  )
}

function BlockStatus({ block }: { block?: Block }) {
  if (!block) return <p>This address is not blocked.</p>

  const timeLeft = formatDuration(block.expiresAt - Date.now())
  if (block.mode === 'monitor') {
    return <p>Monitor mode: would be blocked for another {timeLeft}.</p>
  }
  return (
    <p>
      Blocked by {block.createdBy}, {timeLeft} left.
    </p>
  )
}

function Playbook({ rule }: { rule: Rule }) {
  return (
    <>
      <h2>Playbook</h2>
      <ol>
        {rule.playbook.map((step) => (
          <li key={step}>{step}</li>
        ))}
      </ol>
      <h2>Known false positives</h2>
      <ul>
        {rule.falsePositives.map((text) => (
          <li key={text}>{text}</li>
        ))}
      </ul>
    </>
  )
}

interface NotesProps {
  notes: Note[]
  canEdit: boolean
  busy: boolean
  onAdd: (body: string) => Promise<boolean>
}

function Notes({ notes, canEdit, busy, onAdd }: NotesProps) {
  const [text, setText] = useState('')

  async function submit(event: FormEvent) {
    event.preventDefault()
    const ok = await onAdd(text)
    if (ok) setText('')
  }

  return (
    <>
      <h2>Notes</h2>
      {notes.length === 0 && <p>No notes yet.</p>}
      {notes.map((note) => (
        <div key={note.id} className="note">
          <p className="muted">
            {note.author}, {formatTime(note.createdAt)}
          </p>
          <p>{note.body}</p>
        </div>
      ))}
      {canEdit && (
        <form onSubmit={submit}>
          <textarea
            aria-label="New note"
            rows={3}
            required
            maxLength={4000}
            value={text}
            onChange={(event) => setText(event.target.value)}
          />
          <button disabled={busy}>Add note</button>
        </form>
      )}
    </>
  )
}
