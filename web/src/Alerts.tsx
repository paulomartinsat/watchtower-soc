import { useState, type FormEvent } from 'react'
import { api, useApi, type Alert, type AlertDetail, type Me } from './api.ts'
import { duration, Panel, SeverityBadge, Status, time, useAction } from './ui.tsx'

const label = (text: string) => text.replace('_', ' ')

export function AlertTable({ alerts }: { alerts: Alert[] }) {
  return (
    <div className="scroll">
      <table className="rows">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Alert</th>
            <th>Source address</th>
            <th>Status</th>
            <th className="num">Events</th>
            <th>Last seen</th>
          </tr>
        </thead>
        <tbody>
          {alerts.map((alert) => (
            <tr key={alert.id}>
              <td>
                <SeverityBadge value={alert.severity} />
              </td>
              <td>
                <a href={`#/alerts/${alert.id}`}>{alert.title}</a>
              </td>
              <td className="mono">{alert.groupKey}</td>
              <td>
                {label(alert.verdict ?? alert.status)}
                {alert.assignee && <span className="muted"> · {alert.assignee}</span>}
              </td>
              <td className="num">{alert.eventCount}</td>
              <td>{time(alert.lastSeen)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export function Alerts() {
  const [status, setStatus] = useState('open')
  const [severity, setSeverity] = useState('')
  const { data, error } = useApi<Alert[]>(
    `/alerts?status=${status}${severity && `&severity=${severity}`}`,
  )
  return (
    <>
      <div className="title">
        <h1>Alerts</h1>
      </div>
      <div className="filters">
        <label>
          Status
          <select value={status} onChange={(event) => setStatus(event.target.value)}>
            {['open', 'new', 'investigating', 'closed', 'all'].map((value) => (
              <option key={value}>{value}</option>
            ))}
          </select>
        </label>
        <label>
          Severity
          <select value={severity} onChange={(event) => setSeverity(event.target.value)}>
            <option value="">any</option>
            {['critical', 'high', 'medium', 'low'].map((value) => (
              <option key={value}>{value}</option>
            ))}
          </select>
        </label>
      </div>
      <section className="panel">
        {data?.length ? (
          <AlertTable alerts={data} />
        ) : (
          <Status error={error} loading={!data && !error} empty="No alerts match these filters." />
        )}
      </section>
    </>
  )
}

export function AlertPage({ id, me }: { id: string; me: Me }) {
  const { data: alert, error, reload } = useApi<AlertDetail>(`/alerts/${id}`)
  const action = useAction()
  const [note, setNote] = useState('')
  if (!alert) return <Status error={error} loading={!error} />

  const canAct = me.role !== 'viewer'
  const open = alert.status !== 'closed'
  const block = alert.blocks.find((item) => item.releasedAt === null && item.expiresAt > Date.now())
  const post = (path: string, body?: unknown) =>
    action.run(() => api(`/alerts/${id}/${path}`, 'POST', body).then(reload))
  const submitNote = async (event: FormEvent) => {
    event.preventDefault()
    if (await post('notes', { body: note })) setNote('')
  }

  return (
    <>
      <p>
        <a href="#/alerts">Alerts</a>
      </p>
      <div className="title">
        <div>
          <h1>{alert.title}</h1>
          <p className="facts">
            <SeverityBadge value={alert.severity} />
            <span className="mono">{alert.groupKey}</span>
            <span>{label(alert.verdict ?? alert.status)}</span>
            {alert.assignee && <span>assigned to {alert.assignee}</span>}
          </p>
        </div>
        {canAct && (
          <div className="actions">
            {alert.status === 'new' && (
              <button
                type="button"
                className="primary"
                disabled={action.busy}
                onClick={() => post('investigate')}
              >
                Start investigating
              </button>
            )}
            {open &&
              (['true_positive', 'false_positive', 'benign'] as const).map((verdict) => (
                <button
                  key={verdict}
                  type="button"
                  disabled={action.busy}
                  onClick={() => post('close', { verdict })}
                >
                  Close as {label(verdict)}
                </button>
              ))}
            {me.grcEnabled && !alert.grcReference && (
              <button type="button" disabled={action.busy} onClick={() => post('escalate')}>
                Send to GRC
              </button>
            )}
          </div>
        )}
      </div>
      <Status error={action.error} />
      <div className="detail">
        <div>
          <Panel title={`Evidence (${alert.eventCount} events)`}>
            <ol className="log">
              {alert.events.map((event) => (
                <li key={event.id} className={event.outcome}>
                  {event.raw}
                </li>
              ))}
            </ol>
            {alert.eventCount > alert.events.length && (
              <p className="caption">Showing the latest {alert.events.length}.</p>
            )}
          </Panel>
          <Panel title="Investigation notes">
            {alert.notes.length ? (
              <ul className="notes">
                {alert.notes.map((item) => (
                  <li key={item.id}>
                    <span className="muted">
                      {item.author} · {time(item.createdAt)}
                    </span>
                    <p>{item.body}</p>
                  </li>
                ))}
              </ul>
            ) : (
              <Status empty="No notes yet." />
            )}
            {canAct && (
              <form onSubmit={submitNote} className="note-form">
                <label htmlFor="note">Add a note</label>
                <textarea
                  id="note"
                  rows={3}
                  required
                  maxLength={4000}
                  value={note}
                  onChange={(event) => setNote(event.target.value)}
                />
                <button type="submit" disabled={action.busy || !note.trim()}>
                  Save note
                </button>
              </form>
            )}
          </Panel>
        </div>
        <aside>
          <Panel title="Response">
            {block ? (
              <>
                <p>
                  {block.mode === 'enforce' ? 'Blocked' : 'Would be blocked (monitor mode)'} by{' '}
                  {block.createdBy}. Ends in {duration(block.expiresAt - Date.now())}.
                </p>
                {canAct && (
                  <button
                    type="button"
                    disabled={action.busy}
                    onClick={() =>
                      action.run(() => api(`/blocks/${block.id}`, 'DELETE').then(reload))
                    }
                  >
                    Release block
                  </button>
                )}
              </>
            ) : (
              <>
                <p>This address is not blocked.</p>
                {canAct && (
                  <button
                    type="button"
                    disabled={action.busy}
                    onClick={() =>
                      action.run(() =>
                        api('/blocks', 'POST', {
                          ip: alert.groupKey,
                          reason: alert.title,
                          hours: 24,
                          alertId: alert.id,
                        }).then(reload),
                      )
                    }
                  >
                    Block for 24 hours
                  </button>
                )}
              </>
            )}
            {alert.grcReference && (
              <p>
                Filed in the GRC platform as <b>{alert.grcReference}</b>.
              </p>
            )}
          </Panel>
          {alert.rule && (
            <Panel title="Playbook">
              <ol className="steps">
                {alert.rule.playbook.map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ol>
              <h3>Known false positives</h3>
              <ul className="steps">
                {alert.rule.falsePositives.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </Panel>
          )}
          <Panel title="Context">
            <dl className="pairs">
              {alert.rule && (
                <>
                  <dt>ATT&CK</dt>
                  <dd>
                    {alert.rule.mitre.technique} {alert.rule.mitre.name}
                  </dd>
                  <dt>Tactic</dt>
                  <dd>{alert.rule.mitre.tactic}</dd>
                </>
              )}
              <dt>First seen</dt>
              <dd>{time(alert.firstSeen)}</dd>
              <dt>Last seen</dt>
              <dd>{time(alert.lastSeen)}</dd>
            </dl>
            {alert.related.length > 0 && (
              <>
                <h3>Same address</h3>
                <ul className="related">
                  {alert.related.map((item) => (
                    <li key={item.id}>
                      <SeverityBadge value={item.severity} />{' '}
                      <a href={`#/alerts/${item.id}`}>{item.title}</a>
                    </li>
                  ))}
                </ul>
              </>
            )}
          </Panel>
        </aside>
      </div>
    </>
  )
}
