import { useState, type FormEvent } from 'react'
import {
  api,
  useApi,
  type AuditEntry,
  type Block,
  type LogEvent,
  type Me,
  type Rule,
} from './api.ts'
import { duration, Panel, SeverityBadge, Status, time, useAction } from './ui.tsx'

export function Blocks({ me }: { me: Me }) {
  const { data, error, reload } = useApi<Block[]>('/blocks')
  const action = useAction()
  const canAct = me.role !== 'viewer'
  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    const form = event.currentTarget
    const fields = new FormData(form)
    const body = {
      ip: String(fields.get('ip')).trim(),
      reason: fields.get('reason'),
      hours: Number(fields.get('hours')),
    }
    if (await action.run(() => api('/blocks', 'POST', body).then(reload))) form.reset()
  }
  const state = (block: Block) =>
    block.releasedAt
      ? `released by ${block.releasedBy}`
      : block.expiresAt <= Date.now()
        ? 'expired'
        : `${block.mode === 'monitor' ? 'simulated' : 'active'}, ${duration(block.expiresAt - Date.now())} left`

  return (
    <>
      <div className="title">
        <h1>Blocklist</h1>
      </div>
      <p className="lede">
        {me.mode === 'enforce'
          ? 'Enforce mode: active addresses are refused by nginx and published in the firewall feed.'
          : 'Monitor mode: blocks are recorded for review but nothing is refused.'}
      </p>
      {canAct && (
        <form className="filters" onSubmit={submit}>
          <label>
            IP address
            <input name="ip" required maxLength={45} placeholder="203.0.113.10" />
          </label>
          <label className="wide">
            Reason
            <input name="reason" required minLength={3} maxLength={300} />
          </label>
          <label>
            Duration
            <select name="hours" defaultValue="24">
              <option value="1">1 hour</option>
              <option value="24">24 hours</option>
              <option value="168">7 days</option>
            </select>
          </label>
          <button className="primary" disabled={action.busy}>
            Block address
          </button>
        </form>
      )}
      <Status error={action.error} />
      <section className="panel">
        {data?.length ? (
          <div className="scroll">
            <table className="rows">
              <thead>
                <tr>
                  <th>Address</th>
                  <th>Reason</th>
                  <th>Created by</th>
                  <th>Created</th>
                  <th>State</th>
                  <th>
                    <span className="sr">Action</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {data.map((block) => (
                  <tr key={block.id}>
                    <td className="mono">{block.ip}</td>
                    <td>
                      {block.alertId ? (
                        <a href={`#/alerts/${block.alertId}`}>{block.reason}</a>
                      ) : (
                        block.reason
                      )}
                    </td>
                    <td>{block.createdBy}</td>
                    <td>{time(block.createdAt)}</td>
                    <td>{state(block)}</td>
                    <td>
                      {canAct && !block.releasedAt && block.expiresAt > Date.now() && (
                        <button
                          type="button"
                          className="link"
                          disabled={action.busy}
                          onClick={() =>
                            action.run(() => api(`/blocks/${block.id}`, 'DELETE').then(reload))
                          }
                        >
                          Release
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <Status error={error} loading={!data && !error} empty="Nothing has been blocked yet." />
        )}
      </section>
    </>
  )
}

export function Events({ initial }: { initial: string }) {
  const [query, setQuery] = useState(initial)
  const [source, setSource] = useState('')
  const [text, setText] = useState(initial)
  const { data, error } = useApi<LogEvent[]>(
    `/events?q=${encodeURIComponent(query)}${source && `&source=${source}`}`,
  )
  return (
    <>
      <div className="title">
        <h1>Events</h1>
      </div>
      <form
        className="filters"
        onSubmit={(event) => {
          event.preventDefault()
          setQuery(text)
        }}
      >
        <label className="wide">
          Search raw logs
          <input
            type="search"
            value={text}
            maxLength={200}
            onChange={(event) => setText(event.target.value)}
            placeholder="Address, username or path"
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
        <button className="primary">Search</button>
      </form>
      <section className="panel">
        {data?.length ? (
          <>
            <div className="scroll">
              <table className="rows">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Source</th>
                    <th>Outcome</th>
                    <th>Raw log</th>
                  </tr>
                </thead>
                <tbody>
                  {data.map((event) => (
                    <tr key={event.id}>
                      <td className="nowrap">{time(event.ts)}</td>
                      <td>{event.source}</td>
                      <td>{event.outcome}</td>
                      <td className="mono raw">{event.raw}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {data.length === 200 && (
              <p className="caption">Showing the latest 200. Search to narrow the results.</p>
            )}
          </>
        ) : (
          <Status error={error} loading={!data && !error} empty="No events match this search." />
        )}
      </section>
    </>
  )
}

export function Rules() {
  const { data, error } = useApi<Rule[]>('/rules')
  const tactics = Map.groupBy(data ?? [], (rule) => rule.mitre.tactic)
  const logic = (rule: Rule) =>
    [
      rule.threshold &&
        `${rule.threshold.count} ${rule.threshold.distinct ? `different ${rule.threshold.distinct}s` : 'events'} in ${duration(rule.threshold.window)}`,
      rule.precededBy &&
        `after ${rule.precededBy.count} failures in ${duration(rule.precededBy.window)}`,
    ]
      .filter(Boolean)
      .join(', ') || 'any match'
  return (
    <>
      <div className="title">
        <h1>Detection rules</h1>
      </div>
      <p className="lede">
        Rules live in version control as YAML. Each one has a test that must fire and a test that
        must stay quiet.
      </p>
      {data ? (
        [...tactics].map(([tactic, rules]) => (
          <Panel key={tactic} title={tactic}>
            <div className="scroll">
              <table className="rows">
                <thead>
                  <tr>
                    <th>Rule</th>
                    <th>ATT&CK technique</th>
                    <th>Severity</th>
                    <th>Fires on</th>
                    <th>Automatic block</th>
                  </tr>
                </thead>
                <tbody>
                  {rules.map((rule) => (
                    <tr key={rule.id}>
                      <td className="rule-name">
                        <b>{rule.title}</b>
                        <p className="muted">{rule.description}</p>
                      </td>
                      <td>
                        <a
                          href={`https://attack.mitre.org/techniques/${rule.mitre.technique.replace('.', '/')}/`}
                          target="_blank"
                          rel="noreferrer"
                        >
                          {rule.mitre.technique}
                        </a>{' '}
                        {rule.mitre.name}
                      </td>
                      <td>
                        <SeverityBadge value={rule.severity} />
                      </td>
                      <td>{logic(rule)}</td>
                      <td>{rule.response ? duration(rule.response.blockFor) : 'none'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        ))
      ) : (
        <Status error={error} loading={!error} />
      )}
    </>
  )
}

export function Audit() {
  const { data, error } = useApi<AuditEntry[]>('/audit')
  return (
    <>
      <div className="title">
        <h1>Audit log</h1>
      </div>
      <section className="panel">
        {data?.length ? (
          <div className="scroll">
            <table className="rows">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Actor</th>
                  <th>Action</th>
                  <th>Target</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {data.map((row) => (
                  <tr key={row.id}>
                    <td className="nowrap">{time(row.ts)}</td>
                    <td>{row.actor}</td>
                    <td className="mono">{row.action}</td>
                    <td className="mono">{row.target}</td>
                    <td>{row.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <Status error={error} loading={!data && !error} empty="No entries yet." />
        )}
      </section>
    </>
  )
}
