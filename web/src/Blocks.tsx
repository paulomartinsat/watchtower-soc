import type { FormEvent } from 'react'
import { api, type Block, type Me } from './api.ts'
import { formatDuration, formatTime } from './format.ts'
import { useAction, useApi } from './hooks.ts'
import { ErrorMessage } from './ui.tsx'

export function Blocks({ me }: { me: Me }) {
  const { data: blocks, error, reload } = useApi<Block[]>('/blocks')
  const action = useAction()
  const canEdit = me.role !== 'viewer'

  async function addBlock(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const fields = new FormData(form)
    const body = {
      ip: String(fields.get('ip')).trim(),
      reason: fields.get('reason'),
      hours: Number(fields.get('hours')),
    }
    const ok = await action.run(() => api('/blocks', 'POST', body))
    if (ok) {
      form.reset()
      reload()
    }
  }

  async function release(id: number) {
    const ok = await action.run(() => api(`/blocks/${id}`, 'DELETE'))
    if (ok) reload()
  }

  return (
    <>
      <h1>Blocklist</h1>
      {me.mode === 'monitor' && (
        <p>Watchtower is in monitor mode. Blocks are recorded but not enforced.</p>
      )}
      {canEdit && (
        <form className="filters" onSubmit={addBlock}>
          <label>
            IP address
            <input name="ip" required maxLength={45} />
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
          <button disabled={action.busy}>Block</button>
        </form>
      )}
      <ErrorMessage text={action.error || error} />
      {blocks?.length === 0 && <p>Nothing has been blocked yet.</p>}
      {blocks && blocks.length > 0 && (
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th>Address</th>
                <th>Reason</th>
                <th>Created by</th>
                <th>Created</th>
                <th>State</th>
                {canEdit && <th>Action</th>}
              </tr>
            </thead>
            <tbody>
              {blocks.map((block) => (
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
                  <td className="nowrap">{formatTime(block.createdAt)}</td>
                  <td>{describeState(block)}</td>
                  {canEdit && (
                    <td>
                      {isActive(block) && (
                        <button disabled={action.busy} onClick={() => release(block.id)}>
                          Release
                        </button>
                      )}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  )
}

function isActive(block: Block): boolean {
  return block.releasedAt === null && block.expiresAt > Date.now()
}

function describeState(block: Block): string {
  if (block.releasedAt) return `released by ${block.releasedBy}`
  if (!isActive(block)) return 'expired'

  const timeLeft = formatDuration(block.expiresAt - Date.now())
  return block.mode === 'monitor' ? `not enforced, ${timeLeft} left` : `active, ${timeLeft} left`
}
