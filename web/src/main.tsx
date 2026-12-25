import { StrictMode, useEffect, useState, type FormEvent } from 'react'
import { createRoot } from 'react-dom/client'
import { AlertPage, Alerts } from './Alerts.tsx'
import { api, ApiError, type Me } from './api.ts'
import icon from './icon.svg'
import { Overview } from './Overview.tsx'
import { Audit, Blocks, Events, Rules } from './Pages.tsx'
import './styles.css'
import { Status, useAction } from './ui.tsx'

const NAV = [
  ['', 'Overview'],
  ['alerts', 'Alerts'],
  ['blocks', 'Blocklist'],
  ['events', 'Events'],
  ['rules', 'Rules'],
] as const

function useHash(): string {
  const [hash, setHash] = useState(location.hash)
  useEffect(() => {
    const update = () => setHash(location.hash)
    window.addEventListener('hashchange', update)
    return () => window.removeEventListener('hashchange', update)
  }, [])
  return hash.replace(/^#\/?/, '')
}

function Login({ onDone }: { onDone: () => void }) {
  const { busy, error, run } = useAction()
  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    const fields = new FormData(event.currentTarget)
    if (
      await run(() =>
        api('/login', 'POST', {
          username: fields.get('username'),
          password: fields.get('password'),
        }),
      )
    )
      onDone()
  }
  return (
    <main className="login">
      <form onSubmit={submit}>
        <img src={icon} alt="" width="40" height="40" />
        <h1>Watchtower SOC</h1>
        <label>
          Username
          <input name="username" autoComplete="username" required autoFocus />
        </label>
        <label>
          Password
          <input name="password" type="password" autoComplete="current-password" required />
        </label>
        <Status error={error} />
        <button className="primary" disabled={busy}>
          {busy ? 'Signing in…' : 'Sign in'}
        </button>
      </form>
    </main>
  )
}

function Console({ me, onSignOut }: { me: Me; onSignOut: () => void }) {
  const [path = '', search] = useHash().split('?')
  const [section = '', id] = path.split('/')
  const [live, setLive] = useState(false)

  useEffect(() => {
    const stream = new EventSource('/api/stream')
    stream.onopen = () => setLive(true)
    stream.onerror = () => setLive(false)
    stream.onmessage = () => window.dispatchEvent(new Event('soc-change'))
    return () => stream.close()
  }, [])

  const q = new URLSearchParams(search).get('q') ?? ''
  const page =
    section === 'alerts' ? (
      id ? (
        <AlertPage key={id} id={id} me={me} />
      ) : (
        <Alerts />
      )
    ) : section === 'blocks' ? (
      <Blocks me={me} />
    ) : section === 'events' ? (
      <Events key={q} initial={q} />
    ) : section === 'rules' ? (
      <Rules />
    ) : section === 'audit' && me.role === 'admin' ? (
      <Audit />
    ) : (
      <Overview />
    )

  return (
    <div className="shell">
      <nav aria-label="Main">
        <a className="brand" href="#/">
          <img src={icon} alt="" width="26" height="26" />
          Watchtower
        </a>
        <ul>
          {[...NAV, ...(me.role === 'admin' ? [['audit', 'Audit log'] as const] : [])].map(
            ([key, text]) => (
              <li key={key}>
                <a href={`#/${key}`} aria-current={section === key ? 'page' : undefined}>
                  {text}
                </a>
              </li>
            ),
          )}
        </ul>
        <div className="session">
          <span className={live ? 'live on' : 'live'}>{live ? 'Live' : 'Reconnecting…'}</span>
          <span>Response: {me.mode}</span>
          <span>
            {me.username} ({me.role})
          </span>
          <button
            type="button"
            className="link"
            onClick={() => api('/logout', 'POST').finally(onSignOut)}
          >
            Sign out
          </button>
        </div>
      </nav>
      <main>{page}</main>
    </div>
  )
}

function App() {
  const [me, setMe] = useState<Me | null>()
  const [error, setError] = useState<string>()
  const load = () =>
    api<Me>('/me').then(setMe, (failure: Error) => {
      if (failure instanceof ApiError && failure.status === 401) setMe(null)
      else setError('Watchtower is not reachable. Reload to try again.')
    })
  useEffect(() => {
    void load()
    const signedOut = () => setMe(null)
    window.addEventListener('signed-out', signedOut)
    return () => window.removeEventListener('signed-out', signedOut)
  }, [])
  if (error) return <Status error={error} />
  if (me === undefined) return <Status loading />
  return me ? <Console me={me} onSignOut={() => setMe(null)} /> : <Login onDone={load} />
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
