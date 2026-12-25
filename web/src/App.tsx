import { useEffect, useState } from 'react'
import { AlertPage } from './AlertPage.tsx'
import { Alerts } from './Alerts.tsx'
import { api, ApiError, type Me } from './api.ts'
import { Audit } from './Audit.tsx'
import { Blocks } from './Blocks.tsx'
import { Events } from './Events.tsx'
import { Login } from './Login.tsx'
import { Overview } from './Overview.tsx'
import { Rules } from './Rules.tsx'
import { ErrorMessage } from './ui.tsx'

const LINKS = [
  { path: '', text: 'Overview' },
  { path: 'alerts', text: 'Alerts' },
  { path: 'blocks', text: 'Blocklist' },
  { path: 'events', text: 'Events' },
  { path: 'rules', text: 'Rules' },
]

export function App() {
  const [me, setMe] = useState<Me | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  async function loadUser() {
    try {
      setMe(await api<Me>('/me'))
    } catch (failure) {
      const signedOut = failure instanceof ApiError && failure.status === 401
      if (!signedOut) setError('Could not reach the server. Reload to try again.')
    }
    setLoading(false)
  }

  useEffect(() => {
    const signOut = () => setMe(null)
    window.addEventListener('signed-out', signOut)
    loadUser()
    return () => window.removeEventListener('signed-out', signOut)
  }, [])

  if (loading) return <p>Loading...</p>
  if (error) return <ErrorMessage text={error} />
  if (!me) return <Login onLogin={loadUser} />
  return <Console me={me} onSignOut={() => setMe(null)} />
}

function Console({ me, onSignOut }: { me: Me; onSignOut: () => void }) {
  const [path, search] = useHash().split('?')
  const [section, id] = path.split('/')
  const connected = useLiveUpdates()

  async function signOut() {
    await api('/logout', 'POST')
    onSignOut()
  }

  return (
    <>
      <header className="topbar">
        <strong>Watchtower</strong>
        <nav>
          {LINKS.map((link) => (
            <NavLink key={link.path} {...link} current={section} />
          ))}
          {me.role === 'admin' && <NavLink path="audit" text="Audit log" current={section} />}
        </nav>
        <div className="user">
          <span>{me.mode} mode</span>
          <span>{me.username}</span>
          <button onClick={signOut}>Sign out</button>
        </div>
      </header>
      {!connected && (
        <p className="offline" role="status">
          Connection lost. Trying to reconnect, data may be out of date.
        </p>
      )}
      <main>
        <Page section={section} id={id} search={search} me={me} />
      </main>
    </>
  )
}

function NavLink({ path, text, current }: { path: string; text: string; current: string }) {
  return (
    <a href={`#/${path}`} aria-current={path === current ? 'page' : undefined}>
      {text}
    </a>
  )
}

interface PageProps {
  section: string
  id?: string
  search?: string
  me: Me
}

function Page({ section, id, search, me }: PageProps) {
  if (section === 'alerts' && id) return <AlertPage key={id} id={id} me={me} />
  if (section === 'alerts') return <Alerts />
  if (section === 'blocks') return <Blocks me={me} />
  if (section === 'rules') return <Rules />
  if (section === 'audit' && me.role === 'admin') return <Audit />
  if (section === 'events') {
    const query = new URLSearchParams(search).get('q') ?? ''
    return <Events key={query} initialSearch={query} />
  }
  return <Overview />
}

function useHash(): string {
  const [hash, setHash] = useState(location.hash)

  useEffect(() => {
    const update = () => setHash(location.hash)
    window.addEventListener('hashchange', update)
    return () => window.removeEventListener('hashchange', update)
  }, [])

  return hash.replace(/^#\/?/, '')
}

function useLiveUpdates(): boolean {
  const [connected, setConnected] = useState(true)

  useEffect(() => {
    const stream = new EventSource('/api/stream')
    stream.onopen = () => setConnected(true)
    stream.onerror = () => setConnected(false)
    stream.onmessage = () => window.dispatchEvent(new Event('soc-change'))
    return () => stream.close()
  }, [])

  return connected
}
