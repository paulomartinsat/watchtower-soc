import type { FormEvent } from 'react'
import { api } from './api.ts'
import { useAction } from './hooks.ts'
import { ErrorMessage } from './ui.tsx'

export function Login({ onLogin }: { onLogin: () => void }) {
  const { busy, error, run } = useAction()

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    const body = { username: form.get('username'), password: form.get('password') }
    const ok = await run(() => api('/login', 'POST', body))
    if (ok) onLogin()
  }

  return (
    <main className="login">
      <h1>Watchtower</h1>
      <form onSubmit={submit}>
        <label>
          Username
          <input name="username" autoComplete="username" required autoFocus />
        </label>
        <label>
          Password
          <input name="password" type="password" autoComplete="current-password" required />
        </label>
        <ErrorMessage text={error} />
        <button disabled={busy}>Sign in</button>
      </form>
    </main>
  )
}
