import { useEffect, useState } from 'react'
import { api } from './api.ts'

export function useApi<T>(path: string) {
  const [data, setData] = useState<T>()
  const [error, setError] = useState('')
  const [version, setVersion] = useState(0)

  function reload() {
    setVersion((current) => current + 1)
  }

  useEffect(() => {
    let ignore = false

    async function load() {
      try {
        const result = await api<T>(path)
        if (ignore) return
        setData(result)
        setError('')
      } catch (failure) {
        if (!ignore) setError((failure as Error).message)
      }
    }

    load()
    return () => {
      ignore = true
    }
  }, [path, version])

  useEffect(() => {
    window.addEventListener('soc-change', reload)
    return () => window.removeEventListener('soc-change', reload)
  }, [])

  return { data, error, reload }
}

export function useAction() {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function run(work: () => Promise<unknown>): Promise<boolean> {
    setBusy(true)
    setError('')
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
