import type { Severity } from './api.ts'

export function SeverityLabel({ value }: { value: Severity }) {
  return <span className={`severity ${value}`}>{value}</span>
}

export function ErrorMessage({ text }: { text: string }) {
  if (!text) return null
  return (
    <p className="error" role="alert">
      {text}
    </p>
  )
}
