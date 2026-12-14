import { useEffect, useState } from 'react'
import { createFileRoute, useNavigate } from '@tanstack/react-router'
import { useQueryClient } from '@tanstack/react-query'
import { AlertCircle } from 'lucide-react'
import { api } from '@/api/client'
import { ApiError, type SigningSessionResponse } from '@/api/types'
import { BrandMark, Card, Spinner } from '@/components/ui'

export const Route = createFileRoute('/sign/$token')({
  component: SignTokenExchangePage,
})

// Deduplicate token exchange across React StrictMode double-mounts so the
// one-time token is POSTed strictly once.
const inflightExchanges = new Map<string, Promise<SigningSessionResponse>>()

function exchangeOnce(token: string): Promise<SigningSessionResponse> {
  const existing = inflightExchanges.get(token)
  if (existing) return existing
  const promise = api.exchangeSignToken({ token }).finally(() => {
    setTimeout(() => inflightExchanges.delete(token), 5000)
  })
  inflightExchanges.set(token, promise)
  return promise
}

function SignTokenExchangePage() {
  const { token } = Route.useParams()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let cancelled = false
    // Immediately scrub token from visible URL if still present on error/success
    exchangeOnce(token)
      .then((res) => {
        if (cancelled) return
        queryClient.setQueryData(['sign', 'session'], res)
        void navigate({ to: '/sign', replace: true })
      })
      .catch((err: unknown) => {
        if (cancelled) return
        window.history.replaceState(null, '', '/sign')
        setError(
          err instanceof ApiError
            ? err.message
            : 'This signing link is invalid or has expired.',
        )
      })

    return () => {
      cancelled = true
    }
  }, [token, navigate, queryClient])

  return (
    <div className="min-h-dvh flex flex-col items-center justify-center p-6">
      <div className="mb-6">
        <BrandMark />
      </div>
      {error ? (
        <Card className="max-w-md w-full p-6 text-center space-y-3">
          <AlertCircle className="mx-auto h-7 w-7 text-[var(--danger)]" />
          <h1 className="text-base font-semibold">Unable to open signing link</h1>
          <p className="text-sm text-[var(--text-secondary)]">{error}</p>
          <p className="text-xs text-[var(--text-muted)]">
            Contact the sender to request a new signing link.
          </p>
        </Card>
      ) : (
        <Spinner label="Opening document securely…" />
      )}
    </div>
  )
}
