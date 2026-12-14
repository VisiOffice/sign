import { useEffect, useRef, useState, type FormEvent } from 'react'
import { createFileRoute, useNavigate } from '@tanstack/react-router'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2, KeyRound, UserCheck } from 'lucide-react'
import { api } from '@/api/client'
import { ApiError } from '@/api/types'
import {
  BrandMark,
  Button,
  Card,
  FieldLabel,
  Input,
  ThemeToggle,
  useToast,
} from '@/components/ui'

export const Route = createFileRoute('/setup')({
  component: SetupPage,
})

function SetupPage() {
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const { notify } = useToast()

  const setupTokenRef = useRef<string | undefined>(undefined)
  const [step, setStep] = useState<'admin' | 'passkey'>('admin')
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [passkeyDone, setPasskeyDone] = useState(false)

  // Capture any one-time setup token from query string and strip it from browser history
  useEffect(() => {
    const params = new URLSearchParams(window.location.search)
    const token = params.get('token')
    if (token) {
      setupTokenRef.current = token
      window.history.replaceState(null, '', window.location.pathname)
    }
  }, [])

  const createAdminMutation = useMutation({
    mutationFn: () =>
      api.completeSetup({
        token: setupTokenRef.current,
        name: name.trim(),
        email: email.trim(),
      }),
    onSuccess: (res) => {
      queryClient.setQueryData(['auth', 'me'], res)
      setErrorMsg(null)
      setStep('passkey')
    },
    onError: (err) => {
      setErrorMsg(err instanceof ApiError ? err.message : 'Unable to create admin account.')
    },
  })

  const registerPasskeyMutation = useMutation({
    mutationFn: async () => {
      const challenge = await api.beginPasskeyRegistration()
      return api.finishPasskeyRegistration({
        credential_id: `cred_${challenge.challenge}`,
        label: 'Primary passkey',
      })
    },
    onSuccess: () => {
      setPasskeyDone(true)
      notify('Passkey registered', 'success')
    },
    onError: (err) => {
      setErrorMsg(err instanceof ApiError ? err.message : 'Passkey registration failed.')
    },
  })

  const handleAdminSubmit = (e: FormEvent) => {
    e.preventDefault()
    setErrorMsg(null)
    createAdminMutation.mutate()
  }

  return (
    <div className="min-h-dvh flex flex-col justify-between px-4 py-6 sm:px-6">
      <header className="mx-auto w-full max-w-md flex items-center justify-between">
        <BrandMark />
        <ThemeToggle />
      </header>

      <main className="mx-auto w-full max-w-md my-auto py-8">
        <Card className="p-6 sm:p-8 space-y-6">
          <div className="flex items-center gap-2 text-xs font-medium text-[var(--text-muted)]">
            <span
              className={`inline-flex h-5 w-5 items-center justify-center rounded-full text-[11px] ${
                step === 'admin'
                  ? 'bg-[var(--brand)] text-white'
                  : 'bg-[var(--success-soft)] text-[var(--success-text)]'
              }`}
            >
              1
            </span>
            <span className={step === 'admin' ? 'text-[var(--text-primary)]' : ''}>
              Admin account
            </span>
            <span className="text-[var(--border-strong)]">/</span>
            <span
              className={`inline-flex h-5 w-5 items-center justify-center rounded-full text-[11px] ${
                step === 'passkey'
                  ? 'bg-[var(--brand)] text-white'
                  : 'bg-[var(--bg-subtle)] text-[var(--text-muted)]'
              }`}
            >
              2
            </span>
            <span className={step === 'passkey' ? 'text-[var(--text-primary)]' : ''}>
              Add passkey
            </span>
          </div>

          {errorMsg && (
            <div className="rounded-lg border border-[var(--danger)]/30 bg-[var(--danger-soft)] p-3 text-xs text-[var(--danger-text)]">
              {errorMsg}
            </div>
          )}

          {step === 'admin' ? (
            <form onSubmit={handleAdminSubmit} className="space-y-4">
              <div className="space-y-1">
                <h1 className="text-xl font-semibold tracking-tight">
                  Set up your VisiSign instance
                </h1>
                <p className="text-sm text-[var(--text-secondary)]">
                  Create the first administrator account to manage documents and team settings.
                </p>
              </div>

              <div>
                <FieldLabel htmlFor="setup-name">Full name</FieldLabel>
                <Input
                  id="setup-name"
                  required
                  autoComplete="name"
                  placeholder="Claire Bennett"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
              </div>

              <div>
                <FieldLabel htmlFor="setup-email">Work email</FieldLabel>
                <Input
                  id="setup-email"
                  type="email"
                  required
                  autoComplete="email"
                  placeholder="claire@company.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                />
              </div>

              <Button
                type="submit"
                variant="primary"
                size="lg"
                className="w-full"
                loading={createAdminMutation.isPending}
              >
                <UserCheck className="h-4 w-4" />
                Create admin account
              </Button>
            </form>
          ) : (
            <div className="space-y-5">
              <div className="space-y-1">
                <h1 className="text-xl font-semibold tracking-tight">Add a passkey</h1>
                <p className="text-sm text-[var(--text-secondary)]">
                  Protect <span className="font-medium text-[var(--text-primary)]">{email}</span>{' '}
                  with a hardware security key, Touch ID, Face ID, or device passkey.
                </p>
              </div>

              {passkeyDone ? (
                <div className="rounded-xl border border-[var(--border-default)] bg-[var(--success-soft)] p-4 flex items-start gap-3">
                  <CheckCircle2 className="h-5 w-5 text-[var(--success)] shrink-0 mt-0.5" />
                  <div className="space-y-0.5">
                    <p className="text-sm font-medium text-[var(--success-text)]">
                      Passkey added
                    </p>
                    <p className="text-xs text-[var(--text-secondary)]">
                      Your account is ready. You can add additional passkeys later in Settings.
                    </p>
                  </div>
                </div>
              ) : (
                <Button
                  variant="primary"
                  size="lg"
                  className="w-full"
                  loading={registerPasskeyMutation.isPending}
                  onClick={() => {
                    setErrorMsg(null)
                    registerPasskeyMutation.mutate()
                  }}
                >
                  <KeyRound className="h-4 w-4" />
                  Register passkey on this device
                </Button>
              )}

              <div className="flex items-center justify-between pt-2 border-t border-[var(--border-default)]">
                {!passkeyDone ? (
                  <button
                    type="button"
                    onClick={() => void navigate({ to: '/documents', replace: true })}
                    className="text-xs text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
                  >
                    Skip for now
                  </button>
                ) : (
                  <span />
                )}
                {passkeyDone && (
                  <Button
                    variant="primary"
                    onClick={() => void navigate({ to: '/documents', replace: true })}
                  >
                    Open VisiSign
                  </Button>
                )}
              </div>
            </div>
          )}
        </Card>
      </main>

      <footer className="mx-auto w-full max-w-md text-center text-xs text-[var(--text-muted)]">
        First-run administrator setup
      </footer>
    </div>
  )
}
