import { useState, type FormEvent } from 'react'
import { Link, createFileRoute, useNavigate } from '@tanstack/react-router'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { KeyRound, Mail, ShieldCheck, ArrowRight, CheckCircle2 } from 'lucide-react'
import { api, isMockApi } from '@/api/client'
import { ApiError } from '@/api/types'
import {
  BrandMark,
  Button,
  Card,
  FieldLabel,
  Input,
  Spinner,
  ThemeToggle,
  useToast,
} from '@/components/ui'

export const Route = createFileRoute('/signin')({
  component: SignInPage,
})

function SignInPage() {
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const { notify } = useToast()

  const [email, setEmail] = useState('')
  const [linkSentTo, setLinkSentTo] = useState<string | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const optionsQuery = useQuery({
    queryKey: ['auth', 'options'],
    queryFn: () => api.getAuthOptions(),
  })

  const passkeyMutation = useMutation({
    mutationFn: () => api.loginWithPasskey(),
    onSuccess: (me) => {
      queryClient.setQueryData(['auth', 'me'], me)
      notify(`Signed in as ${me.user.name}`, 'success')
      void navigate({ to: '/documents', replace: true })
    },
    onError: (err) => {
      setErrorMsg(err instanceof ApiError ? err.message : 'Passkey sign-in failed.')
    },
  })

  const emailLinkMutation = useMutation({
    mutationFn: (addr: string) => api.sendEmailSignInLink({ email: addr }),
    onSuccess: (_res, addr) => {
      setErrorMsg(null)
      setLinkSentTo(addr)
    },
    onError: (err) => {
      setErrorMsg(err instanceof ApiError ? err.message : 'Unable to send sign-in link.')
    },
  })

  const oidcMutation = useMutation({
    mutationFn: (providerId: string) => api.startOidcLogin(providerId),
    onSuccess: (me) => {
      if (me) {
        queryClient.setQueryData(['auth', 'me'], me)
        notify(`Signed in as ${me.user.name}`, 'success')
        void navigate({ to: '/documents', replace: true })
      }
    },
    onError: (err) => {
      setErrorMsg(err instanceof ApiError ? err.message : 'SSO sign-in failed.')
    },
  })

  const handleEmailSubmit = (e: FormEvent) => {
    e.preventDefault()
    setErrorMsg(null)
    emailLinkMutation.mutate(email.trim())
  }

  const options = optionsQuery.data

  return (
    <div className="min-h-dvh flex flex-col justify-between px-4 py-6 sm:px-6">
      <header className="mx-auto w-full max-w-md flex items-center justify-between">
        <BrandMark />
        <ThemeToggle />
      </header>

      <main className="mx-auto w-full max-w-md my-auto py-8">
        <Card className="p-6 sm:p-8 space-y-6">
          <div className="space-y-1.5">
            <h1 className="text-xl font-semibold tracking-tight">Sign in to VisiSign</h1>
            <p className="text-sm text-[var(--text-secondary)]">
              Send documents for signature and manage completed records.
            </p>
          </div>

          {optionsQuery.isLoading && <Spinner label="Checking sign-in methods…" />}

          {optionsQuery.isError && (
            <div className="rounded-lg border border-[var(--danger)]/30 bg-[var(--danger-soft)] p-3 text-xs text-[var(--danger-text)]">
              Could not load sign-in options. Try refreshing the page.
            </div>
          )}

          {errorMsg && (
            <div className="rounded-lg border border-[var(--danger)]/30 bg-[var(--danger-soft)] p-3 text-xs text-[var(--danger-text)]">
              {errorMsg}
            </div>
          )}

          {options && (
            <div className="space-y-5">
              {options.passkey_enabled && (
                <Button
                  variant="primary"
                  size="lg"
                  className="w-full"
                  loading={passkeyMutation.isPending}
                  onClick={() => {
                    setErrorMsg(null)
                    passkeyMutation.mutate()
                  }}
                >
                  <KeyRound className="h-4 w-4" />
                  Sign in with a passkey
                </Button>
              )}

              {options.oidc_providers.length > 0 && (
                <div className="space-y-2">
                  {options.oidc_providers.map((provider) => (
                    <Button
                      key={provider.id}
                      variant="secondary"
                      size="lg"
                      className="w-full justify-between"
                      loading={
                        oidcMutation.isPending && oidcMutation.variables === provider.id
                      }
                      onClick={() => {
                        setErrorMsg(null)
                        oidcMutation.mutate(provider.id)
                      }}
                    >
                      <span className="inline-flex items-center gap-2">
                        <ShieldCheck className="h-4 w-4 text-[var(--text-muted)]" />
                        Continue with {provider.name}
                      </span>
                      <ArrowRight className="h-4 w-4 text-[var(--text-muted)]" />
                    </Button>
                  ))}
                </div>
              )}

              {options.email_link_enabled && (
                <>
                  {(options.passkey_enabled || options.oidc_providers.length > 0) && (
                    <div className="relative flex items-center">
                      <div className="flex-1 border-t border-[var(--border-default)]" />
                      <span className="px-3 text-xs text-[var(--text-muted)]">or</span>
                      <div className="flex-1 border-t border-[var(--border-default)]" />
                    </div>
                  )}

                  {linkSentTo ? (
                    <div className="rounded-xl border border-[var(--border-default)] bg-[var(--bg-subtle)] p-4 space-y-2">
                      <div className="flex items-center gap-2 text-sm font-medium text-[var(--success-text)]">
                        <CheckCircle2 className="h-4 w-4" />
                        Check your inbox
                      </div>
                      <p className="text-xs text-[var(--text-secondary)]">
                        We sent a one-time sign-in link to{' '}
                        <span className="font-medium text-[var(--text-primary)]">
                          {linkSentTo}
                        </span>
                        . It expires in 15 minutes.
                      </p>
                      <button
                        type="button"
                        onClick={() => setLinkSentTo(null)}
                        className="text-xs font-medium text-[var(--brand)] hover:underline cursor-pointer"
                      >
                        Use a different email
                      </button>
                    </div>
                  ) : (
                    <form onSubmit={handleEmailSubmit} className="space-y-3">
                      <div>
                        <FieldLabel htmlFor="signin-email">Email address</FieldLabel>
                        <Input
                          id="signin-email"
                          type="email"
                          required
                          autoComplete="email"
                          placeholder="you@company.com"
                          value={email}
                          onChange={(e) => setEmail(e.target.value)}
                        />
                      </div>
                      <Button
                        type="submit"
                        variant="secondary"
                        size="lg"
                        className="w-full"
                        loading={emailLinkMutation.isPending}
                      >
                        <Mail className="h-4 w-4" />
                        Email me a sign-in link
                      </Button>
                    </form>
                  )}
                </>
              )}
            </div>
          )}
        </Card>

        {isMockApi && (
          <div className="mt-4 rounded-xl border border-dashed border-[var(--border-strong)] bg-[var(--bg-subtle)] px-4 py-3 text-xs text-[var(--text-secondary)] flex flex-wrap items-center justify-between gap-2">
            <span>Mock API active</span>
            <div className="flex items-center gap-3">
              <Link to="/setup" className="font-medium text-[var(--brand)] hover:underline">
                First-run setup
              </Link>
              <Link
                to="/sign/$token"
                params={{ token: 'demo-sign-token-elena' }}
                className="font-medium text-[var(--brand)] hover:underline"
              >
                Demo signing link
              </Link>
            </div>
          </div>
        )}
      </main>

      <footer className="mx-auto w-full max-w-md text-center text-xs text-[var(--text-muted)]">
        VisiSign · Open-source electronic signatures
      </footer>
    </div>
  )
}
