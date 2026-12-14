import { useEffect, useMemo, useState, type FormEvent } from 'react'
import { createFileRoute } from '@tanstack/react-router'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AlertCircle,
  ArrowDown,
  Check,
  CheckCircle2,
  Clock,
  Download,
  FileCheck2,
  Lock,
  Mail,
  PenTool,
  XCircle,
} from 'lucide-react'
import { api, isMockApi } from '@/api/client'
import {
  ApiError,
  type EnvelopeField,
  type FieldSubmission,
  type SigningSession,
} from '@/api/types'
import {
  downloadPdfBytes,
  formatDateTime,
  getFieldTypeMeta,
  todayIsoDate,
} from '@/lib/format'
import { useTheme } from '@/lib/theme'
import { PdfDocumentViewer } from '@/components/pdf/PdfDocumentViewer'
import { SignatureDialog } from '@/components/signature/SignatureDialog'
import {
  BrandMark,
  Button,
  Card,
  Dialog,
  FieldLabel,
  Input,
  Spinner,
  Textarea,
  ThemeToggle,
  useToast,
} from '@/components/ui'

export const Route = createFileRoute('/sign/')({
  component: SigningPage,
})

interface LocalFieldValue {
  value: string
  signatureDataUrl?: string | null
}

function isFieldFilled(field: EnvelopeField, draft: LocalFieldValue | undefined): boolean {
  if (field.type === 'signature' || field.type === 'initials') {
    return Boolean(draft?.signatureDataUrl || draft?.value?.trim())
  }
  if (field.type === 'checkbox') {
    return draft?.value === 'true'
  }
  return Boolean(draft?.value?.trim())
}

function getInitials(name: string): string {
  return name
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 3)
    .map((p) => p[0]?.toUpperCase() ?? '')
    .join('')
}

function SigningPage() {
  const queryClient = useQueryClient()
  const { notify } = useToast()
  const { setBrandColor } = useTheme()

  const sessionQuery = useQuery({
    queryKey: ['sign', 'session'],
    queryFn: () => api.getSigningSession(),
    staleTime: Infinity, // Keep this tab bound to the identity it opened.
    refetchOnReconnect: false,
    refetchOnWindowFocus: false,
  })

  const session = sessionQuery.data?.session ?? null

  const isVerificationPhase = Boolean(
    session &&
      (session.status === 'active' || session.status === 'verification_required'),
  )
  const needsAccessCode = Boolean(
    isVerificationPhase &&
      session?.requires_access_code &&
      !session.access_code_verified,
  )
  const needsEmailCode = Boolean(
    isVerificationPhase &&
      !needsAccessCode &&
      session?.requires_email_code &&
      !session.email_code_verified,
  )
  const isVerified = Boolean(
    session &&
      session.status === 'active' &&
      (!session.requires_access_code || session.access_code_verified) &&
      (!session.requires_email_code || Boolean(session.email_code_verified)),
  )

  useEffect(() => {
    if (session?.organisation_brand_color) {
      setBrandColor(session.organisation_brand_color)
    }
    return () => setBrandColor(null)
  }, [session?.organisation_brand_color, setBrandColor])

  const pdfQuery = useQuery({
    queryKey: ['sign', 'document', session?.envelope_id, session?.signer.id],
    queryFn: () => api.getSigningDocumentPdf(session!),
    enabled: Boolean(isVerified && session?.consented_at),
  })

  // Local signing form state
  const [sessionExpired, setSessionExpired] = useState(false)
  const [accessCode, setAccessCode] = useState('')
  const [accessError, setAccessError] = useState<string | null>(null)
  const [accessLocked, setAccessLocked] = useState(false)
  const [emailCode, setEmailCode] = useState('')
  const [emailCodeSent, setEmailCodeSent] = useState(false)
  const [showEmailCodeInput, setShowEmailCodeInput] = useState(false)
  const [emailCodeError, setEmailCodeError] = useState<string | null>(null)
  const [emailCodeLocked, setEmailCodeLocked] = useState(false)
  const [consentChecked, setConsentChecked] = useState(false)

  const [values, setValues] = useState<Record<string, LocalFieldValue>>({})
  const [adoptedSignature, setAdoptedSignature] = useState<{
    text: string
    dataUrl: string
  } | null>(null)
  const [adoptedInitials, setAdoptedInitials] = useState<{
    text: string
    dataUrl: string
  } | null>(null)

  const [focusedFieldId, setFocusedFieldId] = useState<string | null>(null)
  const [sigDialogField, setSigDialogField] = useState<EnvelopeField | null>(null)
  const [inputDialogField, setInputDialogField] = useState<EnvelopeField | null>(null)
  const [inputDraft, setInputDraft] = useState('')

  const [declineOpen, setDeclineOpen] = useState(false)
  const [declineReason, setDeclineReason] = useState('')

  // Seed initial values from session fields
  useEffect(() => {
    if (!session) return
    setValues((prev) => {
      const next = { ...prev }
      for (const f of session.fields) {
        const canPrefill = f.type !== 'signature' && f.type !== 'initials'
        const value = f.value ?? (canPrefill ? f.default_value : '') ?? ''
        if (!next[f.id] && (value || f.signature_data_url)) {
          next[f.id] = {
            value,
            signatureDataUrl: f.signature_data_url ?? null,
          }
        }
      }
      return next
    })
  }, [session])

  const orderedFields = useMemo(() => {
    if (!session) return []
    return [...session.fields].sort((a, b) => {
      if (a.page !== b.page) return a.page - b.page
      if (Math.abs(a.y - b.y) > 0.02) return a.y - b.y
      return a.x - b.x
    })
  }, [session])

  const requiredFields = useMemo(
    () => orderedFields.filter((f) => f.required),
    [orderedFields],
  )

  const completedRequiredCount = useMemo(
    () => requiredFields.filter((f) => isFieldFilled(f, values[f.id])).length,
    [requiredFields, values],
  )

  const remainingRequired = useMemo(
    () => requiredFields.filter((f) => !isFieldFilled(f, values[f.id])),
    [requiredFields, values],
  )

  const allRequiredDone =
    requiredFields.length > 0 && remainingRequired.length === 0

  // Mutations
  const verifyCodeMutation = useMutation({
    mutationFn: () => api.verifyAccessCode(session!, { code: accessCode }),
    onSuccess: (res) => {
      queryClient.setQueryData(['sign', 'session'], res)
      setAccessError(null)
      setAccessLocked(false)
    },
    onError: (err) => {
      if (err instanceof ApiError) {
        if (err.code === 'link_invalid') {
          setSessionExpired(true)
          return
        }
        if (err.code === 'code_locked') {
          setAccessLocked(true)
        }
        setAccessError(err.message)
      } else {
        setAccessError('Incorrect access code.')
      }
    },
  })

  const requestEmailCodeMutation = useMutation({
    mutationFn: () => api.requestEmailCode(session!),
    onSuccess: () => {
      setEmailCodeSent(true)
      setShowEmailCodeInput(true)
      setEmailCodeError(null)
      notify('Verification code sent to your email', 'success')
    },
    onError: (err) => {
      if (err instanceof ApiError) {
        if (err.code === 'link_invalid') {
          setSessionExpired(true)
          return
        }
        if (err.code === 'code_locked') {
          setEmailCodeLocked(true)
        }
        setEmailCodeError(err.message)
      } else {
        setEmailCodeError('Unable to send a verification code.')
      }
    },
  })

  const verifyEmailCodeMutation = useMutation({
    mutationFn: () => api.verifyEmailCode(session!, { code: emailCode.trim() }),
    onSuccess: (res) => {
      queryClient.setQueryData(['sign', 'session'], res)
      setEmailCodeError(null)
      setEmailCodeLocked(false)
    },
    onError: (err) => {
      if (err instanceof ApiError) {
        if (err.code === 'link_invalid') {
          setSessionExpired(true)
          return
        }
        if (err.code === 'code_locked') {
          setEmailCodeLocked(true)
          setEmailCodeError(err.message)
          return
        }
        if (err.code === 'code_invalid') {
          setEmailCodeError(
            `${err.message} Check the 6-digit code or request a new one if it has expired (codes are valid for 10 minutes).`,
          )
          return
        }
        setEmailCodeError(err.message)
      } else {
        setEmailCodeError('The verification code could not be verified.')
      }
    },
  })

  const consentMutation = useMutation({
    mutationFn: () => api.acceptConsent(session!, { accepted: true }),
    onSuccess: (res) => {
      queryClient.setQueryData(['sign', 'session'], res)
    },
    onError: (err) => {
      notify(err instanceof ApiError ? err.message : 'Unable to record consent.', 'error')
    },
  })

  const completeMutation = useMutation({
    mutationFn: () => {
      const submissions: FieldSubmission[] = orderedFields.map((f) => ({
        id: f.id,
        value: values[f.id]?.value ?? '',
        signature_data_url: values[f.id]?.signatureDataUrl ?? null,
      }))
      return api.completeSigning(session!, { fields: submissions })
    },
    onSuccess: (res) => {
      queryClient.setQueryData(['sign', 'session'], res)
      notify('Document signed successfully', 'success')
    },
    onError: (err) => {
      notify(err instanceof ApiError ? err.message : 'Unable to finish signing.', 'error')
    },
  })

  const declineMutation = useMutation({
    mutationFn: (reason: string) => api.declineSigning(session!, { reason }),
    onSuccess: (res) => {
      queryClient.setQueryData(['sign', 'session'], res)
      setDeclineOpen(false)
      setDeclineReason('')
      notify('Signing declined', 'info')
    },
    onError: (err) => {
      notify(err instanceof ApiError ? err.message : 'Unable to decline.', 'error')
    },
  })

  const activateField = (field: EnvelopeField) => {
    setFocusedFieldId(field.id)
    if (field.type === 'signature') {
      if (adoptedSignature && !values[field.id]?.signatureDataUrl) {
        setValues((prev) => ({
          ...prev,
          [field.id]: {
            value: adoptedSignature.text,
            signatureDataUrl: adoptedSignature.dataUrl,
          },
        }))
        return
      }
      setSigDialogField(field)
      return
    }
    if (field.type === 'initials') {
      if (adoptedInitials && !values[field.id]?.signatureDataUrl) {
        setValues((prev) => ({
          ...prev,
          [field.id]: {
            value: adoptedInitials.text,
            signatureDataUrl: adoptedInitials.dataUrl,
          },
        }))
        return
      }
      setSigDialogField(field)
      return
    }
    if (field.type === 'checkbox') {
      setValues((prev) => ({
        ...prev,
        [field.id]: {
          value: prev[field.id]?.value === 'true' ? 'false' : 'true',
        },
      }))
      return
    }
    if (field.type === 'date' && !values[field.id]?.value) {
      setValues((prev) => ({
        ...prev,
        [field.id]: { value: todayIsoDate() },
      }))
      return
    }
    setInputDraft(values[field.id]?.value ?? (field.type === 'date' ? todayIsoDate() : ''))
    setInputDialogField(field)
  }

  const jumpToNextField = () => {
    const next = remainingRequired[0] ?? orderedFields.find((f) => !isFieldFilled(f, values[f.id]))
    if (!next) return
    setFocusedFieldId(next.id)
    const el = document.querySelector(`[data-sign-field="${next.id}"]`)
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'center' })
    }
  }

  const handleDownload = async (variant: 'signed' | 'certificate', url?: string) => {
    try {
      const bytes = await api.downloadSigningPdf(variant, url)
      const slug = (session?.envelope_title ?? 'signed-document')
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-|-$/g, '')
      downloadPdfBytes(bytes, `${slug}-${variant}.pdf`)
    } catch (err) {
      notify(err instanceof ApiError ? err.message : 'Download failed.', 'error')
    }
  }

  const handleInputSave = (e: FormEvent) => {
    e.preventDefault()
    if (!inputDialogField) return
    setValues((prev) => ({
      ...prev,
      [inputDialogField.id]: { value: inputDraft.trim() },
    }))
    setInputDialogField(null)
  }

  if (sessionQuery.isLoading) {
    return (
      <div className="min-h-dvh flex items-center justify-center">
        <Spinner label="Loading signing session…" />
      </div>
    )
  }

  if (sessionQuery.isError || !session) {
    const linkInvalidParam =
      typeof window !== 'undefined' &&
      new URLSearchParams(window.location.search).get('error') === 'link_invalid'
    return (
      <div className="min-h-dvh flex flex-col items-center justify-center p-6">
        <div className="mb-6">
          <BrandMark />
        </div>
        <Card className="max-w-md w-full p-6 text-center space-y-3">
          <AlertCircle className="mx-auto h-7 w-7 text-[var(--danger)]" />
          <h1 className="text-base font-semibold">
            {linkInvalidParam ? 'Signing link expired or unavailable' : 'No active signing session'}
          </h1>
          <p className="text-sm text-[var(--text-secondary)]">
            {linkInvalidParam
              ? 'This signing link is invalid, has expired, or was replaced by a newer link. Contact the sender to request a fresh signing link.'
              : 'Open the signing link from your email invitation to review and sign your document.'}
          </p>
        </Card>
      </div>
    )
  }

  return (
    <div className="min-h-dvh flex flex-col bg-[var(--bg-canvas)]">
      {/* Compact top header */}
      <header className="sticky top-0 z-30 border-b border-[var(--border-default)] bg-[var(--bg-surface)]/95 backdrop-blur">
        <div className="mx-auto flex h-14 max-w-5xl items-center justify-between gap-3 px-3 sm:px-6">
          <div className="flex items-center gap-3 min-w-0">
            <BrandMark name={session.organisation_name} />
            <span className="hidden sm:inline text-[var(--border-strong)]">/</span>
            <span className="hidden sm:inline text-sm font-medium text-[var(--text-secondary)] truncate max-w-xs md:max-w-md">
              {session.envelope_title}
            </span>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <span className="hidden md:inline text-xs text-[var(--text-muted)]">
              Signing as {session.signer.name}
            </span>
            <ThemeToggle />
          </div>
        </div>

        {/* Sticky signing guide bar when actively signing */}
        {!sessionExpired && isVerified && session.consented_at && (
            <div className="border-t border-[var(--border-default)] bg-[var(--bg-subtle)]/90">
              <div className="mx-auto flex flex-wrap items-center justify-between gap-2 max-w-5xl px-3 py-2 sm:px-6">
                <div className="flex items-center gap-2 text-xs font-medium text-[var(--text-secondary)]">
                  <span>
                    {completedRequiredCount} of {requiredFields.length} required fields
                  </span>
                  {remainingRequired.length > 0 && (
                    <Button size="sm" variant="secondary" onClick={jumpToNextField}>
                      <ArrowDown className="h-3.5 w-3.5" />
                      Next field
                    </Button>
                  )}
                </div>

                <div className="flex items-center gap-2">
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => setDeclineOpen(true)}
                  >
                    Decline
                  </Button>
                  <Button
                    size="sm"
                    variant="primary"
                    disabled={!allRequiredDone}
                    loading={completeMutation.isPending}
                    onClick={() => completeMutation.mutate()}
                  >
                    <Check className="h-3.5 w-3.5" />
                    Finish
                  </Button>
                </div>
              </div>
            </div>
          )}
      </header>

      {/* Main content switches by session state */}
      <main className="flex-1 mx-auto w-full max-w-5xl px-3 py-6 sm:px-6">
        {sessionExpired ? (
          <StatusCard
            icon={<Clock className="h-8 w-8 text-[var(--warning)]" />}
            title="Signing session expired"
            body="This signing link or session has expired or is no longer available. Contact the sender to request a fresh signing link."
          />
        ) : session.status === 'completed' ? (
          <CompletedState session={session} onDownload={handleDownload} />
        ) : session.status === 'declined' ? (
          <StatusCard
            icon={<XCircle className="h-8 w-8 text-[var(--danger)]" />}
            title="You declined to sign"
            body={
              session.decline_reason
                ? `Reason recorded: "${session.decline_reason}". The sender has been notified.`
                : 'The sender has been notified that you declined to sign this document.'
            }
          />
        ) : session.status === 'voided' ? (
          <StatusCard
            icon={<XCircle className="h-8 w-8 text-[var(--text-muted)]" />}
            title="Document voided"
            body="The sender cancelled this document before it was completed. No further action is needed."
          />
        ) : session.status === 'expired' ? (
          <StatusCard
            icon={<Clock className="h-8 w-8 text-[var(--warning)]" />}
            title="Signing link expired"
            body="This signing link has expired. Contact the sender to request a new link."
          />
        ) : session.status === 'waiting_turn' ? (
          <StatusCard
            icon={<Clock className="h-8 w-8 text-[var(--brand)]" />}
            title="Waiting for an earlier signer"
            body="This document is being signed in order. You will receive an email as soon as it is your turn."
          />
        ) : needsAccessCode ? (
          <div className="mx-auto max-w-md py-6">
            <Card className="p-6 sm:p-8 space-y-5">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-[var(--brand-soft)] text-[var(--brand)]">
                <Lock className="h-5 w-5" />
              </div>
              <div className="space-y-1">
                <h1 className="text-lg font-semibold">Enter access code</h1>
                <p className="text-sm text-[var(--text-secondary)]">
                  {session.sender_name} protected{' '}
                  <strong className="text-[var(--text-primary)]">
                    {session.envelope_title}
                  </strong>{' '}
                  with an access code.
                </p>
              </div>
              {accessLocked ? (
                <div className="rounded-xl border border-[var(--danger)]/30 bg-[var(--danger-soft)] p-4 text-sm text-[var(--danger-text)] space-y-1">
                  <p className="font-medium">Verification locked</p>
                  <p className="text-xs">
                    {accessError ||
                      'Too many incorrect codes. Contact the sender to request a fresh signing link.'}
                  </p>
                </div>
              ) : (
                <form
                  onSubmit={(e) => {
                    e.preventDefault()
                    verifyCodeMutation.mutate()
                  }}
                  className="space-y-4"
                >
                  <div>
                    <FieldLabel htmlFor="sign-access-code">Access code</FieldLabel>
                    <Input
                      id="sign-access-code"
                      required
                      autoFocus
                      value={accessCode}
                      onChange={(e) => setAccessCode(e.target.value)}
                      placeholder="Enter code from sender"
                    />
                  </div>
                  {accessError && (
                    <p className="text-xs text-[var(--danger-text)]">{accessError}</p>
                  )}
                  <Button
                    type="submit"
                    variant="primary"
                    size="lg"
                    className="w-full"
                    loading={verifyCodeMutation.isPending}
                  >
                    Continue
                  </Button>
                </form>
              )}
            </Card>
          </div>
        ) : needsEmailCode ? (
          <div className="mx-auto max-w-md py-6">
            <Card className="p-6 sm:p-8 space-y-5">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-[var(--brand-soft)] text-[var(--brand)]">
                <Mail className="h-5 w-5" />
              </div>
              <div className="space-y-1">
                <h1 className="text-lg font-semibold">Verify your email</h1>
                <p className="text-sm text-[var(--text-secondary)]">
                  To access{' '}
                  <strong className="text-[var(--text-primary)]">
                    {session.envelope_title}
                  </strong>
                  , request a 6-digit verification code sent to{' '}
                  <strong className="text-[var(--text-primary)]">
                    {session.signer.email}
                  </strong>
                  .
                </p>
              </div>

              {emailCodeLocked ? (
                <div className="rounded-xl border border-[var(--danger)]/30 bg-[var(--danger-soft)] p-4 text-sm text-[var(--danger-text)] space-y-1">
                  <p className="font-medium">Verification locked</p>
                  <p className="text-xs">
                    {emailCodeError ||
                      'Too many incorrect codes. Contact the sender to request a fresh signing link.'}
                  </p>
                </div>
              ) : !showEmailCodeInput ? (
                <div className="space-y-3">
                  {emailCodeError && (
                    <p className="text-xs text-[var(--danger-text)]">{emailCodeError}</p>
                  )}
                  <Button
                    variant="primary"
                    size="lg"
                    className="w-full"
                    loading={requestEmailCodeMutation.isPending}
                    onClick={() => requestEmailCodeMutation.mutate()}
                  >
                    <Mail className="h-4 w-4" />
                    Send verification code
                  </Button>
                  <div className="text-center">
                    <button
                      type="button"
                      onClick={() => {
                        setShowEmailCodeInput(true)
                        setEmailCodeError(null)
                      }}
                      className="text-xs font-medium text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
                    >
                      I already have a code
                    </button>
                  </div>
                </div>
              ) : (
                <form
                  onSubmit={(e) => {
                    e.preventDefault()
                    verifyEmailCodeMutation.mutate()
                  }}
                  className="space-y-4"
                >
                  {emailCodeSent && (
                    <p className="rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] px-3 py-2 text-xs text-[var(--text-secondary)]">
                      We sent a 6-digit code to{' '}
                      <strong className="text-[var(--text-primary)]">
                        {session.signer.email}
                      </strong>
                      . It expires in 10 minutes.
                      {isMockApi && ' (Mock mode code: 123456)'}
                    </p>
                  )}
                  <div>
                    <FieldLabel htmlFor="sign-email-code">Verification code</FieldLabel>
                    <Input
                      id="sign-email-code"
                      required
                      autoFocus
                      inputMode="numeric"
                      autoComplete="one-time-code"
                      value={emailCode}
                      onChange={(e) => setEmailCode(e.target.value)}
                      placeholder="Enter 6-digit code"
                    />
                  </div>
                  {emailCodeError && (
                    <p className="text-xs text-[var(--danger-text)]">{emailCodeError}</p>
                  )}
                  <Button
                    type="submit"
                    variant="primary"
                    size="lg"
                    className="w-full"
                    loading={verifyEmailCodeMutation.isPending}
                  >
                    Verify and continue
                  </Button>
                  <div className="flex items-center justify-center">
                    <Button
                      size="sm"
                      variant="ghost"
                      loading={requestEmailCodeMutation.isPending}
                      onClick={() => requestEmailCodeMutation.mutate()}
                    >
                      {emailCodeSent ? 'Resend code' : 'Send verification code'}
                    </Button>
                  </div>
                </form>
              )}
            </Card>
          </div>
        ) : !session.consented_at ? (
          <div className="mx-auto max-w-xl py-4 sm:py-8">
            <Card className="p-6 sm:p-8 space-y-6">
              <div className="space-y-1.5">
                <p className="text-xs font-medium uppercase tracking-wider text-[var(--brand)]">
                  Signature requested
                </p>
                <h1 className="text-xl font-semibold tracking-tight">
                  {session.envelope_title}
                </h1>
                <p className="text-sm text-[var(--text-secondary)]">
                  Sent by <strong className="text-[var(--text-primary)]">{session.sender_name}</strong>{' '}
                  ({session.organisation_name}) to{' '}
                  <strong className="text-[var(--text-primary)]">{session.signer.email}</strong>.
                </p>
              </div>

              <div className="rounded-xl border border-[var(--border-default)] bg-[var(--bg-subtle)] p-4 space-y-2">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                  Electronic Signature Disclosure & Consent
                </h2>
                <p className="text-xs leading-relaxed text-[var(--text-secondary)]">
                  {session.consent_text}
                </p>
              </div>

              <label className="flex items-start gap-3 text-sm cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={consentChecked}
                  onChange={(e) => setConsentChecked(e.target.checked)}
                  className="mt-0.5 h-4 w-4 rounded accent-[var(--brand)]"
                />
                <span>
                  I agree to use electronic records and signatures for this document.
                </span>
              </label>

              <div className="flex flex-col-reverse sm:flex-row sm:items-center justify-between gap-2 pt-2 border-t border-[var(--border-default)]">
                <Button variant="ghost" onClick={() => setDeclineOpen(true)}>
                  Decline to sign
                </Button>
                <Button
                  variant="primary"
                  size="lg"
                  disabled={!consentChecked}
                  loading={consentMutation.isPending}
                  onClick={() => consentMutation.mutate()}
                >
                  Agree and continue
                </Button>
              </div>
            </Card>
          </div>
        ) : (
          <div className="space-y-6 pb-20">
            <div className="sm:hidden text-center">
              <h1 className="text-base font-semibold truncate">
                {session.envelope_title}
              </h1>
            </div>

            {pdfQuery.isLoading ? (
              <Spinner label="Loading document…" />
            ) : (
              <PdfDocumentViewer
                pdfBytes={pdfQuery.data ?? null}
                renderPageOverlay={({ pageNumber }) => (
                  <>
                    {/* Read-only completed fields from other signers */}
                    {session.readonly_fields
                      .filter((f) => f.page === pageNumber)
                      .map((f) => (
                        <div
                          key={f.id}
                          style={{
                            left: `${f.x * 100}%`,
                            top: `${f.y * 100}%`,
                            width: `${f.width * 100}%`,
                            height: `${f.height * 100}%`,
                          }}
                          className="absolute flex items-center justify-center overflow-hidden rounded bg-slate-100/70 px-1 text-[11px] text-slate-700"
                        >
                          {f.signature_data_url ? (
                            <img
                              src={f.signature_data_url}
                              alt={f.label}
                              className="max-h-full max-w-full object-contain"
                            />
                          ) : (
                            <span className="truncate">{f.value}</span>
                          )}
                        </div>
                      ))}

                    {/* Current signer's interactive fields */}
                    {orderedFields
                      .filter((f) => f.page === pageNumber)
                      .map((field) => {
                        const draft = values[field.id]
                        const filled = isFieldFilled(field, draft)
                        const focused = focusedFieldId === field.id

                        return (
                          <button
                            key={field.id}
                            type="button"
                            data-sign-field={field.id}
                            onClick={() => activateField(field)}
                            style={{
                              left: `${field.x * 100}%`,
                              top: `${field.y * 100}%`,
                              width: `${field.width * 100}%`,
                              height: `${field.height * 100}%`,
                            }}
                            className={`absolute flex items-center justify-center rounded-[4px] border-2 px-1 transition-all cursor-pointer overflow-hidden ${
                              filled
                                ? 'border-emerald-600/70 bg-emerald-50/85 text-slate-900'
                                : 'border-[var(--brand)] bg-blue-50/90 text-[var(--brand)] hover:bg-blue-100/90'
                            } ${focused ? 'ring-2 ring-offset-1 ring-[var(--brand)] z-20' : 'z-10'}`}
                          >
                            {field.type === 'signature' || field.type === 'initials' ? (
                              draft?.signatureDataUrl ? (
                                <img
                                  src={draft.signatureDataUrl}
                                  alt={field.label || field.type}
                                  className="max-h-full max-w-full object-contain"
                                />
                              ) : (
                                <span className="inline-flex items-center gap-1 text-[11px] font-semibold truncate">
                                  <PenTool className="h-3 w-3 shrink-0" />
                                  <span className="truncate">
                                    {field.type === 'initials' ? 'Initial' : 'Sign'}
                                    {field.required ? ' *' : ''}
                                  </span>
                                </span>
                              )
                            ) : field.type === 'checkbox' ? (
                              <span className="text-sm font-bold leading-none">
                                {draft?.value === 'true' ? '✓' : ''}
                              </span>
                            ) : filled ? (
                              <span className="truncate text-[11px] sm:text-xs font-medium text-slate-900">
                                {draft?.value}
                              </span>
                            ) : (
                              <span className="truncate text-[11px] font-semibold">
                                {field.label || getFieldTypeMeta(field.type).label}
                                {field.required ? ' *' : ''}
                              </span>
                            )}
                          </button>
                        )
                      })}
                  </>
                )}
              />
            )}

            {/* Mobile-friendly bottom action bar */}
            <div className="fixed bottom-0 inset-x-0 z-30 border-t border-[var(--border-default)] bg-[var(--bg-surface)]/95 backdrop-blur px-4 py-3 sm:hidden">
              <div className="flex items-center justify-between gap-2">
                {remainingRequired.length > 0 ? (
                  <Button
                    variant="primary"
                    size="md"
                    className="flex-1"
                    onClick={jumpToNextField}
                  >
                    <ArrowDown className="h-4 w-4" />
                    Next required field ({remainingRequired.length} left)
                  </Button>
                ) : (
                  <Button
                    variant="primary"
                    size="md"
                    className="flex-1"
                    loading={completeMutation.isPending}
                    onClick={() => completeMutation.mutate()}
                  >
                    <Check className="h-4 w-4" />
                    Finish & sign document
                  </Button>
                )}
              </div>
            </div>
          </div>
        )}
      </main>

      {/* Signature / Initials Dialog */}
      <SignatureDialog
        open={Boolean(sigDialogField)}
        mode={sigDialogField?.type === 'initials' ? 'initials' : 'signature'}
        defaultText={
          sigDialogField?.type === 'initials'
            ? getInitials(session.signer.name)
            : session.signer.name
        }
        onClose={() => setSigDialogField(null)}
        onSave={(result) => {
          if (!sigDialogField) return
          if (sigDialogField.type === 'initials') {
            setAdoptedInitials(result)
          } else {
            setAdoptedSignature(result)
          }
          setValues((prev) => ({
            ...prev,
            [sigDialogField.id]: {
              value: result.text,
              signatureDataUrl: result.dataUrl,
            },
          }))
        }}
      />

      {/* Text / Date / Number / Email / Phone input dialog (mobile-friendly!) */}
      <Dialog
        open={Boolean(inputDialogField)}
        onClose={() => setInputDialogField(null)}
        title={
          inputDialogField?.label ||
          (inputDialogField ? getFieldTypeMeta(inputDialogField.type).label : 'Enter value')
        }
        description={
          inputDialogField?.required ? 'This field is required.' : 'Optional field.'
        }
      >
        {inputDialogField && (
          <form onSubmit={handleInputSave} className="space-y-4">
            <div>
              <FieldLabel htmlFor="sign-field-input">
                {inputDialogField.label || getFieldTypeMeta(inputDialogField.type).label}
              </FieldLabel>
              <Input
                id="sign-field-input"
                autoFocus
                type={
                  inputDialogField.type === 'date'
                    ? 'date'
                    : inputDialogField.type === 'email'
                      ? 'email'
                      : inputDialogField.type === 'number'
                        ? 'number'
                        : inputDialogField.type === 'phone'
                          ? 'tel'
                          : 'text'
                }
                required={inputDialogField.required}
                value={inputDraft}
                onChange={(e) => setInputDraft(e.target.value)}
                placeholder={getFieldTypeMeta(inputDialogField.type).placeholder}
              />
            </div>
            <div className="flex items-center justify-end gap-2 pt-2 border-t border-[var(--border-default)]">
              <Button variant="secondary" onClick={() => setInputDialogField(null)}>
                Cancel
              </Button>
              <Button type="submit" variant="primary">
                Save value
              </Button>
            </div>
          </form>
        )}
      </Dialog>

      {/* Decline Dialog */}
      <Dialog
        open={declineOpen}
        onClose={() => setDeclineOpen(false)}
        title="Decline to sign"
        description="Let the sender know why you are declining. This action cannot be undone."
      >
        <form
          onSubmit={(e) => {
            e.preventDefault()
            declineMutation.mutate(declineReason)
          }}
          className="space-y-4"
        >
          <div>
            <FieldLabel htmlFor="decline-reason">Reason for declining</FieldLabel>
            <Textarea
              id="decline-reason"
              rows={3}
              required
              autoFocus
              value={declineReason}
              onChange={(e) => setDeclineReason(e.target.value)}
              placeholder="e.g. Incorrect company address on page 1"
            />
          </div>
          <div className="flex items-center justify-end gap-2 pt-2 border-t border-[var(--border-default)]">
            <Button variant="secondary" onClick={() => setDeclineOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="danger" loading={declineMutation.isPending}>
              Decline document
            </Button>
          </div>
        </form>
      </Dialog>
    </div>
  )
}

function StatusCard({
  icon,
  title,
  body,
}: {
  icon: React.ReactNode
  title: string
  body: string
}) {
  return (
    <div className="mx-auto max-w-md py-10">
      <Card className="p-8 text-center space-y-3">
        <div className="flex justify-center">{icon}</div>
        <h1 className="text-lg font-semibold">{title}</h1>
        <p className="text-sm text-[var(--text-secondary)]">{body}</p>
      </Card>
    </div>
  )
}

function CompletedState({
  session,
  onDownload,
}: {
  session: SigningSession
  onDownload: (variant: 'signed' | 'certificate', url?: string) => Promise<void>
}) {
  const hasDownload = Boolean(session.download_url || session.certificate_url)

  return (
    <div className="mx-auto max-w-lg py-8">
      <Card className="p-8 text-center space-y-5">
        <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-[var(--success-soft)] text-[var(--success)]">
          <CheckCircle2 className="h-6 w-6" />
        </div>
        <div className="space-y-1.5">
          <h1 className="text-xl font-semibold">You’re all done</h1>
          <p className="text-sm text-[var(--text-secondary)]">
            Your signature on{' '}
            <strong className="text-[var(--text-primary)]">
              {session.envelope_title}
            </strong>{' '}
            has been recorded{session.completed_at ? ` (${formatDateTime(session.completed_at)})` : ''}.
          </p>
        </div>

        {hasDownload && (
          <div className="flex flex-col sm:flex-row items-center justify-center gap-2.5 pt-2">
            {session.download_url && (
              <Button
                variant="primary"
                size="lg"
                className="w-full sm:w-auto"
                onClick={() => void onDownload('signed', session.download_url!)}
              >
                <Download className="h-4 w-4" />
                Download signed PDF
              </Button>
            )}
            {session.certificate_url && (
              <Button
                variant="secondary"
                size="lg"
                className="w-full sm:w-auto"
                onClick={() => void onDownload('certificate', session.certificate_url!)}
              >
                <FileCheck2 className="h-4 w-4" />
                Completion certificate
              </Button>
            )}
          </div>
        )}

        <p className="text-xs text-[var(--text-muted)]">
          {session.download_url
            ? 'A copy of the completed document and audit certificate will also be emailed once all signers finish.'
            : 'The signed copy and completion certificate will arrive by email once all signers finish.'}
        </p>
      </Card>
    </div>
  )
}
