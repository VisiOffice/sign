import { useState } from 'react'
import { Link, createFileRoute } from '@tanstack/react-router'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  ArrowLeft,
  Ban,
  Bell,
  Check,
  Copy,
  Download,
  ExternalLink,
  Eye,
  FileCheck2,
  Link2,
  PenLine,
  Shield,
} from 'lucide-react'
import { api, apiFeatures, isMockApi } from '@/api/client'
import { ApiError, type CorrectEnvelopeRequest, type EnvelopeDetail, type Signer } from '@/api/types'
import { downloadPdfBytes, formatDateTime } from '@/lib/format'
import { PdfDocumentViewer } from '@/components/pdf/PdfDocumentViewer'
import { CopyField } from '@/components/settings/CopyField'
import {
  Button,
  Card,
  Dialog,
  EnvelopeStatusBadge,
  FieldLabel,
  Input,
  Select,
  SignerStatusBadge,
  Spinner,
  Textarea,
  useToast,
} from '@/components/ui'

export const Route = createFileRoute('/_app/documents/$id/')({
  component: DocumentDetailPage,
})

function DocumentDetailPage() {
  const { id } = Route.useParams()
  const queryClient = useQueryClient()
  const { notify } = useToast()

  const [correctOpen, setCorrectOpen] = useState(false)
  const [voidOpen, setVoidOpen] = useState(false)
  const [voidReason, setVoidReason] = useState('')
  const [showPreview, setShowPreview] = useState(false)
  const [copiedHash, setCopiedHash] = useState(false)
  const [linkSigner, setLinkSigner] = useState<Signer | null>(null)
  const [issuedLink, setIssuedLink] = useState<string | null>(null)

  const envQuery = useQuery({
    queryKey: ['envelope', id],
    queryFn: () => api.getEnvelope(id),
  })

  const pdfQuery = useQuery({
    queryKey: ['envelope-pdf', id],
    queryFn: () => api.getEnvelopePdf(id, 'original'),
    enabled: showPreview,
  })

  const remindMutation = useMutation({
    mutationFn: (signerId?: string) => api.remindEnvelope(id, { signer_id: signerId }),
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: ['envelope', id] })
      notify(
        `Reminder sent to ${res.sent} signer${res.sent === 1 ? '' : 's'}`,
        'success',
      )
    },
    onError: (err) => {
      notify(err instanceof ApiError ? err.message : 'Unable to send reminder.', 'error')
    },
  })

  const createLinkMutation = useMutation({
    mutationFn: (signerId: string) => api.createSignerLink(id, signerId),
    onSuccess: async (res) => {
      setIssuedLink(res.url)
      void queryClient.invalidateQueries({ queryKey: ['envelope', id] })
      try {
        await navigator.clipboard.writeText(res.url)
        notify('Fresh signing link copied (previous link revoked)', 'success')
      } catch {
        notify('Fresh signing link created — copy it below', 'info')
      }
    },
    onError: (err) => {
      notify(
        err instanceof ApiError ? err.message : 'Unable to create signing link.',
        'error',
      )
    },
  })

  const closeLinkDialog = () => {
    setLinkSigner(null)
    setIssuedLink(null)
  }

  const voidMutation = useMutation({
    mutationFn: (reason: string) => api.voidEnvelope(id, { reason }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['envelope', id] })
      void queryClient.invalidateQueries({ queryKey: ['envelopes'] })
      setVoidOpen(false)
      setVoidReason('')
      notify('Document voided', 'info')
    },
    onError: (err) => {
      notify(err instanceof ApiError ? err.message : 'Unable to void document.', 'error')
    },
  })

  const handleDownload = async (variant: 'original' | 'signed' | 'certificate') => {
    try {
      const bytes = await api.getEnvelopePdf(id, variant)
      const base = (envQuery.data?.envelope.title ?? 'document')
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-|-$/g, '')
      const suffix = variant === 'original' ? '' : `-${variant}`
      downloadPdfBytes(bytes, `${base}${suffix}.pdf`)
    } catch (err) {
      notify(err instanceof ApiError ? err.message : 'Download failed.', 'error')
    }
  }

  const handleCopyHash = async (hash: string) => {
    try {
      await navigator.clipboard.writeText(hash)
      setCopiedHash(true)
      setTimeout(() => setCopiedHash(false), 1800)
    } catch {
      notify('Could not copy hash', 'error')
    }
  }

  if (envQuery.isLoading) return <Spinner label="Loading document details…" />
  if (envQuery.isError || !envQuery.data) {
    return (
      <Card className="p-8 text-center space-y-3">
        <p className="text-sm text-[var(--danger-text)]">Document could not be found.</p>
        <Link to="/documents">
          <Button variant="secondary">Back to documents</Button>
        </Link>
      </Card>
    )
  }

  const env = envQuery.data.envelope
  const copies = env.signers.filter((s) => s.role?.toLowerCase() === 'cc')
  const signers = env.signers.filter((s) => s.role?.toLowerCase() !== 'cc')
  const signedCount = signers.filter((s) => s.status === 'signed').length

  return (
    <div className="space-y-6">
      <div className="space-y-3">
        <Link
          to="/documents"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-[var(--text-muted)] hover:text-[var(--text-primary)]"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to documents
        </Link>

        <div className="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-4">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2.5">
              <h1 className="text-2xl font-semibold tracking-tight">{env.title}</h1>
              <EnvelopeStatusBadge status={env.status} />
            </div>
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-[var(--text-muted)]">
              <span>Created {formatDateTime(env.created_at)}</span>
              {env.sent_at && <span>Sent {formatDateTime(env.sent_at)}</span>}
              {env.completed_at && (
                <span>Completed {formatDateTime(env.completed_at)}</span>
              )}
              {env.expires_at && env.status === 'waiting' && (
                <span>Expires {formatDateTime(env.expires_at)}</span>
              )}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {env.status === 'draft' && (
              <Link to="/documents/$id/edit" params={{ id: env.id }}>
                <Button variant="primary">
                  <PenLine className="h-4 w-4" />
                  Open editor
                </Button>
              </Link>
            )}

            {env.status === 'waiting' && (
              <>
                {env.can_correct && <Button variant="secondary" onClick={() => setCorrectOpen(true)}>
                  <PenLine className="h-4 w-4" /> Correct
                </Button>}
                {apiFeatures.remind && (
                  <Button
                    variant="secondary"
                    loading={remindMutation.isPending}
                    onClick={() => remindMutation.mutate(undefined)}
                  >
                    <Bell className="h-4 w-4" />
                    Remind
                  </Button>
                )}
                <Button variant="danger" onClick={() => setVoidOpen(true)}>
                  <Ban className="h-4 w-4" />
                  Void
                </Button>
              </>
            )}

            {env.status === 'completed' ? (
              <>
                <Button variant="primary" onClick={() => void handleDownload('signed')}>
                  <Download className="h-4 w-4" />
                  Signed PDF
                </Button>
                <Button
                  variant="secondary"
                  onClick={() => void handleDownload('certificate')}
                >
                  <FileCheck2 className="h-4 w-4" />
                  Certificate
                </Button>
              </>
            ) : (
              <Button variant="secondary" onClick={() => void handleDownload('original')}>
                <Download className="h-4 w-4" />
                Download PDF
              </Button>
            )}

            <Button variant="ghost" onClick={() => setShowPreview((v) => !v)}>
              <Eye className="h-4 w-4" />
              {showPreview ? 'Hide preview' : 'Preview PDF'}
            </Button>
          </div>
        </div>
      </div>

      {env.void_reason && (
        <div className="rounded-xl border border-[var(--border-default)] bg-[var(--bg-subtle)] px-4 py-3 text-sm text-[var(--text-secondary)]">
          <span className="font-medium text-[var(--text-primary)]">Voided:</span>{' '}
          {env.void_reason}
        </div>
      )}

      {showPreview && (
        <Card className="p-4 sm:p-6 bg-[var(--bg-subtle)]">
          {pdfQuery.isLoading ? (
            <Spinner label="Loading PDF…" />
          ) : (
            <PdfDocumentViewer
              pdfBytes={pdfQuery.data ?? null}
              renderPageOverlay={({ pageNumber }) =>
                env.fields
                  .filter((f) => f.page === pageNumber && (f.value || f.signature_data_url))
                  .map((f) => (
                    <div
                      key={f.id}
                      style={{
                        left: `${f.x * 100}%`,
                        top: `${f.y * 100}%`,
                        width: `${f.width * 100}%`,
                        height: `${f.height * 100}%`,
                      }}
                      className="absolute flex items-center justify-center overflow-hidden rounded border border-emerald-600/40 bg-emerald-50/75 px-1 text-[11px] font-medium text-slate-900"
                    >
                      {f.signature_data_url ? (
                        <img
                          src={f.signature_data_url}
                          alt={f.label}
                          className="max-h-full max-w-full object-contain"
                        />
                      ) : (
                        <span className="truncate">
                          {f.type === 'checkbox' ? (f.value === 'true' ? '✓' : '') : f.value}
                        </span>
                      )}
                    </div>
                  ))
              }
            />
          )}
        </Card>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-5 gap-6">
        {/* Signers & Integrity */}
        <div className="lg:col-span-2 space-y-6">
          <Card className="p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold">
                Signers ({signedCount}/{signers.length})
              </h2>
              <span className="text-xs text-[var(--text-muted)]">
                {env.signing_order === 'sequential' ? 'One at a time' : 'Everyone at once'}
              </span>
            </div>

            <ul className="divide-y divide-[var(--border-default)]">
              {signers.map((signer) => (
                <li key={signer.id} className="py-3 first:pt-0 last:pb-0 space-y-1.5">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        {env.signing_order === 'sequential' && (
                          <span className="inline-flex h-5 w-5 items-center justify-center rounded-full bg-[var(--bg-subtle)] text-[11px] font-semibold text-[var(--text-secondary)]">
                            {signer.order}
                          </span>
                        )}
                        <span className="text-sm font-medium truncate">
                          {signer.name || 'Unnamed signer'}
                        </span>
                      </div>
                      <p className="text-xs text-[var(--text-muted)] truncate">
                        {signer.email}
                      </p>
                    </div>
                    <SignerStatusBadge status={signer.status} />
                  </div>

                  {signer.signed_at && (
                    <p className="text-[11px] text-[var(--text-muted)]">
                      Signed {formatDateTime(signer.signed_at)}
                    </p>
                  )}
                  {signer.decline_reason && (
                    <p className="text-xs text-[var(--danger-text)] bg-[var(--danger-soft)] rounded-md px-2.5 py-1.5">
                      Declined: {signer.decline_reason}
                    </p>
                  )}

                  {env.status === 'waiting' &&
                    signer.status === 'waiting' &&
                    signer.role?.toLowerCase() !== 'cc' && (
                      <div className="flex flex-wrap items-center gap-2 pt-0.5">
                        {apiFeatures.remind && (
                          <Button
                            size="sm"
                            variant="ghost"
                            disabled={remindMutation.isPending}
                            onClick={() => remindMutation.mutate(signer.id)}
                          >
                            <Bell className="h-3 w-3" />
                            Remind
                          </Button>
                        )}
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => {
                            setIssuedLink(null)
                            setLinkSigner(signer)
                          }}
                        >
                          <Link2 className="h-3 w-3" />
                          Copy signing link
                        </Button>
                        {isMockApi && signer.mock_sign_token && (
                          <Link
                            to="/sign/$token"
                            params={{ token: signer.mock_sign_token }}
                            className="inline-flex items-center gap-1 text-xs font-medium text-[var(--brand)] hover:underline"
                          >
                            <ExternalLink className="h-3 w-3" />
                            Open signing page
                          </Link>
                        )}
                      </div>
                    )}
                </li>
              ))}
            </ul>
            {copies.length > 0 && <div className="space-y-2 border-t border-[var(--border-default)] pt-3">
              <h2 className="text-sm font-semibold">CC recipients</h2>
              {copies.map((p) => <div key={p.id} className="text-sm">{p.name}
                <p className="text-xs text-[var(--text-muted)]">{p.email}</p>
              </div>)}
            </div>}
          </Card>

          <Card className="p-5 space-y-3">
            <div className="flex items-center gap-2">
              <Shield className="h-4 w-4 text-[var(--brand)]" />
              <h2 className="text-sm font-semibold">Document integrity</h2>
            </div>
            <div className="space-y-2 text-xs">
              <div>
                <p className="text-[var(--text-muted)]">Original SHA-256</p>
                <div className="mt-0.5 flex items-center gap-2">
                  <code className="truncate font-mono text-[11px] text-[var(--text-secondary)]">
                    {env.document_sha256}
                  </code>
                  <button
                    type="button"
                    onClick={() => void handleCopyHash(env.document_sha256)}
                    className="shrink-0 text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
                    aria-label="Copy SHA-256 hash"
                  >
                    {copiedHash ? (
                      <Check className="h-3.5 w-3.5 text-[var(--success)]" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                  </button>
                </div>
              </div>
              {env.signed_document_sha256 && (
                <div>
                  <p className="text-[var(--text-muted)]">Signed PDF SHA-256</p>
                  <code className="block truncate font-mono text-[11px] text-[var(--text-secondary)]">
                    {env.signed_document_sha256}
                  </code>
                </div>
              )}
              {env.certificate_sha256 && (
                <div>
                  <p className="text-[var(--text-muted)]">Certificate SHA-256</p>
                  <code className="block truncate font-mono text-[11px] text-[var(--text-secondary)]">
                    {env.certificate_sha256}
                  </code>
                </div>
              )}
            </div>
          </Card>
        </div>

        {/* Audit Trail */}
        <Card className="lg:col-span-3 p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold">Audit trail</h2>
            <span className="text-xs text-[var(--text-muted)]">
              Append-only · Hash-chained
            </span>
          </div>

          <ol className="relative space-y-4 before:absolute before:left-[9px] before:top-2 before:bottom-2 before:w-px before:bg-[var(--border-default)]">
            {env.audit_events.map((event) => (
              <li key={event.id} className="relative pl-7 space-y-1">
                <span
                  aria-hidden="true"
                  className="absolute left-1 top-1.5 h-2.5 w-2.5 rounded-full border-2 border-[var(--bg-surface)] bg-[var(--brand)]"
                />
                <div className="flex flex-wrap items-baseline justify-between gap-2">
                  <p className="text-sm font-medium text-[var(--text-primary)]">
                    {event.summary}
                  </p>
                  <time className="text-[11px] text-[var(--text-muted)] whitespace-nowrap">
                    {formatDateTime(event.created_at)}
                  </time>
                </div>
                <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs text-[var(--text-muted)]">
                  <span>{event.actor_name}</span>
                  {event.actor_email && <span>{event.actor_email}</span>}
                  {event.ip_address && <span className="font-mono">{event.ip_address}</span>}
                </div>
                <div className="font-mono text-[10px] text-[var(--text-muted)] truncate">
                  hash:{event.event_hash.slice(0, 16)}
                  {event.prev_hash ? ` ← prev:${event.prev_hash.slice(0, 12)}` : ' (genesis)'}
                </div>
              </li>
            ))}
          </ol>
        </Card>
      </div>

      <Dialog
        open={Boolean(linkSigner)}
        onClose={closeLinkDialog}
        title={issuedLink ? 'Fresh signing link ready' : 'Copy signing link'}
        description={
          linkSigner
            ? issuedLink
              ? `Any previous signing link for ${linkSigner.name || linkSigner.email} has been revoked.`
              : `Create a fresh signing link for ${linkSigner.name || linkSigner.email}.`
            : undefined
        }
      >
        {linkSigner &&
          (issuedLink ? (
            <div className="space-y-4">
              <CopyField value={issuedLink} label="Signing link" />
              <p className="text-xs text-[var(--text-muted)]">
                Share this link directly with{' '}
                <strong className="text-[var(--text-primary)]">
                  {linkSigner.name || linkSigner.email}
                </strong>
                . The previous link and any open signing session for this signer were revoked, and
                this link will not be shown again once you close this dialog.
              </p>
              <div className="flex justify-end pt-2 border-t border-[var(--border-default)]">
                <Button variant="primary" onClick={closeLinkDialog}>
                  Done
                </Button>
              </div>
            </div>
          ) : (
            <div className="space-y-4">
              <p className="text-sm text-[var(--text-secondary)]">
                Generating a fresh signing link for{' '}
                <strong className="text-[var(--text-primary)]">
                  {linkSigner.name || linkSigner.email}
                </strong>{' '}
                immediately revokes any previous signing link (including emailed links) and ends any
                active signing session for this signer.
              </p>
              <div className="flex items-center justify-end gap-2 pt-2 border-t border-[var(--border-default)]">
                <Button variant="secondary" onClick={closeLinkDialog}>
                  Cancel
                </Button>
                <Button
                  variant="primary"
                  loading={createLinkMutation.isPending}
                  onClick={() => createLinkMutation.mutate(linkSigner.id)}
                >
                  <Link2 className="h-4 w-4" />
                  Generate &amp; copy link
                </Button>
              </div>
            </div>
          ))}
      </Dialog>

      {correctOpen && <CorrectionDialog env={env} onClose={() => setCorrectOpen(false)} />}

      <Dialog
        open={voidOpen}
        onClose={() => setVoidOpen(false)}
        title="Void this document?"
        description="Pending signing links will immediately stop working and signers will be notified."
      >
        <form
          onSubmit={(e) => {
            e.preventDefault()
            voidMutation.mutate(voidReason)
          }}
          className="space-y-4"
        >
          <div>
            <FieldLabel htmlFor="void-reason">Reason for voiding</FieldLabel>
            <Textarea
              id="void-reason"
              rows={3}
              required
              placeholder="e.g. Updated payment schedule in revised version"
              value={voidReason}
              onChange={(e) => setVoidReason(e.target.value)}
            />
          </div>
          <div className="flex items-center justify-end gap-2 pt-2 border-t border-[var(--border-default)]">
            <Button variant="secondary" onClick={() => setVoidOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="danger" loading={voidMutation.isPending}>
              Void document
            </Button>
          </div>
        </form>
      </Dialog>
    </div>
  )
}

function CorrectionDialog({ env, onClose }: { env: EnvelopeDetail; onClose: () => void }) {
  const queryClient = useQueryClient()
  const { notify } = useToast()
  const eligible = env.signers.filter((s) => s.role?.toLowerCase() !== 'cc' && (s.status === 'waiting' || s.status === 'pending'))
  const [id, setId] = useState(eligible[0]?.id ?? '')
  const recipient = eligible.find((s) => s.id === id)
  const mutation = useMutation({
    mutationFn: (updates: CorrectEnvelopeRequest) => api.correctEnvelope(env.id, updates),
    onSuccess: (response) => {
      queryClient.setQueryData(['envelope', env.id], response)
      void queryClient.invalidateQueries({ queryKey: ['envelopes'] })
      notify('Corrections saved', 'success')
      onClose()
    },
  })
  return (
    <Dialog open onClose={onClose} title="Correct document"
      description="The PDF and fields are fixed after sending. To change them, void this document and resend.">
      <form className="space-y-4" onSubmit={(event) => {
        event.preventDefault()
        const form = new FormData(event.currentTarget)
        const value = (key: string) => String(form.get(key) ?? '')
        const changes: CorrectEnvelopeRequest = {}
        if (recipient) {
          const name = value('name').trim()
          const email = value('email').trim()
          if (name !== recipient.name || email !== recipient.email) {
            changes.signer = { id, name: name !== recipient.name ? name : undefined, email: email !== recipient.email ? email : undefined }
          }
        }
        if (value('message') !== env.message) changes.message = value('message')
        if (value('expiry')) changes.expires_at = new Date(value('expiry')).toISOString()
        if (value('ccName') || value('ccEmail')) {
          changes.add_cc = [{ name: value('ccName').trim(), email: value('ccEmail').trim() }]
        }
        mutation.mutate(changes)
      }}>
        {recipient && <fieldset className="space-y-2" key={id}>
          <legend className="text-sm font-medium">Unsigned signer</legend>
          {eligible.length > 1 && <Select aria-label="Signer to correct" value={id} onChange={(e) => setId(e.target.value)}>
            {eligible.map((s) => <option key={s.id} value={s.id}>{s.name} ({s.email})</option>)}
          </Select>}
          <FieldLabel htmlFor="correct-name">Name</FieldLabel>
          <Input id="correct-name" name="name" defaultValue={recipient.name} required />
          <FieldLabel htmlFor="correct-email">Email</FieldLabel>
          <Input id="correct-email" name="email" type="email" defaultValue={recipient.email} required />
          <p className="text-xs text-[var(--text-muted)]">Changing the email closes existing signing sessions and sends a fresh invitation when this signer’s turn begins.</p>
        </fieldset>}
        <div>
          <FieldLabel htmlFor="correct-message">Message to signers</FieldLabel>
          <Textarea id="correct-message" name="message" defaultValue={env.message} rows={2} />
        </div>
        <div>
          <FieldLabel htmlFor="correct-expiry">Extend expiry (local time)</FieldLabel>
          <Input id="correct-expiry" name="expiry" type="datetime-local" />
          {env.expires_at && <p className="mt-1 text-xs text-[var(--text-muted)]">Current expiry: {formatDateTime(env.expires_at)}</p>}
        </div>
        <fieldset className="space-y-2">
          <legend className="text-sm font-medium">Add a CC recipient</legend>
          <Input aria-label="New CC name" name="ccName" placeholder="Full name" />
          <Input aria-label="New CC email" type="email" name="ccEmail" placeholder="email@example.com" />
        </fieldset>
        {mutation.isError && <p role="alert" className="text-sm text-[var(--danger-text)]">{mutation.error.message}</p>}
        <div className="flex justify-end gap-2">
          <Button variant="secondary" type="button" onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" loading={mutation.isPending}>Save corrections</Button>
        </div>
      </form>
    </Dialog>
  )
}
