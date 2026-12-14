import { useRef, useState, type DragEvent, type FormEvent } from 'react'
import { Link, createFileRoute, useNavigate } from '@tanstack/react-router'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  FileText,
  Plus,
  Search,
  Trash2,
  Upload,
  Users,
  ArrowRight,
  PenLine,
} from 'lucide-react'
import { api } from '@/api/client'
import { ApiError, type DocumentTab, type EnvelopeSummary } from '@/api/types'
import { formatDateShort } from '@/lib/format'
import {
  Button,
  Card,
  Dialog,
  EnvelopeStatusBadge,
  FieldLabel,
  Input,
  Spinner,
  useToast,
} from '@/components/ui'

export const Route = createFileRoute('/_app/documents/')({
  component: DocumentsPage,
})

const TABS: Array<{ id: DocumentTab; label: string }> = [
  { id: 'draft', label: 'Drafts' },
  { id: 'waiting', label: 'Waiting for others' },
  { id: 'completed', label: 'Completed' },
]

function DocumentsPage() {
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const { notify } = useToast()

  const [tab, setTab] = useState<DocumentTab>('waiting')
  const [search, setSearch] = useState('')
  const [uploadOpen, setUploadOpen] = useState(false)
  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [docTitle, setDocTitle] = useState('')
  const [dragActive, setDragActive] = useState(false)
  const [uploadError, setUploadError] = useState<string | null>(null)
  const fileInputRef = useRef<HTMLInputElement | null>(null)

  const listQuery = useQuery({
    queryKey: ['envelopes', tab, search],
    queryFn: () => api.listEnvelopes(tab, search),
  })

  const createMutation = useMutation({
    mutationFn: ({ file, title }: { file: File; title: string }) =>
      api.createEnvelope(file, title),
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: ['envelopes'] })
      setUploadOpen(false)
      setSelectedFile(null)
      setDocTitle('')
      setUploadError(null)
      notify('Document uploaded', 'success')
      void navigate({
        to: '/documents/$id/edit',
        params: { id: res.envelope.id },
      })
    },
    onError: (err) => {
      setUploadError(err instanceof ApiError ? err.message : 'Upload failed.')
    },
  })

  const deleteMutation = useMutation({
    mutationFn: (id: string) => api.deleteEnvelope(id),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['envelopes'] })
      notify('Draft deleted', 'info')
    },
    onError: (err) => {
      notify(err instanceof ApiError ? err.message : 'Could not delete draft.', 'error')
    },
  })

  const pickFile = (file: File | undefined) => {
    if (!file) return
    if (!file.name.toLowerCase().endsWith('.pdf') && file.type !== 'application/pdf') {
      setUploadError('Please choose a PDF file (.pdf).')
      return
    }
    setUploadError(null)
    setSelectedFile(file)
    if (!docTitle.trim()) {
      setDocTitle(file.name.replace(/\.pdf$/i, ''))
    }
  }

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault()
    setDragActive(false)
    pickFile(e.dataTransfer.files[0])
  }

  const handleUploadSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (!selectedFile) {
      setUploadError('Select a PDF file to upload.')
      return
    }
    createMutation.mutate({ file: selectedFile, title: docTitle })
  }

  const counts = listQuery.data?.counts ?? { draft: 0, waiting: 0, completed: 0 }
  const envelopes = listQuery.data?.envelopes ?? []

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Documents</h1>
          <p className="mt-0.5 text-sm text-[var(--text-secondary)]">
            Prepare agreements, track signing progress, and download completed records.
          </p>
        </div>
        <Button variant="primary" size="md" onClick={() => setUploadOpen(true)}>
          <Plus className="h-4 w-4" />
          New document
        </Button>
      </div>

      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[var(--border-default)] pb-3">
        <div
          role="tablist"
          aria-label="Document status"
          className="flex items-center gap-1 overflow-x-auto"
        >
          {TABS.map((t) => {
            const active = tab === t.id
            const count = counts[t.id]
            return (
              <button
                key={t.id}
                role="tab"
                aria-selected={active}
                type="button"
                onClick={() => setTab(t.id)}
                className={`inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-sm font-medium whitespace-nowrap transition-colors cursor-pointer ${
                  active
                    ? 'bg-[var(--brand-soft)] text-[var(--brand)]'
                    : 'text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]'
                }`}
              >
                <span>{t.label}</span>
                <span
                  className={`rounded-full px-1.5 py-0.5 text-[11px] leading-none ${
                    active
                      ? 'bg-[var(--brand)] text-white'
                      : 'bg-[var(--bg-subtle)] text-[var(--text-muted)]'
                  }`}
                >
                  {count}
                </span>
              </button>
            )
          })}
        </div>

        <div className="relative w-full sm:w-64">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--text-muted)]" />
          <Input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search documents or signers…"
            aria-label="Search documents"
            className="pl-9"
          />
        </div>
      </div>

      {listQuery.isLoading ? (
        <Spinner label="Loading documents…" />
      ) : listQuery.isError ? (
        <Card className="p-6 text-sm text-[var(--danger-text)] bg-[var(--danger-soft)]">
          Could not load documents. Please try again.
        </Card>
      ) : envelopes.length === 0 ? (
        <Card className="p-10 text-center space-y-3">
          <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-xl bg-[var(--bg-subtle)] text-[var(--text-muted)]">
            <FileText className="h-5 w-5" />
          </div>
          <div className="space-y-1">
            <h2 className="text-base font-medium">
              {search.trim() ? 'No matching documents' : `No ${tab} documents`}
            </h2>
            <p className="text-sm text-[var(--text-secondary)] max-w-sm mx-auto">
              {search.trim()
                ? 'Try clearing your search filter or switching tabs.'
                : 'Upload a PDF to place signature fields and send it for signing.'}
            </p>
          </div>
          {!search.trim() && (
            <div className="pt-1">
              <Button variant="primary" onClick={() => setUploadOpen(true)}>
                <Plus className="h-4 w-4" />
                Upload PDF
              </Button>
            </div>
          )}
        </Card>
      ) : (
        <Card className="overflow-hidden">
          <ul className="divide-y divide-[var(--border-default)]">
            {envelopes.map((env) => (
              <DocumentRow
                key={env.id}
                envelope={env}
                onDelete={() => deleteMutation.mutate(env.id)}
              />
            ))}
          </ul>
        </Card>
      )}

      <Dialog
        open={uploadOpen}
        onClose={() => {
          setUploadOpen(false)
          setUploadError(null)
        }}
        title="New document"
        description="Upload a PDF to add signers and place fields."
      >
        <form onSubmit={handleUploadSubmit} className="space-y-4">
          <div
            onDragOver={(e) => {
              e.preventDefault()
              setDragActive(true)
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={handleDrop}
            onClick={() => fileInputRef.current?.click()}
            className={`rounded-xl border-2 border-dashed p-6 text-center transition-colors cursor-pointer ${
              dragActive
                ? 'border-[var(--brand)] bg-[var(--brand-soft)]'
                : 'border-[var(--border-strong)] hover:border-[var(--brand)] bg-[var(--bg-subtle)]/50'
            }`}
          >
            <input
              ref={fileInputRef}
              type="file"
              accept="application/pdf,.pdf"
              className="hidden"
              onChange={(e) => pickFile(e.target.files?.[0])}
            />
            <Upload className="mx-auto h-6 w-6 text-[var(--text-muted)]" />
            {selectedFile ? (
              <div className="mt-2 space-y-0.5">
                <p className="text-sm font-medium text-[var(--text-primary)] truncate">
                  {selectedFile.name}
                </p>
                <p className="text-xs text-[var(--text-muted)]">
                  {(selectedFile.size / 1024).toFixed(1)} KB · Click to change
                </p>
              </div>
            ) : (
              <div className="mt-2 space-y-0.5">
                <p className="text-sm font-medium text-[var(--text-primary)]">
                  Drop a PDF here, or click to browse
                </p>
                <p className="text-xs text-[var(--text-muted)]">
                  Original bytes are preserved untouched with SHA-256 verification.
                </p>
              </div>
            )}
          </div>

          <div>
            <FieldLabel htmlFor="new-doc-title">Document title</FieldLabel>
            <Input
              id="new-doc-title"
              placeholder="e.g. Services Agreement — Acme Corp"
              value={docTitle}
              onChange={(e) => setDocTitle(e.target.value)}
            />
          </div>

          {uploadError && (
            <p className="text-xs text-[var(--danger-text)]">{uploadError}</p>
          )}

          <div className="flex items-center justify-end gap-2 pt-2 border-t border-[var(--border-default)]">
            <Button variant="secondary" onClick={() => setUploadOpen(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              variant="primary"
              loading={createMutation.isPending}
              disabled={!selectedFile}
            >
              Continue to editor
            </Button>
          </div>
        </form>
      </Dialog>
    </div>
  )
}

function DocumentRow({
  envelope,
  onDelete,
}: {
  envelope: EnvelopeSummary
  onDelete: () => void
}) {
  const signers = envelope.signers.filter((s) => s.role?.toLowerCase() !== 'cc')
  const signedCount = signers.filter((s) => s.status === 'signed').length
  const totalSigners = signers.length
  const signerNames =
    signers
      .map((s) => s.name || s.email)
      .filter(Boolean)
      .join(', ') || 'No signers yet'

  return (
    <li className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-4 py-3.5 sm:px-5 hover:bg-[var(--bg-subtle)]/50 transition-colors">
      <div className="min-w-0 flex-1 space-y-1">
        <div className="flex flex-wrap items-center gap-2">
          <Link
            to={envelope.status === 'draft' ? '/documents/$id/edit' : '/documents/$id'}
            params={{ id: envelope.id }}
            className="text-sm font-medium text-[var(--text-primary)] hover:text-[var(--brand)] truncate"
          >
            {envelope.title}
          </Link>
          <EnvelopeStatusBadge status={envelope.status} />
        </div>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-[var(--text-muted)]">
          <span className="inline-flex items-center gap-1 truncate max-w-md">
            <Users className="h-3.5 w-3.5 shrink-0" />
            <span className="truncate">{signerNames}</span>
          </span>
          {totalSigners > 0 && envelope.status !== 'draft' && (
            <span>
              {signedCount}/{totalSigners} signed
            </span>
          )}
          <span>Updated {formatDateShort(envelope.updated_at)}</span>
        </div>
      </div>

      <div className="flex items-center gap-2 shrink-0">
        {envelope.status === 'draft' ? (
          <>
            <Link to="/documents/$id/edit" params={{ id: envelope.id }}>
              <Button size="sm" variant="secondary">
                <PenLine className="h-3.5 w-3.5" />
                Edit
              </Button>
            </Link>
            <Button
              size="sm"
              variant="ghost"
              onClick={onDelete}
              aria-label={`Delete ${envelope.title}`}
              title="Delete draft"
            >
              <Trash2 className="h-3.5 w-3.5 text-[var(--text-muted)]" />
            </Button>
          </>
        ) : (
          <Link to="/documents/$id" params={{ id: envelope.id }}>
            <Button size="sm" variant="secondary">
              Details
              <ArrowRight className="h-3.5 w-3.5" />
            </Button>
          </Link>
        )}
      </div>
    </li>
  )
}
