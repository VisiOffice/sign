import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type DragEvent,
  type FormEvent,
} from 'react'
import { Link, createFileRoute, useNavigate } from '@tanstack/react-router'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  ArrowDown,
  ArrowLeft,
  ArrowUp,
  Calendar,
  CheckSquare,
  Copy,
  Hash,
  Mail,
  PenTool,
  Phone,
  Plus,
  Save,
  Send,
  SlidersHorizontal,
  Trash2,
  Type,
  UserCheck,
  Users,
  ZoomIn,
  ZoomOut,
} from 'lucide-react'
import { api } from '@/api/client'
import {
  ApiError,
  type EnvelopeField,
  type FieldType,
  type Signer,
  type SigningOrder,
} from '@/api/types'
import {
  FIELD_TYPES,
  clamp,
  clampFieldRect,
  getFieldTypeMeta,
  getSignerColor,
} from '@/lib/format'
import { PdfDocumentViewer } from '@/components/pdf/PdfDocumentViewer'
import {
  Button,
  Dialog,
  FieldLabel,
  Input,
  Select,
  Spinner,
  Textarea,
  ThemeToggle,
  useToast,
} from '@/components/ui'

export const Route = createFileRoute('/_app/documents/$id/edit')({
  component: DocumentEditorPage,
})

function FieldIcon({ type, className = 'h-3.5 w-3.5' }: { type: FieldType; className?: string }) {
  switch (type) {
    case 'signature':
      return <PenTool className={className} />
    case 'initials':
      return <span className={`inline-flex items-center justify-center font-serif italic font-bold text-[11px] leading-none ${className}`}>In</span>
    case 'date':
      return <Calendar className={className} />
    case 'text':
      return <Type className={className} />
    case 'checkbox':
      return <CheckSquare className={className} />
    case 'number':
      return <Hash className={className} />
    case 'email':
      return <Mail className={className} />
    case 'phone':
      return <Phone className={className} />
  }
}

interface EditableSigner {
  role?: string
  id: string
  name: string
  email: string
  order: number
  is_me: boolean
}

function makeTempId(prefix: string): string {
  return `${prefix}_${Math.random().toString(36).slice(2, 10)}`
}

function DocumentEditorPage() {
  const { id } = Route.useParams()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const { notify } = useToast()

  const meQuery = useQuery({
    queryKey: ['auth', 'me'],
    queryFn: () => api.getMe(),
  })

  const envQuery = useQuery({
    queryKey: ['envelope', id],
    queryFn: () => api.getEnvelope(id),
  })

  const pdfQuery = useQuery({
    queryKey: ['envelope-pdf', id],
    queryFn: () => api.getEnvelopePdf(id, 'original'),
  })

  // Local draft state
  const [initialized, setInitialized] = useState(false)
  const [title, setTitle] = useState('')
  const [signingOrder, setSigningOrder] = useState<SigningOrder>('parallel')
  const [signers, setSigners] = useState<EditableSigner[]>([])
  const [copies, setCopies] = useState<EditableSigner[]>([])
  const [notifyCopies, setNotifyCopies] = useState(false)
  const [fields, setFields] = useState<EnvelopeField[]>([])
  const [activeSignerId, setActiveSignerId] = useState<string>('')
  const [selectedFieldId, setSelectedFieldId] = useState<string | null>(null)
  const [pendingPlaceType, setPendingPlaceType] = useState<FieldType | null>(null)
  const [dirty, setDirty] = useState(false)
  const [zoom, setZoom] = useState(1)

  // Responsive drawer panels on small screens
  const [mobilePanel, setMobilePanel] = useState<'none' | 'left' | 'right'>('none')

  // Send dialog state
  const [sendOpen, setSendOpen] = useState(false)
  const [sendMessage, setSendMessage] = useState('')
  const [useAccessCode, setUseAccessCode] = useState(false)
  const [accessCode, setAccessCode] = useState('')
  const [expiresInDays, setExpiresInDays] = useState(14)
  const [sendError, setSendError] = useState<string | null>(null)

  useEffect(() => {
    if (!envQuery.data || initialized) return
    const env = envQuery.data.envelope
    setTitle(env.title)
    setSigningOrder(env.signing_order)
    setCopies(env.signers.filter((s) => s.role?.toLowerCase() === 'cc'))
    const signing = env.signers.filter((s) => s.role?.toLowerCase() !== 'cc')
    const initialSigners: EditableSigner[] =
      signing.length > 0
        ? signing.map((s: Signer, idx: number) => ({
            id: s.id,
            name: s.name,
            email: s.email,
            order: s.order || idx + 1,
            is_me: s.is_me,
            role: s.role,
          }))
        : [
            {
              id: makeTempId('sgn'),
              name: '',
              email: '',
              order: 1,
              is_me: false,
            },
          ]
    setSigners(initialSigners)
    setActiveSignerId(initialSigners[0]?.id ?? '')
    setFields(env.fields)
    setSendMessage(env.message || 'Please review and sign this document.')
    setInitialized(true)
    setDirty(false)
  }, [envQuery.data, initialized])

  const signerIndexById = useMemo(() => {
    const map = new Map<string, number>()
    signers.forEach((s, idx) => map.set(s.id, idx))
    return map
  }, [signers])

  const selectedField = useMemo(
    () => fields.find((f) => f.id === selectedFieldId) ?? null,
    [fields, selectedFieldId],
  )

  const buildUpdatePayload = () => ({
    title,
    signing_order: signingOrder,
    signers: [...signers, ...copies].map((s, idx) => ({
      role: s.role,
      id: s.id,
      name: s.name,
      email: s.email,
      order: idx + 1,
      is_me: s.is_me,
    })),
    fields: fields.map((f) => {
      const rect = clampFieldRect(f)
      return {
        id: f.id,
        signer_id: f.signer_id,
        type: f.type,
        page: f.page,
        x: rect.x,
        y: rect.y,
        width: rect.width,
        height: rect.height,
        required: f.required,
        label: f.label,
        role: f.role,
        default_value: f.default_value,
        validation_pattern: f.validation_pattern,
        mapping_key: f.mapping_key,
      }
    }),
  })

  const saveMutation = useMutation({
    mutationFn: () => api.updateEnvelope(id, buildUpdatePayload()),
    onSuccess: (res) => {
      queryClient.setQueryData(['envelope', id], res)
      void queryClient.invalidateQueries({ queryKey: ['envelopes'] })
      setDirty(false)
      notify('Draft saved', 'success')
    },
    onError: (err) => {
      notify(err instanceof ApiError ? err.message : 'Unable to save draft.', 'error')
    },
  })

  const sendMutation = useMutation({
    mutationFn: async () => {
      await api.updateEnvelope(id, buildUpdatePayload())
      return api.sendEnvelope(id, {
        message: sendMessage,
        notify_cc: notifyCopies,
        access_code: useAccessCode ? accessCode.trim() : undefined,
        expires_in_days: expiresInDays,
      })
    },
    onSuccess: (res) => {
      queryClient.setQueryData(['envelope', id], res)
      void queryClient.invalidateQueries({ queryKey: ['envelopes'] })
      setSendOpen(false)
      setDirty(false)
      notify('Document sent for signing', 'success')
      void navigate({ to: '/documents/$id', params: { id } })
    },
    onError: (err) => {
      setSendError(err instanceof ApiError ? err.message : 'Unable to send document.')
    },
  })

  // Keyboard shortcuts for selected field
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (!selectedFieldId) return
      const tag = (e.target as HTMLElement | null)?.tagName
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return

      if (e.key === 'Delete' || e.key === 'Backspace') {
        e.preventDefault()
        setFields((prev) => prev.filter((f) => f.id !== selectedFieldId))
        setSelectedFieldId(null)
        setDirty(true)
        return
      }

      const step = e.shiftKey ? 0.02 : 0.005
      let dx = 0
      let dy = 0
      if (e.key === 'ArrowLeft') dx = -step
      if (e.key === 'ArrowRight') dx = step
      if (e.key === 'ArrowUp') dy = -step
      if (e.key === 'ArrowDown') dy = step
      if (dx !== 0 || dy !== 0) {
        e.preventDefault()
        setFields((prev) =>
          prev.map((f) =>
            f.id === selectedFieldId
              ? {
                  ...f,
                  x: clamp(f.x + dx, 0, 1 - f.width),
                  y: clamp(f.y + dy, 0, 1 - f.height),
                }
              : f,
          ),
        )
        setDirty(true)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [selectedFieldId])

  const placeField = useCallback(
    (type: FieldType, page: number, normX: number, normY: number) => {
      const targetSignerId = activeSignerId || signers[0]?.id
      if (!targetSignerId) {
        notify('Add a signer first before placing fields.', 'error')
        return
      }
      const meta = getFieldTypeMeta(type)
      const width = meta.defaultWidth
      const height = meta.defaultHeight
      const x = clamp(normX - width / 2, 0, 1 - width)
      const y = clamp(normY - height / 2, 0, 1 - height)

      const created: EnvelopeField = {
        id: makeTempId('fld'),
        signer_id: targetSignerId,
        type,
        page,
        x,
        y,
        width,
        height,
        required: type !== 'checkbox',
        label: meta.label,
        value: null,
      }
      setFields((prev) => [...prev, created])
      setSelectedFieldId(created.id)
      setPendingPlaceType(null)
      setDirty(true)
    },
    [activeSignerId, signers, notify],
  )

  const handlePageDrop = useCallback(
    (pageNumber: number, normX: number, normY: number, e: DragEvent<HTMLDivElement>) => {
      const rawType = e.dataTransfer.getData('application/x-visisign-field') as FieldType
      if (!rawType) return
      placeField(rawType, pageNumber, normX, normY)
    },
    [placeField],
  )

  const handlePageClick = useCallback(
    (pageNumber: number, normX: number, normY: number) => {
      if (pendingPlaceType) {
        placeField(pendingPlaceType, pageNumber, normX, normY)
      } else {
        setSelectedFieldId(null)
      }
    },
    [pendingPlaceType, placeField],
  )

  const updateField = useCallback((fieldId: string, patch: Partial<EnvelopeField>) => {
    setFields((prev) => prev.map((f) => (f.id === fieldId ? { ...f, ...patch } : f)))
    setDirty(true)
  }, [])

  const deleteField = (fieldId: string) => {
    setFields((prev) => prev.filter((f) => f.id !== fieldId))
    if (selectedFieldId === fieldId) setSelectedFieldId(null)
    setDirty(true)
  }

  const duplicateField = (field: EnvelopeField) => {
    const copy: EnvelopeField = {
      ...field,
      id: makeTempId('fld'),
      x: clamp(field.x + 0.025, 0, 1 - field.width),
      y: clamp(field.y + 0.025, 0, 1 - field.height),
    }
    setFields((prev) => [...prev, copy])
    setSelectedFieldId(copy.id)
    setDirty(true)
  }

  // Signer operations
  const addSigner = (asMe = false) => {
    const me = meQuery.data?.user
    if (asMe && me) {
      const existingEmpty = signers.find((s) => !s.name.trim() && !s.email.trim())
      if (existingEmpty) {
        setSigners((prev) =>
          prev.map((s) =>
            s.id === existingEmpty.id
              ? { ...s, name: me.name, email: me.email, is_me: true }
              : s,
          ),
        )
        setActiveSignerId(existingEmpty.id)
        setDirty(true)
        return
      }
    }
    const created: EditableSigner = {
      id: makeTempId('sgn'),
      name: asMe && me ? me.name : '',
      email: asMe && me ? me.email : '',
      order: signers.length + 1,
      is_me: asMe,
    }
    setSigners((prev) => [...prev, created])
    setActiveSignerId(created.id)
    setDirty(true)
  }

  const updateSigner = (signerId: string, patch: Partial<EditableSigner>) => {
    setSigners((prev) =>
      prev.map((s) => (s.id === signerId ? { ...s, ...patch } : s)),
    )
    setDirty(true)
  }

  const removeSigner = (signerId: string) => {
    if (signers.length <= 1) {
      notify('A document needs at least one signer.', 'error')
      return
    }
    const remaining = signers
      .filter((s) => s.id !== signerId)
      .map((s, idx) => ({ ...s, order: idx + 1 }))
    setSigners(remaining)
    setFields((prev) => prev.filter((f) => f.signer_id !== signerId))
    if (activeSignerId === signerId) {
      setActiveSignerId(remaining[0]?.id ?? '')
    }
    setDirty(true)
  }

  const moveSigner = (index: number, delta: -1 | 1) => {
    const target = index + delta
    if (target < 0 || target >= signers.length) return
    const next = [...signers]
    const [item] = next.splice(index, 1)
    if (!item) return
    next.splice(target, 0, item)
    setSigners(next.map((s, idx) => ({ ...s, order: idx + 1 })))
    setDirty(true)
  }

  const openSendDialog = () => {
    const incompleteSigner = signers.find((s) => !s.name.trim() || !s.email.trim())
    if (incompleteSigner) {
      notify('Fill in name and email for every signer before sending.', 'error')
      setMobilePanel('left')
      return
    }
    if (copies.some((p) => !p.name.trim() || !p.email.trim())) {
      notify('Enter a name and email for each CC recipient.', 'error')
      setMobilePanel('left')
      return
    }
    if (fields.length === 0) {
      notify('Place at least one field on the document before sending.', 'error')
      return
    }
    setSendError(null)
    setSendOpen(true)
  }

  const handleSendSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (useAccessCode && accessCode.trim().length < 4) {
      setSendError('Access code must be at least 4 characters.')
      return
    }
    setSendError(null)
    sendMutation.mutate()
  }

  if (envQuery.isLoading) {
    return (
      <div className="min-h-dvh flex items-center justify-center">
        <Spinner label="Opening document editor…" />
      </div>
    )
  }

  if (envQuery.isError || !envQuery.data) {
    return (
      <div className="min-h-dvh flex flex-col items-center justify-center gap-3 p-6">
        <p className="text-sm text-[var(--danger-text)]">Document could not be loaded.</p>
        <Link to="/documents">
          <Button variant="secondary">Back to documents</Button>
        </Link>
      </div>
    )
  }

  const leftSidebar = (
    <div className="flex flex-col h-full divide-y divide-[var(--border-default)] overflow-y-auto">
      {/* Signers */}
      <section className="p-4 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
            Signers
          </h2>
          <div className="flex items-center gap-1">
            <Button
              size="sm"
              variant="ghost"
              onClick={() => addSigner(true)}
              title="Add yourself as a signer"
            >
              <UserCheck className="h-3.5 w-3.5" />
              Me
            </Button>
            <Button size="sm" variant="secondary" onClick={() => addSigner(false)}>
              <Plus className="h-3.5 w-3.5" />
              Add
            </Button>
          </div>
        </div>

        {/* Signing order toggle */}
        <div className="grid grid-cols-2 rounded-lg bg-[var(--bg-subtle)] p-0.5 border border-[var(--border-default)] text-xs">
          <button
            type="button"
            onClick={() => {
              setSigningOrder('parallel')
              setDirty(true)
            }}
            className={`rounded-md py-1.5 font-medium transition-colors cursor-pointer ${
              signingOrder === 'parallel'
                ? 'bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-[var(--shadow-sm)]'
                : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
            }`}
          >
            Everyone
          </button>
          <button
            type="button"
            onClick={() => {
              setSigningOrder('sequential')
              setDirty(true)
            }}
            className={`rounded-md py-1.5 font-medium transition-colors cursor-pointer ${
              signingOrder === 'sequential'
                ? 'bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-[var(--shadow-sm)]'
                : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
            }`}
          >
            One at a time
          </button>
        </div>

        <div className="space-y-2.5">
          {signers.map((signer, index) => {
            const color = getSignerColor(index)
            const active = signer.id === activeSignerId
            return (
              <div
                key={signer.id}
                onClick={() => setActiveSignerId(signer.id)}
                className={`rounded-xl border p-2.5 space-y-2 transition-colors cursor-pointer ${
                  active
                    ? 'border-[var(--brand)] bg-[var(--brand-soft)]/50'
                    : 'border-[var(--border-default)] bg-[var(--bg-surface)] hover:border-[var(--border-strong)]'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <span
                      className="h-2.5 w-2.5 rounded-full shrink-0"
                      style={{ backgroundColor: color.dot }}
                    />
                    <span className="text-xs font-medium text-[var(--text-secondary)] truncate">
                      {signingOrder === 'sequential'
                        ? `Step ${index + 1}`
                        : `Signer ${index + 1}`}
                      {signer.is_me ? ' (Me)' : ''}
                    </span>
                  </div>
                  <div className="flex items-center gap-0.5">
                    {signingOrder === 'sequential' && (
                      <>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation()
                            moveSigner(index, -1)
                          }}
                          disabled={index === 0}
                          aria-label="Move signer up"
                          className="p-1 rounded text-[var(--text-muted)] hover:text-[var(--text-primary)] disabled:opacity-30 cursor-pointer"
                        >
                          <ArrowUp className="h-3 w-3" />
                        </button>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation()
                            moveSigner(index, 1)
                          }}
                          disabled={index === signers.length - 1}
                          aria-label="Move signer down"
                          className="p-1 rounded text-[var(--text-muted)] hover:text-[var(--text-primary)] disabled:opacity-30 cursor-pointer"
                        >
                          <ArrowDown className="h-3 w-3" />
                        </button>
                      </>
                    )}
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation()
                        removeSigner(signer.id)
                      }}
                      aria-label="Remove signer"
                      className="p-1 rounded text-[var(--text-muted)] hover:text-[var(--danger)] cursor-pointer"
                    >
                      <Trash2 className="h-3 w-3" />
                    </button>
                  </div>
                </div>
                <Input
                  placeholder="Full name"
                  value={signer.name}
                  onChange={(e) => updateSigner(signer.id, { name: e.target.value })}
                  className="h-8 text-xs"
                />
                <Input
                  type="email"
                  placeholder="email@example.com"
                  value={signer.email}
                  onChange={(e) => updateSigner(signer.id, { email: e.target.value })}
                  className="h-8 text-xs"
                />
              </div>
            )
          })}
        </div>
      </section>

      <section className="p-4 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">CC recipients</h2>
          <Button size="sm" variant="secondary" aria-label="Add CC recipient" onClick={() => {
            setCopies([...copies, { id: makeTempId('cc'), name: '', email: '', role: 'cc', order: 0, is_me: false }])
            setDirty(true)
          }}>
            <Plus className="h-3.5 w-3.5" /> Add
          </Button>
        </div>
        <p className="text-xs text-[var(--text-muted)]">Receive the signed PDF and certificate.</p>
        {copies.map((copy, i) => (
          <div key={copy.id} className="space-y-2 rounded-xl border border-[var(--border-default)] p-2.5">
            <div className="flex justify-between items-center text-xs">
              CC {i + 1}
              <button type="button" aria-label={`Remove CC recipient ${i + 1}`} onClick={() => {
                setCopies(copies.filter((p) => p.id !== copy.id))
                setDirty(true)
              }}><Trash2 className="h-3.5 w-3.5" /></button>
            </div>
            {(['name', 'email'] as const).map((field) => (
              <Input key={field} aria-label={`CC ${i + 1} ${field}`}
                type={field === 'email' ? 'email' : 'text'}
                placeholder={field === 'email' ? 'email@example.com' : 'Full name'}
                value={copy[field]} onChange={(event) => {
                  setCopies(copies.map((p) => p.id === copy.id ? { ...p, [field]: event.target.value } : p))
                  setDirty(true)
                }} />
            ))}
          </div>
        ))}
      </section>

      {/* Field Palette */}
      <section className="p-4 space-y-3">
        <div>
          <h2 className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
            Fields
          </h2>
          <p className="mt-0.5 text-[11px] text-[var(--text-muted)]">
            Drag onto a page, or click a field then click the document.
          </p>
        </div>

        <div className="grid grid-cols-2 gap-2">
          {FIELD_TYPES.map((ft) => {
            const armed = pendingPlaceType === ft.type
            return (
              <button
                key={ft.type}
                type="button"
                draggable
                onDragStart={(e) => {
                  e.dataTransfer.setData('application/x-visisign-field', ft.type)
                  e.dataTransfer.effectAllowed = 'copy'
                }}
                onClick={() => {
                  setPendingPlaceType((curr) => (curr === ft.type ? null : ft.type))
                  setMobilePanel('none')
                }}
                className={`flex items-center gap-2 rounded-lg border px-2.5 py-2 text-xs font-medium transition-colors cursor-grab active:cursor-grabbing ${
                  armed
                    ? 'border-[var(--brand)] bg-[var(--brand-soft)] text-[var(--brand)]'
                    : 'border-[var(--border-default)] bg-[var(--bg-surface)] text-[var(--text-primary)] hover:border-[var(--border-strong)] hover:bg-[var(--bg-hover)]'
                }`}
              >
                <FieldIcon type={ft.type} className="h-3.5 w-3.5 shrink-0" />
                <span className="truncate">{ft.label}</span>
              </button>
            )
          })}
        </div>
      </section>
    </div>
  )

  const rightSidebar = (
    <div className="p-4 space-y-4 overflow-y-auto h-full">
      <h2 className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
        Field properties
      </h2>

      {selectedField ? (
        <div className="space-y-4">
          <div className="flex items-center justify-between rounded-lg bg-[var(--bg-subtle)] px-3 py-2">
            <span className="inline-flex items-center gap-2 text-xs font-medium capitalize">
              <FieldIcon type={selectedField.type} />
              {selectedField.type}
            </span>
            <span className="text-[11px] text-[var(--text-muted)]">
              Page {selectedField.page}
            </span>
          </div>

          <div>
            <FieldLabel htmlFor="prop-signer">Assigned signer</FieldLabel>
            <Select
              id="prop-signer"
              value={selectedField.signer_id}
              onChange={(e) =>
                updateField(selectedField.id, { signer_id: e.target.value })
              }
            >
              {signers.map((s, idx) => (
                <option key={s.id} value={s.id}>
                  {s.name.trim() || s.email.trim() || `Signer ${idx + 1}`}
                </option>
              ))}
            </Select>
          </div>

          <div>
            <FieldLabel htmlFor="prop-label">Label</FieldLabel>
            <Input
              id="prop-label"
              value={selectedField.label}
              onChange={(e) =>
                updateField(selectedField.id, { label: e.target.value })
              }
              placeholder={getFieldTypeMeta(selectedField.type).label}
            />
          </div>

          <label className="flex items-center gap-2.5 text-sm cursor-pointer select-none">
            <input
              type="checkbox"
              checked={selectedField.required}
              onChange={(e) =>
                updateField(selectedField.id, { required: e.target.checked })
              }
              className="h-4 w-4 rounded border-[var(--border-strong)] accent-[var(--brand)]"
            />
            <span>Required field</span>
          </label>

          <div className="rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] p-3 space-y-1">
            <p className="text-[11px] font-medium text-[var(--text-secondary)]">
              Normalized coordinates (0..1)
            </p>
            <p className="font-mono text-[11px] text-[var(--text-muted)]">
              x: {selectedField.x.toFixed(3)} · y: {selectedField.y.toFixed(3)}
            </p>
            <p className="font-mono text-[11px] text-[var(--text-muted)]">
              w: {selectedField.width.toFixed(3)} · h: {selectedField.height.toFixed(3)}
            </p>
          </div>

          <div className="flex items-center gap-2 pt-2 border-t border-[var(--border-default)]">
            <Button
              size="sm"
              variant="secondary"
              className="flex-1"
              onClick={() => duplicateField(selectedField)}
            >
              <Copy className="h-3.5 w-3.5" />
              Duplicate
            </Button>
            <Button
              size="sm"
              variant="danger"
              onClick={() => deleteField(selectedField.id)}
            >
              <Trash2 className="h-3.5 w-3.5" />
              Delete
            </Button>
          </div>
        </div>
      ) : (
        <div className="rounded-xl border border-dashed border-[var(--border-default)] p-5 text-center space-y-1.5">
          <p className="text-xs font-medium text-[var(--text-secondary)]">
            No field selected
          </p>
          <p className="text-xs text-[var(--text-muted)]">
            Select a placed field on the document to edit its signer, label, or required state.
          </p>
        </div>
      )}
    </div>
  )

  return (
    <div className="h-dvh flex flex-col bg-[var(--bg-canvas)] overflow-hidden">
      {/* Top editor toolbar */}
      <header className="h-14 shrink-0 border-b border-[var(--border-default)] bg-[var(--bg-surface)] px-3 sm:px-4 flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0 flex-1">
          <Link to="/documents" title="Back to documents">
            <Button variant="ghost" size="sm" aria-label="Back to documents">
              <ArrowLeft className="h-4 w-4" />
            </Button>
          </Link>
          <input
            type="text"
            value={title}
            onChange={(e) => {
              setTitle(e.target.value)
              setDirty(true)
            }}
            aria-label="Document title"
            className="min-w-0 flex-1 max-w-sm truncate rounded-md border border-transparent bg-transparent px-2 py-1 text-sm font-semibold text-[var(--text-primary)] hover:border-[var(--border-default)] focus:border-[var(--brand)] focus:bg-[var(--bg-surface)] focus:outline-none"
          />
          {dirty && (
            <span className="hidden md:inline text-[11px] text-[var(--text-muted)]">
              Unsaved changes
            </span>
          )}
        </div>

        {/* Zoom controls */}
        <div className="hidden lg:flex items-center gap-1 rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] px-1 py-0.5">
          <button
            type="button"
            onClick={() => setZoom((z) => clamp(Number((z - 0.15).toFixed(2)), 0.7, 1.5))}
            className="p-1 text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
            aria-label="Zoom out"
          >
            <ZoomOut className="h-3.5 w-3.5" />
          </button>
          <span className="w-11 text-center text-xs font-medium text-[var(--text-secondary)]">
            {Math.round(zoom * 100)}%
          </span>
          <button
            type="button"
            onClick={() => setZoom((z) => clamp(Number((z + 0.15).toFixed(2)), 0.7, 1.5))}
            className="p-1 text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
            aria-label="Zoom in"
          >
            <ZoomIn className="h-3.5 w-3.5" />
          </button>
        </div>

        <div className="flex items-center gap-1.5">
          <Button
            size="sm"
            variant="ghost"
            className="lg:hidden"
            onClick={() => setMobilePanel((p) => (p === 'left' ? 'none' : 'left'))}
            aria-label="Toggle signers and fields"
          >
            <Users className="h-4 w-4" />
          </Button>
          <Button
            size="sm"
            variant="ghost"
            className="xl:hidden"
            onClick={() => setMobilePanel((p) => (p === 'right' ? 'none' : 'right'))}
            aria-label="Toggle field properties"
          >
            <SlidersHorizontal className="h-4 w-4" />
          </Button>
          <ThemeToggle />
          <Button
            size="sm"
            variant="secondary"
            loading={saveMutation.isPending}
            onClick={() => saveMutation.mutate()}
          >
            <Save className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">Save</span>
          </Button>
          <Button size="sm" variant="primary" onClick={openSendDialog}>
            <Send className="h-3.5 w-3.5" />
            <span>Send</span>
          </Button>
        </div>
      </header>

      {/* Main 3-column workspace */}
      <div className="relative flex-1 flex min-h-0 overflow-hidden">
        {/* Left panel */}
        <aside className="hidden lg:block w-72 shrink-0 border-r border-[var(--border-default)] bg-[var(--bg-surface)]">
          {leftSidebar}
        </aside>

        {/* Center PDF canvas */}
        <main className="flex-1 overflow-y-auto p-4 sm:p-6">
          {pendingPlaceType && (
            <div className="sticky top-0 z-20 mx-auto mb-4 max-w-md flex items-center justify-between gap-3 rounded-xl border border-[var(--brand)] bg-[var(--bg-surface)] px-3.5 py-2 text-xs shadow-[var(--shadow-md)]">
              <span>
                Click anywhere on a page to place{' '}
                <strong className="capitalize">{pendingPlaceType}</strong>
              </span>
              <button
                type="button"
                onClick={() => setPendingPlaceType(null)}
                className="font-medium text-[var(--brand)] hover:underline cursor-pointer"
              >
                Cancel
              </button>
            </div>
          )}

          {pdfQuery.isLoading ? (
            <Spinner label="Loading PDF pages…" />
          ) : (
            <PdfDocumentViewer
              pdfBytes={pdfQuery.data ?? null}
              zoom={zoom}
              onPageDrop={handlePageDrop}
              onPageClick={handlePageClick}
              renderPageOverlay={({ pageNumber, width, height }) =>
                fields
                  .filter((f) => f.page === pageNumber)
                  .map((field) => {
                    const sIdx = signerIndexById.get(field.signer_id) ?? 0
                    const signer = signers[sIdx]
                    return (
                      <EditorFieldBox
                        key={field.id}
                        field={field}
                        signerName={
                          signer?.name.trim() || signer?.email.trim() || `Signer ${sIdx + 1}`
                        }
                        signerIndex={sIdx}
                        pageWidth={width}
                        pageHeight={height}
                        selected={field.id === selectedFieldId}
                        onSelect={() => setSelectedFieldId(field.id)}
                        onChange={(patch) => updateField(field.id, patch)}
                        onDelete={() => deleteField(field.id)}
                      />
                    )
                  })
              }
            />
          )}
        </main>

        {/* Right panel */}
        <aside className="hidden xl:block w-72 shrink-0 border-l border-[var(--border-default)] bg-[var(--bg-surface)]">
          {rightSidebar}
        </aside>

        {/* Mobile slide-over panels */}
        {mobilePanel !== 'none' && (
          <div className="fixed inset-0 z-40 flex xl:hidden">
            <div
              className="fixed inset-0 bg-slate-950/40"
              onClick={() => setMobilePanel('none')}
            />
            <div
              className={`relative z-10 w-80 max-w-[85vw] bg-[var(--bg-surface)] shadow-[var(--shadow-md)] ${
                mobilePanel === 'right' ? 'ml-auto border-l' : 'border-r'
              } border-[var(--border-default)]`}
            >
              {mobilePanel === 'left' ? leftSidebar : rightSidebar}
            </div>
          </div>
        )}
      </div>

      {/* Send dialog */}
      <Dialog
        open={sendOpen}
        onClose={() => setSendOpen(false)}
        title="Send for signature"
        description={`Sending to ${signers.length} signer${signers.length === 1 ? '' : 's'} (${signingOrder === 'sequential' ? 'one at a time' : 'everyone at once'}).`}
      >
        <form onSubmit={handleSendSubmit} className="space-y-4">
          <div className="rounded-xl border border-[var(--border-default)] bg-[var(--bg-subtle)] p-3 space-y-1.5">
            {signers.map((s, idx) => (
              <div key={s.id} className="flex items-center justify-between text-xs">
                <span className="font-medium text-[var(--text-primary)]">
                  {signingOrder === 'sequential' ? `${idx + 1}. ` : ''}
                  {s.name}
                </span>
                <span className="text-[var(--text-muted)]">{s.email}</span>
              </div>
            ))}
          </div>

          <div>
            {copies.length > 0 && <div className="mb-4 space-y-2 text-sm">
              <p>CC: {copies.map((p) => p.email).join(', ')}</p>
              <label className="flex gap-2 items-center">
                <input type="checkbox" checked={notifyCopies} onChange={(e) => setNotifyCopies(e.target.checked)} />
                Notify CC recipients when sent
              </label>
            </div>}
            <FieldLabel htmlFor="send-message">Message to signers</FieldLabel>
            <Textarea
              id="send-message"
              rows={3}
              value={sendMessage}
              onChange={(e) => setSendMessage(e.target.value)}
              placeholder="Optional note included in the signing invitation email"
            />
          </div>

          <div className="space-y-2">
            <label className="flex items-center gap-2 text-sm cursor-pointer select-none">
              <input
                type="checkbox"
                checked={useAccessCode}
                onChange={(e) => setUseAccessCode(e.target.checked)}
                className="h-4 w-4 rounded accent-[var(--brand)]"
              />
              <span>Require an access code</span>
            </label>
            {useAccessCode && (
              <Input
                value={accessCode}
                onChange={(e) => setAccessCode(e.target.value)}
                placeholder="Share this code with signers separately"
                autoComplete="off"
              />
            )}
          </div>

          <div>
            <FieldLabel htmlFor="send-expiry">Expires in</FieldLabel>
            <Select
              id="send-expiry"
              value={String(expiresInDays)}
              onChange={(e) => setExpiresInDays(Number(e.target.value))}
            >
              <option value="7">7 days</option>
              <option value="14">14 days (default)</option>
              <option value="30">30 days</option>
              <option value="60">60 days</option>
            </Select>
          </div>

          {sendError && (
            <p className="text-xs text-[var(--danger-text)]">{sendError}</p>
          )}

          <div className="flex items-center justify-end gap-2 pt-2 border-t border-[var(--border-default)]">
            <Button variant="secondary" onClick={() => setSendOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" loading={sendMutation.isPending}>
              <Send className="h-4 w-4" />
              Send document
            </Button>
          </div>
        </form>
      </Dialog>
    </div>
  )
}

interface EditorFieldBoxProps {
  field: EnvelopeField
  signerName: string
  signerIndex: number
  pageWidth: number
  pageHeight: number
  selected: boolean
  onSelect: () => void
  onChange: (patch: Partial<EnvelopeField>) => void
  onDelete: () => void
}

function EditorFieldBox({
  field,
  signerName,
  signerIndex,
  pageWidth,
  pageHeight,
  selected,
  onSelect,
  onChange,
  onDelete,
}: EditorFieldBoxProps) {
  const color = getSignerColor(signerIndex)
  const dragRef = useRef<{
    mode: 'move' | 'resize'
    startClientX: number
    startClientY: number
    origX: number
    origY: number
    origW: number
    origH: number
  } | null>(null)

  const startDrag = (mode: 'move' | 'resize', e: React.PointerEvent<HTMLElement>) => {
    e.stopPropagation()
    onSelect()
    e.currentTarget.setPointerCapture(e.pointerId)
    dragRef.current = {
      mode,
      startClientX: e.clientX,
      startClientY: e.clientY,
      origX: field.x,
      origY: field.y,
      origW: field.width,
      origH: field.height,
    }
  }

  const handlePointerMove = (e: React.PointerEvent<HTMLElement>) => {
    const drag = dragRef.current
    if (!drag || pageWidth === 0 || pageHeight === 0) return
    const dx = (e.clientX - drag.startClientX) / pageWidth
    const dy = (e.clientY - drag.startClientY) / pageHeight

    if (drag.mode === 'move') {
      onChange({
        x: clamp(drag.origX + dx, 0, Math.max(0, 1 - drag.origW)),
        y: clamp(drag.origY + dy, 0, Math.max(0, 1 - drag.origH)),
      })
    } else {
      const maxW = Math.max(0.00001, 1 - drag.origX)
      const maxH = Math.max(0.00001, 1 - drag.origY)
      const minW = Math.min(field.type === 'checkbox' ? 0.024 : 0.06, maxW)
      const minH = Math.min(0.022, maxH)
      onChange({
        width: clamp(drag.origW + dx, minW, maxW),
        height: clamp(drag.origH + dy, minH, maxH),
      })
    }
  }

  const handlePointerUp = () => {
    dragRef.current = null
  }

  return (
    <div
      role="button"
      tabIndex={0}
      aria-label={`${field.label || field.type} for ${signerName}`}
      onClick={(e) => {
        e.stopPropagation()
        onSelect()
      }}
      onPointerDown={(e) => startDrag('move', e)}
      onPointerMove={handlePointerMove}
      onPointerUp={handlePointerUp}
      onPointerCancel={handlePointerUp}
      style={{
        left: `${field.x * 100}%`,
        top: `${field.y * 100}%`,
        width: `${field.width * 100}%`,
        height: `${field.height * 100}%`,
        borderColor: color.border,
        backgroundColor: color.bg,
        color: color.text,
        touchAction: 'none',
      }}
      className={`group absolute rounded-[4px] border-[1.5px] flex items-center justify-center px-1.5 cursor-move select-none transition-shadow ${
        selected ? 'z-20 ring-2 ring-offset-1 ring-[var(--brand)]' : 'z-10'
      }`}
    >
      <div className="flex items-center gap-1 min-w-0 text-[11px] font-medium leading-none">
        <FieldIcon type={field.type} className="h-3 w-3 shrink-0" />
        {field.type !== 'checkbox' && (
          <span className="truncate">
            {field.label || field.type}
            {field.required ? ' *' : ''}
          </span>
        )}
      </div>

      {selected && (
        <>
          <button
            type="button"
            aria-label="Delete field"
            onPointerDown={(e) => e.stopPropagation()}
            onClick={(e) => {
              e.stopPropagation()
              onDelete()
            }}
            className="absolute -top-2.5 -right-2.5 h-5 w-5 rounded-full bg-[var(--danger)] text-white flex items-center justify-center shadow cursor-pointer"
          >
            <Trash2 className="h-2.5 w-2.5" />
          </button>

          <div
            role="presentation"
            title="Drag to resize"
            onPointerDown={(e) => startDrag('resize', e)}
            onPointerMove={handlePointerMove}
            onPointerUp={handlePointerUp}
            onPointerCancel={handlePointerUp}
            style={{ backgroundColor: color.border, touchAction: 'none' }}
            className="absolute -bottom-1.5 -right-1.5 h-3.5 w-3.5 rounded-sm border-2 border-white cursor-nwse-resize shadow"
          />
        </>
      )}
    </div>
  )
}
