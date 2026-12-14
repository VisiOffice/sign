import type { EnvelopeStatus, SignerStatus } from '@/api/types'
import type { ReactNode } from 'react'

type BadgeTone = 'neutral' | 'brand' | 'success' | 'warning' | 'danger'

const TONE_CLASSES: Record<BadgeTone, string> = {
  neutral:
    'bg-[var(--bg-subtle)] text-[var(--text-secondary)] border-[var(--border-default)]',
  brand: 'bg-[var(--brand-soft)] text-[var(--brand)] border-transparent',
  success: 'bg-[var(--success-soft)] text-[var(--success-text)] border-transparent',
  warning: 'bg-[var(--warning-soft)] text-[var(--warning-text)] border-transparent',
  danger: 'bg-[var(--danger-soft)] text-[var(--danger-text)] border-transparent',
}

export function Badge({
  tone = 'neutral',
  className = '',
  children,
}: {
  tone?: BadgeTone
  className?: string
  children: ReactNode
}) {
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-medium whitespace-nowrap ${TONE_CLASSES[tone]} ${className}`}
    >
      {children}
    </span>
  )
}

export function EnvelopeStatusBadge({ status }: { status: EnvelopeStatus }) {
  switch (status) {
    case 'draft':
      return <Badge tone="neutral">Draft</Badge>
    case 'waiting':
      return <Badge tone="warning">Waiting for others</Badge>
    case 'completed':
      return <Badge tone="success">Completed</Badge>
    case 'declined':
      return <Badge tone="danger">Declined</Badge>
    case 'voided':
      return <Badge tone="neutral">Voided</Badge>
    case 'expired':
      return <Badge tone="danger">Expired</Badge>
  }
}

export function SignerStatusBadge({ status }: { status: SignerStatus }) {
  switch (status) {
    case 'signed':
      return <Badge tone="success">Signed</Badge>
    case 'waiting':
      return <Badge tone="warning">Awaiting signature</Badge>
    case 'pending':
      return <Badge tone="neutral">Queued</Badge>
    case 'declined':
      return <Badge tone="danger">Declined</Badge>
  }
}
