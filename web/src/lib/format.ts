import type { FieldType } from '@/api/types'

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '—'
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return '—'
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: 'medium',
    timeStyle: 'short',
  }).format(date)
}

export function formatDateShort(iso: string | null | undefined): string {
  if (!iso) return '—'
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return '—'
  return new Intl.DateTimeFormat(undefined, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  }).format(date)
}

export function todayIsoDate(): string {
  const now = new Date()
  const y = now.getFullYear()
  const m = String(now.getMonth() + 1).padStart(2, '0')
  const d = String(now.getDate()).padStart(2, '0')
  return `${y}-${m}-${d}`
}

export function downloadPdfBytes(bytes: Uint8Array, filename: string) {
  const safeBytes = new Uint8Array(bytes.byteLength)
  safeBytes.set(bytes)
  const blob = new Blob([safeBytes.buffer], { type: 'application/pdf' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename.endsWith('.pdf') ? filename : `${filename}.pdf`
  document.body.appendChild(link)
  link.click()
  link.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export interface SignerColor {
  border: string
  bg: string
  text: string
  dot: string
}

const SIGNER_COLORS: SignerColor[] = [
  { border: '#2563eb', bg: 'rgba(37, 99, 235, 0.12)', text: '#1d4ed8', dot: '#2563eb' },
  { border: '#0d9488', bg: 'rgba(13, 148, 136, 0.12)', text: '#0f766e', dot: '#0d9488' },
  { border: '#9333ea', bg: 'rgba(147, 51, 234, 0.12)', text: '#7e22ce', dot: '#9333ea' },
  { border: '#d97706', bg: 'rgba(217, 119, 6, 0.12)', text: '#b45309', dot: '#d97706' },
  { border: '#e11d48', bg: 'rgba(225, 29, 72, 0.12)', text: '#be123c', dot: '#e11d48' },
  { border: '#4f46e5', bg: 'rgba(79, 70, 229, 0.12)', text: '#4338ca', dot: '#4f46e5' },
]

export function getSignerColor(index: number): SignerColor {
  return SIGNER_COLORS[((index % SIGNER_COLORS.length) + SIGNER_COLORS.length) % SIGNER_COLORS.length]!
}

export interface FieldTypeMeta {
  type: FieldType
  label: string
  defaultWidth: number
  defaultHeight: number
  placeholder: string
}

export const FIELD_TYPES: FieldTypeMeta[] = [
  { type: 'signature', label: 'Signature', defaultWidth: 0.32, defaultHeight: 0.056, placeholder: 'Sign' },
  { type: 'initials', label: 'Initials', defaultWidth: 0.14, defaultHeight: 0.044, placeholder: 'Initials' },
  { type: 'date', label: 'Date', defaultWidth: 0.2, defaultHeight: 0.038, placeholder: 'YYYY-MM-DD' },
  { type: 'text', label: 'Text', defaultWidth: 0.28, defaultHeight: 0.038, placeholder: 'Enter text' },
  { type: 'checkbox', label: 'Checkbox', defaultWidth: 0.038, defaultHeight: 0.03, placeholder: 'Check' },
  { type: 'number', label: 'Number', defaultWidth: 0.18, defaultHeight: 0.038, placeholder: '0' },
  { type: 'email', label: 'Email', defaultWidth: 0.3, defaultHeight: 0.038, placeholder: 'name@example.com' },
  { type: 'phone', label: 'Phone', defaultWidth: 0.24, defaultHeight: 0.038, placeholder: '+1 555 0100' },
]

export function getFieldTypeMeta(type: FieldType): FieldTypeMeta {
  return FIELD_TYPES.find((f) => f.type === type) ?? FIELD_TYPES[0]!
}

export function clamp(n: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, n))
}

const RECT_SCALE = 100_000

/**
 * Rounds a normalized field rectangle to 5 decimal places and clamps it so
 * x >= 0, y >= 0, width > 0, height > 0, x + width <= 1, and y + height <= 1
 * (including in IEEE-754 float64 arithmetic).
 */
export function clampFieldRect(rect: {
  x: number
  y: number
  width: number
  height: number
}): { x: number; y: number; width: number; height: number } {
  const clampAxis = (pos: number, size: number): [number, number] => {
    const safeSize = Number.isFinite(size) ? size : 1 / RECT_SCALE
    const safePos = Number.isFinite(pos) ? pos : 0
    const sInt = clamp(Math.round(safeSize * RECT_SCALE), 1, RECT_SCALE)
    const pInt = clamp(Math.round(safePos * RECT_SCALE), 0, RECT_SCALE - sInt)
    let p = pInt / RECT_SCALE
    let s = sInt / RECT_SCALE
    if (p + s > 1) {
      if (pInt > 0) {
        p = (pInt - 1) / RECT_SCALE
      } else {
        s = (sInt - 1) / RECT_SCALE
      }
    }
    return [p, s]
  }
  const [x, width] = clampAxis(rect.x, rect.width)
  const [y, height] = clampAxis(rect.y, rect.height)
  return { x, y, width, height }
}

export function newFieldPlacement(type: FieldType, page: number, centerX: number, centerY: number) {
  const { defaultWidth: width, defaultHeight: height, label } = getFieldTypeMeta(type)
  return {
    type, page, label, required: type !== 'checkbox',
    ...clampFieldRect({ x: centerX - width / 2, y: centerY - height / 2, width, height }),
  }
}
