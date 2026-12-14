import { useCallback, useEffect, useRef, useState } from 'react'
import { Eraser, PenTool, RotateCcw, Type } from 'lucide-react'
import { Button, Dialog, FieldLabel, Input } from '@/components/ui'

interface StrokePoint {
  x: number
  y: number
}

interface SignatureResult {
  text: string
  dataUrl: string
}

export interface SignatureDialogProps {
  open: boolean
  mode: 'signature' | 'initials'
  defaultText: string
  onClose: () => void
  onSave: (result: SignatureResult) => void
}

const TYPED_STYLES = [
  {
    id: 'classic',
    label: 'Classic Script',
    fontFamily: '"Brush Script MT", "Segoe Script", "Snell Roundhand", cursive',
    italic: false,
  },
  {
    id: 'editorial',
    label: 'Editorial Italic',
    fontFamily: 'Georgia, "Times New Roman", serif',
    italic: true,
  },
  {
    id: 'clean',
    label: 'Modern Clean',
    fontFamily: '"Trebuchet MS", "Gill Sans", sans-serif',
    italic: true,
  },
  {
    id: 'formal',
    label: 'Formal Serif',
    fontFamily: '"Palatino Linotype", Palatino, Georgia, serif',
    italic: true,
  },
] as const

const CANVAS_W = 560
const CANVAS_H = 180

function renderTypedSignaturePng(
  text: string,
  style: (typeof TYPED_STYLES)[number],
): string {
  const canvas = document.createElement('canvas')
  const dpr = 2
  canvas.width = CANVAS_W * dpr
  canvas.height = CANVAS_H * dpr
  const ctx = canvas.getContext('2d')
  if (!ctx) return ''

  ctx.scale(dpr, dpr)
  ctx.clearRect(0, 0, CANVAS_W, CANVAS_H)
  ctx.fillStyle = '#0f172a'
  ctx.textBaseline = 'middle'
  ctx.textAlign = 'center'

  let fontSize = 56
  const prefix = style.italic ? 'italic ' : ''
  ctx.font = `${prefix}${fontSize}px ${style.fontFamily}`
  while (ctx.measureText(text).width > CANVAS_W - 48 && fontSize > 22) {
    fontSize -= 2
    ctx.font = `${prefix}${fontSize}px ${style.fontFamily}`
  }
  ctx.fillText(text, CANVAS_W / 2, CANVAS_H / 2)
  return canvas.toDataURL('image/png')
}

export function SignatureDialog({
  open,
  mode,
  defaultText,
  onClose,
  onSave,
}: SignatureDialogProps) {
  const [tab, setTab] = useState<'draw' | 'type'>('draw')
  const [typedText, setTypedText] = useState(defaultText)
  const [selectedStyleId, setSelectedStyleId] = useState<string>(TYPED_STYLES[0].id)

  const canvasRef = useRef<HTMLCanvasElement | null>(null)
  const strokesRef = useRef<StrokePoint[][]>([])
  const activeStrokeRef = useRef<StrokePoint[] | null>(null)
  const [strokeCount, setStrokeCount] = useState(0)

  useEffect(() => {
    if (!open) return
    setTypedText(defaultText)
    strokesRef.current = []
    activeStrokeRef.current = null
    setStrokeCount(0)
  }, [open, defaultText])

  const redrawCanvas = useCallback(() => {
    const canvas = canvasRef.current
    if (!canvas) return
    const ctx = canvas.getContext('2d')
    if (!ctx) return

    const dpr = Math.min(window.devicePixelRatio || 1, 2)
    if (canvas.width !== CANVAS_W * dpr || canvas.height !== CANVAS_H * dpr) {
      canvas.width = CANVAS_W * dpr
      canvas.height = CANVAS_H * dpr
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    ctx.clearRect(0, 0, CANVAS_W, CANVAS_H)

    ctx.lineCap = 'round'
    ctx.lineJoin = 'round'
    ctx.strokeStyle = '#0f172a'
    ctx.lineWidth = mode === 'initials' ? 3.2 : 2.8

    const allStrokes = activeStrokeRef.current
      ? [...strokesRef.current, activeStrokeRef.current]
      : strokesRef.current

    for (const stroke of allStrokes) {
      if (stroke.length === 0) continue
      const first = stroke[0]!
      if (stroke.length === 1) {
        ctx.beginPath()
        ctx.arc(first.x, first.y, 1.5, 0, Math.PI * 2)
        ctx.fillStyle = '#0f172a'
        ctx.fill()
        continue
      }
      ctx.beginPath()
      ctx.moveTo(first.x, first.y)
      for (let i = 1; i < stroke.length - 1; i++) {
        const curr = stroke[i]!
        const next = stroke[i + 1]!
        const midX = (curr.x + next.x) / 2
        const midY = (curr.y + next.y) / 2
        ctx.quadraticCurveTo(curr.x, curr.y, midX, midY)
      }
      const last = stroke[stroke.length - 1]!
      ctx.lineTo(last.x, last.y)
      ctx.stroke()
    }
  }, [mode])

  useEffect(() => {
    if (open && tab === 'draw') {
      redrawCanvas()
    }
  }, [open, tab, strokeCount, redrawCanvas])

  const getPoint = (e: React.PointerEvent<HTMLCanvasElement>): StrokePoint => {
    const rect = e.currentTarget.getBoundingClientRect()
    return {
      x: ((e.clientX - rect.left) / rect.width) * CANVAS_W,
      y: ((e.clientY - rect.top) / rect.height) * CANVAS_H,
    }
  }

  const handlePointerDown = (e: React.PointerEvent<HTMLCanvasElement>) => {
    e.currentTarget.setPointerCapture(e.pointerId)
    activeStrokeRef.current = [getPoint(e)]
    redrawCanvas()
  }

  const handlePointerMove = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (!activeStrokeRef.current) return
    activeStrokeRef.current.push(getPoint(e))
    redrawCanvas()
  }

  const handlePointerUp = () => {
    if (!activeStrokeRef.current) return
    strokesRef.current = [...strokesRef.current, activeStrokeRef.current]
    activeStrokeRef.current = null
    setStrokeCount(strokesRef.current.length)
    redrawCanvas()
  }

  const handleUndo = () => {
    strokesRef.current = strokesRef.current.slice(0, -1)
    setStrokeCount(strokesRef.current.length)
    redrawCanvas()
  }

  const handleClear = () => {
    strokesRef.current = []
    activeStrokeRef.current = null
    setStrokeCount(0)
    redrawCanvas()
  }

  const handleAdopt = () => {
    if (tab === 'draw') {
      const canvas = canvasRef.current
      if (!canvas || strokeCount === 0) return
      onSave({
        text: defaultText || (mode === 'initials' ? 'Initials' : 'Signed'),
        dataUrl: canvas.toDataURL('image/png'),
      })
      onClose()
      return
    }

    const clean = typedText.trim()
    if (!clean) return
    const style =
      TYPED_STYLES.find((s) => s.id === selectedStyleId) ?? TYPED_STYLES[0]
    onSave({
      text: clean,
      dataUrl: renderTypedSignaturePng(clean, style),
    })
    onClose()
  }

  const canSave =
    tab === 'draw' ? strokeCount > 0 : typedText.trim().length > 0

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title={mode === 'initials' ? 'Add your initials' : 'Adopt your signature'}
      description="Draw with your finger, stylus, or mouse, or type and pick a style."
      maxWidthClass="max-w-xl"
    >
      <div className="space-y-4">
        <div className="inline-flex rounded-lg bg-[var(--bg-subtle)] p-1 border border-[var(--border-default)]">
          <button
            type="button"
            onClick={() => setTab('draw')}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
              tab === 'draw'
                ? 'bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-[var(--shadow-sm)]'
                : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
            }`}
          >
            <PenTool className="h-3.5 w-3.5" />
            Draw
          </button>
          <button
            type="button"
            onClick={() => setTab('type')}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
              tab === 'type'
                ? 'bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-[var(--shadow-sm)]'
                : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
            }`}
          >
            <Type className="h-3.5 w-3.5" />
            Type
          </button>
        </div>

        {tab === 'draw' ? (
          <div className="space-y-2.5">
            <div className="relative rounded-xl border border-dashed border-[var(--border-strong)] bg-white overflow-hidden">
              <canvas
                ref={canvasRef}
                onPointerDown={handlePointerDown}
                onPointerMove={handlePointerMove}
                onPointerUp={handlePointerUp}
                onPointerCancel={handlePointerUp}
                style={{ touchAction: 'none' }}
                className="block w-full h-44 cursor-crosshair"
              />
              <div
                aria-hidden="true"
                className="pointer-events-none absolute bottom-7 left-6 right-6 border-b border-slate-300"
              />
              {strokeCount === 0 && (
                <div className="pointer-events-none absolute inset-0 flex items-center justify-center text-xs text-slate-400">
                  {mode === 'initials' ? 'Draw initials here' : 'Draw signature here'}
                </div>
              )}
            </div>
            <div className="flex items-center justify-between">
              <span className="text-xs text-[var(--text-muted)]">
                Works with mouse, trackpad, touch, or stylus.
              </span>
              <div className="flex items-center gap-1.5">
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={handleUndo}
                  disabled={strokeCount === 0}
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  Undo
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={handleClear}
                  disabled={strokeCount === 0}
                >
                  <Eraser className="h-3.5 w-3.5" />
                  Clear
                </Button>
              </div>
            </div>
          </div>
        ) : (
          <div className="space-y-3">
            <div>
              <FieldLabel htmlFor="typed-sig-input">
                {mode === 'initials' ? 'Your initials' : 'Full name'}
              </FieldLabel>
              <Input
                id="typed-sig-input"
                value={typedText}
                onChange={(e) => setTypedText(e.target.value)}
                placeholder={mode === 'initials' ? 'e.g. EV' : 'e.g. Elena Vance'}
                autoFocus
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              {TYPED_STYLES.map((style) => {
                const selected = style.id === selectedStyleId
                return (
                  <button
                    key={style.id}
                    type="button"
                    onClick={() => setSelectedStyleId(style.id)}
                    className={`rounded-xl border p-3.5 text-left transition-colors cursor-pointer bg-white ${
                      selected
                        ? 'border-[var(--brand)] ring-2 ring-[var(--brand-ring)]'
                        : 'border-[var(--border-default)] hover:border-[var(--border-strong)]'
                    }`}
                  >
                    <div
                      className="truncate text-2xl text-slate-900 min-h-[2.25rem] flex items-center"
                      style={{
                        fontFamily: style.fontFamily,
                        fontStyle: style.italic ? 'italic' : 'normal',
                      }}
                    >
                      {typedText.trim() || (mode === 'initials' ? 'EV' : 'Elena Vance')}
                    </div>
                    <div className="mt-1 text-[11px] text-slate-500">{style.label}</div>
                  </button>
                )
              })}
            </div>
          </div>
        )}

        <div className="flex items-center justify-end gap-2 pt-2 border-t border-[var(--border-default)]">
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" onClick={handleAdopt} disabled={!canSave}>
            {mode === 'initials' ? 'Use initials' : 'Use signature'}
          </Button>
        </div>
      </div>
    </Dialog>
  )
}
