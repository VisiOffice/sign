import { useRef } from 'react'
import { Calendar, CheckSquare, Hash, Mail, PenTool, Phone, Trash2, Type } from 'lucide-react'
import type { EnvelopeField, FieldType } from '@/api/types'
import { FIELD_TYPES, clamp, getSignerColor } from '@/lib/format'
import { PdfDocumentViewer } from './PdfDocumentViewer'

type Rectangle = Pick<EnvelopeField, 'x' | 'y' | 'width' | 'height'>
type PlacedField = Rectangle & Pick<EnvelopeField, 'id' | 'type' | 'page' | 'label' | 'required'>

export function FieldIcon({ type, className = 'h-3.5 w-3.5' }: { type: FieldType; className?: string }) {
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

export function FieldPalette({ pendingPlaceType, onChoose }: {
  pendingPlaceType: FieldType | null
  onChoose: (type: FieldType | null) => void
}) {
  return (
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
            aria-pressed={armed}
            onClick={() => onChoose(armed ? null : ft.type)}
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
  )
}

export function FieldPlacementCanvas<T extends PlacedField>({
  pdfBytes, zoom, fields, owner, selectedId, pendingType, onPlace, onSelect, onChange, onDelete,
}: {
  pdfBytes: Uint8Array | null
  zoom?: number
  fields: T[]
  owner: (field: T) => { name: string; index: number }
  selectedId: string | null
  pendingType: FieldType | null
  onPlace: (type: FieldType, page: number, x: number, y: number) => void
  onSelect: (id: string | null) => void
  onChange: (id: string, patch: Partial<Rectangle>) => void
  onDelete: (id: string) => void
}) {
  return <PdfDocumentViewer
    pdfBytes={pdfBytes}
    zoom={zoom}
    onPlaceAtCenter={pendingType ? (page) => onPlace(pendingType, page, 0.5, 0.5) : undefined}
    onPageClick={(page, x, y) => pendingType ? onPlace(pendingType, page, x, y) : onSelect(null)}
    onPageDrop={(page, x, y, event) => {
      const value = event.dataTransfer.getData('application/x-visisign-field')
      const type = FIELD_TYPES.find(entry => entry.type === value)
      if (type) onPlace(type.type, page, x, y)
    }}
    renderPageOverlay={({ pageNumber, width, height }) => fields.filter(f => f.page === pageNumber).map(field => {
      const recipient = owner(field)
      return <EditorFieldBox key={field.id} field={field} signerName={recipient.name} signerIndex={recipient.index}
        pageWidth={width} pageHeight={height} selected={selectedId === field.id}
        onSelect={() => onSelect(field.id)} onChange={patch => onChange(field.id, patch)} onDelete={() => onDelete(field.id)} />
    })}
  />
}

interface EditorFieldBoxProps {
  field: PlacedField
  signerName: string
  signerIndex: number
  pageWidth: number
  pageHeight: number
  selected: boolean
  onSelect: () => void
  onChange: (patch: Partial<Rectangle>) => void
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
      onKeyDown={(e) => {
        if (e.target !== e.currentTarget) return
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault()
          onSelect()
          return
        }
        const step = e.shiftKey ? 0.02 : 0.005
        const horizontal = Number(e.key === 'ArrowRight') - Number(e.key === 'ArrowLeft')
        const vertical = Number(e.key === 'ArrowDown') - Number(e.key === 'ArrowUp')
        if (!horizontal && !vertical) return
        e.preventDefault()
        e.stopPropagation()
        onSelect()
        if (e.altKey) {
          onChange({
            width: clamp(field.width + horizontal * step, Math.min(0.02, 1 - field.x), 1 - field.x),
            height: clamp(field.height + vertical * step, Math.min(0.02, 1 - field.y), 1 - field.y),
          })
        } else {
          onChange({
            x: clamp(field.x + horizontal * step, 0, 1 - field.width),
            y: clamp(field.y + vertical * step, 0, 1 - field.height),
          })
        }
      }}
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
